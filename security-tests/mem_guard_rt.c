/**
 * @file mem_guard_rt.c
 * @brief Runtime de páginas de guarda (*Electric Fence*), rastreador de handles y *mocks* Win32/WinG.
 *
 * @details
 * - Utiliza `mmap` + páginas de guarda `PROT_NONE` (4 096 B) al principio y al final de cada bloque
 *   para atrapar deterministamente desbordamientos de 1 byte y *use-after-free* (`mprotect(PROT_NONE)` al liberar).
 * - Rastrea handles Win32/WinG/GDI para detectar fugas, cierres duplicados y handles inválidos.
 * - Captura señales hardware (`SIGSEGV`, `SIGBUS`, `SIGFPE`, `SIGILL`) mediante `sigsetjmp`/`siglongjmp`
 *   para registrar fallos de memoria sin abortar la suite completa.
 */

#include "include/win32_wing_mock.h"

#define PAGE_SIZE 4096UL
#define MAX_ALLOCS 512
#define MAX_HANDLES 256

/** @brief Registro interno de un bloque protegido por `guard_alloc`. */
typedef struct {
    void       *map_base;
    size_t      map_len;
    void       *user_ptr;
    size_t      user_size;
    int         active;
    int         freed;
    const char *tag;
} GuardAllocRec;

/** @brief Registro interno de un handle Win32/WinG/GDI rastreado por el runtime. */
typedef struct {
    void       *handle;
    ResKind     kind;
    int         active;
    void       *aux_buf;
    size_t      aux_size;
    int         width;
    int         height;
    int         bpp;
    int         top_down;
    RGBQUAD     palette[256];
    void       *selected_bmp;
    const char *tag;
} HandleRec;

static GuardAllocRec g_allocs[MAX_ALLOCS];
static int           g_alloc_count = 0;

static HandleRec     g_handles[MAX_HANDLES];
static int           g_handle_count = 0;

static int g_fault_events = 0;
static int g_double_frees = 0;
static int g_invalid_frees = 0;
static int g_invalid_handles = 0;

static sigjmp_buf    g_fault_jmp;
static volatile int  g_in_protected = 0;
static volatile int  g_last_signal = 0;

/**
 * @brief Manejador de señales POSIX que retorna a `san_run_protected` vía `siglongjmp`.
 * @param sig Número de señal capturada (`SIGSEGV`, `SIGBUS`, `SIGFPE`, `SIGILL`).
 */
static void fault_signal_handler(int sig) {
    if (g_in_protected) {
        g_last_signal = sig;
        siglongjmp(g_fault_jmp, sig);
    }
}

/**
 * @brief Ejecuta una función de prueba con recuperación ante señales hardware.
 * @param fn Callback a ejecutar.
 * @param ctx Contexto opaco reenviado a @p fn.
 * @param case_name Nombre del caso de prueba para diagnóstico.
 * @return `0` si completó normalmente, o la señal capturada en caso de fallo.
 */
int san_run_protected(TestFn fn, void *ctx, const char *case_name) {
    struct sigaction sa, old_segv, old_bus, old_fpe, old_ill;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = fault_signal_handler;
    sa.sa_flags = SA_NODEFER;
    sigemptyset(&sa.sa_mask);

    sigaction(SIGSEGV, &sa, &old_segv);
    sigaction(SIGBUS,  &sa, &old_bus);
    sigaction(SIGFPE,  &sa, &old_fpe);
    sigaction(SIGILL,  &sa, &old_ill);

    g_last_signal = 0;
    g_in_protected = 1;
    int sig = sigsetjmp(g_fault_jmp, 1);
    if (sig == 0) {
        fn(ctx);
    } else {
        g_fault_events++;
        const char *sname = (sig == SIGSEGV) ? "SIGSEGV (Memory Fault / Guard Page / NULL Deref)"
                          : (sig == SIGFPE)  ? "SIGFPE (Arithmetic / Div-by-Zero)"
                          : (sig == SIGBUS)  ? "SIGBUS (Bus / Alignment Fault)"
                          :                    "SIGILL (Illegal Instruction)";
        fprintf(stderr, "[MEMGUARD] FAULT in '%s': signal %d (%s)\n",
                case_name ? case_name : "?", sig, sname);
        fflush(stderr);
    }
    g_in_protected = 0;

    sigaction(SIGSEGV, &old_segv, NULL);
    sigaction(SIGBUS,  &old_bus,  NULL);
    sigaction(SIGFPE,  &old_fpe,  NULL);
    sigaction(SIGILL,  &old_ill,  NULL);
    return sig;
}

/**
 * @brief Reserva memoria alineada al borde de una página de guarda final `PROT_NONE`.
 * @param size Tamaño en bytes solicitado.
 * @param tag Etiqueta identificativa del bloque.
 * @return Puntero al bloque inicializado con patrón `0xCD` o `NULL` en caso de fallo.
 */
void *guard_alloc(size_t size, const char *tag) {
    if (g_alloc_count >= MAX_ALLOCS) {
        fprintf(stderr, "[MEMGUARD] Allocation table full\n");
        return NULL;
    }
    /* Allocate leading guard page + data pages + trailing guard page.
     * Align user_ptr at the end of the data pages so even a 1-byte overflow
     * immediately hits the trailing PROT_NONE guard page!
     */
    size_t req = (size == 0) ? 1 : size;
    size_t data_pages = (req + PAGE_SIZE - 1) / PAGE_SIZE;
    size_t total_len = (data_pages + 2) * PAGE_SIZE;

    void *base = mmap(NULL, total_len, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) {
        return NULL;
    }
    /* Protect leading and trailing guard pages */
    mprotect(base, PAGE_SIZE, PROT_NONE);
    mprotect((uint8_t *)base + (data_pages + 1) * PAGE_SIZE, PAGE_SIZE, PROT_NONE);

    /* Right-align user buffer right up against the trailing guard page (keep 8-byte alignment if possible) */
    uint8_t *data_end = (uint8_t *)base + (data_pages + 1) * PAGE_SIZE;
    size_t aligned_req = (req + 7UL) & ~7UL;
    if (aligned_req > data_pages * PAGE_SIZE) {
        aligned_req = data_pages * PAGE_SIZE;
    }
    /* For exact 1-byte overflow detection on byte buffers, place exact end at data_end */
    uint8_t *user_ptr = data_end - req;

    /* Poison newly allocated memory with 0xCD (like MSVC debug heap) to expose uninitialized reads */
    memset((uint8_t *)base + PAGE_SIZE, 0xCD, data_pages * PAGE_SIZE);

    GuardAllocRec *rec = &g_allocs[g_alloc_count++];
    rec->map_base  = base;
    rec->map_len   = total_len;
    rec->user_ptr  = user_ptr;
    rec->user_size = size;
    rec->active    = 1;
    rec->freed     = 0;
    rec->tag       = tag ? tag : "alloc";
    return user_ptr;
}

/**
 * @brief Libera un bloque protegido detectando *double-free*, *invalid-free* y futuros *use-after-free*.
 * @param ptr Puntero devuelto previamente por `guard_alloc`.
 */
void guard_free(void *ptr) {
    if (ptr == NULL) {
        return;
    }
    for (int i = 0; i < g_alloc_count; i++) {
        if (g_allocs[i].user_ptr == ptr) {
            if (!g_allocs[i].active) {
                g_double_frees++;
                fprintf(stderr, "[MEMGUARD] DOUBLE-FREE detected on %p (tag=%s)\n",
                        ptr, g_allocs[i].tag);
                return;
            }
            g_allocs[i].active = 0;
            g_allocs[i].freed = 1;
            /* Keep mapping PROT_NONE to catch Use-After-Free deterministically */
            mprotect(g_allocs[i].map_base, g_allocs[i].map_len, PROT_NONE);
            return;
        }
    }
    g_invalid_frees++;
    fprintf(stderr, "[MEMGUARD] INVALID-FREE detected on unknown pointer %p\n", ptr);
}

/**
 * @brief Consulta el tamaño solicitado de un bloque activo reservado con `guard_alloc`.
 * @param ptr Puntero a consultar.
 * @return Tamaño en bytes o `0` si no está activo.
 */
size_t guard_alloc_size(void *ptr) {
    for (int i = 0; i < g_alloc_count; i++) {
        if (g_allocs[i].user_ptr == ptr && g_allocs[i].active) {
            return g_allocs[i].user_size;
        }
    }
    return 0;
}

/**
 * @brief Crea y registra un nuevo handle simulado en la tabla `g_handles`.
 * @param kind Tipo de recurso `ResKind`.
 * @param tag Etiqueta descriptiva para reportes de fugas.
 * @return Puntero al `HandleRec` creado o `NULL` si se agotó `MAX_HANDLES`.
 */
static HandleRec *alloc_handle(ResKind kind, const char *tag) {
    if (g_handle_count >= MAX_HANDLES) return NULL;
    HandleRec *h = &g_handles[g_handle_count++];
    memset(h, 0, sizeof(*h));
    h->handle = (void *)(uintptr_t)(0x100000UL + (uintptr_t)g_handle_count * 0x100UL);
    h->kind   = kind;
    h->active = 1;
    h->tag    = tag;
    return h;
}

/**
 * @brief Busca y valida un handle activo, registrando *use-after-close* o discrepancia de tipo.
 * @param handle Identificador de handle a validar.
 * @param expected_kind Tipo esperado (`0` para aceptar cualquier tipo).
 * @return Puntero al `HandleRec` activo o `NULL` si es inválido.
 */
static HandleRec *find_handle(void *handle, ResKind expected_kind) {
    for (int i = 0; i < g_handle_count; i++) {
        if (g_handles[i].handle == handle) {
            if (!g_handles[i].active) {
                g_invalid_handles++;
                fprintf(stderr, "[MEMGUARD] USE-AFTER-CLOSE on handle %p (tag=%s)\n",
                        handle, g_handles[i].tag);
                return NULL;
            }
            if (expected_kind != 0 && g_handles[i].kind != expected_kind) {
                g_invalid_handles++;
                fprintf(stderr, "[MEMGUARD] HANDLE-TYPE-MISMATCH on %p\n", handle);
                return NULL;
            }
            return &g_handles[i];
        }
    }
    g_invalid_handles++;
    fprintf(stderr, "[MEMGUARD] INVALID-HANDLE %p\n", handle);
    return NULL;
}

/** @brief Libera todos los mapeos `mmap` y reinicia contadores de memoria, handles y UBSan. */
void san_reset(void) {
    for (int i = 0; i < g_alloc_count; i++) {
        if (g_allocs[i].map_base) {
            munmap(g_allocs[i].map_base, g_allocs[i].map_len);
        }
    }
    g_alloc_count = 0;
    g_handle_count = 0;
    g_fault_events = 0;
    g_double_frees = 0;
    g_invalid_frees = 0;
    g_invalid_handles = 0;
    ubsan_reset_count();
}

/**
 * @brief Rellena un informe `SanitizerReport` con las métricas acumuladas actuales.
 * @param out Puntero a la estructura destino.
 */
void san_get_report(SanitizerReport *out) {
    if (!out) return;
    int leaked_a = 0, leaked_h = 0;
    for (int i = 0; i < g_alloc_count; i++) {
        if (g_allocs[i].active) leaked_a++;
    }
    for (int i = 0; i < g_handle_count; i++) {
        if (g_handles[i].active) leaked_h++;
    }
    out->total_ub_events       = ubsan_get_count();
    out->total_fault_events    = g_fault_events;
    out->total_double_frees    = g_double_frees;
    out->total_invalid_frees   = g_invalid_frees;
    out->total_invalid_handles = g_invalid_handles;
    out->leaked_allocs         = leaked_a;
    out->leaked_handles        = leaked_h;
}

/**
 * @brief Imprime por salida estándar el resumen de hallazgos y detalle de fugas activas.
 * @param suite_name Nombre de la suite mostrada en la cabecera.
 */
void san_print_summary(const char *suite_name) {
    SanitizerReport r;
    san_get_report(&r);
    printf("=== SANITIZER SUMMARY [%s] ===\n", suite_name ? suite_name : "default");
    printf("  UBSan events     : %d\n", r.total_ub_events);
    printf("  Memory faults    : %d\n", r.total_fault_events);
    printf("  Double frees     : %d\n", r.total_double_frees);
    printf("  Invalid frees    : %d\n", r.total_invalid_frees);
    printf("  Invalid handles  : %d\n", r.total_invalid_handles);
    printf("  Leaked allocs    : %d\n", r.leaked_allocs);
    printf("  Leaked handles   : %d\n", r.leaked_handles);
    if (r.leaked_allocs > 0) {
        for (int i = 0; i < g_alloc_count; i++) {
            if (g_allocs[i].active) {
                printf("    [LEAK-ALLOC] ptr=%p size=%lu tag=%s\n",
                       g_allocs[i].user_ptr, (unsigned long)g_allocs[i].user_size, g_allocs[i].tag);
            }
        }
    }
    if (r.leaked_handles > 0) {
        for (int i = 0; i < g_handle_count; i++) {
            if (g_handles[i].active) {
                printf("    [LEAK-HANDLE] h=%p kind=%d tag=%s\n",
                       g_handles[i].handle, (int)g_handles[i].kind, g_handles[i].tag);
            }
        }
    }
    fflush(stdout);
}

/* --- Deterministic WinG & Win32 Mock Implementations --- */

BOOL mock_WinGRecommendDIBFormat(BITMAPINFO *pFormat) {
    if (!pFormat) return FALSE;
    memset(&pFormat->bmiHeader, 0, sizeof(BITMAPINFOHEADER));
    pFormat->bmiHeader.biSize        = sizeof(BITMAPINFOHEADER);
    pFormat->bmiHeader.biWidth       = 1;
    pFormat->bmiHeader.biHeight      = -1; /* top-down DIB */
    pFormat->bmiHeader.biPlanes      = 1;
    pFormat->bmiHeader.biBitCount    = 8;
    pFormat->bmiHeader.biCompression = BI_RGB;
    return TRUE;
}

HDC mock_WinGCreateDC(void) {
    HandleRec *h = alloc_handle(RES_WING_DC, "WinGCreateDC");
    return h ? (HDC)h->handle : NULL;
}

HBITMAP mock_WinGCreateBitmap(HDC hdc, const BITMAPINFO *pHeader, void **ppBits) {
    if (!hdc || !pHeader) return NULL;
    if (!find_handle(hdc, RES_WING_DC)) return NULL;
    LONG w = pHeader->bmiHeader.biWidth;
    LONG h = pHeader->bmiHeader.biHeight;
    WORD bpp = pHeader->bmiHeader.biBitCount;
    if (w <= 0 || h == 0 || bpp != 8 || pHeader->bmiHeader.biPlanes != 1) {
        return NULL;
    }
    /* Guard against INT32_MIN negation overflow */
    if (h == INT32_MIN) return NULL;
    uint64_t abs_h = (h < 0) ? (uint64_t)(-(int64_t)h) : (uint64_t)h;
    uint64_t stride = (((uint64_t)w + 3ULL) & ~3ULL);
    if (stride > 65536ULL || abs_h > 65536ULL) return NULL;
    uint64_t total = stride * abs_h;
    if (total == 0 || total > (64ULL * 1024ULL * 1024ULL)) return NULL;

    void *bits = guard_alloc((size_t)total, "WinGCreateBitmap_bits");
    if (!bits) return NULL;
    memset(bits, 0, (size_t)total);

    HandleRec *hb = alloc_handle(RES_WING_BMP, "WinGCreateBitmap");
    if (!hb) {
        guard_free(bits);
        return NULL;
    }
    hb->aux_buf  = bits;
    hb->aux_size = (size_t)total;
    hb->width    = (int)w;
    hb->height   = (int)abs_h;
    hb->bpp      = (int)bpp;
    hb->top_down = (h < 0) ? 1 : 0;
    if (ppBits) *ppBits = bits;
    return (HBITMAP)hb->handle;
}

UINT mock_WinGSetDIBColorTable(HDC hdc, UINT StartIndex, UINT NumberOfEntries, const RGBQUAD *pColors) {
    HandleRec *h = find_handle(hdc, RES_WING_DC);
    if (!h || !pColors || StartIndex >= 256U) return 0;
    UINT max_n = 256U - StartIndex;
    UINT count = (NumberOfEntries > max_n) ? max_n : NumberOfEntries;
    memcpy(&h->palette[StartIndex], pColors, (size_t)count * sizeof(RGBQUAD));
    return count;
}

UINT mock_WinGGetDIBColorTable(HDC hdc, UINT StartIndex, UINT NumberOfEntries, RGBQUAD *pColors) {
    HandleRec *h = find_handle(hdc, RES_WING_DC);
    if (!h || !pColors || StartIndex >= 256U) return 0;
    UINT max_n = 256U - StartIndex;
    UINT count = (NumberOfEntries > max_n) ? max_n : NumberOfEntries;
    memcpy(pColors, &h->palette[StartIndex], (size_t)count * sizeof(RGBQUAD));
    return count;
}

BOOL mock_WinGBitBlt(HDC hdcDest, int nXOriginDest, int nYOriginDest, int nWidthDest, int nHeightDest,
                     HDC hdcSrc, int nXOriginSrc, int nYOriginSrc) {
    if (!hdcDest || !hdcSrc) return FALSE;
    if (nWidthDest < 0 || nHeightDest < 0) return FALSE;
    (void)nXOriginDest; (void)nYOriginDest; (void)nXOriginSrc; (void)nYOriginSrc;
    return TRUE;
}

BOOL mock_WinGStretchBlt(HDC hdcDest, int nXOriginDest, int nYOriginDest, int nWidthDest, int nHeightDest,
                         HDC hdcSrc, int nXOriginSrc, int nYOriginSrc, int nWidthSrc, int nHeightSrc) {
    if (!hdcDest || !hdcSrc) return FALSE;
    if (nWidthDest <= 0 || nHeightDest <= 0 || nWidthSrc <= 0 || nHeightSrc <= 0) return FALSE;
    (void)nXOriginDest; (void)nYOriginDest; (void)nXOriginSrc; (void)nYOriginSrc;
    return TRUE;
}

HGDIOBJ mock_SelectObject(HDC hdc, HGDIOBJ hobj) {
    HandleRec *hd = find_handle(hdc, 0);
    if (!hd || !hobj) return NULL;
    void *prev = hd->selected_bmp;
    hd->selected_bmp = hobj;
    return prev;
}

BOOL mock_DeleteDC(HDC hdc) {
    HandleRec *h = find_handle(hdc, 0);
    if (!h) return FALSE;
    h->active = 0;
    return TRUE;
}

BOOL mock_DeleteObject(HGDIOBJ hobj) {
    HandleRec *h = find_handle(hobj, 0);
    if (!h) return FALSE;
    if (h->aux_buf) {
        guard_free(h->aux_buf);
        h->aux_buf = NULL;
    }
    h->active = 0;
    return TRUE;
}

HPALETTE mock_CreatePalette(const LOGPALETTE *plpal) {
    if (!plpal || plpal->palVersion != 0x0300 || plpal->palNumEntries == 0) return NULL;
    HandleRec *h = alloc_handle(RES_GDI_PAL, "CreatePalette");
    return h ? (HPALETTE)h->handle : NULL;
}

HGLOBAL mock_GlobalAlloc(UINT uFlags, size_t dwBytes) {
    (void)uFlags;
    void *p = guard_alloc(dwBytes, "GlobalAlloc");
    if (p && (uFlags & 0x0040U)) { /* GMEM_ZEROINIT */
        memset(p, 0, dwBytes);
    }
    return (HGLOBAL)p;
}

LPVOID mock_GlobalLock(HGLOBAL hMem) {
    return (LPVOID)hMem;
}

BOOL mock_GlobalUnlock(HGLOBAL hMem) {
    return hMem != NULL;
}

HGLOBAL mock_GlobalFree(HGLOBAL hMem) {
    guard_free((void *)hMem);
    return NULL;
}
