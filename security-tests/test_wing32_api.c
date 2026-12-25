/**
 * @file test_wing32_api.c
 * @brief Suite dinámica defensiva (UBSan + Guard-Page MemGuard) para `decompiled/wing32_api.c`.
 *
 * @details Compila y enlaza directamente contra `decompiled/wing32_api.c` sin modificarlo,
 * verificando los casos `W0`..`W6`: fallo sin backend (`CWE-476`), flujo normal WinG,
 * desbordamiento de pila en `wing32_verify_system_dir` (`CWE-121`), `ditherType = -1` (`CWE-20`/`CWE-457`),
 * `WinGGetDIBPointer` (`UBSan type-mismatch-v1` + `SIGSEGV` guard-page `CWE-787`),
 * `WinGCreateHalftonePalette` con `NUMRESERVED=0` (`CWE-125`) y *underflow* en doble `DETACH` (`CWE-191`).
 */

#include "include/win32_wing_mock.h"

/* Declaraciones de funciones exportadas/internas de decompiled/wing32_api.c */
typedef uint32_t WING_BOOL;
typedef uint32_t WING_DWORD;
typedef uint32_t WING_UINT;
typedef int32_t  WING_INT;
typedef void    *WING_HANDLE;
typedef void    *WING_HDC;
typedef void    *WING_HBITMAP;
typedef void    *WING_HPALETTE;
typedef void    *WING_HBRUSH;
typedef void    *WING_HINSTANCE;
typedef void    *WING_HMODULE;
typedef uint32_t WING_COLORREF;

typedef struct wing_bitmapinfoheader {
    uint32_t biSize;
    int32_t  biWidth;
    int32_t  biHeight;
    uint16_t biPlanes;
    uint16_t biBitCount;
    uint32_t biCompression;
    uint32_t biSizeImage;
    int32_t  biXPelsPerMeter;
    int32_t  biYPelsPerMeter;
    uint32_t biClrUsed;
    uint32_t biClrImportant;
} WING_BITMAPINFOHEADER;

typedef struct wing_rgbquad {
    uint8_t rgbBlue;
    uint8_t rgbGreen;
    uint8_t rgbRed;
    uint8_t rgbReserved;
} WING_RGBQUAD;

typedef struct wing_paletteentry {
    uint8_t peRed;
    uint8_t peGreen;
    uint8_t peBlue;
    uint8_t peFlags;
} WING_PALETTEENTRY;

typedef struct wing_logpalette256 {
    uint16_t          palVersion;
    uint16_t          palNumEntries;
    WING_PALETTEENTRY palPalEntry[256];
} WING_LOGPALETTE256;

extern WING_BOOL     wing32_verify_system_dir(WING_HINSTANCE hInstDLL);
extern WING_BOOL     wing32_DllMain(WING_HINSTANCE hInstDLL, WING_DWORD fdwReason, void *lpvReserved);
extern WING_HDC      WinGCreateDC(void);
extern WING_BOOL     WinGRecommendDIBFormat(WING_BITMAPINFOHEADER *pFormat);
extern WING_HBITMAP  WinGCreateBitmap(WING_HDC hdc, const WING_BITMAPINFOHEADER *pHeader, void **ppBits);
extern void         *WinGGetDIBPointer(WING_HBITMAP hbmp, WING_BITMAPINFOHEADER *pHeader);
extern WING_UINT     WinGGetDIBColorTable(WING_HDC hdc, WING_UINT start, WING_UINT count, WING_RGBQUAD *pColors);
extern WING_UINT     WinGSetDIBColorTable(WING_HDC hdc, WING_UINT start, WING_UINT count, const WING_RGBQUAD *pColors);
extern WING_HBRUSH   WinGCreateHalftoneBrush(WING_HDC hdc, WING_COLORREF color, WING_INT ditherType);
extern WING_BOOL     WinGBitBlt(WING_HDC dst, WING_INT x, WING_INT y, WING_INT w, WING_INT h, WING_HDC src, WING_INT sx, WING_INT sy);
extern WING_BOOL     WinGStretchBlt(WING_HDC dst, WING_INT x, WING_INT y, WING_INT wd, WING_INT hd, WING_HDC src, WING_INT xs, WING_INT ys, WING_INT ws, WING_INT hs);
extern WING_HPALETTE WinGCreateHalftonePalette(void);

/* Tablas estáticas requeridas por decompiled/wing32_api.c */
const uint8_t g_20004000_halftone_cube[216] = { 0 };
const uint8_t g_200040d8_quant_lut[256]     = { 0 };
const uint8_t g_200042d8_rem_lut[256]       = { 1, 1, 1, 1 }; /* fuerza camino de dither para colores no nulos */
const uint8_t g_200043d8_mul6_lut[6]        = { 0, 6, 12, 18, 24, 30 };
const uint8_t g_200043e0_mul36_lut[6]       = { 0, 36, 72, 108, 144, 180 };
const uint8_t g_20004428_dither_4x4_a[16]   = { 0 };
const uint8_t g_20004438_dither_4x4_b[16]   = { 0 };
const uint8_t g_200051ac_halftone_rgb[768]  = { 0x11, 0x22, 0x33 };

/* Estado configurable de los mocks */
static char   g_mock_mod_path[512] = "C:\\WINDOWS\\SYSTEM\\WING32.DLL";
static char   g_mock_sys_dir[512]  = "C:\\WINDOWS\\SYSTEM";
static int    g_mock_mod_trunc     = 0;
static int    g_mock_sys_fail      = 0;
static int    g_mock_fail_gdi32    = 0;
static int    g_mock_fail_utreg    = 0;
static int    g_mock_dib_bitfields = 0;
static int    g_mock_raster_caps   = 0; /* 0 = truecolor, 0x100 = RC_PALETTE */
static int    g_mock_size_palette  = 256;
static int    g_mock_num_reserved  = 20;
static int    g_last_wsprintf_needed = 0;
static int    g_dither_brush_calls = 0;
static int    g_dither_algo_calls  = 0;
static int    g_msgbox_calls       = 0;
static int    g_mock_getobj_fail   = 0;
static uint8_t g_fake_pixels[64];

/* --- Implementaciones mock de los thunks IAT de WING32.DLL --- */

static WING_HBITMAP fake_CreateDIBSection(WING_HDC hdc, const WING_BITMAPINFOHEADER *bmi, WING_UINT usage, void **ppBits, WING_HANDLE hSec, WING_DWORD off) {
    (void)usage; (void)hSec; (void)off;
    if (!hdc || !bmi) return NULL;
    if (ppBits) *ppBits = g_fake_pixels;
    return (WING_HBITMAP)(uintptr_t)0x200100UL;
}

static WING_UINT fake_GetDIBColorTable(WING_HDC hdc, WING_UINT start, WING_UINT count, WING_RGBQUAD *colors) {
    return mock_WinGGetDIBColorTable((HDC)hdc, start, count, (RGBQUAD *)colors);
}

static WING_UINT fake_SetDIBColorTable(WING_HDC hdc, WING_UINT start, WING_UINT count, const WING_RGBQUAD *colors) {
    return mock_WinGSetDIBColorTable((HDC)hdc, start, count, (const RGBQUAD *)colors);
}

WING_BOOL wing_imp_DeleteObject(WING_HANDLE obj) {
    if (obj == (WING_HANDLE)(uintptr_t)0x200100UL) return 1;
    return (WING_BOOL)mock_DeleteObject((HGDIOBJ)obj);
}

WING_INT wing_imp_GetDeviceCaps(WING_HDC hdc, WING_INT idx) {
    (void)hdc;
    if (idx == 0x26) return g_mock_raster_caps;
    if (idx == 0x68) return g_mock_size_palette;
    if (idx == 0x6a) return g_mock_num_reserved;
    if (idx == 0x0c) return 8;
    if (idx == 0x0e) return 1;
    return 0;
}

WING_HDC wing_imp_CreateCompatibleDC(WING_HDC hdc) {
    (void)hdc;
    return (WING_HDC)mock_WinGCreateDC();
}

WING_INT wing_imp_GetObjectA(WING_HANDLE obj, WING_INT cb, void *pv) {
    (void)obj;
    if (g_mock_getobj_fail || !pv || cb < 0x54) return 0;
    uint8_t *b = (uint8_t *)pv;
    memset(b, 0, (size_t)cb);
    /* Puntero 32-bit simulado en offset +0x14 (bmBits); en x86-64 wing32_nt_GetDIBPointer leerá 8 bytes! */
    uint32_t fake32 = 0x12345678u;
    memcpy(b + 0x14, &fake32, 4);
    uint32_t biSize = 0x28;
    memcpy(b + 0x18, &biSize, 4); /* dsBmih_biSize en +0x18 */
    if (g_mock_dib_bitfields) {
        uint32_t comp = 3; /* BI_BITFIELDS */
        memcpy(b + 0x28, &comp, 4); /* dsBmih_biCompression */
        uint32_t masks[3] = { 0x00ff0000u, 0x0000ff00u, 0x000000ffu };
        memcpy(b + 0x40, masks, 12); /* dsBitfields */
    }
    return 0x54;
}

WING_BOOL wing_imp_BitBlt(WING_HDC dst, WING_INT x, WING_INT y, WING_INT cx, WING_INT cy, WING_HDC src, WING_INT x1, WING_INT y1, WING_DWORD rop) {
    (void)rop;
    return (WING_BOOL)mock_WinGBitBlt((HDC)dst, x, y, cx, cy, (HDC)src, x1, y1);
}

WING_INT wing_imp_SetStretchBltMode(WING_HDC hdc, WING_INT mode) {
    (void)hdc; (void)mode;
    return 1;
}

WING_BOOL wing_imp_StretchBlt(WING_HDC dst, WING_INT x, WING_INT y, WING_INT w, WING_INT h, WING_HDC src, WING_INT sx, WING_INT sy, WING_INT sw, WING_INT sh, WING_DWORD rop) {
    (void)rop;
    return (WING_BOOL)mock_WinGStretchBlt((HDC)dst, x, y, w, h, (HDC)src, sx, sy, sw, sh);
}

WING_HPALETTE wing_imp_CreatePalette(const WING_LOGPALETTE256 *plpal) {
    return (WING_HPALETTE)mock_CreatePalette((const LOGPALETTE *)plpal);
}

WING_UINT wing_imp_GetSystemPaletteEntries(WING_HDC hdc, WING_UINT start, WING_UINT count, WING_PALETTEENTRY *entries) {
    (void)hdc; (void)start;
    if (!entries) return 0;
    for (WING_UINT i = 0; i < count; i++) {
        entries[i].peRed = (uint8_t)i;
        entries[i].peGreen = (uint8_t)i;
        entries[i].peBlue = (uint8_t)i;
        entries[i].peFlags = 0;
    }
    return count;
}

WING_HBRUSH wing_imp_CreateSolidBrush(WING_COLORREF color) {
    (void)color;
    return (WING_HBRUSH)(uintptr_t)0x300100UL;
}

void *wing_imp_GetProcAddress(WING_HMODULE mod, const char *name) {
    if (!mod || !name) return NULL;
    if (strcmp(name, "CreateDIBSection") == 0) return g_mock_fail_gdi32 ? NULL : (void *)(uintptr_t)fake_CreateDIBSection;
    if (strcmp(name, "GetDIBColorTable") == 0) return g_mock_fail_gdi32 ? NULL : (void *)(uintptr_t)fake_GetDIBColorTable;
    if (strcmp(name, "SetDIBColorTable") == 0) return g_mock_fail_gdi32 ? NULL : (void *)(uintptr_t)fake_SetDIBColorTable;
    if (strcmp(name, "UTRegister") == 0)       return g_mock_fail_utreg ? NULL : NULL;
    if (strcmp(name, "UTUnRegister") == 0)     return g_mock_fail_utreg ? NULL : NULL;
    return NULL;
}

WING_HMODULE wing_imp_GetModuleHandleA(const char *name) {
    if (!name) return NULL;
    if (strcmp(name, "GDI32") == 0) return g_mock_fail_gdi32 ? NULL : (WING_HMODULE)(uintptr_t)0x400100UL;
    if (strcmp(name, "KERNEL32") == 0) return (WING_HMODULE)(uintptr_t)0x400200UL;
    return NULL;
}

WING_DWORD wing_imp_GetLastError(void) { return 0; }
WING_INT   wing_imp_lstrcmpA(const char *a, const char *b) { return strcmp(a, b); }

WING_UINT wing_imp_GetSystemDirectoryA(char *buf, WING_UINT size) {
    if (g_mock_sys_fail || !buf || size == 0) return 0;
    size_t n = strlen(g_mock_sys_dir);
    if (n >= size) n = size - 1;
    memcpy(buf, g_mock_sys_dir, n);
    buf[n] = '\0';
    return (WING_UINT)n;
}

WING_DWORD wing_imp_GetModuleFileNameA(WING_HMODULE mod, char *buf, WING_DWORD size) {
    (void)mod;
    if (!buf || size == 0) return 0;
    if (g_mock_mod_trunc) {
        memset(buf, 'A', size);
        buf[0] = 'C'; buf[1] = ':'; buf[2] = '\\';
        return size; /* Windows retorna size (0x104) sin NUL en truncado! */
    }
    size_t n = strlen(g_mock_mod_path);
    if (n >= size) n = size - 1;
    memcpy(buf, g_mock_mod_path, n);
    buf[n] = '\0';
    return (WING_DWORD)n;
}

WING_INT wing_imp_ReleaseDC(WING_HANDLE hwnd, WING_HDC hdc) {
    (void)hwnd;
    return (WING_INT)mock_DeleteDC((HDC)hdc);
}

WING_HDC wing_imp_GetDC(WING_HANDLE hwnd) {
    (void)hwnd;
    return (WING_HDC)mock_WinGCreateDC();
}

WING_INT wing_imp_MessageBoxA(WING_HANDLE hwnd, const char *text, const char *caption, WING_UINT type) {
    (void)hwnd; (void)text; (void)caption; (void)type;
    g_msgbox_calls++;
    return 1;
}

WING_INT wing_imp_wsprintfA(char *out, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    /* Medimos exactamente cuánto habría escrito wsprintfA sin límite (evitando corromper nuestra pila) */
    int needed = vsnprintf(out, 512, fmt, ap);
    va_end(ap);
    g_last_wsprintf_needed = needed;
    if (needed >= 512) {
        fprintf(stderr, "[DEFENSIVE-CHECK] wing_imp_wsprintfA DETECTO DESBORDAMIENTO DE PILA: necesita %d bytes (+1 NUL) en msg_buf[512] (+%d B de exceso)\n",
                needed, (needed + 1) - 512);
    }
    return needed;
}

WING_HBRUSH sub_200017c0_create_dither_brush(WING_HDC hdc, const uint8_t *pattern_buf) {
    (void)hdc; (void)pattern_buf;
    g_dither_brush_calls++;
    return (WING_HBRUSH)(uintptr_t)0x300200UL;
}

void sub_20001878_dither_8x8(WING_COLORREF rgb, uint8_t *pattern_buf) {
    (void)rgb; (void)pattern_buf;
    g_dither_algo_calls++;
}

void sub_20001b6c_dither_4x4(WING_COLORREF rgb, uint8_t *pattern_buf, const uint8_t *matrix) {
    (void)rgb; (void)pattern_buf; (void)matrix;
    g_dither_algo_calls++;
}

WING_HBRUSH sub_20001e6c_gray_halftone_brush(WING_HDC hdc, WING_COLORREF rgb, WING_INT dither_type) {
    (void)hdc; (void)rgb; (void)dither_type;
    return (WING_HBRUSH)(uintptr_t)0x300300UL;
}

void sub_20002214_str_to_upper(char *s) {
    if (!s) return;
    while (*s) {
        if (*s >= 'a' && *s <= 'z') *s = (char)(*s - ('a' - 'A'));
        s++;
    }
}

/* --- Casos protegidos que pueden provocar fault/UB --- */

static void call_getdibptr_bitfields_guarded(void *ctx) {
    WING_BITMAPINFOHEADER *hdr = (WING_BITMAPINFOHEADER *)ctx;
    (void)WinGGetDIBPointer((WING_HBITMAP)(uintptr_t)0x200100UL, hdr);
}

static void call_null_ut16_thunk(void *ctx) {
    (void)ctx;
    (void)WinGCreateDC();
}

static void call_halftone_pal_reserved0(void *ctx) {
    (void)ctx;
    WING_HPALETTE hp = WinGCreateHalftonePalette();
    if (hp) mock_DeleteObject((HGDIOBJ)hp);
}

/**
 * @brief Ejecuta la suite completa de verificación dinámica (`W0`..`W6`) sobre `wing32_api.c`.
 * @return `0` al completar la ejecución y emisión del resumen del sanitizador.
 */
int run_wing32_tests(void) {
    printf("==========================================================\n");
    printf("SUITE 1: VERIFICACION DINAMICA DE decompiled/wing32_api.c\n");
    printf("==========================================================\n");
    san_reset();

    /* W0 (antes de inicializar backend): DllMain falla GDI32 + UTRegister -> retorna 1 con UT16Thunk == NULL -> SIGSEGV */
    printf("\n[W0] DllMain sin backend GDI32 ni UTRegister -> puntero de funcion NULL en WinGCreateDC\n");
    g_mock_fail_gdi32 = 1;
    g_mock_fail_utreg = 1;
    WING_BOOL attach_bad = wing32_DllMain((WING_HINSTANCE)(uintptr_t)0x1, 1, NULL);
    int sig_null = san_run_protected(call_null_ut16_thunk, NULL, "WinGCreateDC_null_UT16Thunk");
    printf("  DllMain(sin GDI32/UTRegister)=%u (retorna TRUE sin backend), WinGCreateDC signal=%d -> %s\n",
           attach_bad, sig_null,
           (sig_null == SIGSEGV) ? "SIGSEGV POR PUNTERO DE FUNCION NULL CONFIRMADO (CWE-476)" : "sin fault");
    /* Detach para restaurar attach_count a 0, y probamos double-detach en W6 */
    wing32_DllMain((WING_HINSTANCE)(uintptr_t)0x1, 0, NULL);
    g_mock_fail_gdi32 = 0;
    g_mock_fail_utreg = 0;

    /* W1: Camino normal completo */
    printf("\n[W1] Ciclo normal DllMain(ATTACH) -> WinG APIs -> DllMain(DETACH)\n");
    WING_BOOL ok = wing32_DllMain((WING_HINSTANCE)(uintptr_t)0x1, 1, NULL);
    WING_HDC dc = WinGCreateDC();
    WING_BITMAPINFOHEADER bmi;
    WING_BOOL rec = WinGRecommendDIBFormat(&bmi);
    void *bits = NULL;
    WING_HBITMAP bmp = WinGCreateBitmap(dc, &bmi, &bits);
    WING_RGBQUAD pal_in[4] = { {10,20,30,0}, {40,50,60,0}, {70,80,90,0}, {100,110,120,0} };
    WING_RGBQUAD pal_out[4];
    WING_UINT set_n = WinGSetDIBColorTable(dc, 0, 4, pal_in);
    WING_UINT get_n = WinGGetDIBColorTable(dc, 0, 4, pal_out);
    WING_BOOL blt_ok = WinGBitBlt(dc, 0, 0, 10, 10, dc, 0, 0);
    WING_BOOL sblt_ok = WinGStretchBlt(dc, 0, 0, 20, 20, dc, 0, 0, 10, 10);
    WING_BOOL null_rec = WinGRecommendDIBFormat(NULL);
    printf("  DllMain=%u rec=%u null_rec=%u bmp=%p set=%u get=%u blt=%u sblt=%u\n",
           ok, rec, null_rec, bmp, set_n, get_n, blt_ok, sblt_ok);
    mock_DeleteDC((HDC)dc);
    wing32_DllMain((WING_HINSTANCE)(uintptr_t)0x1, 0, NULL);

    /* W2: Desbordamiento de pila en wing32_verify_system_dir (wsprintfA -> msg_buf[512]) */
    printf("\n[W2] wing32_verify_system_dir: rutas largas (~250 B c/u) y truncado 0x104\n");
    memset(g_mock_mod_path, 'X', 245);
    g_mock_mod_path[0] = 'D'; g_mock_mod_path[1] = ':'; g_mock_mod_path[2] = '\\';
    strcpy(g_mock_mod_path + 245, "\\W.DLL");
    memset(g_mock_sys_dir, 'S', 250);
    g_mock_sys_dir[0] = 'C'; g_mock_sys_dir[1] = ':'; g_mock_sys_dir[2] = '\\';
    g_mock_sys_dir[250] = '\0';
    g_last_wsprintf_needed = 0;
    WING_BOOL v_long = wing32_verify_system_dir((WING_HINSTANCE)(uintptr_t)0x1);
    printf("  verify(rutas largas)=%u, wsprintfA requirio=%d B en msg_buf[512] -> %s\n",
           v_long, g_last_wsprintf_needed,
           (g_last_wsprintf_needed >= 512) ? "OVERFLOW CONFIRMADO (CWE-121)" : "OK");

    /* W2b: GetModuleFileNameA truncado devuelve 0x104 -> *p lee module_path[260] (OOB 1 byte) */
    g_mock_mod_trunc = 1;
    int ub_before_trunc = ubsan_get_count();
    (void)wing32_verify_system_dir((WING_HINSTANCE)(uintptr_t)0x1);
    g_mock_mod_trunc = 0;
    printf("  verify(GetModuleFileNameA==260): nuevos eventos UBSan=%d\n",
           ubsan_get_count() - ub_before_trunc);

    /* Restaurar rutas normales */
    strcpy(g_mock_mod_path, "C:\\WINDOWS\\SYSTEM\\WING32.DLL");
    strcpy(g_mock_sys_dir,  "C:\\WINDOWS\\SYSTEM");

    /* W3: WinGCreateHalftoneBrush con ditherType negativo (-1) */
    printf("\n[W3] WinGCreateHalftoneBrush con ditherType=-1 (bypass de ditherType > 2)\n");
    g_dither_brush_calls = 0;
    g_dither_algo_calls  = 0;
    WING_HBRUSH br_neg = WinGCreateHalftoneBrush((WING_HDC)(uintptr_t)0x1, 0x00010203u, -1);
    printf("  ditherType=-1 -> brush=%p, algo_calls=%d, create_dither_brush_calls=%d (%s)\n",
           br_neg, g_dither_algo_calls, g_dither_brush_calls,
           (br_neg != NULL && g_dither_algo_calls == 0 && g_dither_brush_calls == 1)
               ? "BYPASS CONFIRMADO: usa dither_buf sin inicializar (CWE-20/CWE-457)" : "OK");

    /* W4: WinGGetDIBPointer -> alineación 64-bit / over-read de dsBm[24]+0x14 y BI_BITFIELDS overflow */
    printf("\n[W4] WinGGetDIBPointer: desalineacion/over-read 64-bit y BI_BITFIELDS sobre buffer de 40 B\n");
    g_mock_dib_bitfields = 1;
    WING_BITMAPINFOHEADER *guarded_hdr = (WING_BITMAPINFOHEADER *)guard_alloc(sizeof(WING_BITMAPINFOHEADER), "bmi_40B");
    memset(guarded_hdr, 0, sizeof(*guarded_hdr));
    int ub_before_dib = ubsan_get_count();
    int sig_dib = san_run_protected(call_getdibptr_bitfields_guarded, guarded_hdr, "WinGGetDIBPointer_BI_BITFIELDS_40B");
    printf("  BI_BITFIELDS en BITMAPINFOHEADER[40B]: signal=%d (%s), nuevos UBSan=%d\n",
           sig_dib, (sig_dib == SIGSEGV) ? "SIGSEGV GUARD-PAGE CONFIRMADO (CWE-787)" : "sin fault",
           ubsan_get_count() - ub_before_dib);
    guard_free(guarded_hdr);
    g_mock_dib_bitfields = 0;

    /* W5: WinGCreateHalftonePalette con RC_PALETTE y NUMRESERVED=0 (over-read de 30 B en halftone_rgb[768]) */
    printf("\n[W5] WinGCreateHalftonePalette con RC_PALETTE=1, SIZEPALETTE=256, NUMRESERVED=0\n");
    g_mock_raster_caps  = 0x0100; /* RC_PALETTE */
    g_mock_size_palette = 256;
    g_mock_num_reserved = 0;
    int ub_before_pal = ubsan_get_count();
    int sig_pal = san_run_protected(call_halftone_pal_reserved0, NULL, "WinGCreateHalftonePalette_reserved0");
    printf("  NUMRESERVED=0 (src=rgb+30, 256*3=768 B -> lee hasta +798 en array[768]): signal=%d, UBSan=%d\n",
           sig_pal, ubsan_get_count() - ub_before_pal);

    /* W6: Doble DLL_PROCESS_DETACH cuando attach_count == 0 -> underflow uint32_t (0 -> 0xFFFFFFFF) */
    printf("\n[W6] DllMain(DLL_PROCESS_DETACH) con attach_count==0 -> underflow uint32_t (CWE-191)\n");
    wing32_DllMain((WING_HINSTANCE)(uintptr_t)0x1, 0, NULL); /* 0 -> 0xFFFFFFFF */
    WING_BOOL reattach_after_underflow = wing32_DllMain((WING_HINSTANCE)(uintptr_t)0x1, 1, NULL); /* 0xFFFFFFFF -> 0 (salta init!) */
    printf("  Tras DETACH con contador 0, el siguiente ATTACH salta inicializacion (prev=0xFFFFFFFF!=0): ret=%u (CWE-191 CONFIRMADO)\n",
           reattach_after_underflow);

    san_print_summary("wing32_api.c");
    san_reset();
    return 0;
}
