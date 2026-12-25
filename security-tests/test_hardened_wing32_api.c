/**
 * @file test_hardened_wing32_api.c
 * @brief Suite dinámica estricta (UBSan + Guard-Page MemGuard) para `hardened/wing32_api.c`.
 *
 * @details Valida regresión funcional y verifica con aserciones estrictas la remediación de
 * `SEC-02`, `SEC-05`, `SEC-06`, `SEC-07`, `SEC-13` y `REC-01` con 0 UBSan, 0 faults y 0 fugas.
 */

#include "include/win32_wing_mock.h"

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

typedef struct wing_bitmapinfo_bitfields {
    WING_BITMAPINFOHEADER hdr;
    uint32_t              masks[3];
} WING_BITMAPINFO_BITFIELDS;

typedef struct wing_rgbquad { uint8_t rgbBlue, rgbGreen, rgbRed, rgbReserved; } WING_RGBQUAD;
typedef struct wing_paletteentry { uint8_t peRed, peGreen, peBlue, peFlags; } WING_PALETTEENTRY;
typedef struct wing_logpalette256 {
    uint16_t palVersion; uint16_t palNumEntries; WING_PALETTEENTRY palPalEntry[256];
} WING_LOGPALETTE256;

extern WING_BOOL     wing32_verify_system_dir(WING_HINSTANCE hInstDLL);
extern WING_BOOL     wing32_DllMain(WING_HINSTANCE hInstDLL, WING_DWORD fdwReason, void *lpvReserved);
extern WING_HDC      WinGCreateDC(void);
extern WING_BOOL     WinGRecommendDIBFormat(WING_BITMAPINFOHEADER *pFormat);
extern WING_HBITMAP  WinGCreateBitmap(WING_HDC hdc, const WING_BITMAPINFOHEADER *pHeader, void **ppBits);
extern void         *WinGGetDIBPointer(WING_HBITMAP hbmp, WING_BITMAPINFOHEADER *pHeader);
extern void         *WinGGetDIBPointerEx(WING_HBITMAP hbmp, WING_BITMAPINFOHEADER *pHeader, size_t header_capacity);
extern WING_UINT     WinGGetDIBColorTable(WING_HDC hdc, WING_UINT start, WING_UINT count, WING_RGBQUAD *pColors);
extern WING_UINT     WinGSetDIBColorTable(WING_HDC hdc, WING_UINT start, WING_UINT count, const WING_RGBQUAD *pColors);
extern WING_HBRUSH   WinGCreateHalftoneBrush(WING_HDC hdc, WING_COLORREF color, WING_INT ditherType);
extern WING_BOOL     WinGBitBlt(WING_HDC dst, WING_INT x, WING_INT y, WING_INT w, WING_INT h, WING_HDC src, WING_INT sx, WING_INT sy);
extern WING_BOOL     WinGStretchBlt(WING_HDC dst, WING_INT x, WING_INT y, WING_INT wd, WING_INT hd, WING_HDC src, WING_INT xs, WING_INT ys, WING_INT ws, WING_INT hs);
extern WING_HPALETTE WinGCreateHalftonePalette(void);

const uint8_t g_20004000_halftone_cube[216] = { 0 };
const uint8_t g_200040d8_quant_lut[256]     = { 0 };
const uint8_t g_200042d8_rem_lut[256]       = { 1, 1, 1, 1 };
const uint8_t g_200043d8_mul6_lut[6]        = { 0, 6, 12, 18, 24, 30 };
const uint8_t g_200043e0_mul36_lut[6]       = { 0, 36, 72, 108, 144, 180 };
const uint8_t g_20004428_dither_4x4_a[16]   = { 0 };
const uint8_t g_20004438_dither_4x4_b[16]   = { 0 };
const uint8_t g_200051ac_halftone_rgb[768]  = { 0x11, 0x22, 0x33 };

static char    g_mock_mod_path[512] = "C:\\WINDOWS\\SYSTEM\\WING32.DLL";
static char    g_mock_sys_dir[512]  = "C:\\WINDOWS\\SYSTEM";
static int     g_mock_mod_trunc     = 0;
static int     g_mock_sys_fail      = 0;
static int     g_mock_fail_gdi32    = 0;
static int     g_mock_dib_bitfields = 0;
static int     g_mock_getobj_fail   = 0;
static int     g_mock_raster_caps   = 0;
static int     g_mock_size_palette  = 256;
static int     g_mock_num_reserved  = 20;
static int     g_msgbox_calls       = 0;
static size_t  g_last_msgbox_len    = 0;
static int     g_dither_brush_calls = 0;
static int     g_dither_algo_calls  = 0;
static uint8_t g_fake_pixels[64];

static WING_HBITMAP fake_CreateDIBSection(WING_HDC hdc, const WING_BITMAPINFOHEADER *bmi, WING_UINT usage, void **ppBits, WING_HANDLE hSec, WING_DWORD off) {
    (void)usage; (void)hSec; (void)off;
    if (!hdc || !bmi) return NULL;
    if (ppBits) *ppBits = g_fake_pixels;
    return (WING_HBITMAP)(uintptr_t)0x200100UL;
}
static WING_UINT fake_GetDIBColorTable(WING_HDC hdc, WING_UINT s, WING_UINT c, WING_RGBQUAD *p) {
    return mock_WinGGetDIBColorTable((HDC)hdc, s, c, (RGBQUAD *)p);
}
static WING_UINT fake_SetDIBColorTable(WING_HDC hdc, WING_UINT s, WING_UINT c, const WING_RGBQUAD *p) {
    return mock_WinGSetDIBColorTable((HDC)hdc, s, c, (const RGBQUAD *)p);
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
WING_HDC wing_imp_CreateCompatibleDC(WING_HDC hdc) { (void)hdc; return (WING_HDC)mock_WinGCreateDC(); }
WING_INT wing_imp_GetObjectA(WING_HANDLE obj, WING_INT cb, void *pv) {
    (void)obj;
    if (g_mock_getobj_fail || !pv || cb < 0x54) return 0;
    uint8_t *b = (uint8_t *)pv;
    memset(b, 0, (size_t)cb);
    uint32_t fake32 = 0x12345678u;
    memcpy(b + 0x14, &fake32, 4);
    uint32_t biSize = 0x28u;
    memcpy(b + 0x18, &biSize, 4);
    if (g_mock_dib_bitfields) {
        uint32_t comp = 3u;
        memcpy(b + 0x28, &comp, 4);
        uint32_t masks[3] = { 0x00ff0000u, 0x0000ff00u, 0x000000ffu };
        memcpy(b + 0x40, masks, 12);
    }
    return 0x54;
}
WING_BOOL wing_imp_BitBlt(WING_HDC d, WING_INT x, WING_INT y, WING_INT cx, WING_INT cy, WING_HDC s, WING_INT x1, WING_INT y1, WING_DWORD r) {
    (void)r; return (WING_BOOL)mock_WinGBitBlt((HDC)d, x, y, cx, cy, (HDC)s, x1, y1);
}
WING_INT wing_imp_SetStretchBltMode(WING_HDC h, WING_INT m) { (void)h; (void)m; return 1; }
WING_BOOL wing_imp_StretchBlt(WING_HDC d, WING_INT x, WING_INT y, WING_INT w, WING_INT h, WING_HDC s, WING_INT sx, WING_INT sy, WING_INT sw, WING_INT sh, WING_DWORD r) {
    (void)r; return (WING_BOOL)mock_WinGStretchBlt((HDC)d, x, y, w, h, (HDC)s, sx, sy, sw, sh);
}
WING_HPALETTE wing_imp_CreatePalette(const WING_LOGPALETTE256 *p) { return (WING_HPALETTE)mock_CreatePalette((const LOGPALETTE *)p); }
WING_UINT wing_imp_GetSystemPaletteEntries(WING_HDC h, WING_UINT st, WING_UINT cnt, WING_PALETTEENTRY *e) {
    (void)h; (void)st;
    if (!e) return 0;
    for (WING_UINT i = 0; i < cnt; i++) { e[i].peRed = (uint8_t)i; e[i].peGreen = (uint8_t)i; e[i].peBlue = (uint8_t)i; e[i].peFlags = 0; }
    return cnt;
}
WING_HBRUSH wing_imp_CreateSolidBrush(WING_COLORREF c) { (void)c; return (WING_HBRUSH)(uintptr_t)0x300100UL; }
void *wing_imp_GetProcAddress(WING_HMODULE mod, const char *name) {
    if (!mod || !name) return NULL;
    if (strcmp(name, "CreateDIBSection") == 0) return g_mock_fail_gdi32 ? NULL : (void *)(uintptr_t)fake_CreateDIBSection;
    if (strcmp(name, "GetDIBColorTable") == 0) return g_mock_fail_gdi32 ? NULL : (void *)(uintptr_t)fake_GetDIBColorTable;
    if (strcmp(name, "SetDIBColorTable") == 0) return g_mock_fail_gdi32 ? NULL : (void *)(uintptr_t)fake_SetDIBColorTable;
    return NULL;
}
WING_HMODULE wing_imp_GetModuleHandleA(const char *n) {
    if (!n) return NULL;
    if (strcmp(n, "GDI32") == 0) return g_mock_fail_gdi32 ? NULL : (WING_HMODULE)(uintptr_t)0x400100UL;
    if (strcmp(n, "KERNEL32") == 0) return (WING_HMODULE)(uintptr_t)0x400200UL;
    return NULL;
}
WING_DWORD wing_imp_GetLastError(void) { return 0; }
WING_INT   wing_imp_lstrcmpA(const char *a, const char *b) { return strcmp(a, b); }
WING_UINT  wing_imp_GetSystemDirectoryA(char *buf, WING_UINT size) {
    if (g_mock_sys_fail || !buf || size == 0) return 0;
    size_t n = strlen(g_mock_sys_dir);
    if (n >= size) n = size - 1;
    memcpy(buf, g_mock_sys_dir, n);
    buf[n] = '\0';
    return (WING_UINT)n;
}
WING_DWORD wing_imp_GetModuleFileNameA(WING_HMODULE m, char *buf, WING_DWORD size) {
    (void)m;
    if (!buf || size == 0) return 0;
    if (g_mock_mod_trunc) {
        memset(buf, 'A', size);
        buf[0] = 'C'; buf[1] = ':'; buf[2] = '\\';
        return size; /* truncado == 260 */
    }
    size_t n = strlen(g_mock_mod_path);
    if (n >= size) n = size - 1;
    memcpy(buf, g_mock_mod_path, n);
    buf[n] = '\0';
    return (WING_DWORD)n;
}
WING_INT  wing_imp_ReleaseDC(WING_HANDLE hw, WING_HDC dc) { (void)hw; return (WING_INT)mock_DeleteDC((HDC)dc); }
WING_HDC  wing_imp_GetDC(WING_HANDLE hw) { (void)hw; return (WING_HDC)mock_WinGCreateDC(); }
WING_INT  wing_imp_MessageBoxA(WING_HANDLE hw, const char *text, const char *cap, WING_UINT ty) {
    (void)hw; (void)cap; (void)ty;
    g_msgbox_calls++;
    g_last_msgbox_len = text ? strlen(text) : 0;
    return 1;
}
WING_HBRUSH sub_200017c0_create_dither_brush(WING_HDC h, const uint8_t *p) { (void)h; (void)p; g_dither_brush_calls++; return (WING_HBRUSH)(uintptr_t)0x300200UL; }
void        sub_20001878_dither_8x8(WING_COLORREF r, uint8_t *p) { (void)r; (void)p; g_dither_algo_calls++; }
void        sub_20001b6c_dither_4x4(WING_COLORREF r, uint8_t *p, const uint8_t *m) { (void)r; (void)p; (void)m; g_dither_algo_calls++; }
WING_HBRUSH sub_20001e6c_gray_halftone_brush(WING_HDC h, WING_COLORREF r, WING_INT d) { (void)h; (void)r; (void)d; return (WING_HBRUSH)(uintptr_t)0x300300UL; }
void        sub_20002214_str_to_upper(char *s) {
    if (!s) return;
    while (*s) { if (*s >= 'a' && *s <= 'z') *s = (char)(*s - ('a' - 'A')); s++; }
}

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[ASSERT-FAIL] %s\n", (msg)); \
        failures++; \
    } \
} while (0)

/**
 * @brief Ejecuta las 29 aserciones estrictas (`CHECK`) sobre `hardened/wing32_api.c`.
 * @return `0` si todas las aserciones y comprobaciones del sanitizador pasan; `1` en caso contrario.
 */
int run_hardened_wing32_tests(void) {
    int failures = 0;
    printf("\n================================================================\n");
    printf("SUITE ENDURECIDA 1: hardened/wing32_api.c\n");
    printf("================================================================\n");
    san_reset();

    /* W0 (SEC-07): DllMain sin GDI32 ni UTRegister retorna 0 y WinGCreateDC retorna NULL sin SIGSEGV */
    g_mock_fail_gdi32 = 1;
    WING_BOOL bad_attach = wing32_DllMain((WING_HINSTANCE)(uintptr_t)0x1, 1u, NULL);
    CHECK(bad_attach == 0u, "W0a: DllMain retorna FALSE si ningun backend se inicializa");
    CHECK(WinGCreateDC() == NULL, "W0b: WinGCreateDC retorna NULL seguro sin backend");
    CHECK(WinGRecommendDIBFormat(NULL) == 0u, "W0c: WinGRecommendDIBFormat(NULL) retorna 0");
    g_mock_fail_gdi32 = 0;

    /* W1: Ciclo normal completo (regresión funcional) */
    WING_BOOL ok = wing32_DllMain((WING_HINSTANCE)(uintptr_t)0x1, 1u, NULL);
    CHECK(ok == 1u, "W1a: DllMain(ATTACH) valido OK");
    WING_HDC dc = WinGCreateDC();
    CHECK(dc != NULL, "W1b: WinGCreateDC valido OK");
    WING_BITMAPINFOHEADER bmi;
    CHECK(WinGRecommendDIBFormat(&bmi) == 1u && bmi.biSize == 40u && bmi.biBitCount == 8u, "W1c: WinGRecommendDIBFormat valido OK");
    CHECK(WinGRecommendDIBFormat(NULL) == 0u, "W1d: WinGRecommendDIBFormat(NULL) seguro");
    void *bits = NULL;
    WING_HBITMAP bmp = WinGCreateBitmap(dc, &bmi, &bits);
    CHECK(bmp != NULL && bits == g_fake_pixels, "W1e: WinGCreateBitmap valido OK");
    WING_RGBQUAD pal_in[4] = { {10,20,30,0}, {40,50,60,0}, {70,80,90,0}, {100,110,120,0} };
    WING_RGBQUAD pal_out[4];
    CHECK(WinGSetDIBColorTable(dc, 0u, 4u, pal_in) == 4u, "W1f: WinGSetDIBColorTable valido OK");
    CHECK(WinGGetDIBColorTable(dc, 0u, 4u, pal_out) == 4u && pal_out[2].rgbRed == 90u, "W1g: WinGGetDIBColorTable valido OK");
    CHECK(WinGBitBlt(dc, 0, 0, 10, 10, dc, 0, 0) == 1u, "W1h: WinGBitBlt valido OK");
    CHECK(WinGStretchBlt(dc, 0, 0, 20, 20, dc, 0, 0, 10, 10) == 1u, "W1i: WinGStretchBlt valido OK");
    mock_DeleteDC((HDC)dc);

    /* W2 (SEC-02): wing32_verify_system_dir con rutas largas, truncado 260 y fallo GetSystemDirectoryA */
    memset(g_mock_mod_path, 'X', 245);
    g_mock_mod_path[0] = 'D'; g_mock_mod_path[1] = ':'; g_mock_mod_path[2] = '\\';
    strcpy(g_mock_mod_path + 245, "\\W.DLL");
    memset(g_mock_sys_dir, 'S', 250);
    g_mock_sys_dir[0] = 'C'; g_mock_sys_dir[1] = ':'; g_mock_sys_dir[2] = '\\';
    g_mock_sys_dir[250] = '\0';
    g_msgbox_calls = 0;
    CHECK(wing32_verify_system_dir((WING_HINSTANCE)(uintptr_t)0x1) == 0u, "W2a: rutas distintas retornan 0");
    CHECK(g_msgbox_calls == 1 && g_last_msgbox_len == 618u, "W2b: snprintf seguro en msg_buf[1024] sin overflow");

    g_mock_mod_trunc = 1;
    CHECK(wing32_verify_system_dir((WING_HINSTANCE)(uintptr_t)0x1) == 0u, "W2c: GetModuleFileNameA==260 rechazado sin OOB");
    g_mock_mod_trunc = 0;

    strcpy(g_mock_mod_path, "C:\\WINDOWS\\SYSTEM\\WING32.DLL");
    g_mock_sys_fail = 1;
    CHECK(wing32_verify_system_dir((WING_HINSTANCE)(uintptr_t)0x1) == 0u, "W2d: fallo GetSystemDirectoryA rechazado sin leer uninit");
    g_mock_sys_fail = 0;
    strcpy(g_mock_sys_dir, "C:\\WINDOWS\\SYSTEM");

    /* W3 (SEC-13): WinGCreateHalftoneBrush rechaza ditherType=-1 y >2, funciona con 0/1/2 */
    g_dither_brush_calls = 0;
    g_dither_algo_calls  = 0;
    CHECK(WinGCreateHalftoneBrush((WING_HDC)(uintptr_t)0x1, 0x00010203u, -1) == NULL, "W3a: ditherType=-1 rechazado");
    CHECK(WinGCreateHalftoneBrush((WING_HDC)(uintptr_t)0x1, 0x00010203u, 3) == NULL, "W3b: ditherType=3 rechazado");
    CHECK(g_dither_brush_calls == 0 && g_dither_algo_calls == 0, "W3c: sin llamadas a dither con tipo invalido");
    CHECK(WinGCreateHalftoneBrush((WING_HDC)(uintptr_t)0x1, 0x00010203u, 1) != NULL && g_dither_algo_calls == 1, "W3d: ditherType=1 valido OK");

    /* W4 (SEC-05 + REC-01): WinGGetDIBPointer sobre 40 B protegido con guard page + WinGGetDIBPointerEx 52 B */
    g_mock_dib_bitfields = 1;
    WING_BITMAPINFOHEADER *guarded_40 = (WING_BITMAPINFOHEADER *)guard_alloc(sizeof(WING_BITMAPINFOHEADER), "bmi_40B");
    memset(guarded_40, 0, sizeof(*guarded_40));
    void *p40 = WinGGetDIBPointer(bmp, guarded_40);
    CHECK(p40 == (void *)(uintptr_t)0x12345678UL && guarded_40->biCompression == 3u,
          "W4a: WinGGetDIBPointer en 40 B no desborda guard page ni dispara UBSan");
    guard_free(guarded_40);

    WING_BITMAPINFO_BITFIELDS *guarded_52 = (WING_BITMAPINFO_BITFIELDS *)guard_alloc(sizeof(WING_BITMAPINFO_BITFIELDS), "bmi_52B");
    memset(guarded_52, 0, sizeof(*guarded_52));
    void *p52 = WinGGetDIBPointerEx(bmp, &guarded_52->hdr, sizeof(WING_BITMAPINFO_BITFIELDS));
    CHECK(p52 == (void *)(uintptr_t)0x12345678UL && guarded_52->masks[0] == 0x00ff0000u && guarded_52->masks[2] == 0x000000ffu,
          "W4b: WinGGetDIBPointerEx con 52 B copia mascaras BI_BITFIELDS limpiamente");
    guard_free(guarded_52);

    g_mock_getobj_fail = 1;
    CHECK(WinGGetDIBPointer(bmp, NULL) == NULL, "W4c: GetObjectA fallo retorna NULL");
    g_mock_getobj_fail = 0;
    g_mock_dib_bitfields = 0;

    /* W5 (SEC-06): WinGCreateHalftonePalette con RC_PALETTE y NUMRESERVED=0, -10 y 500 */
    g_mock_raster_caps = 0x0100;
    int res_cases[3] = { 0, -10, 500 };
    for (int i = 0; i < 3; i++) {
        /* Reiniciar caché de paleta mediante DETACH + ATTACH */
        wing32_DllMain((WING_HINSTANCE)(uintptr_t)0x1, 0u, NULL);
        CHECK(wing32_DllMain((WING_HINSTANCE)(uintptr_t)0x1, 1u, NULL) == 1u, "W5: re-attach OK");
        g_mock_size_palette = 256;
        g_mock_num_reserved = res_cases[i];
        WING_HPALETTE hp = WinGCreateHalftonePalette();
        CHECK(hp != NULL, "W5: WinGCreateHalftonePalette maneja NUMRESERVED extremo sin OOB");
        if (hp) mock_DeleteObject((HGDIOBJ)hp);
    }

    /* W6 (SEC-07): Doble DETACH no hace underflow de attach_count y siguiente ATTACH inicializa bien */
    wing32_DllMain((WING_HINSTANCE)(uintptr_t)0x1, 0u, NULL); /* 1 -> 0 */
    wing32_DllMain((WING_HINSTANCE)(uintptr_t)0x1, 0u, NULL); /* 0 -> permanece 0 (sin underflow) */
    CHECK(WinGCreateDC() == NULL, "W6a: tras DETACH final backend queda inactivo");
    CHECK(wing32_DllMain((WING_HINSTANCE)(uintptr_t)0x1, 1u, NULL) == 1u, "W6b: ATTACH posterior re-inicializa limpio");
    WING_HDC dc2 = WinGCreateDC();
    CHECK(dc2 != NULL, "W6c: WinGCreateDC vuelve a funcionar tras re-attach");
    mock_DeleteDC((HDC)dc2);
    wing32_DllMain((WING_HINSTANCE)(uintptr_t)0x1, 0u, NULL);

    SanitizerReport rep;
    san_get_report(&rep);
    san_print_summary("hardened/wing32_api.c");
    CHECK(rep.total_ub_events == 0,       "0 eventos UBSan");
    CHECK(rep.total_fault_events == 0,    "0 fallos de memoria");
    CHECK(rep.total_double_frees == 0,    "0 double-frees");
    CHECK(rep.total_invalid_frees == 0,   "0 invalid-frees");
    CHECK(rep.total_invalid_handles == 0, "0 handles invalidos");
    CHECK(rep.leaked_allocs == 0,         "0 fugas de memoria");
    CHECK(rep.leaked_handles == 0,        "0 fugas de handles");

    san_reset();
    return failures;
}
