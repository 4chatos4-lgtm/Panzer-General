/**
 * @file wing32_api.c
 * @brief Decompilación completa de la API WinG de Microsoft (`WING32.DLL`, 1994).
 *
 * @details
 * Binario analizado: `WING32.DLL` (PE32 `i386`, Windows 3.10 GUI DLL, 12 800 B),
 * `binary_id` SHA-256 `bb1f552e2525e784b61d2fe0ca23f3402adec05aa5f92f4c1dfbea3966a84cbb`,
 * `ImageBase = 0x20000000`, punto de entrada `0x20001000` (`DllMain` / `_DllMainCRTStartup`),
 * linker MSVC 2.23 (timestamp `780181047`, 1994-09-21), analizado con `zword` v0.2.4.
 *
 * Arquitectura de `WING32.DLL`:
 * - Implementa 10 funciones exportadas (ordinales 1..10):
 *   - `WinGCreateHalftonePalette` (`0x200016ac`, ord. 5): implementación directa.
 *   - Las otras 9 funciones exportadas son despachadores que indexan una tabla
 *     de 2 punteros en `.data` (`0x2000502c`..`0x20005074`) mediante `g_20003074_backend_mode`:
 *     - `0`: Backend Win32s (Windows 3.1 + Win32s) vía Universal Thunk (`UTRegister` → `wing.dll!WinGThunk16`, códigos `0x3e9`..`0x3f2`).
 *     - `1`: Backend nativo Win95 / Windows NT sobre `GDI32!CreateDIBSection`, `GetDIBColorTable`, `SetDIBColorTable`, `BitBlt` y `StretchBlt`.
 *
 * @note Limitación observada en `zword` v0.2.4 sobre `WING32.DLL`: la sección `.bss`
 * (RVA `0x3000`, `IMAGE_SCN_CNT_UNINITIALIZED_DATA 0xd0000080`) declara `PointerToRawData = 0`
 * y `SizeOfRawData = 2560`, lo que provoca `overlapping PE file mappings` en `pe-exports`/`pe-imports`.
 * Los 25 thunks IAT de `.text` (`0x2000217c`..`0x2000220c`, que en pseudocódigo bruto figuran
 * como `sub_200021xx` con argumentos desconocidos) se resolvieron verificando directamente `.edata`
 * (`RVA 0x7000`) y `.idata` (`RVA 0x8000`) manteniendo trazabilidad 1:1 con cada VA `0x...`.
 */

#include <stdint.h>
#include <stddef.h>

/* --------------------------------------------------------------------------
 * Tipos mínimos portables equivalentes a Win32/WinG (i386) para análisis
 * estático y pruebas unitarias defensivas.
 * -------------------------------------------------------------------------- */
typedef uint32_t WING_BOOL;
typedef uint32_t WING_DWORD;
typedef uint32_t WING_UINT;
typedef int32_t  WING_INT;
typedef uint16_t WING_WORD;
typedef uint8_t  WING_BYTE;
typedef void    *WING_HANDLE;
typedef void    *WING_HDC;
typedef void    *WING_HBITMAP;
typedef void    *WING_HPALETTE;
typedef void    *WING_HBRUSH;
typedef void    *WING_HINSTANCE;
typedef void    *WING_HMODULE;
typedef uint32_t WING_COLORREF;

/** @brief Cabecera DIB estándar de Windows (`BITMAPINFOHEADER`, 40 bytes). */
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

/** @brief Entrada de tabla de color DIB (`RGBQUAD`, orden BGR). */
typedef struct wing_rgbquad {
    uint8_t rgbBlue;
    uint8_t rgbGreen;
    uint8_t rgbRed;
    uint8_t rgbReserved;
} WING_RGBQUAD;

/** @brief Entrada de paleta lógica GDI (`PALETTEENTRY`, orden RGB). */
typedef struct wing_paletteentry {
    uint8_t peRed;
    uint8_t peGreen;
    uint8_t peBlue;
    uint8_t peFlags;
} WING_PALETTEENTRY;

/** @brief Paleta lógica GDI de 256 colores en caché global (`0x20003078`..`0x2000347b`). */
typedef struct wing_logpalette256 {
    uint16_t          palVersion;       /* 0x20003078 (0x0300) */
    uint16_t          palNumEntries;    /* 0x2000307a (0x0100 = 256) */
    WING_PALETTEENTRY palPalEntry[256]; /* 0x2000307c..0x2000347b */
} WING_LOGPALETTE256;

/** @brief Estructura `DIBSECTION` de 0x54 bytes en `.bss` (`0x20003020`..`0x20003073`). */
typedef struct wing_dibsection_buf {
    uint8_t  dsBm[24];                  /* BITMAP (bmBits en +0x14 -> g_20003034) */
    uint32_t dsBmih_biSize;             /* 0x20003038 */
    int32_t  dsBmih_biWidth;
    int32_t  dsBmih_biHeight;
    uint16_t dsBmih_biPlanes;
    uint16_t dsBmih_biBitCount;
    uint32_t dsBmih_biCompression;      /* 0x20003048 (BI_BITFIELDS == 3) */
    uint32_t dsBmih_biSizeImage;
    int32_t  dsBmih_biXPelsPerMeter;
    int32_t  dsBmih_biYPelsPerMeter;
    uint32_t dsBmih_biClrUsed;
    uint32_t dsBmih_biClrImportant;
    uint32_t dsBitfields[3];            /* 0x20003060, 0x20003064, 0x20003068 */
    void    *dshSection;
    uint32_t dsOffset;
} WING_DIBSECTION;                      /* Tamaño total: 0x54 bytes en 0x20003020 */

/* --------------------------------------------------------------------------
 * Mapa de thunks IAT verificados en WING32.DLL (.idata @ 0x200080c0..0x20008128)
 * --------------------------------------------------------------------------
 *   0x2000217c -> GDI32.dll!DeleteObject          [0x200080f4]
 *   0x20002182 -> GDI32.dll!CreateCompatibleBitmap[0x200080c0]
 *   0x20002188 -> GDI32.dll!GetDeviceCaps         [0x200080c4]
 *   0x2000218e -> GDI32.dll!CreateCompatibleDC    [0x200080c8]
 *   0x20002194 -> GDI32.dll!GetObjectA            [0x200080cc]
 *   0x2000219a -> GDI32.dll!BitBlt                [0x200080d0]
 *   0x200021a0 -> GDI32.dll!SetStretchBltMode     [0x200080d4]
 *   0x200021a6 -> GDI32.dll!StretchBlt            [0x200080d8]
 *   0x200021ac -> GDI32.dll!CreatePalette         [0x200080dc]
 *   0x200021b2 -> GDI32.dll!GetSystemPaletteEntries[0x200080e0]
 *   0x200021b8 -> GDI32.dll!CreatePatternBrush    [0x200080e4]
 *   0x200021be -> GDI32.dll!SetDIBits             [0x200080e8]
 *   0x200021c4 -> GDI32.dll!SetBitmapBits         [0x200080ec]
 *   0x200021ca -> GDI32.dll!CreateSolidBrush      [0x200080f0]
 *   0x200021d0 -> KERNEL32.dll!GetProcAddress     [0x20008114]
 *   0x200021d6 -> KERNEL32.dll!GetModuleHandleA   [0x20008100]
 *   0x200021dc -> KERNEL32.dll!GetLastError       [0x20008104]
 *   0x200021e2 -> KERNEL32.dll!SetLastError       [0x20008108]
 *   0x200021e8 -> KERNEL32.dll!lstrcmpA           [0x2000810c]
 *   0x200021ee -> KERNEL32.dll!GetSystemDirectoryA[0x20008110]
 *   0x200021f4 -> KERNEL32.dll!GetModuleFileNameA [0x200080fc]
 *   0x200021fa -> USER32.dll!ReleaseDC            [0x20008128]
 *   0x20002200 -> USER32.dll!GetDC                [0x2000811c]
 *   0x20002206 -> USER32.dll!MessageBoxA          [0x20008120]
 *   0x2000220c -> USER32.dll!wsprintfA            [0x20008124]
 * -------------------------------------------------------------------------- */

extern WING_BOOL     wing_imp_DeleteObject(WING_HANDLE obj);
extern WING_INT      wing_imp_GetDeviceCaps(WING_HDC hdc, WING_INT idx);
extern WING_HDC      wing_imp_CreateCompatibleDC(WING_HDC hdc);
extern WING_INT      wing_imp_GetObjectA(WING_HANDLE obj, WING_INT cb, void *pv);
extern WING_BOOL     wing_imp_BitBlt(WING_HDC dst, WING_INT x, WING_INT y, WING_INT cx, WING_INT cy, WING_HDC src, WING_INT x1, WING_INT y1, WING_DWORD rop);
extern WING_INT      wing_imp_SetStretchBltMode(WING_HDC hdc, WING_INT mode);
extern WING_BOOL     wing_imp_StretchBlt(WING_HDC dst, WING_INT x, WING_INT y, WING_INT w, WING_INT h, WING_HDC src, WING_INT sx, WING_INT sy, WING_INT sw, WING_INT sh, WING_DWORD rop);
extern WING_HPALETTE wing_imp_CreatePalette(const WING_LOGPALETTE256 *plpal);
extern WING_UINT     wing_imp_GetSystemPaletteEntries(WING_HDC hdc, WING_UINT start, WING_UINT count, WING_PALETTEENTRY *entries);
extern WING_HBRUSH   wing_imp_CreateSolidBrush(WING_COLORREF color);
extern void         *wing_imp_GetProcAddress(WING_HMODULE mod, const char *name);
extern WING_HMODULE  wing_imp_GetModuleHandleA(const char *name);
extern WING_DWORD    wing_imp_GetLastError(void);
extern WING_INT      wing_imp_lstrcmpA(const char *a, const char *b);
extern WING_UINT     wing_imp_GetSystemDirectoryA(char *buf, WING_UINT size);
extern WING_DWORD    wing_imp_GetModuleFileNameA(WING_HMODULE mod, char *buf, WING_DWORD size);
extern WING_INT      wing_imp_ReleaseDC(WING_HANDLE hwnd, WING_HDC hdc);
extern WING_HDC      wing_imp_GetDC(WING_HANDLE hwnd);
extern WING_INT      wing_imp_MessageBoxA(WING_HANDLE hwnd, const char *text, const char *caption, WING_UINT type);
extern WING_INT      wing_imp_wsprintfA(char *out, const char *fmt, ...);

/* Funciones auxiliares internas de tramado halftone (0x200017c0..0x20001e6c) */
extern WING_HBRUSH sub_200017c0_create_dither_brush(WING_HDC hdc, const uint8_t *pattern_buf);
extern void        sub_20001878_dither_8x8(WING_COLORREF rgb, uint8_t *pattern_buf);
extern void        sub_20001b6c_dither_4x4(WING_COLORREF rgb, uint8_t *pattern_buf, const uint8_t *matrix);
extern WING_HBRUSH sub_20001e6c_gray_halftone_brush(WING_HDC hdc, WING_COLORREF rgb, WING_INT dither_type);
extern void        sub_20002214_str_to_upper(char *s);

/* --------------------------------------------------------------------------
 * Variables globales observadas en .bss (0x20003000) y .data (0x20005000)
 * -------------------------------------------------------------------------- */
typedef WING_BOOL    (*pfn_UTRegister_t)(WING_HINSTANCE, const char *, const char *, const char *, void **, void *, void *);
typedef void         (*pfn_UTUnRegister_t)(WING_HINSTANCE);
typedef WING_DWORD   (*pfn_UT32Callback_t)(void *args, WING_DWORD fn_id, void *trans_list);
typedef WING_HBITMAP (*pfn_CreateDIBSection_t)(WING_HDC, const WING_BITMAPINFOHEADER *, WING_UINT, void **, WING_HANDLE, WING_DWORD);
typedef WING_UINT    (*pfn_GetDIBColorTable_t)(WING_HDC, WING_UINT, WING_UINT, WING_RGBQUAD *);
typedef WING_UINT    (*pfn_SetDIBColorTable_t)(WING_HDC, WING_UINT, WING_UINT, const WING_RGBQUAD *);

static pfn_UTRegister_t       g_20003000_UTRegister       = NULL;
static pfn_UTUnRegister_t     g_20003004_UTUnRegister     = NULL;
static pfn_UT32Callback_t     g_20003008_UT16Thunk        = NULL;
static WING_HMODULE           g_2000300c_hKernel32        = NULL;
static WING_HMODULE           g_20003010_hGdi32           = NULL;
static pfn_CreateDIBSection_t g_20003014_CreateDIBSection = NULL;
static pfn_SetDIBColorTable_t g_20003018_SetDIBColorTable = NULL;
static pfn_GetDIBColorTable_t g_2000301c_GetDIBColorTable = NULL;
static WING_DIBSECTION        g_20003020_dibSection;               /* 0x20003020..0x20003073 */
static uint32_t               g_20003074_backend_mode     = 0;     /* 0=Win32s UT16, 1=Win95/NT nativo */
static WING_LOGPALETTE256     g_20003078_halftone_pal;             /* Caché de paleta halftone */
static WING_HBITMAP           g_20003484_probe_bmp        = NULL;  /* Bitmap de sonda / recursos */
static uint8_t                g_20003488_dither_buf[64];           /* Patrón 8x8 para pincel halftone */
static uint32_t               g_20005074_attach_count     = 0;     /* Contador de procesos adjuntos */

/* Tablas estáticas de colores/dither en .rdata (0x20004000) y .data (0x200051ac) */
extern const uint8_t g_20004000_halftone_cube[];   /* Índice RGB 6x6x6 -> paleta */
extern const uint8_t g_200040d8_quant_lut[256];
extern const uint8_t g_200042d8_rem_lut[256];
extern const uint8_t g_200043d8_mul6_lut[];
extern const uint8_t g_200043e0_mul36_lut[];
extern const uint8_t g_20004428_dither_4x4_a[];
extern const uint8_t g_20004438_dither_4x4_b[];
extern const uint8_t g_200051ac_halftone_rgb[768]; /* 256 tripletas RGB (0x200051ac..0x200054ab) */

/* Cadenas en .data */
static const char s_20005078[] = "GDI32";
static const char s_20005080[] = "CreateDIBSection";
static const char s_20005094[] = "GetDIBColorTable";
static const char s_200050a8[] = "SetDIBColorTable";
static const char s_200050bc[] = "KERNEL32";
static const char s_200050c8[] = "UTRegister";
static const char s_200050d4[] = "UTUnRegister";
static const char s_200050e4[] = "WinGThunk16";
static const char s_200050f0[] = "WinGInitializeThunk16";
static const char s_20005108[] = "wing.dll";
static const char s_20005114[] =
    "This application uses WinG32.DLL, which has been incorrectly installed "
    "in the %s directory. Please move it to the %s directory.";
static const char s_20005194[] = "WinG Installation Error";

/* ============================================================================
 * 1. PUNTO DE ENTRADA Y VERIFICACIÓN DE INSTALACIÓN
 * ============================================================================ */

/**
 * @brief Verifica que `WING32.DLL` esté instalada en el directorio del sistema de Windows.
 *
 * @details
 * Obtiene la ruta del módulo con `GetModuleFileNameA` y la compara en mayúsculas
 * contra `GetSystemDirectoryA`. Si difieren, muestra un `MessageBoxA` de error
 * de instalación y retorna `0`.
 *
 * @param hInstDLL Manejador de instancia (`HINSTANCE`) de `WING32.DLL`.
 * @return `1` si la DLL reside en el directorio del sistema; `0` en caso contrario o error.
 * @note VA `0x200015d4` (`__stdcall`, `zword` status=`partial` por thunks IAT sin resolver debido al bug `.bss`).
 * @warning SEC-02 (CWE-121 / CWE-125): `wsprintfA` hacia `msg_buf[512]` puede requerir hasta
 * 618 B (+107 B de desbordamiento de pila confirmado dinámicamente en caso `W2`); además,
 * un retorno truncado `0x104` de `GetModuleFileNameA` sitúa `p` en `module_path[260]` (1 B OOB).
 */
WING_BOOL wing32_verify_system_dir(WING_HINSTANCE hInstDLL) {
    char module_path[260];    /* esp - 0x4a8 */
    char system_dir[260];     /* esp - 0x3a4 */
    char msg_buf[512];        /* esp - 0x2a0 */

    WING_DWORD len = wing_imp_GetModuleFileNameA(hInstDLL, module_path, 0x104);
    if (len == 0) {
        return 0;
    }

    /* Retrocede hasta la última barra invertida '\\' (0x5c) para aislar el directorio */
    char *p = module_path + len;
    while (p > module_path && *p != '\\') {
        p--;
    }
    *p = '\0';
    module_path[1] = ':'; /* 0x3a */

    wing_imp_GetSystemDirectoryA(system_dir, 0x104);
    sub_20002214_str_to_upper(module_path);
    sub_20002214_str_to_upper(system_dir);

    if (wing_imp_lstrcmpA(system_dir, module_path) == 0) {
        return 1;
    }

    wing_imp_wsprintfA(msg_buf, s_20005114, module_path, system_dir);
    wing_imp_MessageBoxA(NULL, msg_buf, s_20005194, 0x30 /* MB_ICONEXCLAMATION */);
    return 0;
}

/**
 * @brief Punto de entrada `DllMain` de `WING32.DLL`.
 *
 * @details
 * En `DLL_PROCESS_ATTACH` (`1`): valida la ruta vía `wing32_verify_system_dir` (`0x200015d4`),
 * consulta `GetDeviceCaps` (`BITSPIXEL`/`PLANES`), sondea `GDI32!CreateDIBSection` para activar
 * el backend nativo Win95/NT (`g_20003074_backend_mode = 1`) o, en su defecto, intenta registrar
 * el Universal Thunk de Win32s contra `wing.dll` (`g_20003074_backend_mode = 0`).
 * En `DLL_PROCESS_DETACH` (`0`): decrementa `g_20005074_attach_count` y libera recursos al llegar a 0.
 *
 * @param hInstDLL Manejador de instancia de la DLL.
 * @param fdwReason Motivo de invocación (`1` = `DLL_PROCESS_ATTACH`, `0` = `DLL_PROCESS_DETACH`).
 * @param lpvReserved Parámetro reservado de Windows (no utilizado).
 * @return `1` si la inicialización/descarga se completó; `0` si falla la validación o `GetDC`.
 * @note VA `0x20001000` (`__stdcall`, `zword` status=`partial`, 23 bloques, 139 insns, 118 exactas).
 * @warning SEC-07 (CWE-476 / CWE-191): retorna `1` aunque fallen tanto `GDI32` como `UTRegister`,
 * dejando `g_20003008_UT16Thunk == NULL` (`SIGSEGV` confirmado en caso `W0`); un `DETACH` con
 * `attach_count == 0` produce *underflow* `uint32_t` a `0xFFFFFFFF` (caso `W6`).
 */
WING_BOOL wing32_DllMain(WING_HINSTANCE hInstDLL, WING_DWORD fdwReason, void *lpvReserved) {
    (void)lpvReserved;

    if (fdwReason == 1 /* DLL_PROCESS_ATTACH */) {
        if (!wing32_verify_system_dir(hInstDLL)) {
            return 0;
        }
        uint32_t prev = g_20005074_attach_count;
        g_20005074_attach_count = prev + 1;
        if (prev != 0) {
            return 1;
        }

        WING_HDC screen_dc = wing_imp_GetDC(NULL);
        if (screen_dc == NULL) {
            return 0;
        }

        (void)wing_imp_GetDeviceCaps(screen_dc, 0x0c /* BITSPIXEL */);
        (void)wing_imp_GetDeviceCaps(screen_dc, 0x0e /* PLANES */);

        /* Intento 1: Backend nativo Win95 / Windows NT (CreateDIBSection) */
        g_20003010_hGdi32 = wing_imp_GetModuleHandleA(s_20005078);
        if (g_20003010_hGdi32 != NULL) {
            g_20003014_CreateDIBSection = (pfn_CreateDIBSection_t)wing_imp_GetProcAddress(g_20003010_hGdi32, s_20005080);
            g_2000301c_GetDIBColorTable = (pfn_GetDIBColorTable_t)wing_imp_GetProcAddress(g_20003010_hGdi32, s_20005094);
            g_20003018_SetDIBColorTable = (pfn_SetDIBColorTable_t)wing_imp_GetProcAddress(g_20003010_hGdi32, s_200050a8);

            if (g_20003014_CreateDIBSection != NULL &&
                g_2000301c_GetDIBColorTable != NULL &&
                g_20003018_SetDIBColorTable != NULL) {
                WING_BITMAPINFOHEADER probe_bmi = { 0x28, 1, 1, 1, 8, 0, 0, 0, 0, 0, 0 };
                WING_HBITMAP probe_hbmp = g_20003014_CreateDIBSection(
                    screen_dc, &probe_bmi, 0 /* DIB_RGB_COLORS */, NULL, NULL, 0);
                if (probe_hbmp != NULL || wing_imp_GetLastError() != 0x78 /* ERROR_CALL_NOT_IMPLEMENTED */) {
                    if (probe_hbmp != NULL) {
                        wing_imp_DeleteObject(probe_hbmp);
                    }
                    g_20003074_backend_mode = 1; /* Nativo NT/Win95 */
                    wing_imp_ReleaseDC(NULL, screen_dc);
                    return 1;
                }
            }
        }

        /* Intento 2: Backend Win32s Universal Thunk (wing.dll 16-bit) */
        g_2000300c_hKernel32 = wing_imp_GetModuleHandleA(s_200050bc);
        if (g_2000300c_hKernel32 != NULL) {
            g_20003000_UTRegister   = (pfn_UTRegister_t)wing_imp_GetProcAddress(g_2000300c_hKernel32, s_200050c8);
            g_20003004_UTUnRegister = (pfn_UTUnRegister_t)wing_imp_GetProcAddress(g_2000300c_hKernel32, s_200050d4);
            if (g_20003000_UTRegister != NULL && g_20003004_UTUnRegister != NULL) {
                g_20003000_UTRegister(
                    hInstDLL, s_20005108, s_200050f0, s_200050e4,
                    (void **)&g_20003008_UT16Thunk, NULL, NULL);
                g_20003074_backend_mode = 0; /* Win32s UT16 */
            }
        }

        wing_imp_ReleaseDC(NULL, screen_dc);
        return 1;
    }

    if (fdwReason == 0 /* DLL_PROCESS_DETACH */) {
        uint32_t prev = g_20005074_attach_count;
        g_20005074_attach_count = prev - 1;
        if (prev == 1) {
            if (g_20003484_probe_bmp != NULL) {
                wing_imp_DeleteObject(g_20003484_probe_bmp);
            }
            if (g_20003004_UTUnRegister != NULL) {
                g_20003004_UTUnRegister(hInstDLL);
            }
        }
    }
    return 1;
}

/* ============================================================================
 * 2. BACKEND [0] — WIN32S UNIVERSAL THUNK (0x20001308..0x20001448)
 *    Cada función empaqueta sus argumentos en pila e invoca g_20003008_UT16Thunk
 *    con un identificador de operación 0x3e9..0x3f2.
 * ============================================================================ */

/**
 * @brief Backend Win32s UT16 para `WinGCreateDC` (op `0x3e9`).
 * @return Handle de contexto WinG creado por `wing.dll`.
 * @note VA `0x20001308`.
 */
static WING_HDC wing32_ut16_CreateDC(void) {
    return (WING_HDC)(uintptr_t)g_20003008_UT16Thunk(NULL, 0x3e9, NULL);
}

/**
 * @brief Backend Win32s UT16 para `WinGRecommendDIBFormat` (op `0x3ea`).
 * @param pFormat Puntero a `WING_BITMAPINFOHEADER` a rellenar.
 * @return `1` si tiene éxito; `0` en caso de error.
 * @note VA `0x20001318`.
 */
static WING_BOOL wing32_ut16_RecommendDIBFormat(WING_BITMAPINFOHEADER *pFormat) {
    return (WING_BOOL)g_20003008_UT16Thunk(pFormat, 0x3ea, NULL);
}

/**
 * @brief Backend Win32s UT16 para `WinGCreateBitmap` (op `0x3eb`).
 * @param hdc Contexto WinG destino.
 * @param pHeader Cabecera DIB de configuración.
 * @param ppBits Salida opcional del puntero a los píxeles.
 * @return Handle del bitmap creado o `NULL`.
 * @note VA `0x2000132c`. Contiene `stosd` (`0x20001346`, byte `0xAB`) no modelado en `zword` `i386`.
 */
static WING_HBITMAP wing32_ut16_CreateBitmap(WING_HDC hdc, const WING_BITMAPINFOHEADER *pHeader, void **ppBits) {
    struct {
        WING_HDC                     hdc;
        const WING_BITMAPINFOHEADER *header;
        void                        *out_bits;
    } params = { hdc, pHeader, NULL };
    void *trans[2] = { &params.header, NULL };

    WING_HBITMAP hbmp = (WING_HBITMAP)(uintptr_t)g_20003008_UT16Thunk(&params, 0x3eb, trans);
    if (hbmp != NULL && ppBits != NULL) {
        *ppBits = params.out_bits;
    }
    return hbmp;
}

/**
 * @brief Backend Win32s UT16 para `WinGGetDIBPointer` (op `0x3ec`).
 * @param hbmp Handle del bitmap WinG.
 * @param pHeader Cabecera DIB de salida opcional.
 * @return Puntero directo al búfer de píxeles o `NULL`.
 * @note VA `0x20001388`.
 */
static void *wing32_ut16_GetDIBPointer(WING_HBITMAP hbmp, WING_BITMAPINFOHEADER *pHeader) {
    struct { WING_HBITMAP hbmp; WING_BITMAPINFOHEADER *header; } args = { hbmp, pHeader };
    void *trans[2] = { &args.header, NULL };
    return (void *)(uintptr_t)g_20003008_UT16Thunk(&args, 0x3ec, trans);
}

/**
 * @brief Backend Win32s UT16 para `WinGGetDIBColorTable` (op `0x3ee`).
 * @param hdc Contexto WinG.
 * @param start Índice inicial de paleta.
 * @param count Número de entradas a leer.
 * @param pColors Búfer destino de `WING_RGBQUAD`.
 * @return Número de entradas copiadas.
 * @note VA `0x200013b8` (`push 0x3ee` en `0x200013d0`, verificado byte a byte).
 */
static WING_UINT wing32_ut16_GetDIBColorTable(WING_HDC hdc, WING_UINT start, WING_UINT count, WING_RGBQUAD *pColors) {
    struct { WING_HDC hdc; WING_UINT start; WING_UINT count; WING_RGBQUAD *colors; } args = { hdc, start, count, pColors };
    void *trans[2] = { &args.colors, NULL };
    return (WING_UINT)g_20003008_UT16Thunk(&args, 0x3ee, trans);
}

/**
 * @brief Backend Win32s UT16 para `WinGSetDIBColorTable` (op `0x3ee` en el binario original).
 * @param hdc Contexto WinG.
 * @param start Índice inicial de paleta.
 * @param count Número de entradas a establecer.
 * @param pColors Tabla origen de `WING_RGBQUAD`.
 * @return Número de entradas actualizadas.
 * @note VA `0x200013e8` (`push 0x3ee` verificado en `0x20001400` en la DLL de 1994).
 */
static WING_UINT wing32_ut16_SetDIBColorTable(WING_HDC hdc, WING_UINT start, WING_UINT count, const WING_RGBQUAD *pColors) {
    struct { WING_HDC hdc; WING_UINT start; WING_UINT count; const WING_RGBQUAD *colors; } args = { hdc, start, count, pColors };
    void *trans[2] = { &args.colors, NULL };
    return (WING_UINT)g_20003008_UT16Thunk(&args, 0x3ee, trans);
}

/**
 * @brief Backend Win32s UT16 para `WinGCreateHalftoneBrush` (op `0x3f0`).
 * @param hdc Contexto destino.
 * @param color Color `COLORREF` solicitado.
 * @param ditherType Tipo de tramado (`0`..`2`).
 * @return Handle `WING_HBRUSH` o `NULL`.
 * @note VA `0x20001418`.
 */
static WING_HBRUSH wing32_ut16_CreateHalftoneBrush(WING_HDC hdc, WING_COLORREF color, WING_INT ditherType) {
    struct { WING_HDC hdc; WING_COLORREF color; WING_INT ditherType; } args = { hdc, color, ditherType };
    return (WING_HBRUSH)(uintptr_t)g_20003008_UT16Thunk(&args, 0x3f0, NULL);
}

/**
 * @brief Backend Win32s UT16 para `WinGBitBlt` (op `0x3f2`).
 * @param hdcDest DC destino.
 * @param nXDest Coordenada X destino.
 * @param nYDest Coordenada Y destino.
 * @param nWidth Ancho del rectángulo a copiar.
 * @param nHeight Alto del rectángulo a copiar.
 * @param hdcSrc DC origen.
 * @param nXSrc Coordenada X origen.
 * @param nYSrc Coordenada Y origen.
 * @return `1` si tiene éxito; `0` si falla.
 * @note VA `0x20001430`.
 */
static WING_BOOL wing32_ut16_BitBlt(
    WING_HDC hdcDest, WING_INT nXDest, WING_INT nYDest, WING_INT nWidth, WING_INT nHeight,
    WING_HDC hdcSrc, WING_INT nXSrc, WING_INT nYSrc)
{
    struct {
        WING_HDC dst; WING_INT x; WING_INT y; WING_INT w; WING_INT h;
        WING_HDC src; WING_INT sx; WING_INT sy;
    } args = { hdcDest, nXDest, nYDest, nWidth, nHeight, hdcSrc, nXSrc, nYSrc };
    return (WING_BOOL)g_20003008_UT16Thunk(&args, 0x3f2, NULL);
}

/**
 * @brief Backend Win32s UT16 para `WinGStretchBlt` (op `0x3f1`).
 * @param hdcDest DC destino.
 * @param nXDest Coordenada X destino.
 * @param nYDest Coordenada Y destino.
 * @param nWDest Ancho destino.
 * @param nHDest Alto destino.
 * @param hdcSrc DC origen.
 * @param nXSrc Coordenada X origen.
 * @param nYSrc Coordenada Y origen.
 * @param nWSrc Ancho origen.
 * @param nHSrc Alto origen.
 * @return `1` si tiene éxito; `0` si falla.
 * @note VA `0x20001448`.
 */
static WING_BOOL wing32_ut16_StretchBlt(
    WING_HDC hdcDest, WING_INT nXDest, WING_INT nYDest, WING_INT nWDest, WING_INT nHDest,
    WING_HDC hdcSrc, WING_INT nXSrc, WING_INT nYSrc, WING_INT nWSrc, WING_INT nHSrc)
{
    struct {
        WING_HDC dst; WING_INT x; WING_INT y; WING_INT w; WING_INT h;
        WING_HDC src; WING_INT sx; WING_INT sy; WING_INT sw; WING_INT sh;
    } args = { hdcDest, nXDest, nYDest, nWDest, nHDest, hdcSrc, nXSrc, nYSrc, nWSrc, nHSrc };
    return (WING_BOOL)g_20003008_UT16Thunk(&args, 0x3f1, NULL);
}

/* ============================================================================
 * 3. BACKEND [1] — NATIVO WINDOWS NT / WINDOWS 95 (0x20001460..0x20002004)
 * ============================================================================ */

/**
 * @brief Backend nativo Win95/NT para `WinGCreateDC` (`CreateCompatibleDC(NULL)`).
 * @return Handle `WING_HDC` compatible con la pantalla o `NULL`.
 * @note VA `0x20001460`.
 */
static WING_HDC wing32_nt_CreateDC(void) {
    return wing_imp_CreateCompatibleDC(NULL);
}

/**
 * @brief Backend nativo Win95/NT para `WinGRecommendDIBFormat`.
 *
 * @details Inicializa a cero los 40 bytes de `BITMAPINFOHEADER` (`rep stosd` en el
 * binario) y configura el formato recomendado: `1x1` *bottom-up*, 1 plano, 8 bpp, `BI_RGB`.
 *
 * @param pFormat Puntero a la cabecera `WING_BITMAPINFOHEADER` a rellenar.
 * @return `1` si @p pFormat es válido; `0` si es `NULL`.
 * @note VA `0x20001468`. `rep stosd` (`0x20001476`, `F3 AB`) no está modelado en `zword` v0.2.4.
 */
static WING_BOOL wing32_nt_RecommendDIBFormat(WING_BITMAPINFOHEADER *pFormat) {
    if (pFormat == NULL) {
        return 0;
    }
    uint32_t *words = (uint32_t *)pFormat;
    for (size_t i = 0; i < 10; ++i) { /* rep stosd con ecx = 0x0a */
        words[i] = 0;
    }
    pFormat->biSize     = 0x28; /* sizeof(BITMAPINFOHEADER) */
    pFormat->biWidth    = 1;
    pFormat->biHeight   = 1;    /* bottom-up */
    pFormat->biPlanes   = 1;
    pFormat->biBitCount = 8;
    return 1;
}

/**
 * @brief Backend nativo Win95/NT para `WinGCreateBitmap` (`GDI32!CreateDIBSection`).
 * @param hdc Contexto WinG.
 * @param pHeader Cabecera DIB.
 * @param ppBits Salida del puntero directo a los píxeles.
 * @return Handle `WING_HBITMAP` o `NULL`.
 * @note VA `0x200014a4`.
 */
static WING_HBITMAP wing32_nt_CreateBitmap(WING_HDC hdc, const WING_BITMAPINFOHEADER *pHeader, void **ppBits) {
    return g_20003014_CreateDIBSection(hdc, pHeader, 0 /* DIB_RGB_COLORS */, ppBits, NULL, 0);
}

/**
 * @brief Backend nativo Win95/NT para `WinGGetDIBPointer`.
 *
 * @details Consulta `GetObjectA(hbmp, 0x54, &g_20003020_dibSection)` y extrae `bmBits`
 * en `+0x14` (`g_20003034`). Si @p pHeader no es `NULL`, copia el `BITMAPINFOHEADER` y,
 * cuando `biCompression == BI_BITFIELDS (3)`, escribe las 3 máscaras de bits a continuación.
 *
 * @param hbmp Handle del bitmap WinG.
 * @param pHeader Cabecera DIB destino opcional.
 * @return Puntero directo a los píxeles del DIB.
 * @note VA `0x200014c0`. No es *thread-safe* por el uso de `g_20003020_dibSection` global.
 * @warning SEC-05 (CWE-787) / REC-01 (UBSan `type-mismatch-v1`): si `biCompression == BI_BITFIELDS`
 * sobre un `BITMAPINFOHEADER` de 40 B, escribe 12 B fuera de límites (`SIGSEGV` en guard page en `W4`);
 * en 64 bits `*(void *const *)(dsBm + 0x14)` realiza una lectura desalineada de 8 B que invade `dsBmih_biSize`.
 */
static void *wing32_nt_GetDIBPointer(WING_HBITMAP hbmp, WING_BITMAPINFOHEADER *pHeader) {
    wing_imp_GetObjectA(hbmp, 0x54, &g_20003020_dibSection);
    void *bmBits = NULL;
    /* Offset +0x14 dentro de BITMAP (dsBm) corresponde a bmBits (g_20003034) */
    const uint8_t *raw = g_20003020_dibSection.dsBm + 0x14;
    bmBits = *(void *const *)raw;

    if (pHeader != NULL) {
        /* Copia los 40 bytes de BITMAPINFOHEADER (rep movsd en el binario) */
        pHeader->biSize          = g_20003020_dibSection.dsBmih_biSize;
        pHeader->biWidth         = g_20003020_dibSection.dsBmih_biWidth;
        pHeader->biHeight        = g_20003020_dibSection.dsBmih_biHeight;
        pHeader->biPlanes        = g_20003020_dibSection.dsBmih_biPlanes;
        pHeader->biBitCount      = g_20003020_dibSection.dsBmih_biBitCount;
        pHeader->biCompression   = g_20003020_dibSection.dsBmih_biCompression;
        pHeader->biSizeImage     = g_20003020_dibSection.dsBmih_biSizeImage;
        pHeader->biXPelsPerMeter = g_20003020_dibSection.dsBmih_biXPelsPerMeter;
        pHeader->biYPelsPerMeter = g_20003020_dibSection.dsBmih_biYPelsPerMeter;
        pHeader->biClrUsed       = g_20003020_dibSection.dsBmih_biClrUsed;
        pHeader->biClrImportant  = g_20003020_dibSection.dsBmih_biClrImportant;

        if (g_20003020_dibSection.dsBmih_biCompression == 3 /* BI_BITFIELDS */) {
            uint32_t *masks = (uint32_t *)((uint8_t *)pHeader + pHeader->biSize);
            masks[0] = g_20003020_dibSection.dsBitfields[0];
            masks[1] = g_20003020_dibSection.dsBitfields[1];
            masks[2] = g_20003020_dibSection.dsBitfields[2];
        }
    }
    return bmBits;
}

/**
 * @brief Backend nativo Win95/NT para `WinGGetDIBColorTable`.
 * @param hdc Contexto WinG.
 * @param start Índice inicial.
 * @param count Cantidad de entradas.
 * @param pColors Búfer de salida `WING_RGBQUAD`.
 * @return Entradas recuperadas.
 * @note VA `0x20001518`.
 */
static WING_UINT wing32_nt_GetDIBColorTable(WING_HDC hdc, WING_UINT start, WING_UINT count, WING_RGBQUAD *pColors) {
    return g_2000301c_GetDIBColorTable(hdc, start, count, pColors);
}

/**
 * @brief Backend nativo Win95/NT para `WinGSetDIBColorTable`.
 * @param hdc Contexto WinG.
 * @param start Índice inicial.
 * @param count Cantidad de entradas.
 * @param pColors Entradas `WING_RGBQUAD` de entrada.
 * @return Entradas aplicadas.
 * @note VA `0x20001534`.
 */
static WING_UINT wing32_nt_SetDIBColorTable(WING_HDC hdc, WING_UINT start, WING_UINT count, const WING_RGBQUAD *pColors) {
    return g_20003018_SetDIBColorTable(hdc, start, count, pColors);
}

/**
 * @brief Backend nativo Win95/NT para `WinGBitBlt` (`BitBlt` con `SRCCOPY`).
 * @param hdcDest DC destino.
 * @param nXDest X destino.
 * @param nYDest Y destino.
 * @param nWidth Ancho.
 * @param nHeight Alto.
 * @param hdcSrc DC origen.
 * @param nXSrc X origen.
 * @param nYSrc Y origen.
 * @return `1` si el volcado tuvo éxito; `0` en caso contrario.
 * @note VA `0x20001550`.
 */
static WING_BOOL wing32_nt_BitBlt(
    WING_HDC hdcDest, WING_INT nXDest, WING_INT nYDest, WING_INT nWidth, WING_INT nHeight,
    WING_HDC hdcSrc, WING_INT nXSrc, WING_INT nYSrc)
{
    return wing_imp_BitBlt(hdcDest, nXDest, nYDest, nWidth, nHeight, hdcSrc, nXSrc, nYSrc, 0x00cc0020u /* SRCCOPY */);
}

/**
 * @brief Backend nativo Win95/NT para `WinGStretchBlt`.
 * @details Fuerza el modo `COLORONCOLOR (3)`, ejecuta `StretchBlt(..., SRCCOPY)` y restaura el modo previo.
 * @param hdcDest DC destino.
 * @param nXDest X destino.
 * @param nYDest Y destino.
 * @param nWDest Ancho destino.
 * @param nHDest Alto destino.
 * @param hdcSrc DC origen.
 * @param nXSrc X origen.
 * @param nYSrc Y origen.
 * @param nWSrc Ancho origen.
 * @param nHSrc Alto origen.
 * @return `1` si tiene éxito; `0` en caso de error.
 * @note VA `0x20001580`.
 */
static WING_BOOL wing32_nt_StretchBlt(
    WING_HDC hdcDest, WING_INT nXDest, WING_INT nYDest, WING_INT nWDest, WING_INT nHDest,
    WING_HDC hdcSrc, WING_INT nXSrc, WING_INT nYSrc, WING_INT nWSrc, WING_INT nHSrc)
{
    WING_INT prev_mode = wing_imp_SetStretchBltMode(hdcDest, 3 /* COLORONCOLOR */);
    WING_BOOL ok = wing_imp_StretchBlt(
        hdcDest, nXDest, nYDest, nWDest, nHDest,
        hdcSrc, nXSrc, nYSrc, nWSrc, nHSrc, 0x00cc0020u /* SRCCOPY */);
    wing_imp_SetStretchBltMode(hdcDest, prev_mode);
    return ok;
}

/**
 * @brief Backend nativo Win95/NT para `WinGCreateHalftoneBrush`.
 *
 * @details Crea un pincel sólido o tramado (*halftone*) a partir de @p color y @p ditherType:
 * soporta `PALETTEINDEX` (`0x01000000`), escala de grises (`R == G == B`), `PALETTERGB`
 * (`0x02000000`) o colores exactos del cubo 6x6x6, y matrices 4x4/8x8 para los modos `0`, `1` y `2`.
 *
 * @param hdc Contexto destino.
 * @param color Color `COLORREF` solicitado.
 * @param ditherType Tipo de tramado (`0` = 4x4 disperso, `1` = 8x8 disperso, `2` = 4x4 agrupado).
 * @return Handle `WING_HBRUSH` creado o `NULL`.
 * @note VA `0x20002004` (`zword` status=`partial`, 22 bloques, 111 insns, 105 exactas).
 * @warning CWE-20 / CWE-457 (caso `W3`): la guarda `ditherType > 2` con entero con signo
 * no rechaza valores negativos (p. ej. `-1`), provocando el uso de `g_20003488_dither_buf` sin inicializar.
 */
static WING_HBRUSH wing32_nt_CreateHalftoneBrush(WING_HDC hdc, WING_COLORREF color, WING_INT ditherType) {
    if (hdc == NULL || ditherType > 2) {
        return NULL;
    }

    uint8_t r = (uint8_t)(color & 0xffu);
    uint8_t g = (uint8_t)((color >> 8) & 0xffu);
    uint8_t b = (uint8_t)((color >> 16) & 0xffu);

    if ((color & 0x01000000u) != 0) {
        size_t off = (size_t)r * 3u;
        WING_COLORREF solid = 0x02000000u |
                              ((uint32_t)g_200051ac_halftone_rgb[off + 2] << 16) |
                              ((uint32_t)g_200051ac_halftone_rgb[off + 1] << 8)  |
                              ((uint32_t)g_200051ac_halftone_rgb[off]);
        return wing_imp_CreateSolidBrush(solid);
    }

    if (g == r && b == g) {
        return sub_20001e6c_gray_halftone_brush(hdc, color, ditherType);
    }

    if ((color & 0x02000000u) != 0 ||
        (g_200042d8_rem_lut[r] == 0 && g_200042d8_rem_lut[g] == 0 && g_200042d8_rem_lut[b] == 0)) {
        uint32_t idx = (uint32_t)g_200043e0_mul36_lut[g_200040d8_quant_lut[b]] +
                       (uint32_t)g_200043d8_mul6_lut[g_200040d8_quant_lut[g]] +
                       (uint32_t)g_200040d8_quant_lut[r];
        uint8_t pal_idx = g_20004000_halftone_cube[idx];
        size_t off = (size_t)pal_idx * 3u;
        WING_COLORREF solid = 0x02000000u |
                              ((uint32_t)g_200051ac_halftone_rgb[off + 2] << 16) |
                              ((uint32_t)g_200051ac_halftone_rgb[off + 1] << 8)  |
                              ((uint32_t)g_200051ac_halftone_rgb[off]);
        return wing_imp_CreateSolidBrush(solid);
    }

    if (ditherType == 0) {
        sub_20001b6c_dither_4x4(color, g_20003488_dither_buf, g_20004428_dither_4x4_a);
    } else if (ditherType == 1) {
        sub_20001878_dither_8x8(color, g_20003488_dither_buf);
    } else if (ditherType == 2) {
        sub_20001b6c_dither_4x4(color, g_20003488_dither_buf, g_20004438_dither_4x4_b);
    }
    return sub_200017c0_create_dither_brush(hdc, g_20003488_dither_buf);
}

/* ============================================================================
 * 4. LAS 10 FUNCIONES EXPORTADAS DE WING32.DLL (Ordinales 1..10)
 * ============================================================================ */

/**
 * @brief Crea un contexto de dispositivo WinG (*offscreen*).
 * @return Handle `WING_HDC` o `NULL`.
 * @note Export #3, VA `0x200011f0`. Tabla de despacho `0x2000502c`: `[0]=0x20001308`, `[1]=0x20001460`.
 */
WING_HDC WinGCreateDC(void) {
    return (g_20003074_backend_mode != 0) ? wing32_nt_CreateDC() : wing32_ut16_CreateDC();
}

/**
 * @brief Rellena la estructura DIB recomendada para el sistema actual.
 * @param pFormat Cabecera `WING_BITMAPINFOHEADER` a completar.
 * @return `1` si tiene éxito; `0` si @p pFormat es inválido.
 * @note Export #8, VA `0x200011fc`. Tabla `0x20005034`: `[0]=0x20001318`, `[1]=0x20001468`.
 */
WING_BOOL WinGRecommendDIBFormat(WING_BITMAPINFOHEADER *pFormat) {
    return (g_20003074_backend_mode != 0)
        ? wing32_nt_RecommendDIBFormat(pFormat)
        : wing32_ut16_RecommendDIBFormat(pFormat);
}

/**
 * @brief Crea un bitmap DIB accesible directamente en memoria.
 * @param hdc Contexto WinG.
 * @param pHeader Cabecera DIB.
 * @param ppBits Salida del puntero al búfer de píxeles.
 * @return Handle `WING_HBITMAP` o `NULL`.
 * @note Export #2, VA `0x20001210`. Tabla `0x2000503c`: `[0]=0x2000132c`, `[1]=0x200014a4`.
 */
WING_HBITMAP WinGCreateBitmap(WING_HDC hdc, const WING_BITMAPINFOHEADER *pHeader, void **ppBits) {
    return (g_20003074_backend_mode != 0)
        ? wing32_nt_CreateBitmap(hdc, pHeader, ppBits)
        : wing32_ut16_CreateBitmap(hdc, pHeader, ppBits);
}

/**
 * @brief Obtiene el puntero a píxeles y opcionalmente la cabecera de un bitmap WinG.
 * @param hbmp Handle del bitmap WinG.
 * @param pHeader Cabecera DIB destino opcional.
 * @return Puntero a los píxeles o `NULL`.
 * @note Export #7, VA `0x2000122c`. Tabla `0x20005044`: `[0]=0x20001388`, `[1]=0x200014c0`.
 */
void *WinGGetDIBPointer(WING_HBITMAP hbmp, WING_BITMAPINFOHEADER *pHeader) {
    return (g_20003074_backend_mode != 0)
        ? wing32_nt_GetDIBPointer(hbmp, pHeader)
        : wing32_ut16_GetDIBPointer(hbmp, pHeader);
}

/**
 * @brief Recupera entradas de la tabla de color de un DIB seleccionado en un DC WinG.
 * @param hdc Contexto WinG.
 * @param start Índice inicial.
 * @param count Cantidad de colores.
 * @param pColors Búfer de salida `WING_RGBQUAD`.
 * @return Número de entradas leídas.
 * @note Export #6, VA `0x20001244`. Tabla `0x2000504c`: `[0]=0x200013b8`, `[1]=0x20001518`.
 */
WING_UINT WinGGetDIBColorTable(WING_HDC hdc, WING_UINT start, WING_UINT count, WING_RGBQUAD *pColors) {
    return (g_20003074_backend_mode != 0)
        ? wing32_nt_GetDIBColorTable(hdc, start, count, pColors)
        : wing32_ut16_GetDIBColorTable(hdc, start, count, pColors);
}

/**
 * @brief Actualiza entradas de la tabla de color de un DIB seleccionado en un DC WinG.
 * @param hdc Contexto WinG.
 * @param start Índice inicial.
 * @param count Cantidad de colores.
 * @param pColors Tabla origen `WING_RGBQUAD`.
 * @return Número de entradas actualizadas.
 * @note Export #9, VA `0x20001264`. Tabla `0x20005054`: `[0]=0x200013e8`, `[1]=0x20001534`.
 */
WING_UINT WinGSetDIBColorTable(WING_HDC hdc, WING_UINT start, WING_UINT count, const WING_RGBQUAD *pColors) {
    return (g_20003074_backend_mode != 0)
        ? wing32_nt_SetDIBColorTable(hdc, start, count, pColors)
        : wing32_ut16_SetDIBColorTable(hdc, start, count, pColors);
}

/**
 * @brief Crea un pincel *halftone* compatible con la paleta WinG.
 * @param hdc Contexto WinG/GDI.
 * @param color Color `COLORREF`.
 * @param ditherType Algoritmo de tramado (`0`..`2`).
 * @return Handle `WING_HBRUSH` o `NULL`.
 * @note Export #4, VA `0x20001284`. Tabla `0x2000505c`: `[0]=0x20001418`, `[1]=0x20002004`.
 */
WING_HBRUSH WinGCreateHalftoneBrush(WING_HDC hdc, WING_COLORREF color, WING_INT ditherType) {
    return (g_20003074_backend_mode != 0)
        ? wing32_nt_CreateHalftoneBrush(hdc, color, ditherType)
        : wing32_ut16_CreateHalftoneBrush(hdc, color, ditherType);
}

/**
 * @brief Copia un rectángulo desde un DC WinG a un DC destino (1:1, `SRCCOPY`).
 * @param hdcDest DC destino.
 * @param nXDest X destino.
 * @param nYDest Y destino.
 * @param nWidth Ancho.
 * @param nHeight Alto.
 * @param hdcSrc DC origen.
 * @param nXSrc X origen.
 * @param nYSrc Y origen.
 * @return `1` si tiene éxito; `0` si falla.
 * @note Export #1, VA `0x200012a0`. Tabla `0x20005064`: `[0]=0x20001430`, `[1]=0x20001550`.
 */
WING_BOOL WinGBitBlt(
    WING_HDC hdcDest, WING_INT nXDest, WING_INT nYDest, WING_INT nWidth, WING_INT nHeight,
    WING_HDC hdcSrc, WING_INT nXSrc, WING_INT nYSrc)
{
    return (g_20003074_backend_mode != 0)
        ? wing32_nt_BitBlt(hdcDest, nXDest, nYDest, nWidth, nHeight, hdcSrc, nXSrc, nYSrc)
        : wing32_ut16_BitBlt(hdcDest, nXDest, nYDest, nWidth, nHeight, hdcSrc, nXSrc, nYSrc);
}

/**
 * @brief Copia y escala un rectángulo desde un DC WinG a un DC destino.
 * @param hdcDest DC destino.
 * @param nXDest X destino.
 * @param nYDest Y destino.
 * @param nWDest Ancho destino.
 * @param nHDest Alto destino.
 * @param hdcSrc DC origen.
 * @param nXSrc X origen.
 * @param nYSrc Y origen.
 * @param nWSrc Ancho origen.
 * @param nHSrc Alto origen.
 * @return `1` si tiene éxito; `0` si falla.
 * @note Export #10, VA `0x200012d0`. Tabla `0x2000506c`: `[0]=0x20001448`, `[1]=0x20001580`.
 */
WING_BOOL WinGStretchBlt(
    WING_HDC hdcDest, WING_INT nXDest, WING_INT nYDest, WING_INT nWDest, WING_INT nHDest,
    WING_HDC hdcSrc, WING_INT nXSrc, WING_INT nYSrc, WING_INT nWSrc, WING_INT nHSrc)
{
    return (g_20003074_backend_mode != 0)
        ? wing32_nt_StretchBlt(hdcDest, nXDest, nYDest, nWDest, nHDest, hdcSrc, nXSrc, nYSrc, nWSrc, nHSrc)
        : wing32_ut16_StretchBlt(hdcDest, nXDest, nYDest, nWDest, nHDest, hdcSrc, nXSrc, nYSrc, nWSrc, nHSrc);
}

/**
 * @brief Crea y almacena en caché la paleta lógica *halftone* identidad de 256 entradas.
 *
 * @details En modos paletizados (`RC_PALETTE`), respeta las entradas reservadas del sistema
 * (`GetSystemPaletteEntries`) y rellena las centrales desde `g_200051ac_halftone_rgb + 30`
 * con `PC_NOCOLLAPSE (4)`. En HiColor/TrueColor copia las 256 tripletas completas.
 *
 * @return Handle `WING_HPALETTE` creado o `NULL` si falla `GetDC`.
 * @note Export #5, VA `0x200016ac` (`zword` status=`partial`, 12 bloques, 98 insns, 89 exactas).
 * @warning SEC-06 (CWE-125, caso `W5`): si `RC_PALETTE` está activo y `NUMRESERVED == 0`,
 * `src` parte de `+30` y recorre `256 * 3 = 768 B`, leyendo hasta `+798` (+30 B fuera de `halftone_rgb[768]`).
 */
WING_HPALETTE WinGCreateHalftonePalette(void) {
    if (g_20003078_halftone_pal.palVersion != 0) {
        return wing_imp_CreatePalette(&g_20003078_halftone_pal);
    }

    WING_HDC screen_dc = wing_imp_GetDC(NULL);
    if (screen_dc == NULL) {
        return NULL;
    }

    g_20003078_halftone_pal.palVersion    = 0x0300;
    g_20003078_halftone_pal.palNumEntries = 0x0100;

    WING_INT raster_caps = wing_imp_GetDeviceCaps(screen_dc, 0x26 /* RASTERCAPS */);
    if ((raster_caps & 0x0100 /* RC_PALETTE */) == 0) {
        /* Dispositivo sin paleta hardware: copia las 256 entradas halftone */
        for (size_t i = 0; i < 256; ++i) {
            g_20003078_halftone_pal.palPalEntry[i].peRed   = g_200051ac_halftone_rgb[i * 3 + 0];
            g_20003078_halftone_pal.palPalEntry[i].peGreen = g_200051ac_halftone_rgb[i * 3 + 1];
            g_20003078_halftone_pal.palPalEntry[i].peBlue  = g_200051ac_halftone_rgb[i * 3 + 2];
            g_20003078_halftone_pal.palPalEntry[i].peFlags = 4 /* PC_NOCOLLAPSE */;
        }
    } else {
        WING_INT total_entries = wing_imp_GetDeviceCaps(screen_dc, 0x68 /* SIZEPALETTE */);
        WING_INT reserved      = wing_imp_GetDeviceCaps(screen_dc, 0x6a /* NUMRESERVED */);
        if (reserved < total_entries) {
            WING_INT half_res = reserved / 2; /* típicamente 10 entradas arriba y 10 abajo */
            wing_imp_GetSystemPaletteEntries(
                screen_dc, 0, (WING_UINT)half_res, &g_20003078_halftone_pal.palPalEntry[0]);
            wing_imp_GetSystemPaletteEntries(
                screen_dc, (WING_UINT)(total_entries - half_res), (WING_UINT)half_res,
                &g_20003078_halftone_pal.palPalEntry[256 - half_res]);

            /* Entradas dinámicas centrales desde 0x200051ca (offset +30 = entrada 10) */
            const uint8_t *src = g_200051ac_halftone_rgb + 30;
            for (WING_INT i = half_res; i < 256 - half_res; ++i) {
                g_20003078_halftone_pal.palPalEntry[i].peRed   = src[0];
                g_20003078_halftone_pal.palPalEntry[i].peGreen = src[1];
                g_20003078_halftone_pal.palPalEntry[i].peBlue  = src[2];
                g_20003078_halftone_pal.palPalEntry[i].peFlags = 4 /* PC_NOCOLLAPSE */;
                src += 3;
            }
        }
    }

    WING_HPALETTE hpal = wing_imp_CreatePalette(&g_20003078_halftone_pal);
    wing_imp_ReleaseDC(NULL, screen_dc);
    return hpal;
}
