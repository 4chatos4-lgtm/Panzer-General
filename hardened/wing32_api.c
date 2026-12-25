/**
 * @file wing32_api.c
 * @brief Implementación endurecida en C11 moderno de la API WinG (`WING32.DLL`, 1994).
 *
 * @details
 * Versión endurecida y portable (32/64 bits) derivada de `decompiled/wing32_api.c`
 * (binario original `WING32.DLL`, PE32 `i386`, SHA-256
 * `bb1f552e2525e784b61d2fe0ca23f3402adec05aa5f92f4c1dfbea3966a84cbb`,
 * `ImageBase = 0x20000000`, `entry = 0x20001000`).
 *
 * Remediaciones de seguridad y portabilidad aplicadas (ref. `notes/05-verificacion-codigo-seguro.md`):
 * - **SEC-02** (`CWE-121`, `CWE-125`, `CWE-457` / `STR31-C`): `wing32_verify_system_dir` (`0x200015d4`)
 *   valida truncado/error en `GetModuleFileNameA` y `GetSystemDirectoryA`, verifica límites de
 *   índice antes de normalizar `module_path[1] = ':'` y reemplaza `wsprintfA` hacia `msg_buf[512]`
 *   por `snprintf` acotado sobre `msg_buf[1024]`.
 * - **SEC-05** (`CWE-787`, `CWE-252`, `CWE-362` / `ARR38-C`): `WinGGetDIBPointer` (`0x2000122c` /
 *   `0x200014c0`) valida el retorno de `GetObjectA`, elimina el búfer estático compartido usando
 *   almacenamiento local en pila e introduce `WinGGetDIBPointerEx` con capacidad explícita para
 *   escribir máscaras `BI_BITFIELDS` únicamente cuando `header_capacity >= 52` bytes.
 * - **SEC-06** (`CWE-125`, `CWE-787` / `ARR30-C`): `WinGCreateHalftonePalette` (`0x200016ac`)
 *   valida `SIZEPALETTE` y `NUMRESERVED` contra `[0..256]` e indexa `g_200051ac_halftone_rgb`
 *   siempre por `i * 3` (sin desplazamiento fijo `+30`), eliminando el *over-read* de +30 B cuando
 *   `NUMRESERVED == 0`.
 * - **SEC-07** (`CWE-476`, `CWE-191` / `EXP34-C`): `wing32_DllMain` (`0x20001000`) devuelve `0`
 *   (`FALSE`) si ningún backend (Win95/NT o Win32s UT16) logra inicializarse, protege `attach_count`
 *   contra *underflow* en `DLL_PROCESS_DETACH` y *overflow* en `DLL_PROCESS_ATTACH`, limpia los
 *   punteros al descargar y valida explícitamente el estado y punteros de función en las 9
 *   exportaciones despachadas.
 * - **SEC-13** (`CWE-20`, `CWE-457` / `EXP33-C`): `WinGCreateHalftoneBrush` (`0x20001284` /
 *   `0x20002004`) rechaza `ditherType < 0 || ditherType > 2`, utiliza un búfer local en pila
 *   inicializado a cero y verifica los índices de las tablas LUT antes de indexarlas.
 * - **REC-01** (`CWE-704`, `CWE-125` / `EXP36-C`): elimina la lectura desalineada de 8 bytes
 *   `*(void *const *)(dsBm + 0x14)` en x86-64 extrayendo el campo `bmBits` de 32 bits mediante
 *   `memcpy` acotado, con 0 traps UBSan y 0 advertencias `-Wcast-align=strict` / `-Wpedantic`.
 *
 * @note Mantiene compatibilidad ABI completa con las firmas exportadas y con
 * `security-tests/include/win32_wing_mock.h` para compilación en modo *freestanding* con GCC 15.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>

/* --------------------------------------------------------------------------
 * Tipos mínimos portables equivalentes a Win32/WinG (i386) para compilación
 * segura en Linux x86-64 y pruebas unitarias defensivas.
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

/** @brief Paleta lógica GDI de 256 colores (`0x20003078`..`0x2000347b`). */
typedef struct wing_logpalette256 {
    uint16_t          palVersion;       /**< Versión Win32 (`0x0300`). */
    uint16_t          palNumEntries;    /**< Número de entradas (`256`). */
    WING_PALETTEENTRY palPalEntry[256]; /**< Entradas RGB + flags `PC_*`. */
} WING_LOGPALETTE256;

/* Constantes simbólicas Win32 / WinG */
#define WING_DIBSECTION32_SIZE   84u        /* 0x54 bytes en Win32 i386 */
#define WING_DS_OFF_BMBITS       0x14u      /* Offset de BITMAP.bmBits (4 B en i386) */
#define WING_DS_OFF_BMIH         0x18u      /* Offset de dsBmih (40 B) */
#define WING_DS_OFF_BITFIELDS    0x40u      /* Offset de dsBitfields[3] (12 B) */
#define WING_BI_RGB              0u
#define WING_BI_BITFIELDS        3u
#define WING_BITFIELDS_BYTES     (3u * sizeof(uint32_t))
#define WING_PALETTE_ENTRIES     256u
#define WING_HALFTONE_RGB_BYTES  (WING_PALETTE_ENTRIES * 3u)
#define WING_HALFTONE_CUBE_SIZE  216u
#define WING_SRCCOPY             0x00cc0020u
#define WING_COLORONCOLOR        3
#define WING_RC_PALETTE          0x0100
#define WING_PC_NOCOLLAPSE       4u
#define WING_ERR_NOT_IMPLEMENTED 0x78u
#define WING_MAX_PATH            260u

_Static_assert(sizeof(WING_BITMAPINFOHEADER) == 40u, "WING_BITMAPINFOHEADER debe medir 40 bytes");

/* --------------------------------------------------------------------------
 * Importaciones IAT de WING32.DLL (.idata @ 0x200080c0..0x20008128)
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

/* Funciones auxiliares internas de tramado halftone (0x200017c0..0x20001e6c) */
extern WING_HBRUSH sub_200017c0_create_dither_brush(WING_HDC hdc, const uint8_t *pattern_buf);
extern void        sub_20001878_dither_8x8(WING_COLORREF rgb, uint8_t *pattern_buf);
extern void        sub_20001b6c_dither_4x4(WING_COLORREF rgb, uint8_t *pattern_buf, const uint8_t *matrix);
extern WING_HBRUSH sub_20001e6c_gray_halftone_brush(WING_HDC hdc, WING_COLORREF rgb, WING_INT dither_type);
extern void        sub_20002214_str_to_upper(char *s);

/* --------------------------------------------------------------------------
 * Punteros de función de resolución dinámica y estado interno de la DLL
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
static uint32_t               g_20003074_backend_mode     = 0u;    /* 0=Win32s UT16, 1=Win95/NT nativo */
static WING_BOOL              g_backend_ready             = 0u;    /* 1 solo tras inicialización válida */
static WING_LOGPALETTE256     g_20003078_halftone_pal;             /* Caché de paleta halftone */
static WING_HBITMAP           g_20003484_probe_bmp        = NULL;  /* Bitmap de sonda / recursos */
static uint32_t               g_20005074_attach_count     = 0u;    /* Contador de procesos adjuntos */

/* Tablas estáticas de colores/dither en .rdata (0x20004000) y .data (0x200051ac) */
extern const uint8_t g_20004000_halftone_cube[];
extern const uint8_t g_200040d8_quant_lut[256];
extern const uint8_t g_200042d8_rem_lut[256];
extern const uint8_t g_200043d8_mul6_lut[];
extern const uint8_t g_200043e0_mul36_lut[];
extern const uint8_t g_20004428_dither_4x4_a[];
extern const uint8_t g_20004438_dither_4x4_b[];
extern const uint8_t g_200051ac_halftone_rgb[768];

/* Cadenas literales constantes (.data @ 0x20005078..0x200051ac) */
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

/* --------------------------------------------------------------------------
 * Auxiliares internos de conversión segura (ISO C estricto sin -Wpedantic)
 * -------------------------------------------------------------------------- */

/**
 * @brief Resuelve un símbolo de `GetProcAddress` en un puntero a función sin violar ISO C.
 *
 * @details Evita la conversión directa de `void *` a puntero a función (que dispara `-Wpedantic`
 * en ISO C11) copiando la representación binaria mediante `memcpy` tras verificar tamaño igual.
 *
 * @param mod Manejador de módulo retornado por `GetModuleHandleA`.
 * @param name Nombre del símbolo exportado.
 * @param out_fn Dirección del puntero a función destino.
 * @param fn_size Tamaño en bytes del puntero a función destino (`sizeof(fn)`).
 * @return `1` si el símbolo se resolvió con valor no nulo; `0` en caso contrario.
 */
static WING_BOOL wing32_resolve_proc(WING_HMODULE mod, const char *name, void *out_fn, size_t fn_size) {
    if (mod == NULL || name == NULL || out_fn == NULL || fn_size != sizeof(void *)) {
        return 0u;
    }
    void *sym = wing_imp_GetProcAddress(mod, name);
    memcpy(out_fn, &sym, sizeof(void *));
    return (sym != NULL) ? 1u : 0u;
}

/**
 * @brief Convierte un valor entero de 32 bits (handle/puntero Win32 i386) a `void *` de forma segura.
 *
 * @details Evita casts directos con riesgo de alineación o alertas `PTR-01` al reconstruir
 * punteros procedentes de estructuras de 32 bits (como `BITMAP.bmBits` o retornos UT16).
 *
 * @param raw Valor de 32 bits sin signo que representa una dirección o handle i386.
 * @return Puntero `void *` equivalente (`NULL` si @p raw es `0`).
 * @note Remedia REC-01 (`CWE-704` / `EXP36-C`) evitando lecturas desalineadas de 8 B en x86-64.
 */
static void *wing32_u32_to_ptr(uint32_t raw) {
    uintptr_t addr = (uintptr_t)raw;
    void *ptr = NULL;
    memcpy(&ptr, &addr, sizeof(ptr));
    return ptr;
}

/**
 * @brief Restablece a estado inactivo todos los punteros de backend y cachés de `WING32.DLL`.
 * @note Llamada tanto al fallar `DLL_PROCESS_ATTACH` como al concluir el último `DLL_PROCESS_DETACH`.
 */
static void wing32_reset_backend_state(void) {
    g_20003000_UTRegister       = NULL;
    g_20003004_UTUnRegister     = NULL;
    g_20003008_UT16Thunk        = NULL;
    g_2000300c_hKernel32        = NULL;
    g_20003010_hGdi32           = NULL;
    g_20003014_CreateDIBSection = NULL;
    g_20003018_SetDIBColorTable = NULL;
    g_2000301c_GetDIBColorTable = NULL;
    g_20003074_backend_mode     = 0u;
    g_backend_ready             = 0u;
    memset(&g_20003078_halftone_pal, 0, sizeof(g_20003078_halftone_pal));
}

/* ============================================================================
 * 1. PUNTO DE ENTRADA Y VERIFICACIÓN DE INSTALACIÓN
 * ============================================================================ */

/**
 * @brief Verifica que `WING32.DLL` esté instalada en el directorio del sistema de Windows.
 *
 * @details
 * Obtiene la ruta del módulo con `GetModuleFileNameA` rechazando errores y truncados
 * (`len == 0 || len >= sizeof(module_path)`), aísla el directorio padre de forma acotada,
 * obtiene `GetSystemDirectoryA` validando igualmente su longitud de retorno y compara ambas
 * rutas en mayúsculas. Si difieren, construye el aviso mediante `snprintf` acotado sobre
 * `msg_buf[1024]` y muestra `MessageBoxA`.
 *
 * @param hInstDLL Manejador de instancia (`HINSTANCE`) de `WING32.DLL`.
 * @return `1` si la DLL reside en el directorio del sistema; `0` si difiere o falla una API.
 * @note VA original `0x200015d4` (`__stdcall`).
 * @note Remedia **SEC-02** (`CWE-121`, `CWE-125`, `CWE-457` / `STR31-C`): elimina el
 * desbordamiento de pila de +107 B de `wsprintfA` en `msg_buf[512]`, la lectura 1 B OOB en
 * `module_path[260]` ante truncado (`0x104`) y el uso sin inicializar de `system_dir`.
 */
WING_BOOL wing32_verify_system_dir(WING_HINSTANCE hInstDLL) {
    char module_path[WING_MAX_PATH];
    char system_dir[WING_MAX_PATH];
    char msg_buf[1024];

    memset(module_path, 0, sizeof(module_path));
    memset(system_dir, 0, sizeof(system_dir));
    memset(msg_buf, 0, sizeof(msg_buf));

    WING_DWORD len = wing_imp_GetModuleFileNameA(hInstDLL, module_path, (WING_DWORD)sizeof(module_path));
    if (len == 0u || (size_t)len >= sizeof(module_path)) {
        return 0u;
    }
    module_path[len] = '\0';

    /* Retrocede desde el último carácter válido hasta la última barra invertida '\\' */
    size_t pos = (size_t)len - 1u;
    while (pos > 0u && module_path[pos] != '\\') {
        pos--;
    }
    if (pos < 2u || module_path[pos] != '\\') {
        return 0u;
    }
    module_path[pos] = '\0';
    module_path[1] = ':';

    WING_UINT sys_len = wing_imp_GetSystemDirectoryA(system_dir, (WING_UINT)sizeof(system_dir));
    if (sys_len == 0u || (size_t)sys_len >= sizeof(system_dir)) {
        return 0u;
    }
    system_dir[sys_len] = '\0';

    sub_20002214_str_to_upper(module_path);
    sub_20002214_str_to_upper(system_dir);

    if (wing_imp_lstrcmpA(system_dir, module_path) == 0) {
        return 1u;
    }

    int written = snprintf(msg_buf, sizeof(msg_buf), s_20005114, module_path, system_dir);
    if (written < 0) {
        msg_buf[0] = '\0';
    } else {
        msg_buf[sizeof(msg_buf) - 1u] = '\0';
    }
    (void)wing_imp_MessageBoxA(NULL, msg_buf, s_20005194, 0x30u /* MB_ICONEXCLAMATION */);
    return 0u;
}

/**
 * @brief Punto de entrada `DllMain` endurecido de `WING32.DLL`.
 *
 * @details
 * - En `DLL_PROCESS_ATTACH` (`1`): verifica la ubicación de la DLL (`wing32_verify_system_dir`),
 *   comprueba desbordamiento de `g_20005074_attach_count`, intenta inicializar primero el
 *   backend nativo Win95/NT (`GDI32!CreateDIBSection`, `GetDIBColorTable`, `SetDIBColorTable`)
 *   y, como alternativa, el Universal Thunk Win32s (`KERNEL32!UTRegister` → `wing.dll`).
 *   Si ningún backend se inicializa correctamente, libera `screen_dc`, limpia el estado global
 *   y **retorna `0` (`FALSE`)** para impedir la ejecución con punteros nulos.
 * - En `DLL_PROCESS_DETACH` (`0`): protege `g_20005074_attach_count` contra *underflow* si ya
 *   es `0`; al descender a `0`, destruye recursos pendientes, desregistra el thunk Win32s si
 *   estaba activo y restablece el estado interno.
 *
 * @param hInstDLL Manejador de instancia de la DLL.
 * @param fdwReason Motivo de invocación (`1` = `DLL_PROCESS_ATTACH`, `0` = `DLL_PROCESS_DETACH`).
 * @param lpvReserved Parámetro reservado de Windows (no utilizado).
 * @return `1` (`TRUE`) si la operación tuvo éxito con un backend válido; `0` (`FALSE`) en caso de fallo.
 * @note VA original `0x20001000` (`__stdcall`).
 * @note Remedia **SEC-07** (`CWE-476`, `CWE-191` / `EXP34-C`): elimina el retorno `TRUE` sin
 * backend inicializado y el *underflow* `uint32_t` en `DLL_PROCESS_DETACH` repetidos.
 */
WING_BOOL wing32_DllMain(WING_HINSTANCE hInstDLL, WING_DWORD fdwReason, void *lpvReserved) {
    (void)lpvReserved;

    if (fdwReason == 1u /* DLL_PROCESS_ATTACH */) {
        if (wing32_verify_system_dir(hInstDLL) == 0u) {
            return 0u;
        }
        if (g_20005074_attach_count == UINT32_MAX) {
            return 0u;
        }
        if (g_20005074_attach_count > 0u) {
            if (g_backend_ready == 0u) {
                return 0u;
            }
            g_20005074_attach_count++;
            return 1u;
        }

        WING_HDC screen_dc = wing_imp_GetDC(NULL);
        if (screen_dc == NULL) {
            return 0u;
        }

        (void)wing_imp_GetDeviceCaps(screen_dc, 0x0c /* BITSPIXEL */);
        (void)wing_imp_GetDeviceCaps(screen_dc, 0x0e /* PLANES */);

        /* Intento 1: Backend nativo Win95 / Windows NT (CreateDIBSection) */
        g_20003010_hGdi32 = wing_imp_GetModuleHandleA(s_20005078);
        if (g_20003010_hGdi32 != NULL) {
            WING_BOOL ok_cds = wing32_resolve_proc(
                g_20003010_hGdi32, s_20005080, &g_20003014_CreateDIBSection, sizeof(g_20003014_CreateDIBSection));
            WING_BOOL ok_gct = wing32_resolve_proc(
                g_20003010_hGdi32, s_20005094, &g_2000301c_GetDIBColorTable, sizeof(g_2000301c_GetDIBColorTable));
            WING_BOOL ok_sct = wing32_resolve_proc(
                g_20003010_hGdi32, s_200050a8, &g_20003018_SetDIBColorTable, sizeof(g_20003018_SetDIBColorTable));

            if (ok_cds != 0u && ok_gct != 0u && ok_sct != 0u) {
                WING_BITMAPINFOHEADER probe_bmi = { 40u, 1, 1, 1u, 8u, WING_BI_RGB, 0u, 0, 0, 0u, 0u };
                WING_HBITMAP probe_hbmp = g_20003014_CreateDIBSection(
                    screen_dc, &probe_bmi, 0u /* DIB_RGB_COLORS */, NULL, NULL, 0u);
                if (probe_hbmp != NULL || wing_imp_GetLastError() != WING_ERR_NOT_IMPLEMENTED) {
                    if (probe_hbmp != NULL) {
                        (void)wing_imp_DeleteObject(probe_hbmp);
                    }
                    g_20003074_backend_mode = 1u; /* Nativo NT/Win95 */
                    g_backend_ready         = 1u;
                    g_20005074_attach_count = 1u;
                    (void)wing_imp_ReleaseDC(NULL, screen_dc);
                    return 1u;
                }
            }
        }

        /* Intento 2: Backend Win32s Universal Thunk (wing.dll 16-bit) */
        g_2000300c_hKernel32 = wing_imp_GetModuleHandleA(s_200050bc);
        if (g_2000300c_hKernel32 != NULL) {
            WING_BOOL ok_reg = wing32_resolve_proc(
                g_2000300c_hKernel32, s_200050c8, &g_20003000_UTRegister, sizeof(g_20003000_UTRegister));
            WING_BOOL ok_unreg = wing32_resolve_proc(
                g_2000300c_hKernel32, s_200050d4, &g_20003004_UTUnRegister, sizeof(g_20003004_UTUnRegister));

            if (ok_reg != 0u && ok_unreg != 0u) {
                void *thunk_sym = NULL;
                WING_BOOL reg_ok = g_20003000_UTRegister(
                    hInstDLL, s_20005108, s_200050f0, s_200050e4,
                    &thunk_sym, NULL, NULL);
                if (reg_ok != 0u && thunk_sym != NULL) {
                    memcpy(&g_20003008_UT16Thunk, &thunk_sym, sizeof(g_20003008_UT16Thunk));
                    g_20003074_backend_mode = 0u; /* Win32s UT16 */
                    g_backend_ready         = 1u;
                    g_20005074_attach_count = 1u;
                    (void)wing_imp_ReleaseDC(NULL, screen_dc);
                    return 1u;
                }
            }
        }

        /* Ningún backend disponible: liberar DC, limpiar estado y fallar limpiamente */
        (void)wing_imp_ReleaseDC(NULL, screen_dc);
        wing32_reset_backend_state();
        return 0u;
    }

    if (fdwReason == 0u /* DLL_PROCESS_DETACH */) {
        if (g_20005074_attach_count == 0u) {
            return 1u;
        }
        g_20005074_attach_count--;
        if (g_20005074_attach_count == 0u) {
            if (g_20003484_probe_bmp != NULL) {
                (void)wing_imp_DeleteObject(g_20003484_probe_bmp);
                g_20003484_probe_bmp = NULL;
            }
            if (g_20003004_UTUnRegister != NULL && g_20003008_UT16Thunk != NULL) {
                g_20003004_UTUnRegister(hInstDLL);
            }
            wing32_reset_backend_state();
        }
        return 1u;
    }

    return 1u;
}

/* ============================================================================
 * 2. BACKEND [0] — WIN32S UNIVERSAL THUNK (0x20001308..0x20001448)
 *    Todas las rutinas comprueban g_20003008_UT16Thunk != NULL y parámetros.
 * ============================================================================ */

/**
 * @brief Backend Win32s UT16 para `WinGCreateDC` (op `0x3e9`).
 * @return Handle de contexto WinG creado por `wing.dll` o `NULL` si el thunk no está activo.
 * @note VA original `0x20001308`. Remedia SEC-07 (`CWE-476`).
 */
static WING_HDC wing32_ut16_CreateDC(void) {
    if (g_20003008_UT16Thunk == NULL) {
        return NULL;
    }
    return wing32_u32_to_ptr(g_20003008_UT16Thunk(NULL, 0x3e9u, NULL));
}

/**
 * @brief Backend Win32s UT16 para `WinGRecommendDIBFormat` (op `0x3ea`).
 * @param pFormat Puntero a `WING_BITMAPINFOHEADER` a rellenar.
 * @return `1` si tiene éxito; `0` si @p pFormat es `NULL` o el thunk no está activo.
 * @note VA original `0x20001318`. Remedia SEC-07 (`CWE-476`).
 */
static WING_BOOL wing32_ut16_RecommendDIBFormat(WING_BITMAPINFOHEADER *pFormat) {
    if (pFormat == NULL || g_20003008_UT16Thunk == NULL) {
        return 0u;
    }
    return (WING_BOOL)g_20003008_UT16Thunk(pFormat, 0x3eau, NULL);
}

/**
 * @brief Backend Win32s UT16 para `WinGCreateBitmap` (op `0x3eb`).
 * @param hdc Contexto WinG destino.
 * @param pHeader Cabecera DIB de configuración.
 * @param ppBits Salida opcional del puntero a los píxeles.
 * @return Handle del bitmap creado o `NULL`.
 * @note VA original `0x2000132c`. Remedia SEC-07 (`CWE-476`).
 */
static WING_HBITMAP wing32_ut16_CreateBitmap(WING_HDC hdc, const WING_BITMAPINFOHEADER *pHeader, void **ppBits) {
    if (hdc == NULL || pHeader == NULL || g_20003008_UT16Thunk == NULL) {
        return NULL;
    }
    struct {
        WING_HDC                     hdc;
        const WING_BITMAPINFOHEADER *header;
        void                        *out_bits;
    } params = { hdc, pHeader, NULL };
    void *trans[2] = { &params.header, NULL };

    WING_HBITMAP hbmp = wing32_u32_to_ptr(g_20003008_UT16Thunk(&params, 0x3ebu, trans));
    if (hbmp != NULL && ppBits != NULL) {
        *ppBits = params.out_bits;
    }
    return hbmp;
}

/**
 * @brief Backend Win32s UT16 para `WinGGetDIBPointer` (op `0x3ec`).
 * @param hbmp Handle del bitmap WinG.
 * @param pHeader Cabecera DIB de salida opcional.
 * @param header_capacity Capacidad en bytes del búfer apuntado por @p pHeader.
 * @return Puntero directo al búfer de píxeles o `NULL`.
 * @note VA original `0x20001388`. Remedia SEC-05 y SEC-07 (`CWE-476`, `CWE-787`).
 */
static void *wing32_ut16_GetDIBPointerEx(WING_HBITMAP hbmp, WING_BITMAPINFOHEADER *pHeader, size_t header_capacity) {
    if (hbmp == NULL || g_20003008_UT16Thunk == NULL) {
        return NULL;
    }
    if (pHeader != NULL && header_capacity < sizeof(WING_BITMAPINFOHEADER)) {
        return NULL;
    }
    struct {
        WING_HBITMAP           hbmp;
        WING_BITMAPINFOHEADER *header;
    } args = { hbmp, pHeader };
    void *trans[2] = { &args.header, NULL };
    return wing32_u32_to_ptr(g_20003008_UT16Thunk(&args, 0x3ecu, trans));
}

/**
 * @brief Backend Win32s UT16 para `WinGGetDIBColorTable` (op `0x3ee`).
 * @param hdc Contexto WinG.
 * @param start Índice inicial de paleta (`0..255`).
 * @param count Número de entradas a leer (acotado a `256 - start`).
 * @param pColors Búfer destino de `WING_RGBQUAD`.
 * @return Número de entradas copiadas o `0` ante parámetros inválidos.
 * @note VA original `0x200013b8`. Remedia SEC-07 (`CWE-476`).
 */
static WING_UINT wing32_ut16_GetDIBColorTable(WING_HDC hdc, WING_UINT start, WING_UINT count, WING_RGBQUAD *pColors) {
    if (hdc == NULL || pColors == NULL || count == 0u || start >= WING_PALETTE_ENTRIES || g_20003008_UT16Thunk == NULL) {
        return 0u;
    }
    if (count > WING_PALETTE_ENTRIES - start) {
        count = WING_PALETTE_ENTRIES - start;
    }
    struct {
        WING_HDC      hdc;
        WING_UINT     start;
        WING_UINT     count;
        WING_RGBQUAD *colors;
    } args = { hdc, start, count, pColors };
    void *trans[2] = { &args.colors, NULL };
    return (WING_UINT)g_20003008_UT16Thunk(&args, 0x3eeu, trans);
}

/**
 * @brief Backend Win32s UT16 para `WinGSetDIBColorTable` (op `0x3ee` en el binario original).
 * @param hdc Contexto WinG.
 * @param start Índice inicial de paleta (`0..255`).
 * @param count Número de entradas a establecer (acotado a `256 - start`).
 * @param pColors Tabla origen de `WING_RGBQUAD`.
 * @return Número de entradas actualizadas o `0` ante parámetros inválidos.
 * @note VA original `0x200013e8` (preserva el opcode `0x3ee` verificado en la DLL de 1994). Remedia SEC-07 (`CWE-476`).
 */
static WING_UINT wing32_ut16_SetDIBColorTable(WING_HDC hdc, WING_UINT start, WING_UINT count, const WING_RGBQUAD *pColors) {
    if (hdc == NULL || pColors == NULL || count == 0u || start >= WING_PALETTE_ENTRIES || g_20003008_UT16Thunk == NULL) {
        return 0u;
    }
    if (count > WING_PALETTE_ENTRIES - start) {
        count = WING_PALETTE_ENTRIES - start;
    }
    struct {
        WING_HDC            hdc;
        WING_UINT           start;
        WING_UINT           count;
        const WING_RGBQUAD *colors;
    } args = { hdc, start, count, pColors };
    void *trans[2] = { &args.colors, NULL };
    return (WING_UINT)g_20003008_UT16Thunk(&args, 0x3eeu, trans);
}

/**
 * @brief Backend Win32s UT16 para `WinGCreateHalftoneBrush` (op `0x3f0`).
 * @param hdc Contexto destino.
 * @param color Color `COLORREF` solicitado.
 * @param ditherType Tipo de tramado (`0`..`2`).
 * @return Handle `WING_HBRUSH` o `NULL`.
 * @note VA original `0x20001418`. Remedia SEC-07 y SEC-13 (`CWE-476`, `CWE-20`).
 */
static WING_HBRUSH wing32_ut16_CreateHalftoneBrush(WING_HDC hdc, WING_COLORREF color, WING_INT ditherType) {
    if (hdc == NULL || ditherType < 0 || ditherType > 2 || g_20003008_UT16Thunk == NULL) {
        return NULL;
    }
    struct {
        WING_HDC      hdc;
        WING_COLORREF color;
        WING_INT      ditherType;
    } args = { hdc, color, ditherType };
    return wing32_u32_to_ptr(g_20003008_UT16Thunk(&args, 0x3f0u, NULL));
}

/**
 * @brief Backend Win32s UT16 para `WinGBitBlt` (op `0x3f2`).
 * @param hdcDest DC destino.
 * @param nXDest Coordenada X destino.
 * @param nYDest Coordenada Y destino.
 * @param nWidth Ancho del rectángulo a copiar (`>= 0`).
 * @param nHeight Alto del rectángulo a copiar (`>= 0`).
 * @param hdcSrc DC origen.
 * @param nXSrc Coordenada X origen.
 * @param nYSrc Coordenada Y origen.
 * @return `1` si tiene éxito; `0` si falla o los parámetros son inválidos.
 * @note VA original `0x20001430`. Remedia SEC-07 (`CWE-476`).
 */
static WING_BOOL wing32_ut16_BitBlt(
    WING_HDC hdcDest, WING_INT nXDest, WING_INT nYDest, WING_INT nWidth, WING_INT nHeight,
    WING_HDC hdcSrc, WING_INT nXSrc, WING_INT nYSrc)
{
    if (hdcDest == NULL || hdcSrc == NULL || nWidth < 0 || nHeight < 0 || g_20003008_UT16Thunk == NULL) {
        return 0u;
    }
    struct {
        WING_HDC dst; WING_INT x; WING_INT y; WING_INT w; WING_INT h;
        WING_HDC src; WING_INT sx; WING_INT sy;
    } args = { hdcDest, nXDest, nYDest, nWidth, nHeight, hdcSrc, nXSrc, nYSrc };
    return (WING_BOOL)g_20003008_UT16Thunk(&args, 0x3f2u, NULL);
}

/**
 * @brief Backend Win32s UT16 para `WinGStretchBlt` (op `0x3f1`).
 * @param hdcDest DC destino.
 * @param nXDest Coordenada X destino.
 * @param nYDest Coordenada Y destino.
 * @param nWDest Ancho destino (`> 0`).
 * @param nHDest Alto destino (`> 0`).
 * @param hdcSrc DC origen.
 * @param nXSrc Coordenada X origen.
 * @param nYSrc Coordenada Y origen.
 * @param nWSrc Ancho origen (`> 0`).
 * @param nHSrc Alto origen (`> 0`).
 * @return `1` si tiene éxito; `0` si falla o los parámetros son inválidos.
 * @note VA original `0x20001448`. Remedia SEC-07 (`CWE-476`).
 */
static WING_BOOL wing32_ut16_StretchBlt(
    WING_HDC hdcDest, WING_INT nXDest, WING_INT nYDest, WING_INT nWDest, WING_INT nHDest,
    WING_HDC hdcSrc, WING_INT nXSrc, WING_INT nYSrc, WING_INT nWSrc, WING_INT nHSrc)
{
    if (hdcDest == NULL || hdcSrc == NULL ||
        nWDest <= 0 || nHDest <= 0 || nWSrc <= 0 || nHSrc <= 0 ||
        g_20003008_UT16Thunk == NULL) {
        return 0u;
    }
    struct {
        WING_HDC dst; WING_INT x; WING_INT y; WING_INT w; WING_INT h;
        WING_HDC src; WING_INT sx; WING_INT sy; WING_INT sw; WING_INT sh;
    } args = { hdcDest, nXDest, nYDest, nWDest, nHDest, hdcSrc, nXSrc, nYSrc, nWSrc, nHSrc };
    return (WING_BOOL)g_20003008_UT16Thunk(&args, 0x3f1u, NULL);
}

/* ============================================================================
 * 3. BACKEND [1] — NATIVO WINDOWS NT / WINDOWS 95 (0x20001460..0x20002004)
 * ============================================================================ */

/**
 * @brief Backend nativo Win95/NT para `WinGCreateDC` (`CreateCompatibleDC(NULL)`).
 * @return Handle `WING_HDC` compatible con la pantalla o `NULL`.
 * @note VA original `0x20001460`.
 */
static WING_HDC wing32_nt_CreateDC(void) {
    return wing_imp_CreateCompatibleDC(NULL);
}

/**
 * @brief Backend nativo Win95/NT para `WinGRecommendDIBFormat`.
 *
 * @details Inicializa a cero los 40 bytes de `WING_BITMAPINFOHEADER` mediante `memset`
 * y configura el formato recomendado: `1x1` *bottom-up*, 1 plano, 8 bpp, `BI_RGB`.
 *
 * @param pFormat Puntero a la cabecera `WING_BITMAPINFOHEADER` a rellenar.
 * @return `1` si @p pFormat es válido; `0` si es `NULL`.
 * @note VA original `0x20001468`.
 */
static WING_BOOL wing32_nt_RecommendDIBFormat(WING_BITMAPINFOHEADER *pFormat) {
    if (pFormat == NULL) {
        return 0u;
    }
    memset(pFormat, 0, sizeof(*pFormat));
    pFormat->biSize        = (uint32_t)sizeof(WING_BITMAPINFOHEADER);
    pFormat->biWidth       = 1;
    pFormat->biHeight      = 1; /* bottom-up */
    pFormat->biPlanes      = 1u;
    pFormat->biBitCount    = 8u;
    pFormat->biCompression = WING_BI_RGB;
    return 1u;
}

/**
 * @brief Backend nativo Win95/NT para `WinGCreateBitmap` (`GDI32!CreateDIBSection`).
 *
 * @details Valida punteros de entrada, dimensiones (`biWidth > 0`, `biHeight != 0 && != INT32_MIN`),
 * tamaño de cabecera (`biSize >= 40`) y planos (`biPlanes == 1`) antes de delegar en
 * `g_20003014_CreateDIBSection`.
 *
 * @param hdc Contexto WinG.
 * @param pHeader Cabecera DIB.
 * @param ppBits Salida opcional del puntero directo a los píxeles.
 * @return Handle `WING_HBITMAP` o `NULL`.
 * @note VA original `0x200014a4`. Remedia SEC-07 (`CWE-476`).
 */
static WING_HBITMAP wing32_nt_CreateBitmap(WING_HDC hdc, const WING_BITMAPINFOHEADER *pHeader, void **ppBits) {
    if (hdc == NULL || pHeader == NULL || g_20003014_CreateDIBSection == NULL) {
        return NULL;
    }
    if (pHeader->biSize < (uint32_t)sizeof(WING_BITMAPINFOHEADER) ||
        pHeader->biWidth <= 0 ||
        pHeader->biHeight == 0 ||
        pHeader->biHeight == INT32_MIN ||
        pHeader->biPlanes != 1u) {
        return NULL;
    }
    if (ppBits != NULL) {
        *ppBits = NULL;
    }
    return g_20003014_CreateDIBSection(hdc, pHeader, 0u /* DIB_RGB_COLORS */, ppBits, NULL, 0u);
}

/**
 * @brief Backend nativo Win95/NT endurecido para `WinGGetDIBPointerEx`.
 *
 * @details Consulta `GetObjectA(hbmp, 84, ds_raw)` sobre un búfer local en pila (eliminando la
 * condición de carrera global `CWE-362`), verifica que se hayan recibido los 84 bytes completos
 * (`CWE-252`) y extrae `bmBits` (4 bytes en `+0x14`), `BITMAPINFOHEADER` (40 bytes en `+0x18`)
 * y `dsBitfields[3]` (12 bytes en `+0x40`) mediante `memcpy` portátil sin casts desalineados.
 * Cuando `biCompression == BI_BITFIELDS (3)`, solo escribe las 3 máscaras de bits si
 * @p header_capacity es al menos `sizeof(WING_BITMAPINFOHEADER) + 12` (52 bytes), evitando
 * cualquier escritura fuera de límites sobre encabezados de 40 bytes.
 *
 * @param hbmp Handle del bitmap WinG.
 * @param pHeader Cabecera DIB destino opcional.
 * @param header_capacity Capacidad real en bytes del búfer apuntado por @p pHeader.
 * @return Puntero directo a los píxeles del DIB o `NULL` si falla la validación o `GetObjectA`.
 * @note VA original `0x200014c0`.
 * @note Remedia **SEC-05** (`CWE-787`, `CWE-252`, `CWE-362` / `ARR38-C`) y **REC-01**
 * (`CWE-704`, `CWE-125` / `EXP36-C`, UBSan `type-mismatch-v1` y `-Wcast-align=strict`).
 */
static void *wing32_nt_GetDIBPointerEx(WING_HBITMAP hbmp, WING_BITMAPINFOHEADER *pHeader, size_t header_capacity) {
    if (hbmp == NULL) {
        return NULL;
    }
    if (pHeader != NULL && header_capacity < sizeof(WING_BITMAPINFOHEADER)) {
        return NULL;
    }

    uint8_t ds_raw[WING_DIBSECTION32_SIZE];
    memset(ds_raw, 0, sizeof(ds_raw));

    WING_INT got = wing_imp_GetObjectA(hbmp, (WING_INT)sizeof(ds_raw), ds_raw);
    if (got < (WING_INT)sizeof(ds_raw)) {
        return NULL;
    }

    /* Extrae bmBits (campo de 32 bits en offset +0x14 de BITMAP i386) sin cast desalineado */
    uint32_t bm_bits_raw = 0u;
    memcpy(&bm_bits_raw, ds_raw + WING_DS_OFF_BMBITS, sizeof(bm_bits_raw));
    void *bmBits = wing32_u32_to_ptr(bm_bits_raw);

    if (pHeader != NULL) {
        WING_BITMAPINFOHEADER bmih;
        memcpy(&bmih, ds_raw + WING_DS_OFF_BMIH, sizeof(bmih));
        bmih.biSize = (uint32_t)sizeof(WING_BITMAPINFOHEADER);
        *pHeader = bmih;

        /* Solo escribe las 3 máscaras BI_BITFIELDS si el búfer destino tiene capacidad suficiente (>= 52 B) */
        if (bmih.biCompression == WING_BI_BITFIELDS &&
            header_capacity >= sizeof(WING_BITMAPINFOHEADER) + WING_BITFIELDS_BYTES) {
            uint8_t *dst_bytes = (uint8_t *)pHeader;
            memcpy(dst_bytes + sizeof(WING_BITMAPINFOHEADER),
                   ds_raw + WING_DS_OFF_BITFIELDS,
                   WING_BITFIELDS_BYTES);
        }
    }

    return bmBits;
}

/**
 * @brief Backend nativo Win95/NT para `WinGGetDIBColorTable`.
 * @param hdc Contexto WinG.
 * @param start Índice inicial (`0..255`).
 * @param count Cantidad de entradas (acotada a `256 - start`).
 * @param pColors Búfer de salida `WING_RGBQUAD`.
 * @return Entradas recuperadas o `0` si algún parámetro o puntero de función es inválido.
 * @note VA original `0x20001518`. Remedia SEC-07 (`CWE-476`).
 */
static WING_UINT wing32_nt_GetDIBColorTable(WING_HDC hdc, WING_UINT start, WING_UINT count, WING_RGBQUAD *pColors) {
    if (hdc == NULL || pColors == NULL || count == 0u || start >= WING_PALETTE_ENTRIES ||
        g_2000301c_GetDIBColorTable == NULL) {
        return 0u;
    }
    if (count > WING_PALETTE_ENTRIES - start) {
        count = WING_PALETTE_ENTRIES - start;
    }
    return g_2000301c_GetDIBColorTable(hdc, start, count, pColors);
}

/**
 * @brief Backend nativo Win95/NT para `WinGSetDIBColorTable`.
 * @param hdc Contexto WinG.
 * @param start Índice inicial (`0..255`).
 * @param count Cantidad de entradas (acotada a `256 - start`).
 * @param pColors Entradas `WING_RGBQUAD` de entrada.
 * @return Entradas aplicadas o `0` si algún parámetro o puntero de función es inválido.
 * @note VA original `0x20001534`. Remedia SEC-07 (`CWE-476`).
 */
static WING_UINT wing32_nt_SetDIBColorTable(WING_HDC hdc, WING_UINT start, WING_UINT count, const WING_RGBQUAD *pColors) {
    if (hdc == NULL || pColors == NULL || count == 0u || start >= WING_PALETTE_ENTRIES ||
        g_20003018_SetDIBColorTable == NULL) {
        return 0u;
    }
    if (count > WING_PALETTE_ENTRIES - start) {
        count = WING_PALETTE_ENTRIES - start;
    }
    return g_20003018_SetDIBColorTable(hdc, start, count, pColors);
}

/**
 * @brief Backend nativo Win95/NT para `WinGBitBlt` (`BitBlt` con `SRCCOPY`).
 * @param hdcDest DC destino.
 * @param nXDest X destino.
 * @param nYDest Y destino.
 * @param nWidth Ancho (`>= 0`).
 * @param nHeight Alto (`>= 0`).
 * @param hdcSrc DC origen.
 * @param nXSrc X origen.
 * @param nYSrc Y origen.
 * @return `1` si el volcado tuvo éxito; `0` en caso contrario.
 * @note VA original `0x20001550`.
 */
static WING_BOOL wing32_nt_BitBlt(
    WING_HDC hdcDest, WING_INT nXDest, WING_INT nYDest, WING_INT nWidth, WING_INT nHeight,
    WING_HDC hdcSrc, WING_INT nXSrc, WING_INT nYSrc)
{
    if (hdcDest == NULL || hdcSrc == NULL || nWidth < 0 || nHeight < 0) {
        return 0u;
    }
    return wing_imp_BitBlt(hdcDest, nXDest, nYDest, nWidth, nHeight, hdcSrc, nXSrc, nYSrc, WING_SRCCOPY);
}

/**
 * @brief Backend nativo Win95/NT para `WinGStretchBlt`.
 * @details Valida handles y dimensiones positivas, aplica `COLORONCOLOR (3)`, ejecuta
 * `StretchBlt(..., SRCCOPY)` y restaura el modo de estirado previo si es válido.
 * @param hdcDest DC destino.
 * @param nXDest X destino.
 * @param nYDest Y destino.
 * @param nWDest Ancho destino (`> 0`).
 * @param nHDest Alto destino (`> 0`).
 * @param hdcSrc DC origen.
 * @param nXSrc X origen.
 * @param nYSrc Y origen.
 * @param nWSrc Ancho origen (`> 0`).
 * @param nHSrc Alto origen (`> 0`).
 * @return `1` si tiene éxito; `0` en caso de error.
 * @note VA original `0x20001580`.
 */
static WING_BOOL wing32_nt_StretchBlt(
    WING_HDC hdcDest, WING_INT nXDest, WING_INT nYDest, WING_INT nWDest, WING_INT nHDest,
    WING_HDC hdcSrc, WING_INT nXSrc, WING_INT nYSrc, WING_INT nWSrc, WING_INT nHSrc)
{
    if (hdcDest == NULL || hdcSrc == NULL ||
        nWDest <= 0 || nHDest <= 0 || nWSrc <= 0 || nHSrc <= 0) {
        return 0u;
    }
    WING_INT prev_mode = wing_imp_SetStretchBltMode(hdcDest, WING_COLORONCOLOR);
    WING_BOOL ok = wing_imp_StretchBlt(
        hdcDest, nXDest, nYDest, nWDest, nHDest,
        hdcSrc, nXSrc, nYSrc, nWSrc, nHSrc, WING_SRCCOPY);
    if (prev_mode != 0) {
        (void)wing_imp_SetStretchBltMode(hdcDest, prev_mode);
    }
    return ok;
}

/**
 * @brief Backend nativo Win95/NT endurecido para `WinGCreateHalftoneBrush`.
 *
 * @details Rechaza `hdc == NULL` o cualquier `ditherType` fuera de `[0..2]` (incluidos
 * valores negativos), valida los índices derivados de las tablas LUT antes de indexar el
 * cubo 6x6x6 (`216` entradas) y usa un búfer de patrón `dither_buf[64]` en pila inicializado
 * a cero (en lugar del búfer global sin inicializar `g_20003488_dither_buf`).
 *
 * @param hdc Contexto destino.
 * @param color Color `COLORREF` solicitado.
 * @param ditherType Tipo de tramado (`0` = 4x4 disperso, `1` = 8x8 disperso, `2` = 4x4 agrupado).
 * @return Handle `WING_HBRUSH` creado o `NULL`.
 * @note VA original `0x20002004`.
 * @note Remedia **SEC-13** (`CWE-20`, `CWE-457` / `EXP33-C`) y elimina el estado global mutable
 * (`CWE-362`).
 */
static WING_HBRUSH wing32_nt_CreateHalftoneBrush(WING_HDC hdc, WING_COLORREF color, WING_INT ditherType) {
    if (hdc == NULL || ditherType < 0 || ditherType > 2) {
        return NULL;
    }

    uint8_t r = (uint8_t)(color & 0xffu);
    uint8_t g = (uint8_t)((color >> 8) & 0xffu);
    uint8_t b = (uint8_t)((color >> 16) & 0xffu);

    if ((color & 0x01000000u) != 0u) {
        size_t off = (size_t)r * 3u;
        WING_COLORREF solid = 0x02000000u |
                              ((uint32_t)g_200051ac_halftone_rgb[off + 2u] << 16) |
                              ((uint32_t)g_200051ac_halftone_rgb[off + 1u] << 8)  |
                              ((uint32_t)g_200051ac_halftone_rgb[off]);
        return wing_imp_CreateSolidBrush(solid);
    }

    if (g == r && b == g) {
        return sub_20001e6c_gray_halftone_brush(hdc, color, ditherType);
    }

    if ((color & 0x02000000u) != 0u ||
        (g_200042d8_rem_lut[r] == 0u && g_200042d8_rem_lut[g] == 0u && g_200042d8_rem_lut[b] == 0u)) {
        uint8_t qr = g_200040d8_quant_lut[r];
        uint8_t qg = g_200040d8_quant_lut[g];
        uint8_t qb = g_200040d8_quant_lut[b];
        if (qr >= 6u || qg >= 6u || qb >= 6u) {
            return NULL;
        }
        uint32_t idx = (uint32_t)g_200043e0_mul36_lut[qb] +
                       (uint32_t)g_200043d8_mul6_lut[qg] +
                       (uint32_t)qr;
        if (idx >= WING_HALFTONE_CUBE_SIZE) {
            return NULL;
        }
        uint8_t pal_idx = g_20004000_halftone_cube[idx];
        size_t off = (size_t)pal_idx * 3u;
        WING_COLORREF solid = 0x02000000u |
                              ((uint32_t)g_200051ac_halftone_rgb[off + 2u] << 16) |
                              ((uint32_t)g_200051ac_halftone_rgb[off + 1u] << 8)  |
                              ((uint32_t)g_200051ac_halftone_rgb[off]);
        return wing_imp_CreateSolidBrush(solid);
    }

    uint8_t dither_buf[64];
    memset(dither_buf, 0, sizeof(dither_buf));

    if (ditherType == 0) {
        sub_20001b6c_dither_4x4(color, dither_buf, g_20004428_dither_4x4_a);
    } else if (ditherType == 1) {
        sub_20001878_dither_8x8(color, dither_buf);
    } else {
        sub_20001b6c_dither_4x4(color, dither_buf, g_20004438_dither_4x4_b);
    }
    return sub_200017c0_create_dither_brush(hdc, dither_buf);
}

/* ============================================================================
 * 4. LAS 10 FUNCIONES EXPORTADAS DE WING32.DLL (+ WinGGetDIBPointerEx)
 * ============================================================================ */

/**
 * @brief Crea un contexto de dispositivo WinG (*offscreen*).
 * @return Handle `WING_HDC` o `NULL` si la DLL no está inicializada o falla la creación.
 * @note Export #3, VA `0x200011f0`. Remedia SEC-07 (`CWE-476`).
 */
WING_HDC WinGCreateDC(void) {
    if (g_backend_ready == 0u) {
        return NULL;
    }
    return (g_20003074_backend_mode != 0u) ? wing32_nt_CreateDC() : wing32_ut16_CreateDC();
}

/**
 * @brief Rellena la estructura DIB recomendada para el sistema actual.
 * @param pFormat Cabecera `WING_BITMAPINFOHEADER` a completar.
 * @return `1` si tiene éxito; `0` si la DLL no está lista o @p pFormat es `NULL`.
 * @note Export #8, VA `0x200011fc`. Remedia SEC-07 (`CWE-476`).
 */
WING_BOOL WinGRecommendDIBFormat(WING_BITMAPINFOHEADER *pFormat) {
    if (g_backend_ready == 0u || pFormat == NULL) {
        return 0u;
    }
    return (g_20003074_backend_mode != 0u)
        ? wing32_nt_RecommendDIBFormat(pFormat)
        : wing32_ut16_RecommendDIBFormat(pFormat);
}

/**
 * @brief Crea un bitmap DIB accesible directamente en memoria.
 * @param hdc Contexto WinG.
 * @param pHeader Cabecera DIB.
 * @param ppBits Salida opcional del puntero al búfer de píxeles.
 * @return Handle `WING_HBITMAP` o `NULL` si la DLL no está lista o los parámetros son inválidos.
 * @note Export #2, VA `0x20001210`. Remedia SEC-07 (`CWE-476`).
 */
WING_HBITMAP WinGCreateBitmap(WING_HDC hdc, const WING_BITMAPINFOHEADER *pHeader, void **ppBits) {
    if (g_backend_ready == 0u) {
        return NULL;
    }
    return (g_20003074_backend_mode != 0u)
        ? wing32_nt_CreateBitmap(hdc, pHeader, ppBits)
        : wing32_ut16_CreateBitmap(hdc, pHeader, ppBits);
}

/**
 * @brief Versión extendida con capacidad explícita de `WinGGetDIBPointer`.
 *
 * @details Permite a los llamadores que proveen un búfer extendido (`BITMAPINFO` + 3 máscaras
 * `DWORD`, `>= 52` bytes) recibir las máscaras `BI_BITFIELDS` de forma segura, mientras que
 * los búferes de 40 bytes reciben únicamente `WING_BITMAPINFOHEADER` sin desbordamiento.
 *
 * @param hbmp Handle del bitmap WinG.
 * @param pHeader Cabecera DIB destino opcional.
 * @param header_capacity Capacidad real en bytes de @p pHeader (`0` si @p pHeader es `NULL`).
 * @return Puntero directo a los píxeles o `NULL`.
 * @note Remedia **SEC-05** (`CWE-787`) y **REC-01** (`CWE-704` / `CWE-125`).
 */
void *WinGGetDIBPointerEx(WING_HBITMAP hbmp, WING_BITMAPINFOHEADER *pHeader, size_t header_capacity) {
    if (g_backend_ready == 0u) {
        return NULL;
    }
    return (g_20003074_backend_mode != 0u)
        ? wing32_nt_GetDIBPointerEx(hbmp, pHeader, header_capacity)
        : wing32_ut16_GetDIBPointerEx(hbmp, pHeader, header_capacity);
}

/**
 * @brief Obtiene el puntero a píxeles y opcionalmente la cabecera de 40 B de un bitmap WinG.
 *
 * @details Delega en `WinGGetDIBPointerEx` acotando la capacidad a `sizeof(WING_BITMAPINFOHEADER)`
 * (40 bytes) para garantizar que nunca se escriban máscaras `BI_BITFIELDS` fuera de límites.
 *
 * @param hbmp Handle del bitmap WinG.
 * @param pHeader Cabecera DIB destino opcional (mínimo 40 bytes).
 * @return Puntero a los píxeles o `NULL`.
 * @note Export #7, VA `0x2000122c`. Remedia **SEC-05**, **SEC-07** y **REC-01**.
 */
void *WinGGetDIBPointer(WING_HBITMAP hbmp, WING_BITMAPINFOHEADER *pHeader) {
    return WinGGetDIBPointerEx(hbmp, pHeader, (pHeader != NULL) ? sizeof(WING_BITMAPINFOHEADER) : 0u);
}

/**
 * @brief Recupera entradas de la tabla de color de un DIB seleccionado en un DC WinG.
 * @param hdc Contexto WinG.
 * @param start Índice inicial (`0..255`).
 * @param count Cantidad de colores.
 * @param pColors Búfer de salida `WING_RGBQUAD`.
 * @return Número de entradas leídas o `0`.
 * @note Export #6, VA `0x20001244`. Remedia SEC-07 (`CWE-476`).
 */
WING_UINT WinGGetDIBColorTable(WING_HDC hdc, WING_UINT start, WING_UINT count, WING_RGBQUAD *pColors) {
    if (g_backend_ready == 0u) {
        return 0u;
    }
    return (g_20003074_backend_mode != 0u)
        ? wing32_nt_GetDIBColorTable(hdc, start, count, pColors)
        : wing32_ut16_GetDIBColorTable(hdc, start, count, pColors);
}

/**
 * @brief Actualiza entradas de la tabla de color de un DIB seleccionado en un DC WinG.
 * @param hdc Contexto WinG.
 * @param start Índice inicial (`0..255`).
 * @param count Cantidad de colores.
 * @param pColors Tabla origen `WING_RGBQUAD`.
 * @return Número de entradas actualizadas o `0`.
 * @note Export #9, VA `0x20001264`. Remedia SEC-07 (`CWE-476`).
 */
WING_UINT WinGSetDIBColorTable(WING_HDC hdc, WING_UINT start, WING_UINT count, const WING_RGBQUAD *pColors) {
    if (g_backend_ready == 0u) {
        return 0u;
    }
    return (g_20003074_backend_mode != 0u)
        ? wing32_nt_SetDIBColorTable(hdc, start, count, pColors)
        : wing32_ut16_SetDIBColorTable(hdc, start, count, pColors);
}

/**
 * @brief Crea un pincel *halftone* compatible con la paleta WinG.
 * @param hdc Contexto WinG/GDI.
 * @param color Color `COLORREF`.
 * @param ditherType Algoritmo de tramado (`0`..`2`).
 * @return Handle `WING_HBRUSH` o `NULL`.
 * @note Export #4, VA `0x20001284`. Remedia SEC-07 y SEC-13 (`CWE-476`, `CWE-20`, `CWE-457`).
 */
WING_HBRUSH WinGCreateHalftoneBrush(WING_HDC hdc, WING_COLORREF color, WING_INT ditherType) {
    if (g_backend_ready == 0u) {
        return NULL;
    }
    return (g_20003074_backend_mode != 0u)
        ? wing32_nt_CreateHalftoneBrush(hdc, color, ditherType)
        : wing32_ut16_CreateHalftoneBrush(hdc, color, ditherType);
}

/**
 * @brief Copia un rectángulo desde un DC WinG a un DC destino (1:1, `SRCCOPY`).
 * @param hdcDest DC destino.
 * @param nXDest X destino.
 * @param nYDest Y destino.
 * @param nWidth Ancho (`>= 0`).
 * @param nHeight Alto (`>= 0`).
 * @param hdcSrc DC origen.
 * @param nXSrc X origen.
 * @param nYSrc Y origen.
 * @return `1` si tiene éxito; `0` si falla.
 * @note Export #1, VA `0x200012a0`. Remedia SEC-07 (`CWE-476`).
 */
WING_BOOL WinGBitBlt(
    WING_HDC hdcDest, WING_INT nXDest, WING_INT nYDest, WING_INT nWidth, WING_INT nHeight,
    WING_HDC hdcSrc, WING_INT nXSrc, WING_INT nYSrc)
{
    if (g_backend_ready == 0u) {
        return 0u;
    }
    return (g_20003074_backend_mode != 0u)
        ? wing32_nt_BitBlt(hdcDest, nXDest, nYDest, nWidth, nHeight, hdcSrc, nXSrc, nYSrc)
        : wing32_ut16_BitBlt(hdcDest, nXDest, nYDest, nWidth, nHeight, hdcSrc, nXSrc, nYSrc);
}

/**
 * @brief Copia y escala un rectángulo desde un DC WinG a un DC destino.
 * @param hdcDest DC destino.
 * @param nXDest X destino.
 * @param nYDest Y destino.
 * @param nWDest Ancho destino (`> 0`).
 * @param nHDest Alto destino (`> 0`).
 * @param hdcSrc DC origen.
 * @param nXSrc X origen.
 * @param nYSrc Y origen.
 * @param nWSrc Ancho origen (`> 0`).
 * @param nHSrc Alto origen (`> 0`).
 * @return `1` si tiene éxito; `0` si falla.
 * @note Export #10, VA `0x200012d0`. Remedia SEC-07 (`CWE-476`).
 */
WING_BOOL WinGStretchBlt(
    WING_HDC hdcDest, WING_INT nXDest, WING_INT nYDest, WING_INT nWDest, WING_INT nHDest,
    WING_HDC hdcSrc, WING_INT nXSrc, WING_INT nYSrc, WING_INT nWSrc, WING_INT nHSrc)
{
    if (g_backend_ready == 0u) {
        return 0u;
    }
    return (g_20003074_backend_mode != 0u)
        ? wing32_nt_StretchBlt(hdcDest, nXDest, nYDest, nWDest, nHDest, hdcSrc, nXSrc, nYSrc, nWSrc, nHSrc)
        : wing32_ut16_StretchBlt(hdcDest, nXDest, nYDest, nWDest, nHDest, hdcSrc, nXSrc, nYSrc, nWSrc, nHSrc);
}

/**
 * @brief Crea y almacena en caché la paleta lógica *halftone* identidad de 256 entradas.
 *
 * @details Rellena primero de forma acotada las 256 entradas desde `g_200051ac_halftone_rgb`
 * (`i * 3`, siempre en `[0..767]`). En dispositivos paletizados (`RC_PALETTE`), valida
 * `SIZEPALETTE` y `NUMRESERVED` contra rangos seguros (`0 <= half_res <= 128`) antes de
 * consultar `GetSystemPaletteEntries` para las bandas inferior y superior reservadas por el
 * sistema, evitando tanto el *over-read* de +30 B cuando `NUMRESERVED == 0` como escrituras
 * fuera de límites ante valores anómalos de `NUMRESERVED`. Libera siempre `screen_dc`.
 *
 * @return Handle `WING_HPALETTE` creado o `NULL` si falla `GetDC` o `CreatePalette`.
 * @note Export #5, VA `0x200016ac`.
 * @note Remedia **SEC-06** (`CWE-125`, `CWE-787` / `ARR30-C`).
 */
WING_HPALETTE WinGCreateHalftonePalette(void) {
    if (g_20003078_halftone_pal.palVersion != 0u) {
        return wing_imp_CreatePalette(&g_20003078_halftone_pal);
    }

    WING_HDC screen_dc = wing_imp_GetDC(NULL);
    if (screen_dc == NULL) {
        return NULL;
    }

    WING_LOGPALETTE256 pal;
    memset(&pal, 0, sizeof(pal));
    pal.palVersion    = 0x0300u;
    pal.palNumEntries = (uint16_t)WING_PALETTE_ENTRIES;

    /* Relleno base acotado de las 256 entradas (0..767 bytes exactos) */
    for (size_t i = 0u; i < WING_PALETTE_ENTRIES; ++i) {
        size_t off = i * 3u;
        pal.palPalEntry[i].peRed   = g_200051ac_halftone_rgb[off];
        pal.palPalEntry[i].peGreen = g_200051ac_halftone_rgb[off + 1u];
        pal.palPalEntry[i].peBlue  = g_200051ac_halftone_rgb[off + 2u];
        pal.palPalEntry[i].peFlags = (uint8_t)WING_PC_NOCOLLAPSE;
    }

    WING_INT raster_caps = wing_imp_GetDeviceCaps(screen_dc, 0x26 /* RASTERCAPS */);
    if ((raster_caps & WING_RC_PALETTE) != 0) {
        WING_INT total_entries = wing_imp_GetDeviceCaps(screen_dc, 0x68 /* SIZEPALETTE */);
        WING_INT reserved      = wing_imp_GetDeviceCaps(screen_dc, 0x6a /* NUMRESERVED */);

        if (total_entries > 0 && reserved > 0 && reserved <= total_entries) {
            WING_INT clamped_total = (total_entries > (WING_INT)WING_PALETTE_ENTRIES)
                ? (WING_INT)WING_PALETTE_ENTRIES
                : total_entries;
            WING_INT clamped_res = (reserved > clamped_total) ? clamped_total : reserved;
            WING_INT half_res    = clamped_res / 2; /* Garantizado 0 <= half_res <= 128 */

            if (half_res > 0) {
                size_t u_half  = (size_t)half_res;
                size_t top_dst = WING_PALETTE_ENTRIES - u_half;
                WING_UINT top_src = (WING_UINT)(total_entries - half_res);

                (void)wing_imp_GetSystemPaletteEntries(
                    screen_dc, 0u, (WING_UINT)u_half, &pal.palPalEntry[0]);
                (void)wing_imp_GetSystemPaletteEntries(
                    screen_dc, top_src, (WING_UINT)u_half, &pal.palPalEntry[top_dst]);
            }
        }
    }

    WING_HPALETTE hpal = wing_imp_CreatePalette(&pal);
    (void)wing_imp_ReleaseDC(NULL, screen_dc);
    if (hpal != NULL) {
        g_20003078_halftone_pal = pal;
    }
    return hpal;
}
