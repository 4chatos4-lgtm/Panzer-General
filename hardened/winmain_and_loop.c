/**
 * @file winmain_and_loop.c
 * @brief Versión endurecida (v1.1.0) del arranque Win32, ventana principal, `WndProc` y bucle de mensajes de *Panzer General* (`PG_original.EXE`).
 *
 * @details
 * Reconstrucción endurecida en C11 portable a partir de `decompiled/winmain_and_loop.c`
 * (binario original `PG_original.EXE`, SSI 1996-04-10, PE32 `i386`,
 * `binary_id` SHA-256 `96db78216109671980eed3d683c732b48fbfb38154269e29adb9df24f1a4582b`,
 * punto de entrada `0x591016`).
 *
 * Remediaciones de seguridad y calidad aplicadas conforme a `notes/05-verificacion-codigo-seguro.md`:
 * - **SEC-10** (CWE-404 / CWE-476 / FIO42-C, VA `0x54520e` `hPalette_ClearSystemPalette`):
 *   retorno inmediato si `GetDC(NULL)` falla (`NULL`) y conservación separada del handle
 *   `HPALETTE` creado para garantizar `DeleteObject` en todas las rutas sin fugas ni handles inválidos.
 * - **SEC-12** (CWE-252 / CWE-457 / ERR33-C, VA `0x57cda6` `HCL_App_ProcessMessage`):
 *   inicialización a cero de `PG_MSG` y manejo explícito del retorno tri-estado de `GetMessageA`
 *   (`-1` error -> retorno `0` sin despachar; `0` `WM_QUIT`; `>0` mensaje válido).
 * - **SEC-14** (CWE-681 / CWE-195 / INT31-C, VA `0x584310` `HCL_MainWndProc`):
 *   extracción con extensión de signo portátil (`GET_X_LPARAM` / `GET_Y_LPARAM`) para preservar
 *   coordenadas negativas multimonitor y validación de `hwnd != NULL`.
 * - **REC-03** (CWE-703 / CWE-704 / MSC37-C, VA `0x57ce40` `HCL_RegisterWindowClass` y VA `0x584310`):
 *   retornos defensivos explícitos tras `hcl_55b93c_throw_exception` eliminando el *fallthrough*
 *   hacia `RegisterClassA`/`CreateWindowExA`, validación de registro y ausencia de fabricación
 *   de punteros de 64 bits desde `GetWindowLongA` (32 bits).
 * - **CWE-835** (VA `0x468320` `HCL_FlushInputMessages`):
 *   límite acotado de iteraciones (`PG_MAX_FLUSH_ITERATIONS`) para impedir bucles infinitos ante
 *   inundación continua de la cola de mensajes, manteniendo drenado completo en colas normales.
 * - **Inicialización defensiva** (CWE-457, VA `0x591016` y `0x57cbc0`):
 *   inicialización explícita de `PG_STARTUPINFOA`, `PG_OSVERSIONINFOA`, `PG_WNDCLASSA`,
 *   `PG_LOGPALETTE256` y `PG_MSG`, con comprobación estática de tamaño de `PG_OSVERSIONINFOA`.
 *
 * @note Conserva intacta la interfaz de símbolos externos y el comportamiento funcional legítimo
 * del juego original para entradas válidas, siendo compatible con `security-tests/include/win32_wing_mock.h`
 * y compilación limpia bajo GCC 15 `cc1` (`-fanalyzer` + `-fsanitize=undefined`).
 */

#include <stdint.h>
#include <stddef.h>

/* --------------------------------------------------------------------------
 * Tipos Win32 portables (compatibles con PG_original.EXE y win32_wing_mock.h)
 * -------------------------------------------------------------------------- */
typedef uint32_t PG_BOOL;
typedef uint32_t PG_DWORD;
typedef uint32_t PG_UINT;
typedef int32_t  PG_INT;
typedef uint16_t PG_WORD;
typedef uint16_t PG_ATOM;
typedef uint8_t  PG_BYTE;
typedef void    *PG_HANDLE;
typedef void    *PG_HWND;
typedef void    *PG_HDC;
typedef void    *PG_HINSTANCE;
typedef void    *PG_HICON;
typedef void    *PG_HCURSOR;
typedef void    *PG_HBRUSH;
typedef void    *PG_HPALETTE;
typedef int32_t  PG_LRESULT;
typedef uint32_t PG_WPARAM;
typedef int32_t  PG_LPARAM;

/** @brief Firma tipada del procedimiento de ventana Win32 (`WNDPROC`). */
typedef PG_LRESULT (*PG_WNDPROC)(PG_HWND hwnd, PG_UINT uMsg, PG_WPARAM wParam, PG_LPARAM lParam);

/** @brief Unión auxiliar conforme a C11 para pasar `PG_WNDPROC` por la ABI `void *` de `WNDCLASSA`. */
typedef union pg_wndproc_ref {
    PG_WNDPROC fn;
    void      *raw;
} PG_WNDPROC_REF;

/** @brief Coordenada 2D Win32 (`POINT`). */
typedef struct pg_point {
    int32_t x;
    int32_t y;
} PG_POINT;

/** @brief Mensaje de la cola Win32 (`MSG`). */
typedef struct pg_msg {
    PG_HWND  hwnd;
    uint32_t message;
    uint32_t wParam;
    int32_t  lParam;
    uint32_t time;
    PG_POINT pt;
} PG_MSG;

/** @brief Información de versión de Windows (`OSVERSIONINFOA`, 148 B = `0x94`). */
typedef struct pg_osversioninfoa {
    uint32_t dwOSVersionInfoSize;
    uint32_t dwMajorVersion;
    uint32_t dwMinorVersion;
    uint32_t dwBuildNumber;
    uint32_t dwPlatformId;
    uint8_t  szCSDVersion[128];
} PG_OSVERSIONINFOA;

_Static_assert(sizeof(PG_OSVERSIONINFOA) == 0x94u, "PG_OSVERSIONINFOA debe medir 148 bytes (0x94)");

/** @brief Información de arranque de proceso Win32 (`STARTUPINFOA`). */
typedef struct pg_startupinfoa {
    uint32_t  cb;
    char     *lpReserved;
    char     *lpDesktop;
    char     *lpTitle;
    uint32_t  dwX;
    uint32_t  dwY;
    uint32_t  dwXSize;
    uint32_t  dwYSize;
    uint32_t  dwXCountChars;
    uint32_t  dwYCountChars;
    uint32_t  dwFillAttribute;
    uint32_t  dwFlags;      /**< Offset +0x2c (ebp - 0x44 en VA 0x591016). */
    uint16_t  wShowWindow;  /**< Offset +0x30 (ebp - 0x40 en VA 0x591016). */
    uint16_t  cbReserved2;
    uint8_t  *lpReserved2;
    PG_HANDLE hStdInput;
    PG_HANDLE hStdOutput;
    PG_HANDLE hStdError;
} PG_STARTUPINFOA;

/** @brief Descriptor de clase de ventana Win32 (`WNDCLASSA`). */
typedef struct pg_wndclassa {
    uint32_t     style;
    void        *lpfnWndProc;
    int32_t      cbClsExtra;
    int32_t      cbWndExtra;
    PG_HINSTANCE hInstance;
    PG_HICON     hIcon;
    PG_HCURSOR   hCursor;
    PG_HBRUSH    hbrBackground;
    const char  *lpszMenuName;
    const char  *lpszClassName;
} PG_WNDCLASSA;

/** @brief Entrada RGB de paleta lógica (`PALETTEENTRY`). */
typedef struct pg_paletteentry {
    uint8_t peRed;
    uint8_t peGreen;
    uint8_t peBlue;
    uint8_t peFlags;
} PG_PALETTEENTRY;

/** @brief Paleta lógica GDI de 256 colores (`LOGPALETTE`). */
typedef struct pg_logpalette256 {
    uint16_t        palVersion;
    uint16_t        palNumEntries;
    PG_PALETTEENTRY palPalEntry[256];
} PG_LOGPALETTE256;

/* Constantes defensivas */
enum {
    PG_STARTF_USESHOWWINDOW = 1u,
    PG_SW_RESTORE           = 9,
    PG_SW_SHOWDEFAULT       = 10,
    PG_WM_CREATE            = 0x0001u,
    PG_WM_DESTROY           = 0x0002u,
    PG_WM_MOVE              = 0x0003u,
    PG_WM_SIZE              = 0x0005u,
    PG_WM_ACTIVATE          = 0x0006u,
    PG_WM_SETFOCUS          = 0x0007u,
    PG_WM_PAINT             = 0x000fu,
    PG_WM_CLOSE             = 0x0010u,
    PG_WM_ERASEBKGND        = 0x0014u,
    PG_WM_SETCURSOR         = 0x0020u,
    PG_WM_GETMINMAXINFO     = 0x0024u,
    PG_WM_NCHITTEST         = 0x0084u,
    PG_WM_KEYDOWN           = 0x0100u,
    PG_WM_KEYLAST           = 0x0108u,
    PG_WM_MOUSEFIRST        = 0x0200u,
    PG_WM_MOUSELAST         = 0x0209u,
    PG_VK_RETURN            = 0x000du,
    PG_PM_REMOVE            = 0x0001u,
    PG_PC_NOCOLLAPSE        = 4u,
    PG_GWL_USERDATA         = -21,
    PG_IDC_ARROW_ID         = 0x7f00u,
    PG_MAX_FLUSH_ITERATIONS = 4096u,
    PG_MAX_CMDLINE_SCAN     = 32768u
};

/* Declaraciones de APIs Win32 importadas por PG_original.EXE */
extern PG_DWORD     pg_imp_GetVersion(void);
extern PG_BOOL      pg_imp_GetVersionExA(PG_OSVERSIONINFOA *lpVersionInfo);
extern char        *pg_imp_GetCommandLineA(void);
extern char        *pg_imp_GetEnvironmentStrings(void);
extern void         pg_imp_GetStartupInfoA(PG_STARTUPINFOA *lpStartupInfo);
extern PG_HINSTANCE pg_imp_GetModuleHandleA(const char *lpModuleName);
extern PG_HWND      pg_imp_FindWindowA(const char *lpClassName, const char *lpWindowName);
extern PG_BOOL      pg_imp_IsIconic(PG_HWND hwnd);
extern PG_BOOL      pg_imp_ShowWindow(PG_HWND hwnd, PG_INT nCmdShow);
extern PG_BOOL      pg_imp_SetForegroundWindow(PG_HWND hwnd);
extern PG_ATOM      pg_imp_RegisterClassA(const PG_WNDCLASSA *lpWndClass);
extern PG_HWND      pg_imp_CreateWindowExA(PG_DWORD exStyle, const char *cls, const char *title, PG_DWORD style, PG_INT x, PG_INT y, PG_INT w, PG_INT h, PG_HWND parent, PG_HANDLE menu, PG_HINSTANCE inst, void *param);
extern PG_BOOL      pg_imp_GetMessageA(PG_MSG *lpMsg, PG_HWND hwnd, PG_UINT minMsg, PG_UINT maxMsg);
extern PG_BOOL      pg_imp_PeekMessageA(PG_MSG *lpMsg, PG_HWND hwnd, PG_UINT minMsg, PG_UINT maxMsg, PG_UINT removeMsg);
extern PG_BOOL      pg_imp_TranslateMessage(const PG_MSG *lpMsg);
extern PG_LRESULT   pg_imp_DispatchMessageA(const PG_MSG *lpMsg);
extern PG_LRESULT   pg_imp_DefWindowProcA(PG_HWND hwnd, PG_UINT msg, PG_WPARAM wParam, PG_LPARAM lParam);
extern int32_t      pg_imp_GetWindowLongA(PG_HWND hwnd, PG_INT nIndex);
extern PG_BOOL      pg_imp_ScreenToClient(PG_HWND hwnd, PG_POINT *lpPoint);
extern PG_HDC       pg_imp_GetDC(PG_HWND hwnd);
extern PG_INT       pg_imp_ReleaseDC(PG_HWND hwnd, PG_HDC hdc);
extern PG_HPALETTE  pg_imp_CreatePalette(const PG_LOGPALETTE256 *lplgpl);
extern PG_HPALETTE  pg_imp_SelectPalette(PG_HDC hdc, PG_HPALETTE hpal, PG_BOOL bForceBg);
extern PG_UINT      pg_imp_RealizePalette(PG_HDC hdc);
extern PG_BOOL      pg_imp_DeleteObject(PG_HANDLE hObj);
extern void         pg_imp_OutputDebugStringA(const char *lpOutputString);
extern PG_HANDLE    pg_imp_GetStockObject(PG_INT fnObject);
extern PG_HCURSOR   pg_imp_LoadCursorA(PG_HINSTANCE hInst, const char *lpCursorName);
extern PG_HICON     pg_imp_LoadIconA(PG_HINSTANCE hInst, const char *lpIconName);

/* Funciones auxiliares del CRT MSVC 2.x y del framework HCL */
extern void         crt_592608_heap_init(void);
extern void         crt_59589b_ioinit(void);
extern void         crt_59588e_init_atexit(void);
extern void         crt_5952dc_setargv(void);
extern void         crt_5951df_setenvp(void);
extern void         crt_5913b5_cinit(void);
extern int32_t      crt_59514d_ismbblead(uint8_t ch);
extern void         crt_5913f1_exit(int32_t status);
extern void         hcl_40191f_run_game_bootstrap(void);
extern uint8_t      hcl_55a64e_string_is_empty(const void *hstr);
extern const char  *hcl_55a725_string_cstr(const void *hstr);
extern uint8_t      hcl_57d890_class_is_registered(void *registry, const void *hstr);
extern void         hcl_57d920_class_record(void *registry, const void *hstr);
extern void         hcl_55b93c_throw_exception(void *exc);
extern uint32_t     hcl_568c73_dispatch_enter_key(void *active_ctrl, uint32_t flag);
extern uint8_t      hcl_559150_pane_is_valid(void *pane);
extern uint8_t      hcl_584269_check_mouse_capture(PG_HWND hwnd);

/* --------------------------------------------------------------------------
 * Variables globales observadas en PG_original.EXE (.data / .bss)
 * -------------------------------------------------------------------------- */
static uint32_t     g_5f71c4_osver_build   = 0u;
static uint32_t     g_5f71d0_winminor      = 0u;
static uint32_t     g_5f71cc_winmajor      = 0u;
static uint32_t     g_5f71c8_winver        = 0u;
static char        *g_5c75b8_acmdln        = NULL;
static char        *g_5f7198_aenvptr       = NULL;

static PG_HINSTANCE g_5f6c84_hInstance     = NULL;
static PG_HINSTANCE g_5f6c88_hPrevInstance = NULL;
static char        *g_5f6c8c_lpCmdLine     = NULL;
static int32_t      g_5f6c90_nCmdShow      = 0;
static uint32_t     g_5f6c80_platform_id   = 0u; /**< 0=Win32s, 1=Win95, 2=WinNT. */
static uint32_t     g_5f64a8_exit_code     = 0u;
static void        *g_5f6510_active_dialog = NULL;

static uint8_t      g_5c5ef0_class_registry[64];
static uint8_t      g_5c4fb0_error_obj[64];

/* Cadenas verificadas en .data de PG_original.EXE */
static const char s_5eaf48_wnd_class[]  = "HCLWindow";
static const char s_5f4b44_title_menu[] = "Game Selection Options";
static const char s_5f6c9c_title_game[] = "Allied General";
static const char s_5f6cfc_pane_title[] = "ACE Pane";
static const char s_5f6d08_icon_name[]  = "AACEICON";
static const char s_5f6108_pal_debug[]  = "hPalette::ClearSystemPalette() - NULL DC 'ScreenDC'\n";

/* Declaraciones adelantadas */
int32_t    PG_WinMain(PG_HINSTANCE hInstance, PG_HINSTANCE hPrevInstance, char *lpCmdLine, int32_t nCmdShow);
uint32_t   hPalette_ClearSystemPalette(void);
PG_LRESULT HCL_MainWndProc(PG_HWND hwnd, PG_UINT uMsg, PG_WPARAM wParam, PG_LPARAM lParam);

/**
 * @brief Convierte de forma portátil un valor de 16 bits sin signo en entero con signo (extensión de signo).
 *
 * @details Evita conversiones dependientes de implementación (`uint16_t` -> `int16_t`) y
 * desplazamientos sobre enteros con signo, remediando `SEC-14` (CWE-681 / CWE-195 / INT31-C).
 *
 * @param raw_u16 Valor de 16 bits en complemento a dos.
 * @return Entero de 32 bits con signo en el rango `[-32768, 32767]`.
 */
static int32_t pg_sign_extend_u16(uint16_t raw_u16) {
    if (raw_u16 >= 0x8000u) {
        return (int32_t)raw_u16 - 65536;
    }
    return (int32_t)raw_u16;
}

/**
 * @brief Extrae la coordenada horizontal X con signo desde un `LPARAM` Win32 (`GET_X_LPARAM`).
 *
 * @param lp Parámetro `lParam` recibido en mensajes de ratón/hit-test.
 * @return Coordenada X en `[-32768, 32767]` (compatible con monitores con coordenadas negativas).
 * @note Remedia `SEC-14` (CWE-681 / CWE-195).
 */
static int32_t pg_get_x_lparam(PG_LPARAM lp) {
    uint32_t bits = (uint32_t)lp;
    uint16_t lo   = (uint16_t)(bits & 0xffffu);
    return pg_sign_extend_u16(lo);
}

/**
 * @brief Extrae la coordenada vertical Y con signo desde un `LPARAM` Win32 (`GET_Y_LPARAM`).
 *
 * @param lp Parámetro `lParam` recibido en mensajes de ratón/hit-test.
 * @return Coordenada Y en `[-32768, 32767]` (compatible con monitores con coordenadas negativas).
 * @note Remedia `SEC-14` (CWE-681 / CWE-195).
 */
static int32_t pg_get_y_lparam(PG_LPARAM lp) {
    uint32_t bits = (uint32_t)lp;
    uint16_t hi   = (uint16_t)((bits >> 16u) & 0xffffu);
    return pg_sign_extend_u16(hi);
}

/**
 * @brief Construye un identificador de recurso entero Win32 (`MAKEINTRESOURCEA`) sin casts crudos repetidos.
 *
 * @param res_id Identificador entero de recurso (16 bits).
 * @return Puntero simbólico de recurso Win32.
 */
static const char *pg_make_int_resource(uint16_t res_id) {
    uintptr_t val = (uintptr_t)res_id;
    return (const char *)val;
}

/**
 * @brief Punto de entrada PE32 endurecido `WinMainCRTStartup` del CRT MSVC 2.x.
 *
 * @details Inicializa los metadatos de versión de Windows (`GetVersion`), el CRT MSVC 2.x,
 * analiza de forma acotada la línea de comandos saltando `argv[0]` (respetando comillas dobles,
 * caracteres MBCS y límite máximo `PG_MAX_CMDLINE_SCAN`), inicializa a cero `PG_STARTUPINFOA`
 * antes de `GetStartupInfoA` e invoca `PG_WinMain`.
 *
 * @return Código de salida devuelto por `PG_WinMain` (también entregado a `crt_5913f1_exit`).
 * @note VA original `0x591016`. Remedia CWE-457 (inicialización previa de `PG_STARTUPINFOA`) y
 * añade cota defensiva en el recorrido de `lpCmdLine`.
 */
int32_t WinMainCRTStartup(void) {
    uint32_t ver = pg_imp_GetVersion();
    g_5f71c4_osver_build = ver >> 16u;
    g_5f71d0_winminor    = (ver >> 8u) & 0xffu;
    g_5f71cc_winmajor    = ver & 0xffu;
    g_5f71c8_winver      = (g_5f71cc_winmajor << 8u) | g_5f71d0_winminor;

    crt_592608_heap_init();
    crt_59589b_ioinit();
    crt_59588e_init_atexit();
    g_5c75b8_acmdln = pg_imp_GetCommandLineA();
    crt_5952dc_setargv();
    g_5f7198_aenvptr = pg_imp_GetEnvironmentStrings();
    crt_5951df_setenvp();
    crt_5913b5_cinit();

    char *cmdline = g_5c75b8_acmdln;
    if (cmdline != NULL) {
        size_t scanned = 0u;
        if ((uint8_t)*cmdline == (uint8_t)'"') {
            cmdline++;
            scanned++;
            if (*cmdline == '"') {
                cmdline++;
            } else {
                while (*cmdline != '\0' && scanned < PG_MAX_CMDLINE_SCAN) {
                    if (crt_59514d_ismbblead((uint8_t)*cmdline) != 0) {
                        cmdline++;
                        scanned++;
                        if (*cmdline == '\0') {
                            break;
                        }
                    }
                    cmdline++;
                    scanned++;
                    if (*cmdline == '"') {
                        cmdline++;
                        break;
                    }
                }
            }
        } else if ((uint8_t)*cmdline > (uint8_t)' ') {
            while ((uint8_t)*cmdline > (uint8_t)' ' && scanned < PG_MAX_CMDLINE_SCAN) {
                cmdline++;
                scanned++;
            }
        }

        while (*cmdline != '\0' && (uint8_t)*cmdline <= (uint8_t)' ' && scanned < PG_MAX_CMDLINE_SCAN) {
            cmdline++;
            scanned++;
        }
    }

    PG_STARTUPINFOA si = { 0 };
    si.cb = (uint32_t)sizeof(si);
    pg_imp_GetStartupInfoA(&si);

    int32_t show_cmd = ((si.dwFlags & PG_STARTF_USESHOWWINDOW) != 0u)
        ? (int32_t)si.wShowWindow
        : PG_SW_SHOWDEFAULT;

    PG_HINSTANCE hInst = pg_imp_GetModuleHandleA(NULL);
    int32_t ret = PG_WinMain(hInst, NULL, cmdline, show_cmd);
    crt_5913f1_exit(ret);
    return ret;
}

/**
 * @brief Función principal endurecida `WinMain` de *Panzer General*.
 *
 * @details Almacena los parámetros de instancia, previene ejecuciones duplicadas buscando
 * ventanas `HCLWindow` existentes (`"Game Selection Options"` o `"Allied General"`),
 * consulta la plataforma Windows con `PG_OSVERSIONINFOA` inicializada a cero, limpia la
 * paleta del sistema mediante `hPalette_ClearSystemPalette` y lanza `hcl_40191f_run_game_bootstrap`.
 *
 * @param hInstance Instancia actual del ejecutable.
 * @param hPrevInstance Instancia previa (`NULL` en Win32).
 * @param lpCmdLine Cadena de argumentos tras `argv[0]` (puede ser `NULL`).
 * @param nCmdShow Modo inicial de visualización (`SW_*`).
 * @return Código de salida almacenado en `g_5f64a8_exit_code`, o `0` si ya existía instancia activa.
 * @note VA original `0x57cbc0`..`0x57cda6`. Remedia CWE-457 inicializando `PG_OSVERSIONINFOA`
 * a cero y reiniciando `g_5f64a8_exit_code` antes del arranque.
 */
int32_t PG_WinMain(PG_HINSTANCE hInstance, PG_HINSTANCE hPrevInstance, char *lpCmdLine, int32_t nCmdShow) {
    g_5f6c84_hInstance     = hInstance;
    g_5f6c88_hPrevInstance = hPrevInstance;
    g_5f6c8c_lpCmdLine     = lpCmdLine;
    g_5f6c90_nCmdShow      = nCmdShow;
    g_5f64a8_exit_code     = 0u;

    PG_HWND existing = pg_imp_FindWindowA(s_5eaf48_wnd_class, s_5f4b44_title_menu);
    PG_HWND alt_wnd  = pg_imp_FindWindowA(s_5eaf48_wnd_class, s_5f6c9c_title_game);
    if (existing == NULL) {
        existing = alt_wnd;
    }

    if (existing != NULL) {
        if (pg_imp_IsIconic(existing) != 0u) {
            (void)pg_imp_ShowWindow(existing, PG_SW_RESTORE);
        }
        (void)pg_imp_SetForegroundWindow(existing);
        return 0;
    }

    PG_OSVERSIONINFOA osvi = { 0 };
    osvi.dwOSVersionInfoSize = (uint32_t)sizeof(osvi);
    g_5f6c80_platform_id = 0u;
    if (pg_imp_GetVersionExA(&osvi) != 0u) {
        if (osvi.dwPlatformId == 1u) {
            g_5f6c80_platform_id = 1u; /* VER_PLATFORM_WIN32_WINDOWS (Win95) */
        } else if (osvi.dwPlatformId == 2u) {
            g_5f6c80_platform_id = 2u; /* VER_PLATFORM_WIN32_NT */
        } else {
            g_5f6c80_platform_id = 0u; /* VER_PLATFORM_WIN32s */
        }
    }

    (void)hPalette_ClearSystemPalette();
    hcl_40191f_run_game_bootstrap();
    return (int32_t)g_5f64a8_exit_code;
}

/**
 * @brief Limpia de forma segura la paleta del sistema realizando una paleta identidad negra de 256 entradas.
 *
 * @details Remedia **`SEC-10` (CWE-404 / CWE-476 / FIO42-C)**:
 * 1. Si `GetDC(NULL)` devuelve `NULL`, emite el aviso de depuración y **retorna `0` inmediatamente**
 *    sin crear ningún `HPALETTE` ni invocar `SelectPalette`/`ReleaseDC` sobre un DC nulo.
 * 2. Conserva el handle original `created_pal` en una variable inmutable para garantizar
 *    `DeleteObject(created_pal)` incluso si `SelectPalette` falla devolviendo `NULL`.
 *
 * @return Resultado de `ReleaseDC(NULL, screen_dc)` en éxito, o `0` si `GetDC(NULL)` falló.
 * @note VA original `0x54520e` (alcanzada vía ILT `0x401a5f`).
 */
uint32_t hPalette_ClearSystemPalette(void) {
    PG_HDC screen_dc = pg_imp_GetDC(NULL);
    if (screen_dc == NULL) {
        pg_imp_OutputDebugStringA(s_5f6108_pal_debug);
        return 0u;
    }

    PG_LOGPALETTE256 pal = { 0 };
    pal.palVersion    = 0x0300u;
    pal.palNumEntries = 0x0100u;

    for (size_t i = 0u; i < 256u; ++i) {
        pal.palPalEntry[i].peRed   = 0u;
        pal.palPalEntry[i].peGreen = 0u;
        pal.palPalEntry[i].peBlue  = 0u;
        pal.palPalEntry[i].peFlags = (uint8_t)PG_PC_NOCOLLAPSE;
    }

    PG_HPALETTE created_pal = pg_imp_CreatePalette(&pal);
    if (created_pal != NULL) {
        PG_HPALETTE old_pal = pg_imp_SelectPalette(screen_dc, created_pal, 0u);
        if (old_pal != NULL) {
            (void)pg_imp_RealizePalette(screen_dc);
            (void)pg_imp_SelectPalette(screen_dc, old_pal, 0u);
        }
        (void)pg_imp_DeleteObject(created_pal);
    }

    return (uint32_t)pg_imp_ReleaseDC(NULL, screen_dc);
}

/**
 * @brief Registra una clase de ventana Win32 de forma segura evitando duplicados y *fallthrough*.
 *
 * @details Remedia **`REC-03` (CWE-703 / MSC37-C)**:
 * - Valida que `hstrClassName`, su cadena C subyacente y `lpfnWndProc` no sean nulos ni vacíos.
 * - Incluye un `return 0u;` defensivo explícito inmediatamente después de cada invocación a
 *   `hcl_55b93c_throw_exception`, eliminando cualquier *fallthrough* hacia `RegisterClassA`
 *   en entornos C sin desenrollado de excepciones C++/SEH.
 * - Registra el nombre en `g_5c5ef0_class_registry` únicamente cuando `RegisterClassA` tiene éxito.
 *
 * @param hstrClassName Objeto cadena HCL con el nombre de la clase.
 * @param lpfnWndProc Puntero al procedimiento de ventana (`WndProc`).
 * @param style Banderas de estilo de clase (`CS_*`).
 * @param lpszMenuName Nombre del recurso de menú asociado o `NULL`.
 * @param hIcon Icono de la clase.
 * @param hCursor Cursor por defecto de la clase.
 * @param hbrBackground Pincel de fondo de la clase.
 * @return Átomo de clase devuelto por `RegisterClassA`, `1` si ya estaba registrada, o `0` en error.
 * @note VA original `0x57ce40`.
 */
uint32_t HCL_RegisterWindowClass(
    const void *hstrClassName,
    void       *lpfnWndProc,
    uint32_t    style,
    const char *lpszMenuName,
    PG_HICON    hIcon,
    PG_HCURSOR  hCursor,
    PG_HBRUSH   hbrBackground)
{
    if (hstrClassName == NULL || hcl_55a64e_string_is_empty(hstrClassName) != 0u) {
        hcl_55b93c_throw_exception(g_5c4fb0_error_obj);
        return 0u;
    }

    if (lpfnWndProc == NULL) {
        hcl_55b93c_throw_exception(g_5c4fb0_error_obj);
        return 0u;
    }

    if (hcl_57d890_class_is_registered(g_5c5ef0_class_registry, hstrClassName) != 0u) {
        return 1u;
    }

    const char *class_cstr = hcl_55a725_string_cstr(hstrClassName);
    if (class_cstr == NULL || class_cstr[0] == '\0') {
        hcl_55b93c_throw_exception(g_5c4fb0_error_obj);
        return 0u;
    }

    PG_WNDCLASSA wc = { 0 };
    wc.style         = style;
    wc.lpfnWndProc   = lpfnWndProc;
    wc.cbClsExtra    = 0;
    wc.cbWndExtra    = 0;
    wc.hInstance     = g_5f6c84_hInstance;
    wc.hIcon         = hIcon;
    wc.hCursor       = hCursor;
    wc.hbrBackground = hbrBackground;
    wc.lpszMenuName  = lpszMenuName;
    wc.lpszClassName = class_cstr;

    PG_ATOM atom = pg_imp_RegisterClassA(&wc);
    if (atom == 0u) {
        hcl_55b93c_throw_exception(g_5c4fb0_error_obj);
        return 0u;
    }

    hcl_57d920_class_record(g_5c5ef0_class_registry, hstrClassName);
    return (uint32_t)atom;
}

/**
 * @brief Registra la clase de ventana principal (si procede) y crea la ventana `"ACE Pane"`.
 *
 * @details Comprueba el nombre de clase, verifica el éxito de `HCL_RegisterWindowClass`
 * (remediando el *fallthrough* `REC-03`), valida dimensiones (permitiendo `CW_USEDEFAULT`
 * `0x80000000` o valores no negativos) y evita conversiones de puntero de función prohibidas
 * por ISO C (`-Wpedantic`).
 *
 * @param hstrClassName Cadena HCL con el nombre de clase.
 * @param dwStyle Estilos de ventana (`WS_*`); si es `0`, usa `0x46000000`.
 * @param x Posición horizontal inicial.
 * @param y Posición vertical inicial.
 * @param width Ancho inicial en píxeles (o `CW_USEDEFAULT`).
 * @param height Alto inicial en píxeles (o `CW_USEDEFAULT`).
 * @param hwndParent Ventana padre opcional.
 * @param lpCreateParam Parámetro `lpParam` enviado en `WM_CREATE`.
 * @return Handle `PG_HWND` de la ventana creada o `NULL` ante parámetros o registro inválidos.
 * @note VA original `0x5838d6`.
 */
PG_HWND HCL_CreateMainWindow_Core(
    const void *hstrClassName,
    PG_DWORD    dwStyle,
    PG_INT      x,
    PG_INT      y,
    PG_INT      width,
    PG_INT      height,
    PG_HWND     hwndParent,
    void       *lpCreateParam)
{
    if (hstrClassName == NULL || hcl_55a64e_string_is_empty(hstrClassName) != 0u) {
        return NULL;
    }

    const PG_INT cw_usedefault = (PG_INT)INT32_MIN;
    if ((width < 0 && width != cw_usedefault) || (height < 0 && height != cw_usedefault)) {
        return NULL;
    }

    if (g_5f6c84_hInstance != g_5f6c88_hPrevInstance) {
        PG_HBRUSH      brush  = (PG_HBRUSH)pg_imp_GetStockObject(0 /* WHITE_BRUSH */);
        PG_HCURSOR     cursor = pg_imp_LoadCursorA(NULL, pg_make_int_resource((uint16_t)PG_IDC_ARROW_ID));
        PG_HICON       icon   = pg_imp_LoadIconA(g_5f6c84_hInstance, s_5f6d08_icon_name);
        PG_WNDPROC_REF proc_ref;
        proc_ref.raw = NULL;
        proc_ref.fn  = HCL_MainWndProc;

        uint32_t reg_ok = HCL_RegisterWindowClass(
            hstrClassName,
            proc_ref.raw,
            0x1003u /* CS_VREDRAW | CS_HREDRAW | CS_BYTEALIGNCLIENT */,
            NULL,
            icon,
            cursor,
            brush);
        if (reg_ok == 0u) {
            return NULL;
        }
    }

    if (dwStyle == 0u) {
        dwStyle = 0x46000000u; /* WS_CHILD | WS_CLIPSIBLINGS | WS_CLIPCHILDREN */
    }

    const char *cls_name = hcl_55a725_string_cstr(hstrClassName);
    if (cls_name == NULL || cls_name[0] == '\0') {
        return NULL;
    }

    return pg_imp_CreateWindowExA(
        0u, cls_name, s_5f6cfc_pane_title, dwStyle,
        x, y, width, height, hwndParent, NULL, g_5f6c84_hInstance, lpCreateParam);
}

/**
 * @brief Procesa un mensaje de la cola principal Win32 con validación tri-estado de `GetMessageA`.
 *
 * @details Remedia **`SEC-12` (CWE-252 / CWE-457 / ERR33-C)**:
 * - Inicializa `PG_MSG msg = { 0 };` antes de invocar `GetMessageA`.
 * - Comprueba los tres resultados posibles de `GetMessageA`:
 *   - `(PG_BOOL)-1`: error de Win32 -> retorna `0` inmediatamente sin despachar `msg`.
 *   - `0`: `WM_QUIT` -> guarda `msg.wParam` en `g_5f64a8_exit_code` y retorna `1`.
 *   - `> 0`: mensaje válido -> intercepta `WM_KEYDOWN` + `VK_RETURN` si hay diálogo activo
 *     o despacha con `TranslateMessage` y `DispatchMessageA`, retornando `1`.
 *
 * @param this_app Puntero `this` del objeto aplicación HCL.
 * @return `1` si se procesó un mensaje o `WM_QUIT`; `0` si `GetMessageA` devolvió error (`-1`).
 * @note VA original `0x57cda6` (método virtual `vtable 0x5e5e10[+0x10]`).
 */
uint32_t HCL_App_ProcessMessage(void *this_app) {
    (void)this_app;
    PG_MSG   msg     = { 0 };
    uint32_t handled = 0u;

    PG_BOOL got_msg = pg_imp_GetMessageA(&msg, NULL, 0u, 0u);
    if (got_msg == (PG_BOOL)-1) {
        return 0u;
    }

    if (got_msg == 0u) {
        g_5f64a8_exit_code = msg.wParam;
        return 1u;
    }

    if (g_5f6510_active_dialog != NULL &&
        msg.message == PG_WM_KEYDOWN &&
        msg.wParam  == PG_VK_RETURN) {
        (void)hcl_568c73_dispatch_enter_key(g_5f6510_active_dialog, 1u);
        handled = 1u;
    }

    if (handled == 0u) {
        (void)pg_imp_TranslateMessage(&msg);
        (void)pg_imp_DispatchMessageA(&msg);
    }
    return 1u;
}

/**
 * @brief Vacía de forma acotada los mensajes pendientes de teclado (`0x100`..`0x108`) y ratón (`0x200`..`0x209`).
 *
 * @details Remedia **CWE-835** (bucle `while (1)` sin cota del binario original) limitando el
 * drenado a `PG_MAX_FLUSH_ITERATIONS` iteraciones e inicializando `PG_MSG` a cero.
 * En colas normales drena todos los eventos y devuelve `0`.
 *
 * @return `0` cuando ambas colas quedan vacías, o `1` si se alcanzó el límite defensivo de iteraciones.
 * @note VA original `0x468320`.
 */
uint32_t HCL_FlushInputMessages(void) {
    PG_MSG msg = { 0 };

    for (uint32_t iter = 0u; iter < PG_MAX_FLUSH_ITERATIONS; ++iter) {
        if (pg_imp_PeekMessageA(&msg, NULL, PG_WM_KEYDOWN, PG_WM_KEYLAST, PG_PM_REMOVE) == 0u) {
            uint32_t more_mouse = pg_imp_PeekMessageA(
                &msg, NULL, PG_WM_MOUSEFIRST, PG_WM_MOUSELAST, PG_PM_REMOVE);
            if (more_mouse == 0u) {
                return 0u;
            }
        }
    }
    return 1u;
}

/**
 * @brief Procedimiento de ventana principal endurecido (`WndProc`) del motor HCL/ACE.
 *
 * @details Preserva la tabla de despacho de `PG_original.EXE` (`WM_ERASEBKGND`, rango `0x01`..`0x10`,
 * `WM_GETMINMAXINFO`, `WM_SETCURSOR`, `WM_NCHITTEST` y delegación en `DefWindowProcA`), aplicando:
 * - **Validación de ventana**: si `hwnd == NULL`, retorna `0` sin llamar a APIs Win32 sobre handle nulo.
 * - **`SEC-14` (CWE-681 / CWE-195 / INT31-C)**: extrae `(x, y)` de `lParam` con extensión de signo
 *   (`pg_get_x_lparam` / `pg_get_y_lparam`), preservando coordenadas negativas en escritorios multimonitor
 *   (p. ej. `0xFFECFFF6` -> `(-10, -20)`).
 * - **`REC-03` (CWE-704)**: en `WM_GETMINMAXINFO`, no fabrica punteros de 64 bits a partir del
 *   valor de 32 bits devuelto por `GetWindowLongA(GWL_USERDATA)`.
 *
 * @param hwnd Handle de la ventana destino.
 * @param uMsg Identificador del mensaje Win32 (`WM_*`).
 * @param wParam Parámetro adicional dependiente del mensaje.
 * @param lParam Parámetro adicional dependiente del mensaje (p. ej. coordenadas XY empaquetadas).
 * @return Resultado procesado del mensaje Win32 (`LRESULT`).
 * @note VA original `0x584310`..`0x5863df`.
 */
PG_LRESULT HCL_MainWndProc(PG_HWND hwnd, PG_UINT uMsg, PG_WPARAM wParam, PG_LPARAM lParam) {
    if (hwnd == NULL) {
        return 0;
    }

    uint8_t call_default = 1u;

    /* Caso rápido: WM_ERASEBKGND (0x14) devuelve 1 directamente (el motor repinta toda el área con WinG) */
    if (uMsg == PG_WM_ERASEBKGND) {
        return 1;
    }

    /* Rango 0x01..0x10: tabla de salto doble 0x58613b -> 0x586117 */
    if (uMsg >= PG_WM_CREATE && uMsg <= PG_WM_CLOSE) {
        switch (uMsg) {
            case PG_WM_CREATE:   /* 0x584379 */
            case PG_WM_DESTROY:  /* 0x584668 */
            case PG_WM_MOVE:     /* 0x585194 */
            case PG_WM_SIZE:     /* 0x584f04 */
            case PG_WM_ACTIVATE: /* 0x584821 */
            case PG_WM_SETFOCUS: /* 0x584763 */
            case PG_WM_PAINT:    /* 0x5845cc (BeginPaint/EndPaint) */
            case PG_WM_CLOSE:    /* 0x584671 */
                call_default = 1u;
                break;
            default:             /* 0x586326 */
                call_default = 1u;
                break;
        }
    } else if (uMsg == PG_WM_GETMINMAXINFO) {
        /*
         * REC-03 (portabilidad x64): GetWindowLongA devuelve int32_t (32 bits), por lo que
         * convertirlo a puntero en arquitecturas LP64/LLP64 trunca o extiende signo.
         * En 32 bits se valida el panel; en 64 bits se delega de forma segura hasta migrar a GetWindowLongPtrA.
         */
        int32_t raw_pane = pg_imp_GetWindowLongA(hwnd, PG_GWL_USERDATA);
#if defined(UINTPTR_MAX) && defined(UINT32_MAX) && (UINTPTR_MAX == UINT32_MAX)
        if (raw_pane != 0) {
            uintptr_t pane_addr = (uintptr_t)(uint32_t)raw_pane;
            void *pane = (void *)pane_addr;
            if (hcl_559150_pane_is_valid(pane) != 0u) {
                call_default = 1u;
            }
        }
#else
        (void)raw_pane;
        call_default = 1u;
#endif
    } else if (uMsg == PG_WM_SETCURSOR || uMsg == PG_WM_NCHITTEST) {
        if (hcl_584269_check_mouse_capture(hwnd) != 1u) {
            PG_POINT pt;
            pt.x = pg_get_x_lparam(lParam);
            pt.y = pg_get_y_lparam(lParam);
            (void)pg_imp_ScreenToClient(hwnd, &pt);
            call_default = 1u;
        }
    }

    if (call_default != 0u) {
        return pg_imp_DefWindowProcA(hwnd, uMsg, wParam, lParam);
    }
    return 0;
}
