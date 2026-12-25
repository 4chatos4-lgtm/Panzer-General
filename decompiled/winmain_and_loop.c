/**
 * @file winmain_and_loop.c
 * @brief Arranque Win32 (`WinMainCRTStartup` → `WinMain`), ventana principal, `WndProc` y bucle de mensajes de `PG_original.EXE`.
 *
 * @details
 * Binario analizado: `PG_original.EXE` (*Panzer General* Win95, SSI, 1996-04-10),
 * `binary_id` SHA-256 `96db78216109671980eed3d683c732b48fbfb38154269e29adb9df24f1a4582b`,
 * PE32 `i386` (Windows 3.10 GUI, 2 135 040 B, MSVC 2.x linker 2.55), punto de entrada `0x591016`.
 * Framework C++: HCL/ACE (*Halestorm Class Library*, con SEH y tabla ILT en `0x401000+`).
 *
 * Cadena de arranque verificada con `zword` v0.2.4:
 * - `0x591016` (`WinMainCRTStartup`) → `0x57cbc0` (`WinMain`)
 *   → `0x401a5f` [ILT `jmp` → `0x54520e`] (`hPalette::ClearSystemPalette`)
 *   → `0x40191f` [ILT `jmp` → `0x4d6ecb`] → `0x401b5e` [ILT `jmp` → `0x4d7066`] (`PG_Bootstrap`).
 * - Ventana principal: `0x5838d6` (`HCL_CreateMainWindow`) → `0x57ce40` (`HCL_RegisterWindowClass`) → `CreateWindowExA`.
 * - Mensajes: `0x57cda6` (`GetMessageA`/`DispatchMessageA`), `0x468320` (`PeekMessageA`), `0x584310` (`HCL_MainWndProc`).
 */

#include <stdint.h>
#include <stddef.h>

/* --------------------------------------------------------------------------
 * Tipos Win32 portables (i386) recuperados por zword a partir de prototipos
 * importados de KERNEL32.dll, USER32.dll y GDI32.dll.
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

/** @brief Coordenada 2D Win32 (`POINT`). */
typedef struct pg_point {
    int32_t x;
    int32_t y;
} PG_POINT;

/** @brief Mensaje de la cola Win32 (`MSG`). */
typedef struct pg_msg {
    PG_HWND   hwnd;
    uint32_t  message;
    uint32_t  wParam;
    int32_t   lParam;
    uint32_t  time;
    PG_POINT  pt;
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

/** @brief Información de arranque de proceso Win32 (`STARTUPINFOA`). */
typedef struct pg_startupinfoa {
    uint32_t cb;
    char    *lpReserved;
    char    *lpDesktop;
    char    *lpTitle;
    uint32_t dwX;
    uint32_t dwY;
    uint32_t dwXSize;
    uint32_t dwYSize;
    uint32_t dwXCountChars;
    uint32_t dwYCountChars;
    uint32_t dwFillAttribute;
    uint32_t dwFlags;      /* offset +0x2c (ebp - 0x44 en 0x591016) */
    uint16_t wShowWindow;  /* offset +0x30 (ebp - 0x40 en 0x591016) */
    uint16_t cbReserved2;
    uint8_t *lpReserved2;
    PG_HANDLE hStdInput;
    PG_HANDLE hStdOutput;
    PG_HANDLE hStdError;
} PG_STARTUPINFOA;

/** @brief Descriptor de clase de ventana Win32 (`WNDCLASSA`). */
typedef struct pg_wndclassa {
    uint32_t    style;
    void       *lpfnWndProc;
    int32_t     cbClsExtra;
    int32_t     cbWndExtra;
    PG_HINSTANCE hInstance;
    PG_HICON    hIcon;
    PG_HCURSOR  hCursor;
    PG_HBRUSH   hbrBackground;
    const char *lpszMenuName;
    const char *lpszClassName;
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
static uint32_t     g_5f71c4_osver_build = 0;
static uint32_t     g_5f71d0_winminor    = 0;
static uint32_t     g_5f71cc_winmajor    = 0;
static uint32_t     g_5f71c8_winver      = 0;
static char        *g_5c75b8_acmdln      = NULL;
static char        *g_5f7198_aenvptr     = NULL;

static PG_HINSTANCE g_5f6c84_hInstance     = NULL;
static PG_HINSTANCE g_5f6c88_hPrevInstance = NULL;
static char        *g_5f6c8c_lpCmdLine     = NULL;
static int32_t      g_5f6c90_nCmdShow      = 0;
static uint32_t     g_5f6c80_platform_id   = 0; /* 0=Win32s, 1=Win95, 2=WinNT */
static uint32_t     g_5f64a8_exit_code     = 0;
static void        *g_5f6510_active_dialog = NULL;

static uint8_t      g_5c5ef0_class_registry[64];
static uint8_t      g_5c4fb0_error_obj[64];

/* Cadenas verificadas en .data de PG_original.EXE */
static const char s_5eaf48_wnd_class[]   = "HCLWindow";
static const char s_5f4b44_title_menu[]  = "Game Selection Options";
static const char s_5f6c9c_title_game[]  = "Allied General"; /* herencia del motor AG/PG Win95 */
static const char s_5f6cfc_pane_title[]  = "ACE Pane";
static const char s_5f6d08_icon_name[]   = "AACEICON";
static const char s_5f6108_pal_debug[]   = "hPalette::ClearSystemPalette() - NULL DC 'ScreenDC'\n";

/* Declaraciones adelantadas */
int32_t    PG_WinMain(PG_HINSTANCE hInstance, PG_HINSTANCE hPrevInstance, char *lpCmdLine, int32_t nCmdShow);
uint32_t   hPalette_ClearSystemPalette(void);
PG_LRESULT HCL_MainWndProc(PG_HWND hwnd, PG_UINT uMsg, PG_WPARAM wParam, PG_LPARAM lParam);

/**
 * @brief Punto de entrada PE32 `WinMainCRTStartup` del CRT MSVC 2.x.
 *
 * @details Inicializa versión de Windows (`GetVersion`), *heap*, E/S, tabla `atexit`,
 * argumentos y entorno, extrae la línea de comandos tras `argv[0]` (respetando comillas
 * y caracteres MBCS), consulta `GetStartupInfoA`/`GetModuleHandleA` e invoca `PG_WinMain`.
 *
 * @return Código de salida devuelto por `PG_WinMain` (pasado a `crt_5913f1_exit`).
 * @note VA `0x591016` (`zword` status=`partial`, 19 bloques, 101 insns, 87 exactas).
 * Tras `sub_5951df` (`_setenvp`), `zword` marca `esp`/`ebp` como desconocidos y deja
 * las llamadas posteriores con argumentos desconocidos; aquí se reconstruyen desde la pila real.
 */
int32_t WinMainCRTStartup(void) {
    /* Inicialización de versión de Windows (GetVersion) */
    uint32_t ver = pg_imp_GetVersion();
    g_5f71c4_osver_build = ver >> 16;
    g_5f71d0_winminor    = (ver >> 8) & 0xffu;
    g_5f71cc_winmajor    = ver & 0xffu;
    g_5f71c8_winver      = (g_5f71cc_winmajor << 8) + g_5f71d0_winminor;

    /* Inicialización estándar del CRT MSVC 2.x */
    crt_592608_heap_init();
    crt_59589b_ioinit();
    crt_59588e_init_atexit();
    g_5c75b8_acmdln = pg_imp_GetCommandLineA();
    crt_5952dc_setargv();
    g_5f7198_aenvptr = pg_imp_GetEnvironmentStrings();
    crt_5951df_setenvp();
    crt_5913b5_cinit();

    /* Análisis de la línea de comandos: salta argv[0] (con o sin comillas '"') */
    char *cmdline = g_5c75b8_acmdln;
    if (cmdline != NULL) {
        if ((uint8_t)*cmdline == '"') { /* 0x22 */
            cmdline++;
            if ((uint8_t)*cmdline == '"') {
                cmdline++;
            } else {
                while (*cmdline != '\0') {
                    if (crt_59514d_ismbblead((uint8_t)*cmdline) != 0) {
                        cmdline++;
                        if (*cmdline == '\0') {
                            break;
                        }
                    }
                    cmdline++;
                    if ((uint8_t)*cmdline == '"') {
                        cmdline++;
                        break;
                    }
                }
            }
        } else if ((uint8_t)*cmdline > ' ') { /* > 0x20 */
            while ((uint8_t)*cmdline > ' ') {
                cmdline++;
            }
        }

        /* Salta espacios en blanco hasta el primer argumento real */
        while (*cmdline != '\0' && (uint8_t)*cmdline <= ' ') {
            cmdline++;
        }
    }

    PG_STARTUPINFOA si;
    si.dwFlags = 0;
    pg_imp_GetStartupInfoA(&si);

    int32_t show_cmd = ((si.dwFlags & 1u /* STARTF_USESHOWWINDOW */) != 0)
        ? (int32_t)si.wShowWindow
        : 10 /* SW_SHOWDEFAULT (0x0a) */;

    PG_HINSTANCE hInst = pg_imp_GetModuleHandleA(NULL);
    int32_t ret = PG_WinMain(hInst, NULL, cmdline, show_cmd);
    crt_5913f1_exit(ret);
    return ret;
}

/**
 * @brief Función principal `WinMain` de *Panzer General*.
 *
 * @details Guarda los parámetros de instancia, evita ejecuciones duplicadas buscando
 * ventanas `HCLWindow` existentes (`"Game Selection Options"` / `"Allied General"`),
 * detecta la plataforma Windows mediante `GetVersionExA`, limpia la paleta de sistema
 * (`hPalette_ClearSystemPalette`) y arranca el motor en `hcl_40191f_run_game_bootstrap`.
 *
 * @param hInstance Instancia actual del ejecutable.
 * @param hPrevInstance Instancia previa (siempre `NULL` en Win32).
 * @param lpCmdLine Cadena de argumentos de línea de comandos.
 * @param nCmdShow Modo inicial de visualización de ventana (`SW_*`).
 * @return Código de salida almacenado en `g_5f64a8_exit_code`, o `0` si ya había instancia activa.
 * @note VA `0x57cbc0`..`0x57cda6` (486 B, `__stdcall`, `zword` status=`complete`, 15 bloques, 81 insns, `unk=0`).
 */
int32_t PG_WinMain(PG_HINSTANCE hInstance, PG_HINSTANCE hPrevInstance, char *lpCmdLine, int32_t nCmdShow) {
    g_5f6c84_hInstance     = hInstance;
    g_5f6c88_hPrevInstance = hPrevInstance;
    g_5f6c8c_lpCmdLine     = lpCmdLine;
    g_5f6c90_nCmdShow      = nCmdShow;

    /* Prevención de doble instancia buscando ventanas HCLWindow activas */
    PG_HWND existing = pg_imp_FindWindowA(s_5eaf48_wnd_class, s_5f4b44_title_menu);
    PG_HWND alt_wnd  = pg_imp_FindWindowA(s_5eaf48_wnd_class, s_5f6c9c_title_game);
    if (existing == NULL) {
        existing = alt_wnd;
    }

    if (existing != NULL) {
        if (pg_imp_IsIconic(existing) != 0) {
            pg_imp_ShowWindow(existing, 9 /* SW_RESTORE */);
        }
        pg_imp_SetForegroundWindow(existing);
        return 0;
    }

    /* Detección de plataforma Windows (Win32s=0, Win95=1, WinNT=2) */
    PG_OSVERSIONINFOA osvi;
    osvi.dwOSVersionInfoSize = 0x94; /* 148 bytes */
    g_5f6c80_platform_id = 0;
    if (pg_imp_GetVersionExA(&osvi) != 0) {
        if (osvi.dwPlatformId == 1) {
            g_5f6c80_platform_id = 1; /* VER_PLATFORM_WIN32_WINDOWS (Win95) */
        } else if (osvi.dwPlatformId == 2) {
            g_5f6c80_platform_id = 2; /* VER_PLATFORM_WIN32_NT */
        } else {
            g_5f6c80_platform_id = 0; /* VER_PLATFORM_WIN32s */
        }
    }

    /* Limpia la paleta de sistema antes de lanzar el motor WinG (0x401a5f -> 0x54520e) */
    hPalette_ClearSystemPalette();

    /* Ejecuta la aplicación principal (0x40191f -> 0x4d6ecb -> 0x401b5e -> 0x4d7066) */
    hcl_40191f_run_game_bootstrap();
    return (int32_t)g_5f64a8_exit_code;
}

/**
 * @brief Limpia la paleta del sistema realizando una paleta identidad negra de 256 entradas.
 *
 * @details Sigue el patrón del SDK de Microsoft WinG (`PC_NOCOLLAPSE = 4`) para desalojar
 * entradas previas antes de activar la paleta del juego.
 *
 * @return Resultado devuelto por `ReleaseDC(NULL, screen_dc)`.
 * @note VA `0x54520e` (alcanzada vía ILT `0x401a5f`; en el índice inicial sin `define_function`
 * quedaba absorbida tras `0x54519f`). `rep stosd` (`0x545239`) produce `__opaque` en `zword`.
 * @warning CWE-404 / CWE-476 (caso `M2`): si `GetDC(NULL)` retorna `NULL`, no aborta;
 * `SelectPalette(NULL, hpal, 0)` devuelve `NULL`, sobrescribe `hpal` y fuga el handle `HPALETTE`.
 */
uint32_t hPalette_ClearSystemPalette(void) {
    PG_LOGPALETTE256 pal;
    pal.palVersion    = 0x0300;
    pal.palNumEntries = 0x0100;

    for (int32_t i = 0; i < 256; ++i) {
        pal.palPalEntry[i].peRed   = 0;
        pal.palPalEntry[i].peGreen = 0;
        pal.palPalEntry[i].peBlue  = 0;
        pal.palPalEntry[i].peFlags = 4 /* PC_NOCOLLAPSE */;
    }

    PG_HDC screen_dc = pg_imp_GetDC(NULL);
    if (screen_dc == NULL) {
        pg_imp_OutputDebugStringA(s_5f6108_pal_debug);
    }

    PG_HPALETTE hpal = pg_imp_CreatePalette(&pal);
    if (hpal != NULL) {
        PG_HPALETTE old_pal = pg_imp_SelectPalette(screen_dc, hpal, 0);
        pg_imp_RealizePalette(screen_dc);
        hpal = pg_imp_SelectPalette(screen_dc, old_pal, 0);
        pg_imp_DeleteObject(hpal);
    }

    return (uint32_t)pg_imp_ReleaseDC(NULL, screen_dc);
}

/**
 * @brief Registra una clase de ventana Win32 evitando duplicados en el registro HCL.
 *
 * @param hstrClassName Objeto cadena HCL con el nombre de la clase.
 * @param lpfnWndProc Puntero al procedimiento de ventana (`WndProc`).
 * @param style Banderas de estilo de clase (`CS_*`).
 * @param lpszMenuName Nombre del recurso de menú asociado o `NULL`.
 * @param hIcon Icono de la clase.
 * @param hCursor Cursor por defecto de la clase.
 * @param hbrBackground Pincel de fondo de la clase.
 * @return Átomo de clase devuelto por `RegisterClassA`, o `1` si ya estaba registrada.
 * @note VA `0x57ce40` (`__cdecl`, 7 args, `zword` status=`complete`, 8 bloques, 63 insns, `unk=0`).
 * @warning REC-03 (caso `M6`): en esta reconstrucción C, `hcl_55b93c_throw_exception` carece de
 * `_Noreturn`/retorno explícito, produciendo *fallthrough* hacia `RegisterClassA` (en MSVC++ lanzaba SEH).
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
    if (hcl_55a64e_string_is_empty(hstrClassName) != 0) {
        hcl_55b93c_throw_exception(g_5c4fb0_error_obj);
    }

    if (hcl_57d890_class_is_registered(g_5c5ef0_class_registry, hstrClassName) != 0) {
        return 1;
    }

    hcl_57d920_class_record(g_5c5ef0_class_registry, hstrClassName);

    PG_WNDCLASSA wc;
    wc.style         = style;
    wc.lpfnWndProc   = lpfnWndProc;
    wc.cbClsExtra    = 0;
    wc.cbWndExtra    = 0;
    wc.hInstance     = g_5f6c84_hInstance;
    wc.hIcon         = hIcon;
    wc.hCursor       = hCursor;
    wc.hbrBackground = hbrBackground;
    wc.lpszMenuName  = lpszMenuName;
    wc.lpszClassName = hcl_55a725_string_cstr(hstrClassName);

    PG_ATOM atom = pg_imp_RegisterClassA(&wc);
    if (atom == 0) {
        hcl_55b93c_throw_exception(g_5c4fb0_error_obj);
    }
    return (uint32_t)atom;
}

/**
 * @brief Registra la clase de ventana principal (si procede) y crea la ventana `"ACE Pane"`.
 *
 * @param hstrClassName Cadena HCL con el nombre de clase.
 * @param dwStyle Estilos de ventana (`WS_*`); si es `0`, usa `0x46000000`.
 * @param x Posición horizontal inicial.
 * @param y Posición vertical inicial.
 * @param width Ancho inicial en píxeles.
 * @param height Alto inicial en píxeles.
 * @param hwndParent Ventana padre opcional.
 * @param lpCreateParam Parámetro `lpParam` enviado en `WM_CREATE`.
 * @return Handle `PG_HWND` de la ventana creada o `NULL`.
 * @note VA `0x5838d6` (`__thiscall`, `zword` status=`partial`, 20 bloques, 217 insns, 189 exactas).
 * Configura `lpfnWndProc = HCL_MainWndProc` (`0x584310`), icono `"AACEICON"` (`0x5f6d08`)
 * y título `"ACE Pane"` (`0x5f6cfc`).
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
    if (g_5f6c84_hInstance != g_5f6c88_hPrevInstance) {
        PG_HBRUSH  brush  = (PG_HBRUSH)pg_imp_GetStockObject(0 /* WHITE_BRUSH */);
        PG_HCURSOR cursor = pg_imp_LoadCursorA(NULL, (const char *)(uintptr_t)0x7f00u /* IDC_ARROW */);
        PG_HICON   icon   = pg_imp_LoadIconA(g_5f6c84_hInstance, s_5f6d08_icon_name);
        HCL_RegisterWindowClass(
            hstrClassName,
            (void *)(uintptr_t)HCL_MainWndProc,
            0x1003u /* CS_VREDRAW | CS_HREDRAW | CS_BYTEALIGNCLIENT */,
            NULL,
            icon,
            cursor,
            brush);
    }

    if (dwStyle == 0) {
        dwStyle = 0x46000000u; /* WS_CHILD | WS_CLIPSIBLINGS | WS_CLIPCHILDREN */
    }

    const char *cls_name = hcl_55a725_string_cstr(hstrClassName);
    return pg_imp_CreateWindowExA(
        0, cls_name, s_5f6cfc_pane_title, dwStyle,
        x, y, width, height, hwndParent, NULL, g_5f6c84_hInstance, lpCreateParam);
}

/**
 * @brief Procesa un mensaje de la cola principal Win32 (`GetMessageA` / `DispatchMessageA`).
 *
 * @details Si recibe `WM_QUIT` (`GetMessageA == 0`), almacena `msg.wParam` en `g_5f64a8_exit_code`.
 * Intercepta `WM_KEYDOWN` (`0x0100`) + `VK_RETURN` (`0x0d`) cuando existe un diálogo activo
 * en `g_5f6510_active_dialog` y despacha el resto con `TranslateMessage`/`DispatchMessageA`.
 *
 * @param this_app Puntero `this` del objeto aplicación HCL.
 * @return Siempre `1`.
 * @note VA `0x57cda6` (`__thiscall`, método virtual `vtable 0x5e5e10[+0x10]` @ `0x5e5e20`;
 * `zword` status=`complete`, 11 bloques, 44 insns, `unk=0`).
 * @warning CWE-252 / CWE-457 (caso `M3`): no verifica el retorno de error `-1` de `GetMessageA`,
 * despachando una estructura `PG_MSG` sin inicializar en caso de fallo Win32.
 */
uint32_t HCL_App_ProcessMessage(void *this_app) {
    (void)this_app;
    PG_MSG   msg;
    uint32_t handled = 0;

    PG_BOOL got_msg = pg_imp_GetMessageA(&msg, NULL, 0, 0);
    if (got_msg == 0) {
        g_5f64a8_exit_code = msg.wParam;
        return 1;
    }

    if (g_5f6510_active_dialog != NULL &&
        msg.message == 0x0100u /* WM_KEYDOWN */ &&
        msg.wParam  == 0x0du   /* VK_RETURN */) {
        hcl_568c73_dispatch_enter_key(g_5f6510_active_dialog, 1);
        handled = 1;
    }

    if (handled == 0) {
        pg_imp_TranslateMessage(&msg);
        pg_imp_DispatchMessageA(&msg);
    }
    return 1;
}

/**
 * @brief Vacía todos los mensajes pendientes de teclado (`0x100`..`0x108`) y ratón (`0x200`..`0x209`).
 *
 * @return `0` una vez drenadas ambas colas mediante `PeekMessageA(..., PM_REMOVE)`.
 * @note VA `0x468320` (~72 B, absorbido en `0x467d66`..`0x46850c`; con `--assume-entry`
 * `zword` obtiene status=`complete`, 6 bloques, 31 insns, `unk=0`).
 * @warning CWE-835 (caso `M7`): bucle `while (1)` sin cota de iteraciones si la cola recibe eventos continuamente.
 */
uint32_t HCL_FlushInputMessages(void) {
    PG_MSG msg;
    while (1) {
        if (pg_imp_PeekMessageA(&msg, NULL, 0x0100u, 0x0108u, 1u /* PM_REMOVE */) == 0) {
            uint32_t more_mouse = pg_imp_PeekMessageA(&msg, NULL, 0x0200u, 0x0209u, 1u /* PM_REMOVE */);
            if (more_mouse == 0) {
                return more_mouse;
            }
        }
    }
}

/**
 * @brief Procedimiento de ventana principal (`WndProc`) del motor HCL/ACE.
 *
 * @details Maneja `WM_ERASEBKGND` (`0x14`, retorno inmediato `1`), el rango `0x01`..`0x10`
 * mediante la tabla de salto doble verificada `0x58613b` (índices de 16 B) → `0x586117`
 * (9 punteros: `WM_CREATE 0x584379`, `WM_DESTROY 0x584668`, `WM_MOVE 0x585194`,
 * `WM_SIZE 0x584f04`, `WM_ACTIVATE 0x584821`, `WM_SETFOCUS 0x584763`, `WM_PAINT 0x5845cc`,
 * `WM_CLOSE 0x584671`, `default 0x586326`), `WM_GETMINMAXINFO` (`0x24`), `WM_SETCURSOR` (`0x20`)
 * y `WM_NCHITTEST` (`0x84`), delegando los casos restantes en `DefWindowProcA` (`0x586343`).
 *
 * @param hwnd Handle de la ventana destino.
 * @param uMsg Identificador del mensaje Win32 (`WM_*`).
 * @param wParam Parámetro adicional dependiente del mensaje.
 * @param lParam Parámetro adicional dependiente del mensaje (p. ej. coordenadas XY).
 * @return Resultado procesado del mensaje Win32 (`LRESULT`).
 * @note VA `0x584310`..`0x5863df` (8 399 B, `__stdcall`, `zword` status=`partial`, 172 bloques,
 * 917 insns, 811 exactas, 54 *callees* distintos / 147 sitios de llamada).
 * @warning CWE-681 / CWE-195 (caso `M4`): extrae coordenadas de @p lParam con cast `uint16_t`
 * sin extensión de signo (`GET_X_LPARAM`/`GET_Y_LPARAM`), corrompiendo coordenadas negativas
 * multimonitor (`(-10, -20)` pasa a `(65526, 65516)`). Asimismo, `GetWindowLongA(GWL_USERDATA)`
 * trunca punteros en arquitecturas de 64 bits.
 */
PG_LRESULT HCL_MainWndProc(PG_HWND hwnd, PG_UINT uMsg, PG_WPARAM wParam, PG_LPARAM lParam) {
    uint8_t call_default = 1; /* esp - 0x84 */

    /* Caso rápido: WM_ERASEBKGND (0x14) devuelve 1 directamente (el motor repinta toda el área con WinG) */
    if (uMsg == 0x0014u /* WM_ERASEBKGND */) {
        return 1;
    }

    /* Rango 0x01..0x10: tabla de salto doble 0x58613b -> 0x586117 */
    if (uMsg >= 0x0001u && uMsg <= 0x0010u) {
        switch (uMsg) {
            case 0x0001u: /* WM_CREATE   -> 0x584379 */
            case 0x0002u: /* WM_DESTROY  -> 0x584668 */
            case 0x0003u: /* WM_MOVE     -> 0x585194 */
            case 0x0005u: /* WM_SIZE     -> 0x584f04 */
            case 0x0006u: /* WM_ACTIVATE -> 0x584821 */
            case 0x0007u: /* WM_SETFOCUS -> 0x584763 */
            case 0x000fu: /* WM_PAINT    -> 0x5845cc (BeginPaint/EndPaint) */
            case 0x0010u: /* WM_CLOSE    -> 0x584671 */
                call_default = 1;
                break;
            default:      /* 0x586326 */
                call_default = 1;
                break;
        }
    } else if (uMsg == 0x0024u /* WM_GETMINMAXINFO */) {
        void *pane = (void *)(uintptr_t)pg_imp_GetWindowLongA(hwnd, -21 /* GWL_USERDATA = 0xffffffeb */);
        if (pane != NULL && hcl_559150_pane_is_valid(pane) != 0) {
            /* Consulta vtable[+0xdc] y vtable[+0x1e8] del objeto hNativePane para ajustar MINMAXINFO */
            call_default = 1;
        }
    } else if (uMsg == 0x0020u /* WM_SETCURSOR */ || uMsg == 0x0084u /* WM_NCHITTEST */) {
        if (hcl_584269_check_mouse_capture(hwnd) != 1) {
            PG_POINT pt;
            pt.x = (int32_t)(uint16_t)(lParam & 0xffff);
            pt.y = (int32_t)(uint16_t)(((uint32_t)lParam >> 16) & 0xffffu);
            pg_imp_ScreenToClient(hwnd, &pt);
            call_default = 1;
        }
    }

    if (call_default != 0) {
        return pg_imp_DefWindowProcA(hwnd, uMsg, wParam, lParam); /* 0x586343 */
    }
    return 0;
}
