/**
 * @file test_winmain_loop.c
 * @brief Suite dinámica defensiva (UBSan + Guard-Page MemGuard) para `decompiled/winmain_and_loop.c`.
 *
 * @details Compila y enlaza directamente contra `decompiled/winmain_and_loop.c` sin modificarlo,
 * ejecutando los casos `M1`..`M7`: arranque normal, fuga de `HPALETTE` en `hPalette_ClearSystemPalette`
 * (`CWE-404`/`CWE-476`), manejo de `GetMessageA == -1` (`CWE-252`/`CWE-457`), extensión de signo en
 * `HCL_MainWndProc` (`CWE-681`), líneas de comandos límite en `WinMainCRTStartup`, *fallthrough* tras
 * `hcl_55b93c_throw_exception` y drenado `HCL_FlushInputMessages`.
 */

#include "include/win32_wing_mock.h"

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

typedef struct pg_point { int32_t x; int32_t y; } PG_POINT;
typedef struct pg_msg {
    PG_HWND hwnd; uint32_t message; uint32_t wParam; int32_t lParam; uint32_t time; PG_POINT pt;
} PG_MSG;
typedef struct pg_osversioninfoa {
    uint32_t dwOSVersionInfoSize; uint32_t dwMajorVersion; uint32_t dwMinorVersion;
    uint32_t dwBuildNumber; uint32_t dwPlatformId; uint8_t szCSDVersion[128];
} PG_OSVERSIONINFOA;
typedef struct pg_startupinfoa {
    uint32_t cb; char *lpReserved; char *lpDesktop; char *lpTitle;
    uint32_t dwX; uint32_t dwY; uint32_t dwXSize; uint32_t dwYSize;
    uint32_t dwXCountChars; uint32_t dwYCountChars; uint32_t dwFillAttribute;
    uint32_t dwFlags; uint16_t wShowWindow; uint16_t cbReserved2; uint8_t *lpReserved2;
    PG_HANDLE hStdInput; PG_HANDLE hStdOutput; PG_HANDLE hStdError;
} PG_STARTUPINFOA;
typedef struct pg_wndclassa {
    uint32_t style; void *lpfnWndProc; int32_t cbClsExtra; int32_t cbWndExtra;
    PG_HINSTANCE hInstance; PG_HICON hIcon; PG_HCURSOR hCursor; PG_HBRUSH hbrBackground;
    const char *lpszMenuName; const char *lpszClassName;
} PG_WNDCLASSA;
typedef struct pg_paletteentry { uint8_t peRed; uint8_t peGreen; uint8_t peBlue; uint8_t peFlags; } PG_PALETTEENTRY;
typedef struct pg_logpalette256 { uint16_t palVersion; uint16_t palNumEntries; PG_PALETTEENTRY palPalEntry[256]; } PG_LOGPALETTE256;

extern int32_t    WinMainCRTStartup(void);
extern int32_t    PG_WinMain(PG_HINSTANCE hInstance, PG_HINSTANCE hPrevInstance, char *lpCmdLine, int32_t nCmdShow);
extern uint32_t   hPalette_ClearSystemPalette(void);
extern uint32_t   HCL_RegisterWindowClass(const void *hstrClassName, void *lpfnWndProc, uint32_t style, const char *lpszMenuName, PG_HICON hIcon, PG_HCURSOR hCursor, PG_HBRUSH hbrBackground);
extern PG_HWND    HCL_CreateMainWindow_Core(const void *hstrClassName, PG_DWORD dwStyle, PG_INT x, PG_INT y, PG_INT width, PG_INT height, PG_HWND hwndParent, void *lpCreateParam);
extern uint32_t   HCL_App_ProcessMessage(void *this_app);
extern uint32_t   HCL_FlushInputMessages(void);
extern PG_LRESULT HCL_MainWndProc(PG_HWND hwnd, PG_UINT uMsg, PG_WPARAM wParam, PG_LPARAM lParam);

/* Estado de mocks */
static char     *g_mock_cmdline       = "\"C:\\PG\\PG.EXE\" /test";
static int       g_mock_getdc_null    = 0;
static PG_BOOL   g_mock_getmsg_ret    = 1;
static uint32_t  g_mock_getmsg_id     = 0x000Fu;
static int       g_mock_peek_remain   = 2;
static int       g_mock_throw_count   = 0;
static int       g_mock_regcls_calls  = 0;
static int       g_mock_dispatch_calls = 0;
static uint32_t  g_mock_dispatched_msg = 0;
static PG_POINT  g_last_screen_pt     = { 0, 0 };
static int       g_mock_debug_out     = 0;
static int       g_mock_bootstrap_ok  = 0;
static char      g_last_cmdline_seen[128];

/* --- Mocks Win32 / CRT / HCL --- */

PG_DWORD pg_imp_GetVersion(void) { return 0x03B60004u; }
PG_BOOL  pg_imp_GetVersionExA(PG_OSVERSIONINFOA *lp) {
    if (!lp || lp->dwOSVersionInfoSize != 0x94) return 0;
    lp->dwMajorVersion = 4; lp->dwMinorVersion = 0; lp->dwPlatformId = 1;
    return 1;
}
char    *pg_imp_GetCommandLineA(void) { return g_mock_cmdline; }
char    *pg_imp_GetEnvironmentStrings(void) { return ""; }
void     pg_imp_GetStartupInfoA(PG_STARTUPINFOA *si) {
    if (si) { si->dwFlags = 1; si->wShowWindow = 5; }
}
PG_HINSTANCE pg_imp_GetModuleHandleA(const char *m) { (void)m; return (PG_HINSTANCE)(uintptr_t)0x400000UL; }
PG_HWND      pg_imp_FindWindowA(const char *c, const char *t) { (void)c; (void)t; return NULL; }
PG_BOOL      pg_imp_IsIconic(PG_HWND h) { (void)h; return 0; }
PG_BOOL      pg_imp_ShowWindow(PG_HWND h, PG_INT c) { (void)h; (void)c; return 1; }
PG_BOOL      pg_imp_SetForegroundWindow(PG_HWND h) { (void)h; return 1; }
PG_ATOM      pg_imp_RegisterClassA(const PG_WNDCLASSA *wc) {
    g_mock_regcls_calls++;
    return (wc && wc->lpszClassName && wc->lpszClassName[0] != '\0') ? 1 : 0;
}
PG_HWND pg_imp_CreateWindowExA(PG_DWORD ex, const char *cls, const char *title, PG_DWORD st, PG_INT x, PG_INT y, PG_INT w, PG_INT h, PG_HWND p, PG_HANDLE m, PG_HINSTANCE i, void *param) {
    (void)ex; (void)cls; (void)title; (void)st; (void)x; (void)y; (void)w; (void)h; (void)p; (void)m; (void)i; (void)param;
    return (PG_HWND)(uintptr_t)0x500100UL;
}
PG_BOOL pg_imp_GetMessageA(PG_MSG *lpMsg, PG_HWND hwnd, PG_UINT mn, PG_UINT mx) {
    (void)hwnd; (void)mn; (void)mx;
    if (g_mock_getmsg_ret == (PG_BOOL)-1) {
        /* En Win32 cuando GetMessageA devuelve -1 NO rellena lpMsg (queda sin inicializar) */
        return (PG_BOOL)-1;
    }
    if (lpMsg) {
        memset(lpMsg, 0, sizeof(*lpMsg));
        lpMsg->message = g_mock_getmsg_id;
        lpMsg->wParam  = 42;
    }
    return g_mock_getmsg_ret;
}
PG_BOOL pg_imp_PeekMessageA(PG_MSG *lpMsg, PG_HWND hwnd, PG_UINT mn, PG_UINT mx, PG_UINT rm) {
    (void)lpMsg; (void)hwnd; (void)mn; (void)mx; (void)rm;
    if (g_mock_peek_remain > 0) { g_mock_peek_remain--; return 1; }
    return 0;
}
PG_BOOL    pg_imp_TranslateMessage(const PG_MSG *m) { (void)m; return 1; }
PG_LRESULT pg_imp_DispatchMessageA(const PG_MSG *m) {
    g_mock_dispatch_calls++;
    if (m) g_mock_dispatched_msg = m->message;
    return 0;
}
PG_LRESULT pg_imp_DefWindowProcA(PG_HWND h, PG_UINT u, PG_WPARAM w, PG_LPARAM l) {
    (void)h; (void)u; (void)w; (void)l; return 0;
}
int32_t pg_imp_GetWindowLongA(PG_HWND h, PG_INT idx) { (void)h; (void)idx; return 0; }
PG_BOOL pg_imp_ScreenToClient(PG_HWND h, PG_POINT *pt) {
    (void)h;
    if (pt) g_last_screen_pt = *pt;
    return 1;
}
PG_HDC pg_imp_GetDC(PG_HWND h) {
    (void)h;
    if (g_mock_getdc_null) return NULL;
    return (PG_HDC)mock_WinGCreateDC();
}
PG_INT pg_imp_ReleaseDC(PG_HWND h, PG_HDC hdc) {
    (void)h;
    return (PG_INT)mock_DeleteDC((HDC)hdc);
}
PG_HPALETTE pg_imp_CreatePalette(const PG_LOGPALETTE256 *p) {
    return (PG_HPALETTE)mock_CreatePalette((const LOGPALETTE *)p);
}
PG_HPALETTE pg_imp_SelectPalette(PG_HDC hdc, PG_HPALETTE hpal, PG_BOOL bg) {
    (void)bg;
    if (!hdc) return NULL; /* Falla si DC es NULL! */
    return hpal;
}
PG_UINT pg_imp_RealizePalette(PG_HDC hdc) { return hdc ? 256 : 0; }
PG_BOOL pg_imp_DeleteObject(PG_HANDLE h) { return (PG_BOOL)mock_DeleteObject((HGDIOBJ)h); }
void    pg_imp_OutputDebugStringA(const char *s) { (void)s; g_mock_debug_out++; }
PG_HANDLE  pg_imp_GetStockObject(PG_INT fn) { (void)fn; return (PG_HANDLE)(uintptr_t)0x600100UL; }
PG_HCURSOR pg_imp_LoadCursorA(PG_HINSTANCE h, const char *n) { (void)h; (void)n; return (PG_HCURSOR)(uintptr_t)0x600200UL; }
PG_HICON   pg_imp_LoadIconA(PG_HINSTANCE h, const char *n) { (void)h; (void)n; return (PG_HICON)(uintptr_t)0x600300UL; }

void crt_592608_heap_init(void) {}
void crt_59589b_ioinit(void) {}
void crt_59588e_init_atexit(void) {}
void crt_5952dc_setargv(void) {}
void crt_5951df_setenvp(void) {}
void crt_5913b5_cinit(void) {}
int32_t crt_59514d_ismbblead(uint8_t ch) { return (ch >= 0x81 && ch <= 0x9f) ? 1 : 0; }
void crt_5913f1_exit(int32_t status) { (void)status; }
void hcl_40191f_run_game_bootstrap(void) { g_mock_bootstrap_ok++; }

uint8_t     hcl_55a64e_string_is_empty(const void *hstr) {
    const char *s = (const char *)hstr;
    return (!s || s[0] == '\0') ? 1 : 0;
}
const char *hcl_55a725_string_cstr(const void *hstr) { return hstr ? (const char *)hstr : ""; }
uint8_t     hcl_57d890_class_is_registered(void *r, const void *h) { (void)r; (void)h; return 0; }
void        hcl_57d920_class_record(void *r, const void *h) { (void)r; (void)h; }
void        hcl_55b93c_throw_exception(void *e) { (void)e; g_mock_throw_count++; }
uint32_t    hcl_568c73_dispatch_enter_key(void *c, uint32_t f) { (void)c; (void)f; return 1; }
uint8_t     hcl_559150_pane_is_valid(void *p) { return p != NULL ? 1 : 0; }
uint8_t     hcl_584269_check_mouse_capture(PG_HWND h) { (void)h; return 0; }

/**
 * @brief Ejecuta la suite completa de verificación dinámica (`M1`..`M7`) sobre `winmain_and_loop.c`.
 * @return `0` al completar todos los casos y emitir el resumen del sanitizador.
 */
int run_winmain_tests(void) {
    printf("\n==========================================================\n");
    printf("SUITE 2: VERIFICACION DINAMICA DE decompiled/winmain_and_loop.c\n");
    printf("==========================================================\n");
    san_reset();

    /* M1: Arranque normal */
    printf("\n[M1] Arranque normal WinMainCRTStartup -> PG_WinMain -> ClearSystemPalette\n");
    g_mock_getdc_null = 0;
    g_mock_cmdline = "\"C:\\PG\\PG.EXE\" -fullscreen";
    int32_t rc = WinMainCRTStartup();
    SanitizerReport r1;
    san_get_report(&r1);
    printf("  rc=%d bootstrap_calls=%d leaked_handles=%d invalid_handles=%d\n",
           rc, g_mock_bootstrap_ok, r1.leaked_handles, r1.total_invalid_handles);

    /* M2: hPalette_ClearSystemPalette con GetDC(NULL) == NULL -> fuga de HPALETTE! */
    printf("\n[M2] hPalette_ClearSystemPalette cuando GetDC(NULL) falla (NULL)\n");
    san_reset();
    g_mock_getdc_null = 1;
    g_mock_debug_out  = 0;
    (void)hPalette_ClearSystemPalette();
    SanitizerReport r2;
    san_get_report(&r2);
    printf("  debug_msgs=%d leaked_handles=%d invalid_handles=%d -> %s\n",
           g_mock_debug_out, r2.leaked_handles, r2.total_invalid_handles,
           (r2.leaked_handles > 0) ? "FUGA DE HPALETTE CONFIRMADA (CWE-404 / CWE-476)" : "OK");
    g_mock_getdc_null = 0;

    /* M3: HCL_App_ProcessMessage cuando GetMessageA devuelve -1 (error) */
    printf("\n[M3] HCL_App_ProcessMessage cuando GetMessageA devuelve -1 (error Win32)\n");
    g_mock_getmsg_ret = (PG_BOOL)-1;
    g_mock_dispatch_calls = 0;
    (void)HCL_App_ProcessMessage(NULL);
    printf("  GetMessageA=-1 -> DispatchMessageA_calls=%d -> %s\n",
           g_mock_dispatch_calls,
           (g_mock_dispatch_calls == 1) ? "BUG CONFIRMADO: despacha MSG sin inicializar (CWE-252/CWE-457)" : "OK");

    /* M4: HCL_MainWndProc coordenadas negativas multimonitor en WM_NCHITTEST */
    printf("\n[M4] HCL_MainWndProc(WM_NCHITTEST) con lParam=(-10, -20) = 0xFFECFFF6\n");
    PG_LPARAM neg_coords = (PG_LPARAM)0xFFECFFF6u;
    (void)HCL_MainWndProc((PG_HWND)(uintptr_t)0x500100UL, 0x0084u, 0, neg_coords);
    printf("  ScreenToClient recibio pt=(%d, %d) en lugar de (-10, -20) -> %s\n",
           g_last_screen_pt.x, g_last_screen_pt.y,
           (g_last_screen_pt.x == 65526 && g_last_screen_pt.y == 65516)
               ? "DEFECTO DE EXTENSION DE SIGNO CONFIRMADO (CWE-681/CWE-195)" : "OK");

    /* M5: WinMainCRTStartup con líneas de comandos malformadas */
    printf("\n[M5] WinMainCRTStartup con lineas de comando limite (NULL, \"\", comilla sin cerrar, MBCS truncado)\n");
    char mbcs_trunc[] = { '"', (char)0x81, '\0' };
    char *cases[] = { NULL, "", "\"\"", "\"unterminated", mbcs_trunc };
    int ub_before = ubsan_get_count();
    for (int i = 0; i < 5; i++) {
        g_mock_cmdline = cases[i];
        (void)WinMainCRTStartup();
    }
    printf("  5 casos limite ejecutados sin crash, nuevos UBSan=%d\n", ubsan_get_count() - ub_before);

    /* M6: HCL_RegisterWindowClass con cadena vacia (fallthrough tras throw_exception en C) */
    printf("\n[M6] HCL_RegisterWindowClass con clase vacia (fallthrough en reconstruccion C)\n");
    g_mock_throw_count  = 0;
    g_mock_regcls_calls = 0;
    (void)HCL_RegisterWindowClass("", NULL, 0, NULL, NULL, NULL, NULL);
    printf("  throw_calls=%d, RegisterClassA_calls=%d -> %s\n",
           g_mock_throw_count, g_mock_regcls_calls,
           (g_mock_throw_count >= 1 && g_mock_regcls_calls >= 1)
               ? "FALLTHROUGH CONFIRMADO (falta _Noreturn/return tras throw)" : "OK");

    /* M7: HCL_FlushInputMessages normal */
    g_mock_peek_remain = 3;
    uint32_t fl = HCL_FlushInputMessages();
    printf("\n[M7] HCL_FlushInputMessages (3 eventos pendientes) -> ret=%u (OK)\n", fl);

    (void)g_last_cmdline_seen;
    san_print_summary("winmain_and_loop.c");
    san_reset();
    return 0;
}
