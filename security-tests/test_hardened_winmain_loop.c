/**
 * @file test_hardened_winmain_loop.c
 * @brief Suite dinámica estricta (UBSan + Guard-Page MemGuard) para `hardened/winmain_and_loop.c`.
 *
 * @details Valida regresión funcional y verifica con aserciones estrictas que todas las
 * remediaciones (`SEC-10`, `SEC-12`, `SEC-14`, `REC-03`, CWE-835, CWE-457) pasan con
 * 0 traps UBSan, 0 fallos de memoria y 0 fugas de handles/memoria.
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

static char     *g_mock_cmdline        = "\"C:\\PG\\PG.EXE\" /test";
static int       g_mock_getdc_null     = 0;
static int       g_mock_selectpal_fail = 0;
static PG_BOOL   g_mock_getmsg_ret     = 1;
static uint32_t  g_mock_getmsg_id      = 0x000Fu;
static int       g_mock_peek_remain    = 2;
static int       g_mock_peek_infinite  = 0;
static int       g_mock_throw_count    = 0;
static int       g_mock_regcls_calls   = 0;
static int       g_mock_rec_calls      = 0;
static int       g_mock_dispatch_calls = 0;
static int       g_mock_defproc_calls  = 0;
static PG_POINT  g_last_screen_pt      = { 0, 0 };
static int       g_mock_debug_out      = 0;
static int       g_mock_bootstrap_ok   = 0;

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
    if (g_mock_getmsg_ret == (PG_BOOL)-1) return (PG_BOOL)-1;
    if (lpMsg) {
        memset(lpMsg, 0, sizeof(*lpMsg));
        lpMsg->message = g_mock_getmsg_id;
        lpMsg->wParam  = 42;
    }
    return g_mock_getmsg_ret;
}
PG_BOOL pg_imp_PeekMessageA(PG_MSG *lpMsg, PG_HWND hwnd, PG_UINT mn, PG_UINT mx, PG_UINT rm) {
    (void)lpMsg; (void)hwnd; (void)mn; (void)mx; (void)rm;
    if (g_mock_peek_infinite) return 1;
    if (g_mock_peek_remain > 0) { g_mock_peek_remain--; return 1; }
    return 0;
}
PG_BOOL    pg_imp_TranslateMessage(const PG_MSG *m) { (void)m; return 1; }
PG_LRESULT pg_imp_DispatchMessageA(const PG_MSG *m) { (void)m; g_mock_dispatch_calls++; return 0; }
PG_LRESULT pg_imp_DefWindowProcA(PG_HWND h, PG_UINT u, PG_WPARAM w, PG_LPARAM l) {
    (void)h; (void)u; (void)w; (void)l; g_mock_defproc_calls++; return 0;
}
int32_t pg_imp_GetWindowLongA(PG_HWND h, PG_INT idx) { (void)h; (void)idx; return 0x12345678; }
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
PG_INT pg_imp_ReleaseDC(PG_HWND h, PG_HDC hdc) { (void)h; return (PG_INT)mock_DeleteDC((HDC)hdc); }
PG_HPALETTE pg_imp_CreatePalette(const PG_LOGPALETTE256 *p) { return (PG_HPALETTE)mock_CreatePalette((const LOGPALETTE *)p); }
PG_HPALETTE pg_imp_SelectPalette(PG_HDC hdc, PG_HPALETTE hpal, PG_BOOL bg) {
    (void)bg;
    if (!hdc || g_mock_selectpal_fail) return NULL;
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
void        hcl_57d920_class_record(void *r, const void *h) { (void)r; (void)h; g_mock_rec_calls++; }
void        hcl_55b93c_throw_exception(void *e) { (void)e; g_mock_throw_count++; }
uint32_t    hcl_568c73_dispatch_enter_key(void *c, uint32_t f) { (void)c; (void)f; return 1; }
uint8_t     hcl_559150_pane_is_valid(void *p) { return p != NULL ? 1 : 0; }
uint8_t     hcl_584269_check_mouse_capture(PG_HWND h) { (void)h; return 0; }

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[ASSERT-FAIL] %s\n", (msg)); \
        failures++; \
    } \
} while (0)

/**
 * @brief Ejecuta las 21 aserciones estrictas (`CHECK`) sobre `hardened/winmain_and_loop.c`.
 * @return `0` si todas las aserciones y comprobaciones del sanitizador pasan; `1` en caso contrario.
 */
int run_hardened_winmain_tests(void) {
    int failures = 0;
    printf("\n================================================================\n");
    printf("SUITE ENDURECIDA 2: hardened/winmain_and_loop.c\n");
    printf("================================================================\n");
    san_reset();

    /* M1: Regresión funcional de arranque normal */
    g_mock_getdc_null = 0;
    g_mock_selectpal_fail = 0;
    g_mock_bootstrap_ok = 0;
    g_mock_cmdline = "\"C:\\PG\\PG.EXE\" -fullscreen";
    int32_t rc = WinMainCRTStartup();
    CHECK(rc == 0 && g_mock_bootstrap_ok == 1, "M1: arranque normal WinMainCRTStartup -> PG_WinMain");

    /* M2a (SEC-10): GetDC(NULL) == NULL -> retorna 0 sin fugar HPALETTE ni handles inválidos */
    g_mock_getdc_null = 1;
    g_mock_debug_out = 0;
    uint32_t pal_rc = hPalette_ClearSystemPalette();
    CHECK(pal_rc == 0u && g_mock_debug_out == 1, "M2a: ClearSystemPalette retorna 0 y loggea si GetDC==NULL");
    g_mock_getdc_null = 0;

    /* M2b (SEC-10): SelectPalette falla devolviendo NULL -> created_pal sigue liberándose con DeleteObject */
    g_mock_selectpal_fail = 1;
    (void)hPalette_ClearSystemPalette();
    g_mock_selectpal_fail = 0;

    /* M3 (SEC-12): GetMessageA tri-estado (-1 error, 0 WM_QUIT, >0 mensaje) */
    g_mock_getmsg_ret = (PG_BOOL)-1;
    g_mock_dispatch_calls = 0;
    uint32_t m_err = HCL_App_ProcessMessage(NULL);
    CHECK(m_err == 0u && g_mock_dispatch_calls == 0, "M3a: GetMessageA==-1 retorna 0 y no despacha");

    g_mock_getmsg_ret = 1;
    uint32_t m_ok = HCL_App_ProcessMessage(NULL);
    CHECK(m_ok == 1u && g_mock_dispatch_calls == 1, "M3b: GetMessageA>0 despacha mensaje normalmente");

    g_mock_getmsg_ret = 0;
    uint32_t m_quit = HCL_App_ProcessMessage(NULL);
    CHECK(m_quit == 1u && g_mock_dispatch_calls == 1, "M3c: GetMessageA==0 (WM_QUIT) procesado sin despachar");

    /* M4 (SEC-14): Coordenadas negativas multimonitor + extremos int16_t */
    PG_LPARAM neg_coords = (PG_LPARAM)0xFFECFFF6u; /* (-10, -20) */
    (void)HCL_MainWndProc((PG_HWND)(uintptr_t)0x500100UL, 0x0084u, 0, neg_coords);
    CHECK(g_last_screen_pt.x == -10 && g_last_screen_pt.y == -20, "M4a: coordenadas (-10, -20) con extension de signo");
    PG_LPARAM ext_coords = (PG_LPARAM)0x7FFF8000u; /* (-32768, 32767) */
    (void)HCL_MainWndProc((PG_HWND)(uintptr_t)0x500100UL, 0x0020u, 0, ext_coords);
    CHECK(g_last_screen_pt.x == -32768 && g_last_screen_pt.y == 32767, "M4b: extremos int16 (-32768, 32767)");
    CHECK(HCL_MainWndProc(NULL, 0x000Fu, 0, 0) == 0, "M4c: hwnd==NULL retorna 0 seguro");
    CHECK(HCL_MainWndProc((PG_HWND)(uintptr_t)0x500100UL, 0x0014u, 0, 0) == 1, "M4d: WM_ERASEBKGND retorna 1");

    /* M5: Líneas de comando malformadas */
    char mbcs_trunc[] = { '"', (char)0x81, '\0' };
    char *cases[] = { NULL, "", "\"\"", "\"unterminated", mbcs_trunc };
    for (int i = 0; i < 5; i++) {
        g_mock_cmdline = cases[i];
        (void)WinMainCRTStartup();
    }

    /* M6 (REC-03): HCL_RegisterWindowClass sin fallthrough + HCL_CreateMainWindow_Core */
    g_mock_throw_count = 0;
    g_mock_regcls_calls = 0;
    g_mock_rec_calls = 0;
    uint32_t r_empty = HCL_RegisterWindowClass("", (void *)(uintptr_t)0x1, 0, NULL, NULL, NULL, NULL);
    CHECK(r_empty == 0u && g_mock_throw_count == 1 && g_mock_regcls_calls == 0 && g_mock_rec_calls == 0,
          "M6a: clase vacia no cae en fallthrough hacia RegisterClassA");
    uint32_t r_nullfn = HCL_RegisterWindowClass("HCLWindow", NULL, 0, NULL, NULL, NULL, NULL);
    CHECK(r_nullfn == 0u && g_mock_regcls_calls == 0, "M6b: lpfnWndProc==NULL rechazado sin fallthrough");
    PG_HWND w_bad = HCL_CreateMainWindow_Core("HCLWindow", 0, 0, 0, -5, 100, NULL, NULL);
    CHECK(w_bad == NULL, "M6c: dimensiones negativas invalidas rechazadas");
    PG_HWND w_ok = HCL_CreateMainWindow_Core("HCLWindow", 0, 0, 0, 640, 480, NULL, NULL);
    CHECK(w_ok != NULL && g_mock_regcls_calls == 1 && g_mock_rec_calls == 1, "M6d: creacion de ventana valida OK");

    /* M7 (CWE-835): HCL_FlushInputMessages normal + acotado ante cola infinita */
    g_mock_peek_infinite = 0;
    g_mock_peek_remain = 5;
    CHECK(HCL_FlushInputMessages() == 0u, "M7a: drenado normal retorna 0");
    g_mock_peek_infinite = 1;
    CHECK(HCL_FlushInputMessages() == 1u, "M7b: cola infinita corta limpiamente al limite defensivo");
    g_mock_peek_infinite = 0;

    SanitizerReport rep;
    san_get_report(&rep);
    san_print_summary("hardened/winmain_and_loop.c");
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
