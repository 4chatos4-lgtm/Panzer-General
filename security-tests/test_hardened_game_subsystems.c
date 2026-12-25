/**
 * @file test_hardened_game_subsystems.c
 * @brief Suite dinámica estricta (UBSan + Guard-Page MemGuard) para `hardened/game_subsystems.c`.
 *
 * @details Valida regresión funcional y verifica con aserciones estrictas la remediación de
 * `SEC-01`, `SEC-03`, `SEC-04`, `SEC-08`, `SEC-09`, `SEC-10`, `SEC-11` y `REC-02` con
 * 0 traps UBSan, 0 faults, 0 overflows y 0 fugas de memoria/handles.
 */

#include "include/win32_wing_mock.h"

typedef uint32_t PG_BOOL;
typedef uint32_t PG_DWORD;
typedef uint32_t PG_UINT;
typedef int32_t  PG_INT;
typedef void    *PG_HANDLE;
typedef void    *PG_HWND;
typedef void    *PG_HDC;
typedef void    *PG_HBITMAP;
typedef void    *PG_HPALETTE;

#pragma pack(push, 1)
typedef struct pg_equipment_record {
    char     name[20];
    uint32_t unitClass;
    uint8_t  attackStats[4];
    uint8_t  defenseStats[3];
    uint32_t targetType;
    uint16_t flags;
    uint8_t  initiative;
    uint8_t  range;
    uint8_t  spotRange;
    uint8_t  moveMedium;
    uint8_t  moveMode;
    uint8_t  maxMove;
    uint8_t  maxFuel;
    uint8_t  maxAmmo;
    uint8_t  maxStrength;
    uint8_t  prestigeValue;
    uint8_t  prestigeMultiple;
    uint16_t shape;
    uint16_t animShape;
    uint8_t  month;
    uint8_t  year;
    uint8_t  decay;
    uint8_t  transportable;
} PG_EQUIPMENT_RECORD;
#pragma pack(pop)

typedef struct pg_bitmapinfo_256 {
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
    struct { uint8_t rgbBlue, rgbGreen, rgbRed, rgbReserved; } bmiColors[256];
} PG_BITMAPINFO_256;

typedef struct pg_wing_surface {
    PG_BITMAPINFO_256 dib_info;
    PG_HBITMAP        hBitmap;
    PG_HBITMAP        hOldBitmap;
    PG_HDC            hWinGDC;
    uint8_t          *pBits;
    uint8_t          *pBitsBase;
    int32_t           stride;
    int32_t           orientation;
} PG_WING_SURFACE;

typedef struct pg_pal_entry { uint8_t peRed, peGreen, peBlue, peFlags; } PG_PAL_ENTRY;

typedef struct pg_combat_result {
    uint8_t  kills;
    uint8_t  suppression;
    uint16_t attacker_xp;
    uint16_t defender_xp;
    uint8_t  recon_heavy_suppression;
} PG_COMBAT_RESULT;

typedef struct pg_waveformatex {
    uint16_t wFormatTag, nChannels;
    uint32_t nSamplesPerSec, nAvgBytesPerSec;
    uint16_t nBlockAlign, wBitsPerSample, cbSize;
} PG_WAVEFORMATEX;

typedef struct pg_mci_open_parms {
    uintptr_t   dwCallback;
    uint32_t    wDeviceID;
    const char *lpstrDeviceType, *lpstrElementName, *lpstrAlias;
    uint32_t    dwStyle;
    PG_HWND     hWndParent;
} PG_MCI_OPEN_PARMS;

typedef struct pg_mci_play_parms { uintptr_t dwCallback; uint32_t dwFrom, dwTo; } PG_MCI_PLAY_PARMS;

typedef struct pg_midi_player {
    uint8_t is_playing; uint32_t device_id; uint32_t last_error;
    char error_text[128]; char track_path[260];
    PG_MCI_OPEN_PARMS open_parms; PG_MCI_PLAY_PARMS play_parms;
    uint8_t muted; PG_HWND notify_hwnd;
} PG_MIDI_PLAYER;

typedef struct pg_win_movie {
    char error_buf[256];
    uint32_t last_error;
    uint32_t device_id;
    uint32_t is_playing;
    uint32_t is_open;
    uint32_t is_ready;
    PG_HWND  movie_hwnd;
    PG_HWND  parent_hwnd;
    const char *avi_path;
    char     alias[32];
} PG_WIN_MOVIE;

extern uint32_t         PG_LoadEquipmentDB(void);
extern void             PG_DumpEquipmentDB(void);
extern uint32_t         PG_LoadMapNames(void);
extern void             PG_FreeMapNames(void);
extern uint16_t         PG_LoadScenarioStats(void);
extern PG_WING_SURFACE *WinG_InitDibSurface(PG_WING_SURFACE *surf, int32_t width, int32_t height, uint16_t bpp, const PG_PAL_ENTRY *opt_palette);
extern void             WinG_DestroyDibSurface(PG_WING_SURFACE *surf);
extern void             hNativeOffScreenCanvas_SyncPalette(PG_HDC hWinGDC, PG_HPALETTE hPal);
extern PG_BOOL          HCL_BlitSurface(PG_HDC dst_dc, uint8_t dst_is_wing, PG_HDC src_dc, uint8_t src_is_wing, int32_t dst_x, int32_t dst_y, int32_t w, int32_t h, int32_t src_x, int32_t src_y);
extern PG_COMBAT_RESULT PG_ResolveCombatFire(uint8_t atk_str, uint8_t atk, uint8_t def, uint8_t def_str, uint8_t def_lost, int16_t supp_th, int16_t kill_th, uint8_t is_recon);
extern uint8_t          PG_GetWaveOutVolumePercent(void);
extern void             PG_MidiClose(PG_MIDI_PLAYER *player);
extern uint32_t         PG_MidiPlayTrack(PG_MIDI_PLAYER *player);
extern void             hWinMovie_Close(PG_WIN_MOVIE *movie);
extern uint32_t         hWinMovie_Open(PG_WIN_MOVIE *movie);

/* --- Mock FS --- */
static const uint8_t *g_vfile_data = NULL;
static size_t         g_vfile_len  = 0;
static size_t         g_vfile_pos  = 0;
static int            g_vfile_open = 0;

static void vfile_set(const uint8_t *data, size_t len) {
    g_vfile_data = data; g_vfile_len = len; g_vfile_pos = 0; g_vfile_open = 0;
}

PG_BOOL hcl_file_open(void *f, const char *fn, uint32_t m) {
    (void)f; (void)fn; (void)m;
    if (!g_vfile_data) return 0;
    g_vfile_pos = 0; g_vfile_open = 1; return 1;
}
size_t hcl_file_read(void *f, void *dst, size_t elem_size, size_t count) {
    (void)f;
    if (!g_vfile_open || !dst || elem_size == 0) return 0;
    size_t want = elem_size * count;
    size_t avail = (g_vfile_pos < g_vfile_len) ? (g_vfile_len - g_vfile_pos) : 0;
    size_t n = (want <= avail) ? want : avail;
    if (n > 0) { memcpy(dst, g_vfile_data + g_vfile_pos, n); g_vfile_pos += n; }
    return n / elem_size;
}
void hcl_file_close(void *f) { (void)f; g_vfile_open = 0; }

static int g_alloc_zero_returns_null = 0;
static int g_err_throws              = 0;
static int g_dump_overread_detected  = 0;
static int g_dump_first_prestige     = -1;

void *pg_alloc_array(uint32_t count, uint32_t elem_size) {
    if (count == 0 && g_alloc_zero_returns_null) return NULL;
    return guard_alloc((size_t)count * (size_t)elem_size, "pg_alloc_array");
}
void pg_free_array(void *ptr) { guard_free(ptr); }
void pg_throw_error(void *e) { (void)e; g_err_throws++; }

void pg_debug_printf(const char *fmt, ...) {
    char tmp[256];
    va_list ap; va_start(ap, fmt); vsnprintf(tmp, sizeof(tmp), fmt, ap); va_end(ap);
    if (strncmp(tmp, "Equipment (0):", 14) == 0 && strlen(tmp) > 38) g_dump_overread_detected++;
    if (strncmp(tmp, "( 0)  ", 6) == 0 && strlen(tmp) > 22) g_dump_overread_detected++;
    if (g_dump_first_prestige == -1 && strstr(tmp, "prestigeValue:") != NULL) {
        const char *p = strstr(tmp, "prestigeValue:") + 14;
        int val = 0;
        while (*p == ' ') p++;
        while (*p >= '0' && *p <= '9') { val = val * 10 + (*p - '0'); p++; }
        g_dump_first_prestige = val;
    }
}
uint8_t pg_4015f0_read_console_choice(void) { return 0; }

/* --- Mocks WinG / GDI --- */
static int g_recommend_top_down   = 1;
static int g_fail_create_bitmap   = 0;
static int g_pal_entries_to_fill  = 256;
static uint32_t g_last_colortable_count = 0;
static int g_colortable_uninit_found = 0;

PG_BOOL pg_imp_WinGRecommendDIBFormat(PG_BITMAPINFO_256 *p) {
    if (!p) return 0;
    memset(p, 0, sizeof(BITMAPINFOHEADER));
    p->biSize = 0x28; p->biWidth = 1; p->biHeight = g_recommend_top_down ? -1 : 1;
    p->biPlanes = 1; p->biBitCount = 8;
    return 1;
}
PG_HDC pg_imp_WinGCreateDC(void) { return (PG_HDC)mock_WinGCreateDC(); }
PG_HBITMAP pg_imp_WinGCreateBitmap(PG_HDC hdc, const PG_BITMAPINFO_256 *h, void **ppBits) {
    if (g_fail_create_bitmap) return NULL;
    return (PG_HBITMAP)mock_WinGCreateBitmap((HDC)hdc, (const BITMAPINFO *)h, ppBits);
}
PG_UINT pg_imp_WinGSetDIBColorTable(PG_HDC hdc, PG_UINT st, PG_UINT cnt, const void *p) {
    g_last_colortable_count = cnt;
    if (p && cnt > 16 && g_pal_entries_to_fill == 16) {
        const uint8_t *b = (const uint8_t *)p;
        for (uint32_t i = 16 * 4; i < cnt * 4; i += 4) {
            if (b[i] != 0 || b[i+1] != 0 || b[i+2] != 0) { g_colortable_uninit_found++; break; }
        }
    }
    return mock_WinGSetDIBColorTable((HDC)hdc, st, cnt, (const RGBQUAD *)p);
}
PG_BOOL pg_imp_WinGBitBlt(PG_HDC d, PG_INT x, PG_INT y, PG_INT w, PG_INT h, PG_HDC s, PG_INT sx, PG_INT sy) {
    return (PG_BOOL)mock_WinGBitBlt((HDC)d, x, y, w, h, (HDC)s, sx, sy);
}
PG_BOOL pg_imp_BitBlt(PG_HDC d, PG_INT x, PG_INT y, PG_INT w, PG_INT h, PG_HDC s, PG_INT sx, PG_INT sy, PG_DWORD r) {
    (void)r; return (PG_BOOL)mock_WinGBitBlt((HDC)d, x, y, w, h, (HDC)s, sx, sy);
}
PG_HANDLE pg_imp_SelectObject(PG_HDC hdc, PG_HANDLE obj) { return (PG_HANDLE)mock_SelectObject((HDC)hdc, (HGDIOBJ)obj); }
PG_BOOL   pg_imp_DeleteDC_sub(PG_HDC hdc) { return (PG_BOOL)mock_DeleteDC((HDC)hdc); }
PG_BOOL   pg_imp_DeleteObject_sub(PG_HANDLE obj) { return (PG_BOOL)mock_DeleteObject((HGDIOBJ)obj); }
PG_HDC    pg_imp_GetDC_sub(PG_HWND hw) { (void)hw; return (PG_HDC)mock_WinGCreateDC(); }
PG_INT    pg_imp_ReleaseDC_sub(PG_HWND hw, PG_HDC dc) { (void)hw; return (PG_INT)mock_DeleteDC((HDC)dc); }
PG_UINT   pg_imp_GetSystemPaletteEntries_sub(PG_HDC dc, PG_UINT st, PG_UINT cnt, PG_PAL_ENTRY *e) {
    (void)dc; (void)st; if (e) memset(e, 0, (size_t)cnt * sizeof(PG_PAL_ENTRY)); return cnt;
}
PG_UINT pg_imp_GetPaletteEntries_sub(PG_HPALETTE hp, PG_UINT st, PG_UINT cnt, PG_PAL_ENTRY *e) {
    (void)hp; (void)st;
    int n = (g_pal_entries_to_fill < (int)cnt) ? g_pal_entries_to_fill : (int)cnt;
    if (e && n > 0) memset(e, 0, (size_t)n * sizeof(PG_PAL_ENTRY));
    return (PG_UINT)n;
}
void pg_imp_OutputDebugStringA_sub(const char *s) { (void)s; }

/* --- Mock RNG & WINMM --- */
static uint16_t g_mock_rng_val   = 128;
static int      g_wave_open_fail = 0;
static uint32_t g_wave_vol       = 0xFFFF7FFFu;
static int      g_mci_open_fail  = 0;
static uint32_t g_mci_next_id    = 1;
static int      g_mci_open_devs  = 0;
static int      g_mci_long_err   = 0;
static intptr_t g_last_wnd_ptr   = 0;

uint16_t pg_58f4e7_rand(void) { return g_mock_rng_val; }
void pg_403148_add_unit_xp(uint32_t x, uint32_t s) { (void)x; (void)s; }
void pg_403030_show_combat_banner(void *w, uint32_t a, uint32_t b, uint32_t f, const char *m) { (void)w;(void)a;(void)b;(void)f;(void)m; }

uint32_t pg_imp_waveOutOpen(PG_HANDLE *phwo, uint32_t dev, const PG_WAVEFORMATEX *wfx, uintptr_t cb, uintptr_t inst, uint32_t fl) {
    (void)dev; (void)wfx; (void)cb; (void)inst; (void)fl;
    if (g_wave_open_fail) return 1;
    if (phwo) *phwo = (PG_HANDLE)mock_WinGCreateDC();
    return 0;
}
uint32_t pg_imp_waveOutGetVolume(PG_HANDLE hwo, uint32_t *v) { (void)hwo; if (v) *v = g_wave_vol; return 0; }
uint32_t pg_imp_waveOutClose(PG_HANDLE hwo) { return mock_DeleteDC((HDC)hwo) ? 0u : 1u; }
uint32_t pg_imp_mciSendCommandA(uint32_t dev, uint32_t msg, uint32_t fl, void *param) {
    (void)dev; (void)fl;
    if (msg == 0x0803u) {
        if (g_mci_open_fail) return 275u;
        PG_MCI_OPEN_PARMS *op = (PG_MCI_OPEN_PARMS *)param;
        if (op) op->wDeviceID = g_mci_next_id++;
        g_mci_open_devs++;
        return 0;
    }
    if (msg == 0x0804u) {
        if (g_mci_open_devs > 0) g_mci_open_devs--;
        return 0;
    }
    return 0;
}
PG_BOOL pg_imp_mciGetErrorStringA(uint32_t err, char *buf, uint32_t cch) {
    (void)err;
    if (!buf || cch == 0) return 0;
    if (g_mci_long_err) { memset(buf, 'E', cch - 1); buf[cch - 1] = '\0'; }
    else { snprintf(buf, cch, "MCI error %u", err); }
    return 1;
}
PG_INT   pg_imp_MessageBoxA_sub(PG_HWND h, const char *t, const char *c, uint32_t ty) { (void)h;(void)t;(void)c;(void)ty; return 1; }
intptr_t pg_imp_SetWindowLongPtrA_sub(PG_HWND h, int32_t idx, intptr_t val) { (void)h; (void)idx; g_last_wnd_ptr = val; return 0; }
PG_BOOL  pg_imp_MoveWindow_sub(PG_HWND h, int32_t x, int32_t y, int32_t w, int32_t hi, PG_BOOL r) { (void)h;(void)x;(void)y;(void)w;(void)hi;(void)r; return 1; }
PG_BOOL  pg_imp_InvalidateRect_sub(PG_HWND h, const void *r, PG_BOOL e) { (void)h;(void)r;(void)e; return 1; }
PG_BOOL  pg_imp_UpdateWindow_sub(PG_HWND h) { (void)h; return 1; }

static void dirty_stack_region(void) {
    volatile uint8_t junk[2048];
    for (size_t i = 0; i < sizeof(junk); i++) junk[i] = 0xAA;
}

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[ASSERT-FAIL] %s\n", (msg)); \
        failures++; \
    } \
} while (0)

/**
 * @brief Ejecuta las 37 aserciones estrictas (`CHECK`) sobre `hardened/game_subsystems.c`.
 * @return `0` si todas las aserciones y comprobaciones del sanitizador pasan; `1` en caso contrario.
 */
int run_hardened_subsystems_tests(void) {
    int failures = 0;
    printf("\n================================================================\n");
    printf("SUITE ENDURECIDA 3: hardened/game_subsystems.c\n");
    printf("================================================================\n");
    san_reset();

    /* G1 (REC-02): Layout binario exacto 56 B y targetType @ 0x1f */
    CHECK(sizeof(PG_EQUIPMENT_RECORD) == 56u, "G1a: sizeof(PG_EQUIPMENT_RECORD)==56");
    CHECK(offsetof(PG_EQUIPMENT_RECORD, targetType) == 0x1fu, "G1b: offsetof(targetType)==0x1f");

    /* G2 (SEC-01/08/09/11): PANZEQUP.EQP valido, >450, 32768, truncado, name sin NUL */
    uint8_t eqp_ok[2 + 50];
    memset(eqp_ok, 0, sizeof(eqp_ok));
    eqp_ok[0] = 1; eqp_ok[1] = 0; /* count=1 */
    memset(eqp_ok + 2, 'A', 20);  /* sin NUL */
    eqp_ok[2 + 0x14] = 12;        /* naval -> normalizado a prestigeValue=1 */
    eqp_ok[2 + 0x28] = 99;
    vfile_set(eqp_ok, sizeof(eqp_ok));
    CHECK(PG_LoadEquipmentDB() == 1u, "G2a: PANZEQUP valido carga OK");
    g_dump_overread_detected = 0;
    g_dump_first_prestige = -1;
    PG_DumpEquipmentDB();
    CHECK(g_dump_first_prestige == 1, "G2b: normalizacion prestigeValue naval=1 funciona");
    CHECK(g_dump_overread_detected == 0, "G2c: DumpEquipmentDB sin over-read en name[20]");

    /* count = 451 (>450) y count = 32768 -> rechazados */
    eqp_ok[0] = 0xc3; eqp_ok[1] = 0x01; /* 451 */
    vfile_set(eqp_ok, sizeof(eqp_ok));
    CHECK(PG_LoadEquipmentDB() == 0u, "G2d: count=451 rechazado (SEC-01)");
    eqp_ok[0] = 0x00; eqp_ok[1] = 0x80; /* 32768 */
    vfile_set(eqp_ok, sizeof(eqp_ok));
    CHECK(PG_LoadEquipmentDB() == 0u, "G2e: count=32768 rechazado (SEC-01/11)");

    /* truncado (count=2 pero solo 1 registro) -> rechazado */
    eqp_ok[0] = 2; eqp_ok[1] = 0;
    vfile_set(eqp_ok, sizeof(eqp_ok));
    CHECK(PG_LoadEquipmentDB() == 0u, "G2f: PANZEQUP truncado rechazado (SEC-09)");

    /* G3 (SEC-08/09/10): MAPNAMES.STR doble recarga sin fuga, count=0 valido, truncado sin fuga */
    uint8_t map_buf[2 + 40];
    memset(map_buf, 'M', sizeof(map_buf));
    map_buf[0] = 2; map_buf[1] = 0;
    vfile_set(map_buf, sizeof(map_buf));
    CHECK(PG_LoadMapNames() == 1u, "G3a: MAPNAMES carga 1 OK");
    vfile_set(map_buf, sizeof(map_buf));
    CHECK(PG_LoadMapNames() == 1u, "G3b: MAPNAMES recarga 2 libera previo (SEC-10)");

    uint8_t map_trunc[2 + 10];
    map_trunc[0] = 2; map_trunc[1] = 0;
    vfile_set(map_trunc, sizeof(map_trunc));
    CHECK(PG_LoadMapNames() == 0u, "G3c: MAPNAMES truncado rechazado sin fuga");

    uint8_t map_zero[2] = { 0, 0 };
    g_alloc_zero_returns_null = 1;
    g_err_throws = 0;
    vfile_set(map_zero, 2);
    CHECK(PG_LoadMapNames() == 1u && g_err_throws == 0, "G3d: MAPNAMES count=0 aceptado sin error falso");
    g_alloc_zero_returns_null = 0;
    PG_FreeMapNames();

    /* G4 (SEC-08/09): SCENSTAT.BIN sin NUL acotado a 14 B + truncado rechazado */
    uint8_t scen_buf[0x1b58];
    memset(scen_buf, 0, sizeof(scen_buf));
    scen_buf[0] = 1;
    memset(&scen_buf[0x28], 'Z', 40);
    vfile_set(scen_buf, sizeof(scen_buf));
    g_dump_overread_detected = 0;
    (void)PG_LoadScenarioStats();
    CHECK(g_dump_overread_detected == 0, "G4a: SCENSTAT %.14s sin over-read (SEC-08)");
    vfile_set(scen_buf, 100);
    CHECK(PG_LoadScenarioStats() == 0u, "G4b: SCENSTAT truncado rechazado (SEC-09)");

    /* G5 (SEC-04/10): WinG_InitDibSurface limites extremos + normal + fallo CreateBitmap */
    PG_WING_SURFACE surf;
    CHECK(WinG_InitDibSurface(NULL, 64, 64, 8, NULL) == NULL, "G5a: surf==NULL seguro");
    g_recommend_top_down = 1;
    CHECK(WinG_InitDibSurface(&surf, 64, INT32_MIN, 8, NULL) == NULL, "G5b: height=INT32_MIN rechazado sin UBSan");
    CHECK(WinG_InitDibSurface(&surf, 32768, 2, 8, NULL) == NULL, "G5c: width=32768 (>16384) rechazado sin truncado");
    CHECK(WinG_InitDibSurface(&surf, 0, 10, 8, NULL) == NULL, "G5d: width=0 rechazado");

    g_fail_create_bitmap = 1;
    CHECK(WinG_InitDibSurface(&surf, 640, 480, 8, NULL) == NULL, "G5e: fallo WinGCreateBitmap libera hWinGDC sin fuga");
    g_fail_create_bitmap = 0;

    g_recommend_top_down = 0; /* bottom-up valido */
    CHECK(WinG_InitDibSurface(&surf, 640, 480, 8, NULL) == &surf, "G5f: superficie 640x480 bottom-up valida OK");
    CHECK(surf.stride == -640 && surf.pBits == surf.pBitsBase + (ptrdiff_t)479 * 640, "G5g: stride y pBits exactos");
    CHECK(HCL_BlitSurface(surf.hWinGDC, 0, surf.hWinGDC, 1, 0, 0, 640, 480, 0, 0) == 1u, "G5h: HCL_BlitSurface valido OK");
    CHECK(HCL_BlitSurface(NULL, 0, surf.hWinGDC, 1, 0, 0, 10, 10, 0, 0) == 0u, "G5i: HCL_BlitSurface NULL rechazado");
    WinG_DestroyDibSurface(&surf);

    /* G6 (SEC-09): SyncPalette con paleta corta de 16 entradas no envia basura de pila */
    PG_HDC wdc = pg_imp_WinGCreateDC();
    g_pal_entries_to_fill = 16;
    g_last_colortable_count = 0;
    g_colortable_uninit_found = 0;
    dirty_stack_region();
    hNativeOffScreenCanvas_SyncPalette(wdc, (PG_HPALETTE)(uintptr_t)0x900100UL);
    CHECK(g_last_colortable_count == 16u && g_colortable_uninit_found == 0,
          "G6: SyncPalette usa conteo real (16) sin leer pila sin inicializar");
    mock_DeleteDC((HDC)wdc);

    /* G7 (SEC-11): PG_ResolveCombatFire sin wraparound uint8_t */
    g_mock_rng_val = 128; /* roll=11 */
    PG_COMBAT_RESULT cr = PG_ResolveCombatFire(130, 10, 10, 20, 0, 5, 15, 0);
    CHECK(cr.kills == 0u && cr.suppression == 130u, "G7a: 130 disparos supresion -> suppression==130 sin wraparound");
    PG_COMBAT_RESULT cr_sat = PG_ResolveCombatFire(200, 10, 10, 20, 0, 5, 15, 1);
    CHECK(cr_sat.suppression == 255u && cr_sat.recon_heavy_suppression == 1u, "G7b: saturacion segura a UINT8_MAX (255)");
    PG_COMBAT_RESULT cr_ok = PG_ResolveCombatFire(10, 15, 5, 10, 0, 10, 12, 0);
    CHECK(cr_ok.kills == 10u && cr_ok.attacker_xp == 10u && cr_ok.defender_xp == 20u, "G7c: regresion funcional combate 1d20 OK");

    /* G8 (SEC-03 + SEC-10): WaveOut + MIDI re-entrada sin fuga + AVI error largo sin corrupcion */
    g_wave_open_fail = 0; g_wave_vol = 0xFFFF7FFFu;
    CHECK(PG_GetWaveOutVolumePercent() == 49u, "G8a: WaveOut normal 49%");
    g_wave_open_fail = 1;
    CHECK(PG_GetWaveOutVolumePercent() == 50u, "G8b: WaveOut fallback 50%");

    PG_MIDI_PLAYER midi;
    memset(&midi, 0, sizeof(midi));
    strcpy(midi.track_path, "MUSIC\\TRACK0.MID");
    g_mci_open_fail = 0;
    g_mci_open_devs = 0;
    CHECK(PG_MidiPlayTrack(&midi) == 1u && g_mci_open_devs == 1, "G8c: MIDI 1 abierto");
    CHECK(PG_MidiPlayTrack(&midi) == 1u && g_mci_open_devs == 1, "G8d: MIDI re-entrada cierra dispositivo previo (SEC-10)");
    PG_MidiClose(&midi);
    CHECK(g_mci_open_devs == 0, "G8e: PG_MidiClose cierra limpiamente");

    PG_WIN_MOVIE movie;
    memset(&movie, 0, sizeof(movie));
    movie.is_ready   = 1u;
    movie.device_id  = 0x11223344u;
    movie.is_playing = 0x55667788u;
    movie.avi_path   = "MOVIES\\001.MOV";
    g_mci_open_fail  = 1;
    g_mci_long_err   = 1;
    CHECK(hWinMovie_Open(&movie) == 0u, "G8f: AVI error MCI retorna 0");
    CHECK(movie.last_error == 275u && movie.device_id == 0x11223344u && movie.is_playing == 0x55667788u,
          "G8g: error MCI largo NO corrompe campos adyacentes de PG_WIN_MOVIE (SEC-03)");
    CHECK(movie.error_buf[255] == '\0' && strstr(movie.error_buf, " -- MCI_OPEN\n") != NULL,
          "G8h: error_buf NUL-terminado y conserva sufijo -- MCI_OPEN");

    g_mci_open_fail = 0;
    movie.is_ready = 1u;
    movie.parent_hwnd = (PG_HWND)(uintptr_t)0x700100UL;
    CHECK(hWinMovie_Open(&movie) == 1u && g_last_wnd_ptr == (intptr_t)&movie && g_mci_open_devs == 1,
          "G8i: AVI apertura valida pasa puntero completo 64-bit");
    hWinMovie_Close(&movie);
    CHECK(g_mci_open_devs == 0, "G8j: hWinMovie_Close cierra limpiamente");

    SanitizerReport rep;
    san_get_report(&rep);
    san_print_summary("hardened/game_subsystems.c");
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
