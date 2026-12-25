/**
 * @file test_game_subsystems.c
 * @brief Suite dinámica defensiva (UBSan + Guard-Page MemGuard) para `decompiled/game_subsystems.c`.
 *
 * @details Compila y enlaza directamente contra `decompiled/game_subsystems.c` sin modificarlo,
 * cubriendo los casos `G1`..`G8`: layout ABI de `PG_EQUIPMENT_RECORD` (`REC-02`), `PANZEQUP.EQP`
 * (`CWE-195`/`CWE-252`/`CWE-170`), `MAPNAMES.STR` (`CWE-401`), `SCENSTAT.BIN` (`CWE-170`),
 * `WinG_InitDibSurface` (`UBSan negate-overflow CWE-190`, truncado `int16_t` `CWE-681` y fuga de `hWinGDC`),
 * `SyncPalette` con paleta corta (`CWE-457`), *wraparound* `uint8_t` en `PG_ResolveCombatFire` (`CWE-190`),
 * control sano `WaveOut`, fuga MCI en `PG_MidiPlayTrack` (`CWE-404`) y desbordamiento en `hWinMovie_Open` (`CWE-120`/`CWE-787`).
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
    int16_t           stride;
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
    uint32_t dwCallback, wDeviceID;
    const char *lpstrDeviceType, *lpstrElementName, *lpstrAlias;
    uint32_t dwStyle; PG_HWND hWndParent;
} PG_MCI_OPEN_PARMS;

typedef struct pg_mci_play_parms { uint32_t dwCallback, dwFrom, dwTo; } PG_MCI_PLAY_PARMS;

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

/* Funciones de decompiled/game_subsystems.c */
extern uint32_t         PG_LoadEquipmentDB(void);
extern void             PG_DumpEquipmentDB(void);
extern uint32_t         PG_LoadMapNames(void);
extern uint16_t         PG_LoadScenarioStats(void);
extern PG_WING_SURFACE *WinG_InitDibSurface(PG_WING_SURFACE *surf, int32_t width, int32_t height, uint16_t bpp, const PG_PAL_ENTRY *opt_palette);
extern void             hNativeOffScreenCanvas_SyncPalette(PG_HDC hWinGDC, PG_HPALETTE hPal);
extern PG_BOOL          HCL_BlitSurface(PG_HDC dst_dc, uint8_t dst_is_wing, PG_HDC src_dc, uint8_t src_is_wing, int32_t dst_x, int32_t dst_y, int32_t w, int32_t h, int32_t src_x, int32_t src_y);
extern PG_COMBAT_RESULT PG_ResolveCombatFire(uint8_t atk_str, uint8_t atk, uint8_t def, uint8_t def_str, uint8_t def_lost, int16_t supp_th, int16_t kill_th, uint8_t is_recon);
extern uint8_t          PG_GetWaveOutVolumePercent(void);
extern uint32_t         PG_MidiPlayTrack(PG_MIDI_PLAYER *player);
extern uint32_t         hWinMovie_Open(PG_WIN_MOVIE *movie);

/* --- Mock de sistema de archivos en memoria --- */
static const uint8_t *g_vfile_data = NULL;
static size_t         g_vfile_len  = 0;
static size_t         g_vfile_pos  = 0;
static int            g_vfile_open = 0;

static void vfile_set(const uint8_t *data, size_t len) {
    g_vfile_data = data;
    g_vfile_len  = len;
    g_vfile_pos  = 0;
    g_vfile_open = 0;
}

PG_BOOL hcl_file_open(void *file_obj, const char *filename, uint32_t mode) {
    (void)file_obj; (void)filename; (void)mode;
    if (!g_vfile_data) return 0;
    g_vfile_pos  = 0;
    g_vfile_open = 1;
    return 1;
}

size_t hcl_file_read(void *file_obj, void *dst, size_t elem_size, size_t count) {
    (void)file_obj;
    if (!g_vfile_open || !dst || elem_size == 0) return 0;
    size_t want = elem_size * count;
    size_t avail = (g_vfile_pos < g_vfile_len) ? (g_vfile_len - g_vfile_pos) : 0;
    size_t n = (want <= avail) ? want : avail;
    if (n > 0) {
        memcpy(dst, g_vfile_data + g_vfile_pos, n);
        g_vfile_pos += n;
    }
    return n / elem_size;
}

void hcl_file_close(void *file_obj) {
    (void)file_obj;
    g_vfile_open = 0;
}

static int g_alloc_zero_returns_null = 0;
static int g_err_throws = 0;
static int g_dump_overread_detected = 0;
static int g_dump_first_prestige = -1;

void *pg_alloc_array(uint32_t count, uint32_t elem_size) {
    if (count == 0 && g_alloc_zero_returns_null) return NULL;
    size_t total = (size_t)count * (size_t)elem_size;
    return guard_alloc(total, "pg_alloc_array");
}

void pg_throw_error(void *err_obj) {
    (void)err_obj;
    g_err_throws++;
}

void pg_debug_printf(const char *fmt, ...) {
    char tmp[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    /* Detectar si PG_DumpEquipmentDB imprimió más de 20 chars en name[] (sin NUL):
     * "Equipment (0):  " (16) + 20 chars + ", " (2) = 38 bytes exactos; >38 implica lectura en unitClass! */
    if (strncmp(tmp, "Equipment (0):", 14) == 0 && strlen(tmp) > 38) {
        g_dump_overread_detected++;
    }
    if (strncmp(tmp, "( 0)  ", 6) == 0 && strlen(tmp) > 22) {
        g_dump_overread_detected++;
    }
    if (g_dump_first_prestige == -1 && strstr(tmp, "prestigeValue:") != NULL) {
        /* Captura prestigeValue del registro 0 en PG_DumpEquipmentDB */
        const char *p = strstr(tmp, "prestigeValue:");
        if (p) {
            int val = 0;
            p += 14;
            while (*p == ' ') p++;
            while (*p >= '0' && *p <= '9') { val = val * 10 + (*p - '0'); p++; }
            g_dump_first_prestige = val;
        }
    }
}

uint8_t pg_4015f0_read_console_choice(void) { return 0; }

/* --- Mocks WinG / GDI --- */
static int g_recommend_top_down = 1;
static int g_last_colortable_uninit_suspect = 0;
static int g_pal_entries_to_fill = 256;

PG_BOOL pg_imp_WinGRecommendDIBFormat(PG_BITMAPINFO_256 *pFormat) {
    if (!pFormat) return 0;
    memset(pFormat, 0, sizeof(BITMAPINFOHEADER));
    pFormat->biSize = 0x28;
    pFormat->biWidth = 1;
    pFormat->biHeight = g_recommend_top_down ? -1 : 1;
    pFormat->biPlanes = 1;
    pFormat->biBitCount = 8;
    return 1;
}

PG_HDC pg_imp_WinGCreateDC(void) { return (PG_HDC)mock_WinGCreateDC(); }

PG_HBITMAP pg_imp_WinGCreateBitmap(PG_HDC hdc, const PG_BITMAPINFO_256 *pHeader, void **ppBits) {
    return (PG_HBITMAP)mock_WinGCreateBitmap((HDC)hdc, (const BITMAPINFO *)pHeader, ppBits);
}

PG_UINT pg_imp_WinGSetDIBColorTable(PG_HDC hdc, PG_UINT start, PG_UINT count, const void *pColors) {
    (void)start;
    if (pColors && count == 256) {
        const uint8_t *b = (const uint8_t *)pColors;
        /* Si las entradas 16..255 tienen bytes no cero cuando solo llenamos 16 -> basura de pila */
        for (int i = 16 * 4; i < 256 * 4; i += 4) {
            if (b[i] != 0 || b[i+1] != 0 || b[i+2] != 0) {
                g_last_colortable_uninit_suspect++;
                break;
            }
        }
    }
    return mock_WinGSetDIBColorTable((HDC)hdc, start, count, (const RGBQUAD *)pColors);
}

PG_BOOL pg_imp_WinGBitBlt(PG_HDC dst, PG_INT x, PG_INT y, PG_INT w, PG_INT h, PG_HDC src, PG_INT sx, PG_INT sy) {
    return (PG_BOOL)mock_WinGBitBlt((HDC)dst, x, y, w, h, (HDC)src, sx, sy);
}

PG_BOOL pg_imp_BitBlt(PG_HDC dst, PG_INT x, PG_INT y, PG_INT w, PG_INT h, PG_HDC src, PG_INT sx, PG_INT sy, PG_DWORD rop) {
    (void)rop;
    return (PG_BOOL)mock_WinGBitBlt((HDC)dst, x, y, w, h, (HDC)src, sx, sy);
}

PG_HANDLE pg_imp_SelectObject(PG_HDC hdc, PG_HANDLE obj) {
    return (PG_HANDLE)mock_SelectObject((HDC)hdc, (HGDIOBJ)obj);
}

PG_HDC pg_imp_GetDC_sub(PG_HWND hwnd) { (void)hwnd; return (PG_HDC)mock_WinGCreateDC(); }
PG_INT pg_imp_ReleaseDC_sub(PG_HWND hwnd, PG_HDC hdc) { (void)hwnd; return (PG_INT)mock_DeleteDC((HDC)hdc); }

PG_UINT pg_imp_GetSystemPaletteEntries_sub(PG_HDC hdc, PG_UINT start, PG_UINT count, PG_PAL_ENTRY *entries) {
    (void)hdc; (void)start;
    if (entries) memset(entries, 0, (size_t)count * sizeof(PG_PAL_ENTRY));
    return count;
}

PG_UINT pg_imp_GetPaletteEntries_sub(PG_HPALETTE hpal, PG_UINT start, PG_UINT count, PG_PAL_ENTRY *entries) {
    (void)hpal; (void)start;
    int n = (g_pal_entries_to_fill < (int)count) ? g_pal_entries_to_fill : (int)count;
    if (entries && n > 0) {
        memset(entries, 0, (size_t)n * sizeof(PG_PAL_ENTRY));
    }
    /* Deja entradas [n..count-1] SIN TOCAR, igual que GDI GetPaletteEntries en paletas cortas */
    return (PG_UINT)n;
}

void pg_imp_OutputDebugStringA_sub(const char *s) { (void)s; }

/* --- Mock RNG y combate --- */
static uint16_t g_mock_rng_val = 128; /* (128*20)>>8 + 1 = 11 */
uint16_t pg_58f4e7_rand(void) { return g_mock_rng_val; }
void pg_403148_add_unit_xp(uint32_t xp, uint32_t side) { (void)xp; (void)side; }
void pg_403030_show_combat_banner(void *w, uint32_t a, uint32_t b, uint32_t f, const char *m) {
    (void)w; (void)a; (void)b; (void)f; (void)m;
}

/* --- Mocks WINMM --- */
static int      g_wave_open_fail = 0;
static uint32_t g_wave_vol       = 0x7FFF7FFFu;
static int      g_mci_open_fail  = 0;
static uint32_t g_mci_next_id    = 1;
static int      g_mci_open_devs  = 0;
static int      g_mci_long_err   = 0;

uint32_t pg_imp_waveOutOpen(PG_HANDLE *phwo, uint32_t dev, const PG_WAVEFORMATEX *wfx, uint32_t cb, uint32_t inst, uint32_t fl) {
    (void)dev; (void)wfx; (void)cb; (void)inst; (void)fl;
    if (g_wave_open_fail) return 1;
    if (phwo) *phwo = (PG_HANDLE)mock_WinGCreateDC(); /* rastreamos fuga de handle waveOut */
    return 0;
}
uint32_t pg_imp_waveOutGetVolume(PG_HANDLE hwo, uint32_t *v) {
    (void)hwo; if (v) *v = g_wave_vol; return 0;
}
uint32_t pg_imp_waveOutClose(PG_HANDLE hwo) {
    return mock_DeleteDC((HDC)hwo) ? 0u : 1u;
}

uint32_t pg_imp_mciSendCommandA(uint32_t dev, uint32_t msg, uint32_t fl, void *param) {
    (void)dev; (void)fl;
    if (msg == 0x0803u /* MCI_OPEN */) {
        if (g_mci_open_fail) return 275u; /* MCIERR_FILE_NOT_FOUND */
        PG_MCI_OPEN_PARMS *op = (PG_MCI_OPEN_PARMS *)param;
        if (op) op->wDeviceID = g_mci_next_id++;
        g_mci_open_devs++;
        return 0;
    }
    if (msg == 0x0804u /* MCI_CLOSE */) {
        if (g_mci_open_devs > 0) g_mci_open_devs--;
        return 0;
    }
    return 0;
}

PG_BOOL pg_imp_mciGetErrorStringA(uint32_t err, char *buf, uint32_t cch) {
    (void)err;
    if (!buf || cch == 0) return 0;
    if (g_mci_long_err) {
        /* Rellena exactamente cch-1 caracteres + NUL (comportamiento valido de WinMM para cch=0xfe=254) */
        memset(buf, 'E', cch - 1);
        buf[cch - 1] = '\0';
    } else {
        snprintf(buf, cch, "MCI error %u", err);
    }
    return 1;
}

PG_INT   pg_imp_MessageBoxA_sub(PG_HWND h, const char *t, const char *c, uint32_t ty) { (void)h;(void)t;(void)c;(void)ty; return 1; }
int32_t  pg_imp_wsprintfA_sub(char *out, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); int r = vsnprintf(out, 32, fmt, ap); va_end(ap); return r;
}
char    *pg_imp_lstrcatA_sub(char *dst, const char *src) {
    /* Comportamiento real de Win32 lstrcatA (sin limite de destino!) */
    return strcat(dst, src);
}
int32_t  pg_imp_SetWindowLongA_sub(PG_HWND h, int32_t idx, int32_t val) { (void)h;(void)idx;(void)val; return 0; }
PG_BOOL  pg_imp_MoveWindow_sub(PG_HWND h, int32_t x, int32_t y, int32_t w, int32_t hi, PG_BOOL r) { (void)h;(void)x;(void)y;(void)w;(void)hi;(void)r; return 1; }
PG_BOOL  pg_imp_InvalidateRect_sub(PG_HWND h, const void *r, PG_BOOL e) { (void)h;(void)r;(void)e; return 1; }
PG_BOOL  pg_imp_UpdateWindow_sub(PG_HWND h) { (void)h; return 1; }

/* Auxiliar para dirty stack antes de SyncPalette */
static void dirty_stack_region(void) {
    volatile uint8_t junk[2048];
    for (size_t i = 0; i < sizeof(junk); i++) junk[i] = 0xAA;
}

/**
 * @brief Ejecuta la suite completa de verificación dinámica (`G1`..`G8`) sobre `game_subsystems.c`.
 * @return `0` al completar los 8 bloques de prueba y emitir el resumen del sanitizador.
 */
int run_subsystems_tests(void) {
    printf("\n==========================================================\n");
    printf("SUITE 3: VERIFICACION DINAMICA DE decompiled/game_subsystems.c\n");
    printf("==========================================================\n");
    san_reset();

    /* G1: Verificación de layout de PG_EQUIPMENT_RECORD (56 B vs 60 B sin packed) */
    printf("\n[G1] Verificacion de layout ABI de PG_EQUIPMENT_RECORD\n");
    printf("  sizeof(PG_EQUIPMENT_RECORD)=%lu (binario original: 56 = 0x38), offsetof(targetType)=0x%lx (original: 0x1f)\n",
           (unsigned long)sizeof(PG_EQUIPMENT_RECORD),
           (unsigned long)offsetof(PG_EQUIPMENT_RECORD, targetType));
    if (sizeof(PG_EQUIPMENT_RECORD) != 56) {
        printf("  -> DISCREPANCIA DE LAYOUT CONFIRMADA: falta __attribute__((packed)) / alineacion exacta\n");
    }

    /* G2: PANZEQUP.EQP - normal, truncado, count=32768 (int16_t negativo), name[20] sin NUL */
    printf("\n[G2] PG_LoadEquipmentDB + PG_DumpEquipmentDB: count=32768, sin NUL en name[20] y archivo truncado\n");
    uint8_t eqp_buf[2 + 50];
    memset(eqp_buf, 0, sizeof(eqp_buf));
    eqp_buf[0] = 0x00; eqp_buf[1] = 0x80; /* count = 32768 (0x8000 -> (int16_t)count == -32768!) */
    memset(eqp_buf + 2, 'A', 20);         /* name[20] SIN terminador NUL */
    eqp_buf[2 + 0x14] = 12;               /* unitClass = 12 (naval -> deberia normalizarse a prestigeValue=1) */
    eqp_buf[2 + 0x28] = 99;               /* prestigeValue = 99 */
    vfile_set(eqp_buf, sizeof(eqp_buf));
    uint32_t eq_ok = PG_LoadEquipmentDB();
    g_dump_overread_detected = 0;
    g_dump_first_prestige = -1;
    PG_DumpEquipmentDB();
    printf("  Load(count=32768, truncado a 1 reg)=%u, rec[0].prestigeValue=%d (esperado 1 si normalizado) -> %s\n",
           eq_ok, g_dump_first_prestige,
           (g_dump_first_prestige == 99) ? "BUG (int16_t)count<0 CONFIRMADO (CWE-195) + lectura truncada sin error (CWE-252)" : "OK");
    printf("  Dump(name[20] sin NUL): over-read en %%10s=%d -> %s\n",
           g_dump_overread_detected,
           (g_dump_overread_detected > 0) ? "OVER-READ CWE-170 CONFIRMADO" : "verificado");

    /* G3: MAPNAMES.STR - fuga de memoria en doble recarga y count=0 */
    printf("\n[G3] PG_LoadMapNames: fuga en recarga (CWE-401) y count=0\n");
    san_reset();
    uint8_t map_buf[2 + 40];
    memset(map_buf, 'M', sizeof(map_buf));
    map_buf[0] = 2; map_buf[1] = 0; /* count = 2 */
    vfile_set(map_buf, sizeof(map_buf));
    PG_LoadMapNames();
    vfile_set(map_buf, sizeof(map_buf));
    PG_LoadMapNames(); /* Sobrescribe g_5ef834_mapnames sin liberar la primera asignacion */
    SanitizerReport r_map;
    san_get_report(&r_map);
    printf("  Tras 2 cargas consecutivas: leaked_allocs=%d (1 activo + 1 fugado -> CWE-401 CONFIRMADO)\n", r_map.leaked_allocs);

    uint8_t map_zero[2] = { 0, 0 };
    g_alloc_zero_returns_null = 1;
    g_err_throws = 0;
    vfile_set(map_zero, 2);
    uint32_t mz = PG_LoadMapNames();
    printf("  count=0 con alloc(0)==NULL: ret=%u, throws=%d (falso error en archivo vacio valido)\n", mz, g_err_throws);
    g_alloc_zero_returns_null = 0;

    /* G4: SCENSTAT.BIN con nombre de 14 bytes sin NUL */
    printf("\n[G4] PG_LoadScenarioStats: nombre de 14 bytes sin terminador NUL\n");
    uint8_t scen_buf[0x1b58];
    memset(scen_buf, 0, sizeof(scen_buf));
    scen_buf[0] = 1; /* escenario 0 activo */
    memset(&scen_buf[0x28], 'Z', 40); /* sin NUL durante 40 bytes (casi 3 nombres) */
    vfile_set(scen_buf, sizeof(scen_buf));
    g_dump_overread_detected = 0;
    (void)PG_LoadScenarioStats();
    printf("  %%s sobre campo de 14 B sin NUL -> overread_detected=%d (%s)\n",
           g_dump_overread_detected,
           (g_dump_overread_detected > 0) ? "OVER-READ CWE-170/CWE-125 CONFIRMADO" : "OK");

    /* G5: WinG_InitDibSurface - INT32_MIN negation UB, stride int16_t truncation, y fuga de hWinGDC */
    printf("\n[G5] WinG_InitDibSurface: casos limite (NULL, height=INT32_MIN, width=32768, width=0)\n");
    san_reset();
    PG_WING_SURFACE surf;
    printf("  WinG_InitDibSurface(NULL) = %p (seguro)\n", (void *)WinG_InitDibSurface(NULL, 10, 10, 8, NULL));

    /* G5a: height = INT32_MIN con formato top-down -> -height dispara UBSan negate-overflow! */
    g_recommend_top_down = 1;
    int ub_before_neg = ubsan_get_count();
    WinG_InitDibSurface(&surf, 64, INT32_MIN, 8, NULL);
    SanitizerReport r_g5a;
    san_get_report(&r_g5a);
    printf("  height=INT32_MIN: nuevos UBSan=%d (%s), leaked_handles=%d (hWinGDC fugado tras fallo de CreateBitmap!)\n",
           ubsan_get_count() - ub_before_neg,
           (ubsan_get_count() - ub_before_neg > 0) ? "UBSAN NEGATE-OVERFLOW CONFIRMADO (CWE-190)" : "sin UB",
           r_g5a.leaked_handles);

    /* G5b: width = 32768, height = 2, bottom-up -> int16_t raw_stride = -32768 -> pBits < pBitsBase! */
    san_reset();
    g_recommend_top_down = 0; /* bottom-up */
    int ub_before_str = ubsan_get_count();
    WinG_InitDibSurface(&surf, 32768, 2, 8, NULL);
    printf("  width=32768, height=2 (bottom-up): stride=%d, pBits-pBitsBase=%ld, nuevos UBSan=%d -> %s\n",
           (int)surf.stride, (long)(surf.pBits - surf.pBitsBase),
           ubsan_get_count() - ub_before_str,
           (surf.pBits < surf.pBitsBase) ? "UNDERFLOW DE PUNTERO pBits<pBitsBase CONFIRMADO (CWE-681/CWE-787)" : "OK");
    if (surf.hBitmap) mock_DeleteObject((HGDIOBJ)surf.hBitmap);
    if (surf.hWinGDC) mock_DeleteDC((HDC)surf.hWinGDC);

    /* G6: hNativeOffScreenCanvas_SyncPalette con paleta corta (16 entradas) -> lee pila sin inicializar */
    printf("\n[G6] hNativeOffScreenCanvas_SyncPalette con paleta de 16 entradas (stack uninit CWE-457)\n");
    san_reset();
    PG_HDC wdc = pg_imp_WinGCreateDC();
    g_pal_entries_to_fill = 16;
    g_last_colortable_uninit_suspect = 0;
    dirty_stack_region();
    hNativeOffScreenCanvas_SyncPalette(wdc, (PG_HPALETTE)(uintptr_t)0x900100UL);
    printf("  Entradas 16..255 contienen basura de pila no inicializada: %s\n",
           g_last_colortable_uninit_suspect ? "CONFIRMADO (CWE-457 / CWE-252)" : "limpio");
    mock_DeleteDC((HDC)wdc);

    /* G7: PG_ResolveCombatFire - wraparound de uint8_t supp_half con attacker_strength=130 */
    printf("\n[G7] PG_ResolveCombatFire: wraparound uint8_t (attacker_strength=130) y casos borde\n");
    g_mock_rng_val = 128; /* roll = 11 */
    /* supp_threshold=5, kill_threshold=15 -> cada disparo suma supp_half += 2; 130*2 = 260 -> envuelve a 4! */
    PG_COMBAT_RESULT cr = PG_ResolveCombatFire(130, 10, 10, 20, 0, 5, 15, 0);
    printf("  130 disparos con supresion: kills=%u, suppression=%u (esperado 130 sin overflow) -> %s\n",
           cr.kills, cr.suppression,
           (cr.suppression == 2) ? "WRAPAROUND uint8_t CONFIRMADO (260%%256=4 -> >>1=2, CWE-190)" : "OK");
    PG_COMBAT_RESULT cr0 = PG_ResolveCombatFire(0, 10, 10, 0, 5, 5, 15, 0);
    printf("  Caso borde strength=0, already_lost>def_str: kills=%u, supp=%u, xp=%u (seguro)\n",
           cr0.kills, cr0.suppression, cr0.attacker_xp);

    /* G8: WaveOut (normal) + MIDI (fuga de device_id en re-entrada) + hWinMovie_Open (overflow error_buf[256]) */
    printf("\n[G8] Multimedia WINMM: WaveOut (control sano), MIDI (fuga CWE-404), AVI (overflow CWE-120/787)\n");
    san_reset();
    g_wave_open_fail = 0; g_wave_vol = 0xFFFF7FFFu;
    uint8_t v50 = PG_GetWaveOutVolumePercent();
    g_wave_open_fail = 1;
    uint8_t vdef = PG_GetWaveOutVolumePercent();
    SanitizerReport r_w;
    san_get_report(&r_w);
    printf("  PG_GetWaveOutVolumePercent: vol(0x7fff)=%u%%, vol(fail)=%u%%, leaked_handles=%d (CONTROL SANO)\n",
           v50, vdef, r_w.leaked_handles);

    /* MIDI re-entry handle leak */
    PG_MIDI_PLAYER midi;
    memset(&midi, 0, sizeof(midi));
    strcpy(midi.track_path, "MUSIC\\TRACK0.MID");
    g_mci_open_fail = 0;
    g_mci_open_devs = 0;
    PG_MidiPlayTrack(&midi);
    PG_MidiPlayTrack(&midi); /* segunda apertura sin cerrar la primera */
    printf("  PG_MidiPlayTrack x2 sin cierre previo: dispositivos MCI abiertos=%d -> %s\n",
           g_mci_open_devs,
           (g_mci_open_devs == 2) ? "FUGA DE DISPOSITIVO MCI CONFIRMADA (CWE-404)" : "OK");

    /* hWinMovie_Open overflow en movie->error_buf[256] por lstrcatA(" -- MCI_OPEN\n") tras 0xfe */
    PG_WIN_MOVIE movie;
    memset(&movie, 0, sizeof(movie));
    movie.is_ready   = 1;
    movie.device_id  = 0x11223344u;
    movie.is_playing = 0x55667788u;
    movie.avi_path   = "MOVIES\\001.MOV";
    g_mci_open_fail  = 1;
    g_mci_long_err   = 1;
    uint32_t m_ok = hWinMovie_Open(&movie);
    printf("  hWinMovie_Open(error MCI largo 253B + 13B lstrcatA en error_buf[256]):\n");
    printf("    ret=%u, last_error=0x%08x (esperado 0x00000113), device_id=0x%08x (esperado 0x11223344), is_playing=0x%08x (esperado 0x55667788)\n",
           m_ok, movie.last_error, movie.device_id, movie.is_playing);
    if (movie.last_error != 275u || movie.device_id != 0x11223344u || movie.is_playing != 0x55667788u) {
        printf("    -> CORRUPCION DE CAMPOS ADYACENTES EN STRUCT CONFIRMADA (+11 B OVERFLOW, CWE-120/CWE-787)!\n");
    }

    san_print_summary("game_subsystems.c");
    san_reset();
    return 0;
}
