/**
 * @file game_subsystems.c
 * @brief Decompilación de 5 subsistemas principales del motor de `PG_original.EXE` (*Panzer General*, 1996).
 *
 * @details
 * Binario analizado: `PG_original.EXE` (`binary_id` SHA-256
 * `96db78216109671980eed3d683c732b48fbfb38154269e29adb9df24f1a4582b`, PE32 `i386`, 1996-04-10).
 * Alcance exclusivamente arquitectónico y defensivo (sin análisis de cracks ni DRM):
 * 1. Equipamiento y nombres de mapa: `PG_LoadEquipmentDB` (`0x49013b`), `PG_DumpEquipmentDB` (`0x478f58`) y `PG_LoadMapNames` (`0x490500`).
 * 2. Catálogo de escenarios: `PG_LoadScenarioStats` (`0x5303df`, `DATA/SCENSTAT.BIN`).
 * 3. Motor gráfico WinG: `WinG_InitDibSurface` (`0x54ced0`), `hNativeOffScreenCanvas_SyncPalette` (`0x548c35`) y `HCL_BlitSurface` (`0x56d607`).
 * 4. Combate táctico 1d20: `PG_ResolveCombatFire` (`0x5299d2`).
 * 5. Multimedia `WINMM`: `PG_GetWaveOutVolumePercent` (`0x56446b`), `PG_MidiPlayTrack` (`0x53a87e`) y `hWinMovie_Open` (`0x5794a1`).
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* --------------------------------------------------------------------------
 * Tipos base portables (i386) para los subsistemas del motor
 * -------------------------------------------------------------------------- */
typedef uint32_t PG_BOOL;
typedef uint32_t PG_DWORD;
typedef uint32_t PG_UINT;
typedef int32_t  PG_INT;
typedef uint16_t PG_WORD;
typedef uint8_t  PG_BYTE;
typedef void    *PG_HANDLE;
typedef void    *PG_HWND;
typedef void    *PG_HDC;
typedef void    *PG_HBITMAP;
typedef void    *PG_HPALETTE;

/* ============================================================================
 * SUBSISTEMA 1: EQUIPAMIENTO (DATA/PANZEQUP.EQP) Y NOMBRES (DATA/MAPNAMES.STR)
 * ============================================================================ */

/**
 * @brief Registro en memoria de una unidad de equipamiento (`0x38` = 56 B en `0x5aca70`, 450 entradas).
 *
 * @details Reconstruido cruzando `PG_LoadEquipmentDB` (`0x49013b`) con `PG_DumpEquipmentDB` (`0x478f58`):
 * cada entrada de 50 B (`0x32`) en `DATA/PANZEQUP.EQP` se expande a 56 B (`0x38`) en RAM.
 * @warning REC-02 (caso `G1`): sin `__attribute__((packed))` / `#pragma pack(push, 1)`, los compiladores
 * modernos insertan padding antes de `targetType` (`+0x20` en lugar de `+0x1f`), dando `sizeof == 60` en lugar de `56`.
 */
typedef struct pg_equipment_record {
    char     name[20];         /* +0x00 */
    uint32_t unitClass;        /* +0x14 */
    uint8_t  attackStats[4];   /* +0x18 */
    uint8_t  defenseStats[3];  /* +0x1c */
    uint32_t targetType;       /* +0x1f (sin alinear a 4 en el binario original) */
    uint16_t flags;            /* +0x23 */
    uint8_t  initiative;       /* +0x25 */
    uint8_t  range;            /* +0x26 */
    uint8_t  spotRange;        /* +0x27 */
    uint8_t  moveMedium;       /* +0x28 */
    uint8_t  moveMode;         /* +0x29 */
    uint8_t  maxMove;          /* +0x2a */
    uint8_t  maxFuel;          /* +0x2b */
    uint8_t  maxAmmo;          /* +0x2c */
    uint8_t  maxStrength;      /* +0x2d */
    uint8_t  prestigeValue;    /* +0x2e */
    uint8_t  prestigeMultiple; /* +0x2f */
    uint16_t shape;            /* +0x30 */
    uint16_t animShape;        /* +0x32 */
    uint8_t  month;            /* +0x34 */
    uint8_t  year;             /* +0x35 */
    uint8_t  decay;            /* +0x36 */
    uint8_t  transportable;    /* +0x37 */
} PG_EQUIPMENT_RECORD;

#define PG_MAX_EQUIPMENT_RECORDS 450u /* 0x1c2; 450 * 56 = 25200 = 0x6270 B */

static PG_EQUIPMENT_RECORD g_5aca70_equipment[PG_MAX_EQUIPMENT_RECORDS];
static uint16_t            g_5ef830_mapname_count = 0;
static char               *g_5ef834_mapnames      = NULL;

/* Primitivas de archivo HCL (objeto global 0x5be030) */
extern PG_BOOL  hcl_file_open(void *file_obj, const char *filename, uint32_t mode);
extern size_t   hcl_file_read(void *file_obj, void *dst, size_t elem_size, size_t count);
extern void     hcl_file_close(void *file_obj);
extern void    *pg_alloc_array(uint32_t count, uint32_t elem_size); /* 0x4029af */
extern void     pg_throw_error(void *err_obj);                      /* 0x55b93c */
extern void     pg_debug_printf(const char *fmt, ...);              /* 0x40373d */

static uint8_t  g_5be030_file_obj[64];
static uint8_t  g_5c4fb0_err_obj[64];

/**
 * @brief Carga la base de datos de equipamiento `DATA/PANZEQUP.EQP` en `g_5aca70_equipment`.
 *
 * @details Lee el contador `uint16_t` inicial y desempaqueta cada registro de disco de 50 B (`0x32`)
 * en una entrada de 56 B (`0x38`) en `g_5aca70_equipment` (`0x5aca70`). Posteriormente normaliza
 * `prestigeValue = 1` para clases navales/especiales (`11..14` y `> 15`).
 *
 * @return `1` si el archivo se abrió y procesó; `0` si falló `hcl_file_open`.
 * @note VA `0x49013b` (prólogo SEH real tras el stub de 18 B `0x490129`, registrado con `define_function`;
 * `zword` status=`partial`, 14 bloques, 315 insns, 277 exactas).
 * @warning SEC-01 (CWE-787 / CWE-195 / CWE-252, caso `G2`): el binario original NO acota `i < 450`
 * (esta reconstrucción añade `break` defensivo); además `(int16_t)count < 0` para `count >= 32768`
 * omite la normalización de prestigio, y se ignora el valor de retorno de `hcl_file_read` en archivos truncados.
 */
uint32_t PG_LoadEquipmentDB(void) {
    uint16_t count = 0;
    uint8_t  disk_rec[50]; /* 0x32 bytes por registro en PANZEQUP.EQP */

    memset(g_5aca70_equipment, 0, sizeof(g_5aca70_equipment)); /* 0x6270 bytes */

    if (!hcl_file_open(g_5be030_file_obj, "panzequp.eqp" /* 0x5f1530 */, 0)) {
        return 0;
    }

    hcl_file_read(g_5be030_file_obj, &count, 2, 1);

    for (uint32_t i = 0; i < (uint32_t)count; ++i) {
        /* En el binario original no existe guarda `if (i >= PG_MAX_EQUIPMENT_RECORDS)` */
        if (i >= PG_MAX_EQUIPMENT_RECORDS) {
            break; /* Protección de seguridad añadida para evitar UB en pruebas; el original NO la tiene */
        }
        PG_EQUIPMENT_RECORD *rec = &g_5aca70_equipment[i];
        hcl_file_read(g_5be030_file_obj, disk_rec, 1, 0x32);
        memset(rec, 0, sizeof(*rec));

        memcpy(rec->name,         disk_rec + 0x00, 20);
        rec->unitClass        = disk_rec[0x14];
        memcpy(rec->attackStats,  disk_rec + 0x15, 4);
        memcpy(rec->defenseStats, disk_rec + 0x19, 3);
        rec->targetType       = disk_rec[0x1c];
        rec->flags            = (uint16_t)((uint16_t)disk_rec[0x1d] | ((uint16_t)disk_rec[0x1e] << 8));
        rec->initiative       = disk_rec[0x1f];
        rec->range            = disk_rec[0x20];
        rec->spotRange        = disk_rec[0x21];
        rec->moveMedium       = disk_rec[0x22];
        rec->moveMode         = disk_rec[0x23];
        rec->maxMove          = disk_rec[0x24];
        rec->maxFuel          = disk_rec[0x25];
        rec->maxAmmo          = disk_rec[0x26];
        rec->maxStrength      = disk_rec[0x27];
        rec->prestigeValue    = disk_rec[0x28];
        rec->prestigeMultiple = disk_rec[0x29];
        rec->shape            = (uint16_t)((uint16_t)disk_rec[0x2a] | ((uint16_t)disk_rec[0x2b] << 8));
        rec->animShape        = (uint16_t)((uint16_t)disk_rec[0x2c] | ((uint16_t)disk_rec[0x2d] << 8));
        rec->month            = disk_rec[0x2e];
        rec->year             = disk_rec[0x2f];
        rec->decay            = disk_rec[0x30];
        rec->transportable    = disk_rec[0x31];
    }

    hcl_file_close(g_5be030_file_obj);

    /* Normalización posterior de prestigeValue para clases navales/especiales (11..14 y >15) */
    for (int16_t i = 0; i < (int16_t)count && i < (int16_t)PG_MAX_EQUIPMENT_RECORDS; ++i) {
        int32_t cls = (int32_t)g_5aca70_equipment[i].unitClass;
        if (cls > 15 || (cls > 10 && cls < 15)) {
            g_5aca70_equipment[i].prestigeValue = 1;
        }
    }
    return 1;
}

/**
 * @brief Vuelca por consola de depuración los 450 registros de `g_5aca70_equipment`.
 *
 * @note VA `0x478f58` (`zword` status=`partial`, 14 bloques, 194 insns, 186 exactas; contiene
 * dos tablas de salto no resueltas en `0x479128` para `unitClass` y `0x479222` para `targetType`).
 * @warning CWE-170 (caso `G2`): imprime `e->name` con `%10s` (ancho mínimo, no precisión máxima);
 * si los 20 bytes de `name` carecen de NUL, lee fuera del campo hacia `unitClass`.
 */
void PG_DumpEquipmentDB(void) {
    for (int32_t i = 0; i < (int32_t)PG_MAX_EQUIPMENT_RECORDS; ++i) {
        const PG_EQUIPMENT_RECORD *e = &g_5aca70_equipment[i];
        pg_debug_printf("Equipment (%d):  %10s, " /* 0x5f065c */, i, e->name);
        pg_debug_printf("\nDefense Type: "        /* 0x5f0574 */);
        pg_debug_printf(
            "  initiative: %4d  range: %4d  spotRange:  %4d  moveMedium: %4d  moveMode: %4d\n" /* 0x5f04fc */,
            e->initiative, e->range, e->spotRange, e->moveMedium, e->moveMode);
        pg_debug_printf(
            "  maxMove: %4d  maxFuel: %4d  maxAmmo:  %4d  maxStrength: %4d\n" /* 0x5f04b0 */,
            e->maxMove, e->maxFuel, e->maxAmmo, e->maxStrength);
        pg_debug_printf(
            "  prestigeValue: %4d  prestigeMultiple: %4d  shape:  %4d  animShape: %4d\n" /* 0x5f0458 */,
            e->prestigeValue, e->prestigeMultiple, e->shape, e->animShape);
        pg_debug_printf(
            "  year: %4d  month: %4d  decay:  %4d  transportable: %4d\n" /* 0x5f0410 */,
            e->year, e->month, e->decay, e->transportable);
    }
}

/**
 * @brief Carga la tabla de nombres geográficos `DATA/MAPNAMES.STR`.
 *
 * @details Lee `g_5ef830_mapname_count` (`uint16_t`), reserva `count * 20` bytes mediante
 * `pg_alloc_array` (`0x4029af`) en `g_5ef834_mapnames` y lee todos los nombres fijos de 20 B.
 *
 * @return `1` si se cargó correctamente; `0` si falla la apertura o la reserva de memoria.
 * @note VA `0x490500` (registrado con `define_function` tras funclet SEH `0x4904db`;
 * `zword` status=`partial`, 6 bloques, 69 insns, 59 exactas).
 * @warning CWE-401 (caso `G3`): invocarla más de una vez sobrescribe `g_5ef834_mapnames`
 * sin liberar el bloque previo; además, con `count == 0` y `alloc(0) == NULL` lanza error falso.
 */
uint32_t PG_LoadMapNames(void) {
    if (!hcl_file_open(g_5be030_file_obj, "mapnames.str" /* 0x5f1540 */, 0)) {
        return 0;
    }

    hcl_file_read(g_5be030_file_obj, &g_5ef830_mapname_count, 2, 1);
    g_5ef834_mapnames = (char *)pg_alloc_array(g_5ef830_mapname_count, 0x14 /* 20 B */);
    if (g_5ef834_mapnames == NULL) {
        pg_throw_error(g_5c4fb0_err_obj);
        hcl_file_close(g_5be030_file_obj);
        return 0;
    }

    if (g_5ef830_mapname_count != 0) {
        hcl_file_read(g_5be030_file_obj, g_5ef834_mapnames, 0x14, g_5ef830_mapname_count);
    }

    hcl_file_close(g_5be030_file_obj);
    return 1;
}

/* ============================================================================
 * SUBSISTEMA 2: CATÁLOGO DE ESCENARIOS (DATA/SCENSTAT.BIN)
 * ============================================================================ */

extern uint8_t  pg_4015f0_read_console_choice(void);

/**
 * @brief Carga el catálogo `DATA/SCENSTAT.BIN` (38 escenarios, 7 000 B) y muestra los activos.
 *
 * @details Lee `0x1b58` (7 000) bytes en pila: 38 flags de disponibilidad en `+0x00` seguidos
 * de 38 nombres de escenario de 14 bytes en `+0x28` (stride `((i << 3) - i) * 2 = 14`).
 *
 * @return Identificador del escenario seleccionado por `pg_4015f0_read_console_choice`.
 * @note VA `0x5303df` (`zword` status=`partial`, 16 bloques, 127 insns, 112 exactas;
 * tabla de salto de dificultad en `0x5305ac`).
 * @warning CWE-170 / CWE-125 (caso `G4`): imprime cada nombre de 14 B con `%s` sin garantizar
 * terminador NUL, pudiendo leer entradas adyacentes en pila.
 */
uint16_t PG_LoadScenarioStats(void) {
    uint8_t buf[0x1b58]; /* 7.000 bytes en pila (ebp - 0x1b6c) */
    memset(buf, 0, sizeof(buf));

    if (hcl_file_open(g_5be030_file_obj, "scenstat.bin" /* 0x5f5abc */, 0)) {
        hcl_file_read(g_5be030_file_obj, buf, sizeof(buf), 1);
        hcl_file_close(g_5be030_file_obj);
    }

    pg_debug_printf("Select the difficulty level:\n" /* 0x5f5a98 */);
    pg_debug_printf("\tEASY    (0)\n"                /* 0x5f5a88 */);
    pg_debug_printf("\tMEDIUM  (1)\n"                /* 0x5f5a78 */);
    pg_debug_printf("\tHARD    (2)\n"                /* 0x5f5a68 */);
    pg_debug_printf("\tCUSTOM  (3)\n"                /* 0x5f5a58 */);

    (void)pg_4015f0_read_console_choice(); /* switch @ 0x5305ac (0..3) */

    for (int16_t idx = 0; idx < 0x26 /* 38 escenarios */; ++idx) {
        if (buf[idx] == 1) {
            const char *name = (const char *)&buf[0x28 + (size_t)idx * 14u];
            if (name[0] != '\0') {
                pg_debug_printf("(%2d)  %s\n" /* 0x5f5a48 */, (int32_t)idx, name);
            }
        }
    }

    return (uint16_t)pg_4015f0_read_console_choice();
}

/* ============================================================================
 * SUBSISTEMA 3: MOTOR GRÁFICO WING (hNativeOffScreenCanvas)
 * ============================================================================ */

/** @brief Estructura `BITMAPINFO` de 256 colores (`0x428` bytes). */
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
    struct {
        uint8_t rgbBlue;
        uint8_t rgbGreen;
        uint8_t rgbRed;
        uint8_t rgbReserved;
    } bmiColors[256];
} PG_BITMAPINFO_256;

/** @brief Superficie *offscreen* de renderizado 2D respaldada por WinG (`hNativeOffScreenCanvas`). */
typedef struct pg_wing_surface {
    PG_BITMAPINFO_256 dib_info;       /* +0x000 (0x428 B) */
    PG_HBITMAP        hBitmap;        /* +0x428 */
    PG_HBITMAP        hOldBitmap;     /* +0x42c */
    PG_HDC            hWinGDC;        /* +0x430 */
    uint8_t          *pBits;          /* +0x434 (puntero a fila 0 tras ajuste top/bottom) */
    uint8_t          *pBitsBase;      /* +0x438 (puntero bruto devuelto por WinGCreateBitmap) */
    int16_t           stride;         /* +0x43c (negativo si DIB es bottom-up) */
    int32_t           orientation;    /* +0x43e (+1 bottom-up, -1 top-down) */
} PG_WING_SURFACE;

/** @brief Entrada de paleta lógica RGB (`PALETTEENTRY`). */
typedef struct pg_pal_entry {
    uint8_t peRed;
    uint8_t peGreen;
    uint8_t peBlue;
    uint8_t peFlags;
} PG_PAL_ENTRY;

/* APIs WinG y GDI importadas por PG_original.EXE (thunks en 0x552f4e..0x552f66) */
extern PG_BOOL     pg_imp_WinGRecommendDIBFormat(PG_BITMAPINFO_256 *pFormat);
extern PG_HDC      pg_imp_WinGCreateDC(void);
extern PG_HBITMAP  pg_imp_WinGCreateBitmap(PG_HDC hdc, const PG_BITMAPINFO_256 *pHeader, void **ppBits);
extern PG_UINT     pg_imp_WinGSetDIBColorTable(PG_HDC hdc, PG_UINT start, PG_UINT count, const void *pColors);
extern PG_BOOL     pg_imp_WinGBitBlt(PG_HDC dst, PG_INT x, PG_INT y, PG_INT w, PG_INT h, PG_HDC src, PG_INT sx, PG_INT sy);
extern PG_BOOL     pg_imp_BitBlt(PG_HDC dst, PG_INT x, PG_INT y, PG_INT w, PG_INT h, PG_HDC src, PG_INT sx, PG_INT sy, PG_DWORD rop);
extern PG_HANDLE   pg_imp_SelectObject(PG_HDC hdc, PG_HANDLE obj);
extern PG_HDC      pg_imp_GetDC_sub(PG_HWND hwnd);
extern PG_INT      pg_imp_ReleaseDC_sub(PG_HWND hwnd, PG_HDC hdc);
extern PG_UINT     pg_imp_GetSystemPaletteEntries_sub(PG_HDC hdc, PG_UINT start, PG_UINT count, PG_PAL_ENTRY *entries);
extern PG_UINT     pg_imp_GetPaletteEntries_sub(PG_HPALETTE hpal, PG_UINT start, PG_UINT count, PG_PAL_ENTRY *entries);
extern void        pg_imp_OutputDebugStringA_sub(const char *s);

/**
 * @brief Inicializa una superficie DIB WinG de 8 bpp con orientación normalizada *top-down*.
 *
 * @details Consulta `WinGRecommendDIBFormat`, carga la paleta (de @p opt_palette o del sistema,
 * convirtiendo RGB→BGR), crea `hWinGDC` y `hBitmap`, configura `WinGSetDIBColorTable` y calcula
 * el *stride* alineado a DWORD. Si el DIB es *bottom-up*, ajusta `pBits` a la última fila y niega `stride`.
 *
 * @param surf Puntero a la estructura `PG_WING_SURFACE` destino.
 * @param width Ancho de la superficie en píxeles.
 * @param height Alto de la superficie en píxeles.
 * @param bpp Profundidad de color en bits por píxel (por defecto `8`).
 * @param opt_palette Paleta opcional de 256 entradas (`NULL` usa la paleta del sistema).
 * @return El mismo puntero @p surf, o `NULL` si @p surf es `NULL`.
 * @note VA `0x54ced0` (absorbido inicialmente tras *deleting destructor* `0x54ce80`;
 * `zword` status=`partial`, 32 bloques, 261 insns, 248 exactas).
 * @warning SEC-04 (CWE-190 / CWE-681 / CWE-787 / CWE-404, caso `G5`): `-height` dispara
 * trap real **UBSan `negate-overflow`** con `height == INT32_MIN`; `int16_t raw_stride` trunca
 * con `width = 32768` (`-32768`) produciendo *underflow* de puntero `pBits < pBitsBase`;
 * si `WinGCreateBitmap` falla, fuga el handle `hWinGDC`.
 */
PG_WING_SURFACE *WinG_InitDibSurface(
    PG_WING_SURFACE    *surf,
    int32_t             width,
    int32_t             height,
    uint16_t            bpp,
    const PG_PAL_ENTRY *opt_palette)
{
    if (surf == NULL) {
        return NULL;
    }

    if (pg_imp_WinGRecommendDIBFormat(&surf->dib_info) == 0) {
        surf->dib_info.biSize        = 0x28;
        surf->dib_info.biPlanes      = 1;
        surf->dib_info.biBitCount    = (bpp != 0) ? bpp : 8;
        surf->dib_info.biCompression = 0; /* BI_RGB */
        surf->dib_info.biSizeImage   = 0;
        surf->dib_info.biClrUsed     = 0;
        surf->dib_info.biClrImportant = 0;
        surf->dib_info.biHeight      = 1;
    } else {
        if (bpp != 0) {
            surf->dib_info.biBitCount = bpp;
        }
        surf->dib_info.biCompression = 0;
    }

    surf->dib_info.biWidth  = width;
    surf->dib_info.biHeight = (surf->dib_info.biHeight >= 0) ? height : -height;

    /* Relleno de la paleta 256 colores (RGB -> BGR) */
    if (opt_palette == NULL) {
        PG_PAL_ENTRY sys_pal[256];
        PG_HDC screen_dc = pg_imp_GetDC_sub(NULL);
        pg_imp_GetSystemPaletteEntries_sub(screen_dc, 0, 256, sys_pal);
        pg_imp_ReleaseDC_sub(NULL, screen_dc);
        for (int32_t i = 0; i < 256; ++i) {
            surf->dib_info.bmiColors[i].rgbRed      = sys_pal[i].peRed;
            surf->dib_info.bmiColors[i].rgbGreen    = sys_pal[i].peGreen;
            surf->dib_info.bmiColors[i].rgbBlue     = sys_pal[i].peBlue;
            surf->dib_info.bmiColors[i].rgbReserved = 0;
        }
    } else {
        for (int32_t i = 0; i < 256; ++i) {
            surf->dib_info.bmiColors[i].rgbRed      = opt_palette[i].peRed;
            surf->dib_info.bmiColors[i].rgbGreen    = opt_palette[i].peGreen;
            surf->dib_info.bmiColors[i].rgbBlue     = opt_palette[i].peBlue;
            surf->dib_info.bmiColors[i].rgbReserved = 0;
        }
    }

    surf->hWinGDC = pg_imp_WinGCreateDC();
    void *bits = NULL;
    surf->hBitmap = pg_imp_WinGCreateBitmap(surf->hWinGDC, &surf->dib_info, &bits);
    surf->pBits     = (uint8_t *)bits;
    surf->pBitsBase = (uint8_t *)bits;
    surf->hOldBitmap = (PG_HBITMAP)pg_imp_SelectObject(surf->hWinGDC, surf->hBitmap);

    /* Paso de línea alineado a 32 bits (DWORD) */
    int16_t raw_stride = (int16_t)((((uint32_t)surf->dib_info.biBitCount * (uint32_t)surf->dib_info.biWidth + 31u) & ~31u) >> 3);
    surf->stride = raw_stride;

    pg_imp_WinGSetDIBColorTable(surf->hWinGDC, 0, 256, surf->dib_info.bmiColors);

    if (surf->dib_info.biHeight >= 0 && surf->pBits != NULL && height > 0) {
        /* Orientación bottom-up: apunta a la última fila y niega el stride */
        surf->orientation = 1;
        surf->pBits += (ptrdiff_t)(height - 1) * (ptrdiff_t)raw_stride;
        surf->stride = (int16_t)(-raw_stride);
    } else {
        /* Orientación top-down nativa */
        surf->orientation = -1;
    }
    return surf;
}

/**
 * @brief Sincroniza la tabla de color DIB de un DC WinG desde una `HPALETTE` GDI.
 *
 * @param hWinGDC Contexto WinG destino.
 * @param hPal Paleta lógica GDI origen.
 * @note VA `0x548c35` (`zword` status=`partial`, 5 bloques, 78 insns).
 * @warning CWE-457 / CWE-252 (caso `G6`): ignora el conteo devuelto por `GetPaletteEntries`;
 * con paletas de menos de 256 entradas transfiere memoria de pila sin inicializar a `WinGSetDIBColorTable`.
 */
void hNativeOffScreenCanvas_SyncPalette(PG_HDC hWinGDC, PG_HPALETTE hPal) {
    if (hWinGDC == NULL || hPal == NULL) {
        return;
    }
    PG_PAL_ENTRY src[256];
    uint8_t      dst_bgr[256 * 4];

    pg_imp_GetPaletteEntries_sub(hPal, 0, 256, src);
    for (uint32_t i = 0; i < 256; ++i) {
        dst_bgr[i * 4 + 0] = src[i].peBlue;
        dst_bgr[i * 4 + 1] = src[i].peGreen;
        dst_bgr[i * 4 + 2] = src[i].peRed;
        dst_bgr[i * 4 + 3] = 0;
    }
    pg_imp_WinGSetDIBColorTable(hWinGDC, 0, 256, dst_bgr);
}

/**
 * @brief Blitter polimórfico que elige entre `WinGBitBlt` (WinG→GDI) y `BitBlt` (`SRCCOPY`).
 *
 * @param dst_dc Contexto destino.
 * @param dst_is_wing Distinto de `0` si el destino es una superficie WinG.
 * @param src_dc Contexto origen.
 * @param src_is_wing Distinto de `0` si el origen es una superficie WinG.
 * @param dst_x Coordenada X destino.
 * @param dst_y Coordenada Y destino.
 * @param w Ancho del rectángulo a volcar.
 * @param h Alto del rectángulo a volcar.
 * @param src_x Coordenada X origen.
 * @param src_y Coordenada Y origen.
 * @return `1` si el volcado tuvo éxito; `0` en caso de error (lanza excepción HCL en rama `BitBlt`).
 * @note VA `0x56d607` (`zword` status=`partial`, 19 bloques, 215 insns, 190 exactas).
 */
PG_BOOL HCL_BlitSurface(
    PG_HDC dst_dc, uint8_t dst_is_wing,
    PG_HDC src_dc, uint8_t src_is_wing,
    int32_t dst_x, int32_t dst_y, int32_t w, int32_t h,
    int32_t src_x, int32_t src_y)
{
    PG_BOOL ok;
    if (src_is_wing != 0 && dst_is_wing == 0) {
        ok = pg_imp_WinGBitBlt(dst_dc, dst_x, dst_y, w, h, src_dc, src_x, src_y);
    } else {
        ok = pg_imp_BitBlt(dst_dc, dst_x, dst_y, w, h, src_dc, src_x, src_y, 0x00cc0020u /* SRCCOPY */);
        if (ok == 0) {
            pg_throw_error(g_5c4fb0_err_obj);
        }
    }
    return ok;
}

/* ============================================================================
 * SUBSISTEMA 4: LÓGICA DE COMBATE TÁCTICO (0x5299d2 y 0x527417)
 * ============================================================================ */

extern uint16_t pg_58f4e7_rand(void);
extern void     pg_403148_add_unit_xp(uint32_t xp_points, uint32_t side_idx);
extern void     pg_403030_show_combat_banner(void *wnd, uint32_t a, uint32_t b, uint32_t flag, const char *msg);

/**
 * @brief Resultado acumulado de una salva de combate táctico 1d20.
 * @see PG_ResolveCombatFire
 */
typedef struct pg_combat_result {
    uint8_t  kills;
    uint8_t  suppression;
    uint16_t attacker_xp;
    uint16_t defender_xp;
    uint8_t  recon_heavy_suppression;
} PG_COMBAT_RESULT;

/**
 * @brief Resuelve una salva de combate táctico 1d20, bajas, supresión y experiencia.
 *
 * @details Aplica la curva de rendimientos decrecientes `(2 * delta - 8) / 5 + 4` cuando
 * `delta > 4` (`idiv ecx` en `0x529a97`), realiza una tirada 1d20 por punto de fuerza atacante
 * (respetando 1 y 20 naturales), acota las bajas al remanente del defensor, aplica la regla de
 * reconocimiento (`"Recon recieves heavy suppression fire"` en `0x5f58b8`) y calcula la XP `[1..15]` por baja.
 *
 * @param attacker_strength Fuerza actual del atacante (número de tiradas 1d20).
 * @param attacker_attack Valor de ataque del atacante.
 * @param defender_defense Valor de defensa del defensor.
 * @param defender_strength Fuerza total del defensor.
 * @param defender_already_lost Bajas previas ya sufridas por el defensor.
 * @param supp_threshold Umbral mínimo de 1d20 para causar supresión.
 * @param kill_threshold Umbral mínimo de 1d20 para causar baja.
 * @param is_recon_ambush Distinto de `0` si aplica penalización de emboscada a reconocimiento.
 * @return Estructura `PG_COMBAT_RESULT` con bajas, supresión y experiencia ganada.
 * @note VA `0x5299d2` (`zword` status=`partial`, 60 bloques, 422 insns, 410 exactas;
 * `idiv` en `0x529a97` y `0x529f02` son los 2 opcodes no modelados).
 * @warning CWE-190 (caso `G7`): el acumulador `uint8_t supp_half` sufre *wraparound* a partir
 * de 128 impactos de supresión (p. ej. `attacker_strength = 130` produce `suppression = 2` en vez de `130`).
 */
PG_COMBAT_RESULT PG_ResolveCombatFire(
    uint8_t  attacker_strength,
    uint8_t  attacker_attack,
    uint8_t  defender_defense,
    uint8_t  defender_strength,
    uint8_t  defender_already_lost,
    int16_t  supp_threshold,
    int16_t  kill_threshold,
    uint8_t  is_recon_ambush)
{
    PG_COMBAT_RESULT res = { 0, 0, 0, 0, 0 };

    /* 1. Cálculo de modificador ataque - defensa con compresión para delta > 4 (0x529a86..0x529a9c) */
    int16_t delta = (int16_t)((int32_t)attacker_attack - (int32_t)defender_defense);
    if (delta > 4) {
        delta = (int16_t)((2 * (int32_t)delta - 8) / 5 + 4); /* idiv @ 0x529a97 */
    }

    /* 2. Bucle de tiradas 1d20 por cada punto de fuerza atacante */
    uint8_t kills     = 0;
    uint8_t supp_half = 0;

    for (uint16_t shot = 1; shot <= (uint16_t)attacker_strength; ++shot) {
        uint32_t r8   = (uint32_t)(pg_58f4e7_rand() & 0xffu);
        int16_t  roll = (int16_t)(((r8 * 20u) >> 8) + 1u); /* [1..20] */

        /* El 1 natural siempre falla y el 20 natural siempre acierta */
        if (roll != 1 && roll != 20) {
            roll = (int16_t)(roll + delta);
        }
        if (roll > 20) {
            roll = 20;
        }
        if (roll < 1) {
            roll = 1;
        }

        if (roll >= supp_threshold) {
            if (roll < kill_threshold) {
                supp_half = (uint8_t)(supp_half + 2u);
            } else {
                kills     = (uint8_t)(kills + 1u);
                supp_half = (uint8_t)(supp_half + 1u);
            }
        }
    }

    /* 3. Acotación de bajas al remanente de fuerza del defensor */
    if ((uint32_t)defender_already_lost + (uint32_t)kills >= (uint32_t)defender_strength) {
        kills = (defender_strength > defender_already_lost)
            ? (uint8_t)(defender_strength - defender_already_lost)
            : 0;
    }

    uint8_t suppression = (uint8_t)(supp_half >> 1);
    if ((int32_t)kills + (int32_t)suppression * 2 > (int32_t)defender_strength && is_recon_ambush != 0) {
        suppression = (uint8_t)(suppression * 2u);
        res.recon_heavy_suppression = 1;
    }

    /* 4. Cálculo de experiencia de combate (0x529e80..0x529f80) */
    if (kills != 0) {
        int16_t xp_per_kill = (int16_t)((int32_t)defender_defense + 6 - (int32_t)attacker_attack);
        if (xp_per_kill < 1) {
            xp_per_kill = 1;
        }
        if (xp_per_kill > 15) {
            xp_per_kill = 15;
        }
        res.attacker_xp = (uint16_t)((uint32_t)kills * (uint32_t)xp_per_kill);
        res.defender_xp = (uint16_t)((uint32_t)kills * 2u);
    }

    res.kills       = kills;
    res.suppression = suppression;
    return res;
}

/* ============================================================================
 * SUBSISTEMA 5: MULTIMEDIA WINMM (WaveOut, MIDI sequencer y AVI avivideo)
 * ============================================================================ */

/** @brief Descriptor de formato PCM `WAVEFORMATEX` (11 025 Hz, 8 bits, mono). */
typedef struct pg_waveformatex {
    uint16_t wFormatTag;      /* 1 = WAVE_FORMAT_PCM */
    uint16_t nChannels;       /* 1 = mono */
    uint32_t nSamplesPerSec;  /* 0x2b11 = 11025 Hz */
    uint32_t nAvgBytesPerSec; /* 0x2b11 = 11025 B/s */
    uint16_t nBlockAlign;     /* 1 */
    uint16_t wBitsPerSample;  /* 8 */
    uint16_t cbSize;          /* 0 */
} PG_WAVEFORMATEX;

/** @brief Parámetros `MCI_OPEN_PARMS` / `MCI_ANIM_OPEN_PARMS` de `WINMM`. */
typedef struct pg_mci_open_parms {
    uint32_t    dwCallback;
    uint32_t    wDeviceID;
    const char *lpstrDeviceType;
    const char *lpstrElementName;
    const char *lpstrAlias;
    uint32_t    dwStyle;       /* MCI_ANIM_OPEN_PARMS */
    PG_HWND     hWndParent;
} PG_MCI_OPEN_PARMS;

/** @brief Parámetros `MCI_PLAY_PARMS` de `WINMM`. */
typedef struct pg_mci_play_parms {
    uint32_t dwCallback;
    uint32_t dwFrom;
    uint32_t dwTo;
} PG_MCI_PLAY_PARMS;

/** @brief Parámetros `MCI_ANIM_WINDOW_PARMS` para control de ventana AVI. */
typedef struct pg_mci_anim_window_parms {
    uint32_t    dwCallback;
    PG_HWND     hWnd;
    uint32_t    nCmdShow;
    const char *lpstrText;
} PG_MCI_ANIM_WINDOW_PARMS;

/** @brief Parámetros `MCI_STATUS_PARMS` para consultar estado MCI. */
typedef struct pg_mci_status_parms {
    uint32_t dwCallback;
    uint32_t dwReturn;
    uint32_t dwItem;
    uint32_t dwTrack;
} PG_MCI_STATUS_PARMS;

extern uint32_t pg_imp_waveOutOpen(PG_HANDLE *phwo, uint32_t uDeviceID, const PG_WAVEFORMATEX *pwfx, uint32_t cb, uint32_t inst, uint32_t fdwOpen);
extern uint32_t pg_imp_waveOutGetVolume(PG_HANDLE hwo, uint32_t *pdwVolume);
extern uint32_t pg_imp_waveOutClose(PG_HANDLE hwo);
extern uint32_t pg_imp_mciSendCommandA(uint32_t wDeviceID, uint32_t uMsg, uint32_t fdwCommand, void *dwParam);
extern PG_BOOL  pg_imp_mciGetErrorStringA(uint32_t fdwError, char *lpszErrorText, uint32_t cchErrorText);
extern PG_INT   pg_imp_MessageBoxA_sub(PG_HWND hwnd, const char *text, const char *caption, uint32_t type);
extern int32_t  pg_imp_wsprintfA_sub(char *out, const char *fmt, ...);
extern char    *pg_imp_lstrcatA_sub(char *dst, const char *src);
extern int32_t  pg_imp_SetWindowLongA_sub(PG_HWND hwnd, int32_t nIndex, int32_t dwNewLong);
extern PG_BOOL  pg_imp_MoveWindow_sub(PG_HWND hwnd, int32_t x, int32_t y, int32_t w, int32_t h, PG_BOOL repaint);
extern PG_BOOL  pg_imp_InvalidateRect_sub(PG_HWND hwnd, const void *rect, PG_BOOL erase);
extern PG_BOOL  pg_imp_UpdateWindow_sub(PG_HWND hwnd);

/**
 * @brief Consulta el volumen actual de salida `WaveOut` escalado a porcentaje (`0..100`).
 *
 * @details Abre temporalmente `WAVE_MAPPER` (`0xffffffff`) en PCM 11 025 Hz 8-bit mono,
 * lee `waveOutGetVolume`, escala el canal izquierdo y cierra el dispositivo con `waveOutClose`.
 *
 * @return Porcentaje de volumen `0..100`, o `50` (`0x32`) por defecto si falla la consulta.
 * @note VA `0x56446b` (`zword` status=`complete`, 8 bloques, 59 insns, `unk=0`).
 * Verificado en caso `G8` como **control sano** (0 fugas de handles, 0 eventos UBSan).
 */
uint8_t PG_GetWaveOutVolumePercent(void) {
    uint8_t volume_pct = 50; /* 0x32 por defecto */
    PG_HANDLE hwo = NULL;
    PG_WAVEFORMATEX wfx;

    wfx.wFormatTag      = 1;      /* WAVE_FORMAT_PCM */
    wfx.nChannels       = 1;
    wfx.nSamplesPerSec  = 0x2b11; /* 11025 Hz */
    wfx.nAvgBytesPerSec = 0x2b11;
    wfx.nBlockAlign     = 1;
    wfx.wBitsPerSample  = 8;
    wfx.cbSize          = 0;

    if (pg_imp_waveOutOpen(&hwo, 0xffffffffu /* WAVE_MAPPER */, &wfx, 0, 0, 0) == 0) {
        uint32_t raw_vol = 0;
        if (pg_imp_waveOutGetVolume(hwo, &raw_vol) == 0) {
            uint32_t left = raw_vol & 0xffffu;
            /* En el binario: v2 = left << 2; v3 = v2*5; v4 = v3*5 (= left * 100) */
            volume_pct = (uint8_t)((left * 100u) / 0xffffu);
        }
        pg_imp_waveOutClose(hwo);
    }
    return volume_pct;
}

/** @brief Estado del reproductor MIDI `hMidiPlayer` de *Panzer General*. */
typedef struct pg_midi_player {
    uint8_t  is_playing;          /* +0x13f */
    uint32_t device_id;           /* +0x140 */
    uint32_t last_error;          /* +0x144 */
    char     error_text[128];     /* +0x148 (0x80 B) */
    char     track_path[260];     /* +0x1ca */
    PG_MCI_OPEN_PARMS open_parms; /* +0x2cf */
    PG_MCI_PLAY_PARMS play_parms; /* +0x2e3 */
    uint8_t  muted;               /* +0x31f */
    PG_HWND  notify_hwnd;         /* g_5f5cf8 */
} PG_MIDI_PLAYER;

/**
 * @brief Abre e inicia la reproducción de una pista MIDI (`MUSIC/Track%d.mid`) vía MCI `"sequencer"`.
 *
 * @param player Puntero al objeto reproductor `PG_MIDI_PLAYER`.
 * @return `1` si la pista inició la reproducción; `0` si @p player es `NULL`, está silenciado o falla MCI.
 * @note VA `0x53a87e` (`__thiscall`, absorbido inicialmente tras el *setter* `0x53a85a`;
 * `zword` status=`complete`, 12 bloques, 115 insns, `unk=0`).
 * @warning CWE-404 (caso `G8`): re-invocar `PG_MidiPlayTrack` sin cerrar previamente
 * `player->device_id` fuga el dispositivo MCI anterior.
 */
uint32_t PG_MidiPlayTrack(PG_MIDI_PLAYER *player) {
    if (player == NULL || player->muted != 0) {
        return 0;
    }

    player->open_parms.lpstrDeviceType  = "sequencer"; /* 0x5f5d28 */
    player->open_parms.lpstrElementName = player->track_path;

    player->last_error = pg_imp_mciSendCommandA(
        0, 0x0803u /* MCI_OPEN */, 0x2200u /* MCI_OPEN_TYPE | MCI_OPEN_ELEMENT */,
        &player->open_parms);
    if (player->last_error != 0) {
        pg_imp_mciGetErrorStringA(player->last_error, player->error_text, 0x80);
        pg_imp_MessageBoxA_sub(NULL, player->error_text, "MIDI Open Error" /* 0x5f5d14 */, 0x1010u);
        return 0;
    }

    player->device_id             = player->open_parms.wDeviceID;
    player->play_parms.dwCallback = (uint32_t)(uintptr_t)player->notify_hwnd;

    player->last_error = pg_imp_mciSendCommandA(
        player->device_id, 0x0806u /* MCI_PLAY */, 1u /* MCI_NOTIFY */, &player->play_parms);
    if (player->last_error != 0) {
        pg_imp_mciSendCommandA(player->device_id, 0x0804u /* MCI_CLOSE */, 0, NULL);
        pg_imp_mciGetErrorStringA(player->last_error, player->error_text, 0x80);
        pg_imp_MessageBoxA_sub(NULL, player->error_text, "MIDI Play Error" /* 0x5f5d00 */, 0x1010u);
        return 0;
    }

    player->is_playing = 1;
    return 1;
}

/** @brief Estado del reproductor de vídeo AVI `hWinMovie` (`MOVIES/001.MOV`..`086.MOV`). */
typedef struct pg_win_movie {
    char     error_buf[256]; /* +0x42 (mciGetErrorStringA usa 0xfe + lstrcatA " -- MCI_OPEN\n") */
    uint32_t last_error;     /* +0x141 */
    uint32_t device_id;      /* +0x145 */
    uint32_t is_playing;     /* +0x149 */
    uint32_t is_open;        /* +0x14d */
    uint32_t is_ready;       /* +0x151 */
    PG_HWND  movie_hwnd;     /* +0x159 */
    PG_HWND  parent_hwnd;    /* +0x15d */
    const char *avi_path;    /* +0x161 */
    char     alias[32];      /* +0x165 */
} PG_WIN_MOVIE;

static uint32_t g_5f6be4_movie_seq = 0;

/**
 * @brief Abre e incrusta una cinemática AVI (`"avivideo"`) como ventana hija vía MCI.
 *
 * @details Genera el alias dinámico `"Movie%d"` (`0x5f6c60`), envía `MCI_OPEN`, `MCI_WINDOW`
 * y `MCI_STATUS` (`MCI_ANIM_STATUS_HWND`) para posicionar y actualizar la ventana de vídeo.
 *
 * @param movie Puntero al objeto `PG_WIN_MOVIE` inicializado (`is_ready != 0`).
 * @return `1` si el vídeo se abrió correctamente; `0` en caso de error.
 * @note VA `0x5794a1` (`__thiscall`, `zword` status=`complete`, 6 bloques, 150 insns, `unk=0`).
 * @warning SEC-03 (CWE-120 / CWE-787, caso `G8`): en fallo de `MCI_OPEN`, `mciGetErrorStringA(..., 0xfe)`
 * seguido de `lstrcatA(" -- MCI_OPEN\n")` desborda `error_buf[256]` en hasta +11 B, corrompiendo
 * los campos adyacentes `last_error`, `device_id` e `is_playing`. Además, `SetWindowLongA` trunca
 * el puntero @p movie en plataformas de 64 bits.
 */
uint32_t hWinMovie_Open(PG_WIN_MOVIE *movie) {
    if (movie == NULL || movie->is_ready == 0) {
        return 0;
    }

    movie->is_playing = 0;
    uint32_t seq = g_5f6be4_movie_seq++;
    pg_imp_wsprintfA_sub(movie->alias, "Movie%d" /* 0x5f6c60 */, seq);

    PG_MCI_OPEN_PARMS open_p;
    memset(&open_p, 0, sizeof(open_p));
    open_p.lpstrDeviceType  = "avivideo"; /* 0x5f6c54 */
    open_p.lpstrElementName = movie->avi_path;
    open_p.lpstrAlias       = movie->alias;
    open_p.dwStyle          = 0x40000000u; /* WS_CHILD */
    open_p.hWndParent       = movie->parent_hwnd;

    /* 0x32602 = MCI_WAIT | MCI_OPEN_TYPE | MCI_OPEN_ELEMENT | MCI_OPEN_ALIAS | MCI_ANIM_OPEN_PARENT | MCI_ANIM_OPEN_WS */
    movie->last_error = pg_imp_mciSendCommandA(0, 0x0803u /* MCI_OPEN */, 0x32602u, &open_p);
    if (movie->last_error != 0) {
        movie->is_ready = 0;
        /* Nota defensiva: mciGetErrorStringA escribe hasta 0xfe (254) bytes y luego
         * lstrcatA concatena 13 bytes (" -- MCI_OPEN\n") sin verificar espacio restante. */
        pg_imp_mciGetErrorStringA(movie->last_error, movie->error_buf, 0xfe);
        pg_imp_lstrcatA_sub(movie->error_buf, " -- MCI_OPEN\n" /* 0x5f6c44 */);
        return 0;
    }

    movie->device_id = open_p.wDeviceID;
    movie->is_open   = 1;
    pg_imp_SetWindowLongA_sub(movie->parent_hwnd, -21 /* GWL_USERDATA */, (int32_t)(uintptr_t)movie);

    PG_MCI_ANIM_WINDOW_PARMS win_p = { 0, NULL, 5 /* SW_SHOW */, NULL };
    pg_imp_mciSendCommandA(movie->device_id, 0x0841u /* MCI_WINDOW */, 0x40000u /* MCI_ANIM_WINDOW_STATE */, &win_p);

    PG_MCI_STATUS_PARMS status_p = { 0, 0, 0x4001u /* MCI_ANIM_STATUS_HWND */, 0 };
    pg_imp_mciSendCommandA(movie->device_id, 0x0814u /* MCI_STATUS */, 0x100u /* MCI_STATUS_ITEM */, &status_p);
    movie->movie_hwnd = (PG_HWND)(uintptr_t)status_p.dwReturn;

    pg_imp_MoveWindow_sub(movie->movie_hwnd, 0, 0, 0, 0, 1);
    pg_imp_InvalidateRect_sub(movie->movie_hwnd, NULL, 0);
    pg_imp_UpdateWindow_sub(movie->movie_hwnd);
    return 1;
}
