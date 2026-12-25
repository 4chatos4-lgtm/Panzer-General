/**
 * @file game_subsystems.c
 * @brief Versión endurecida en C moderno (v1.1.0) de los 5 subsistemas del motor de `PG_original.EXE` (*Panzer General*, 1996).
 *
 * @details
 * Derivado de `decompiled/game_subsystems.c` (`PG_original.EXE`, `binary_id` SHA-256
 * `96db78216109671980eed3d683c732b48fbfb38154269e29adb9df24f1a4582b`, PE32 `i386`, 1996-04-10),
 * manteniendo intacta la lógica funcional del juego para entradas válidas y remediando
 * todos los hallazgos defensivos documentados en `notes/05-verificacion-codigo-seguro.md`:
 *
 * - **SEC-01** (`PG_LoadEquipmentDB`, `0x49013b`, CWE-787 / CWE-195 / CWE-252): validación estricta
 *   sin signo `count <= PG_MAX_EQUIPMENT_RECORDS` (`450`), verificación de lecturas truncadas y
 *   bucle de normalización de prestigio con índice `uint32_t`.
 * - **SEC-03** (`hWinMovie_Open`, `0x5794a1`, CWE-120 / CWE-787): eliminación de `wsprintfA` y
 *   `lstrcatA` mediante `snprintf` acotado con búfer intermedio, sin corrupción de campos adyacentes.
 * - **SEC-04** (`WinG_InitDibSurface`, `0x54ced0`, CWE-190 / CWE-681 / CWE-787 / CWE-404): validación
 *   de dimensiones `[1..16384]` (elimina `-INT32_MIN` UBSan `negate-overflow`), `stride` en `int32_t`
 *   con aritmética de 64 bits (elimina truncado `int16_t` y *underflow* de `pBits`) y liberación de
 *   `hWinGDC`/`hBitmap` en todos los caminos de error.
 * - **SEC-08** (`PG_LoadEquipmentDB` `0x49013b`, `PG_DumpEquipmentDB` `0x478f58`, `PG_LoadMapNames`
 *   `0x490500`, `PG_LoadScenarioStats` `0x5303df`, CWE-170 / CWE-125): terminación NUL garantizada
 *   y precisión acotada (`%.20s` / `%.14s`).
 * - **SEC-09** (`PG_LoadEquipmentDB`, `PG_LoadMapNames`, `PG_LoadScenarioStats`,
 *   `hNativeOffScreenCanvas_SyncPalette` `0x548c35`, CWE-252 / CWE-457): validación de retornos de
 *   E/S y `GetPaletteEntries` + inicialización a cero de búferes de pila.
 * - **SEC-10** (`PG_LoadMapNames`, `WinG_InitDibSurface`, `PG_MidiPlayTrack` `0x53a87e`,
 *   `hWinMovie_Open`, CWE-401 / CWE-404): liberación segura en recargas y cierres MCI/GDI en re-entrada
 *   y errores.
 * - **SEC-11** (`PG_ResolveCombatFire`, `0x5299d2`, CWE-190): acumuladores de 32 bits con saturación
 *   a `UINT8_MAX` (elimina *wraparound* de `uint8_t supp_half`).
 * - **REC-02** (`PG_EQUIPMENT_RECORD`, CWE-843): empaquetado exacto `#pragma pack(push, 1)` verificado
 *   en compilación con `_Static_assert` (`sizeof == 56`, `offsetof(targetType) == 0x1f`) y paso de
 *   punteros sin truncado de 64 bits (`intptr_t` / `uintptr_t`).
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <limits.h>

/* --------------------------------------------------------------------------
 * Tipos base portables (32/64 bits) compatibles con win32_wing_mock.h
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
 * @brief Registro en memoria de una unidad de equipamiento (`0x38` = 56 B en `0x5aca70`).
 *
 * @details Remediación **REC-02** (CWE-843): `#pragma pack(push, 1)` reproduce el layout binario
 * exacto de 56 bytes (`0x38`) reconstruido a partir de `PG_LoadEquipmentDB` (`0x49013b`) y
 * `PG_DumpEquipmentDB` (`0x478f58`), validado con `_Static_assert`.
 */
#pragma pack(push, 1)
typedef struct pg_equipment_record {
    char     name[20];         /**< +0x00 Nombre de la unidad (NUL-terminado en versión endurecida). */
    uint32_t unitClass;        /**< +0x14 Clase de unidad (`0..17`). */
    uint8_t  attackStats[4];   /**< +0x18 Ataque blando, duro, aéreo y naval. */
    uint8_t  defenseStats[3];  /**< +0x1c Defensa terrestre, aérea y cuerpo a cuerpo. */
    uint32_t targetType;       /**< +0x1f Tipo de objetivo (`0..3`). */
    uint16_t flags;            /**< +0x23 Banderas de atributos. */
    uint8_t  initiative;       /**< +0x25 Iniciativa en combate. */
    uint8_t  range;            /**< +0x26 Alcance de fuego. */
    uint8_t  spotRange;        /**< +0x27 Alcance de reconocimiento. */
    uint8_t  moveMedium;       /**< +0x28 Medio de movimiento. */
    uint8_t  moveMode;         /**< +0x29 Modo de movimiento. */
    uint8_t  maxMove;          /**< +0x2a Puntos de movimiento máximos. */
    uint8_t  maxFuel;          /**< +0x2b Combustible máximo. */
    uint8_t  maxAmmo;          /**< +0x2c Munición máxima. */
    uint8_t  maxStrength;      /**< +0x2d Fuerza máxima. */
    uint8_t  prestigeValue;    /**< +0x2e Coste base en prestigio. */
    uint8_t  prestigeMultiple; /**< +0x2f Multiplicador de prestigio. */
    uint16_t shape;            /**< +0x30 Índice de sprite principal. */
    uint16_t animShape;        /**< +0x32 Índice de animación. */
    uint8_t  month;            /**< +0x34 Mes de disponibilidad. */
    uint8_t  year;             /**< +0x35 Año de disponibilidad. */
    uint8_t  decay;            /**< +0x36 Caducidad / retirada. */
    uint8_t  transportable;    /**< +0x37 Banderas de transporte. */
} PG_EQUIPMENT_RECORD;
#pragma pack(pop)

_Static_assert(sizeof(PG_EQUIPMENT_RECORD) == 56u, "REC-02: PG_EQUIPMENT_RECORD debe medir 56 B (0x38)");
_Static_assert(offsetof(PG_EQUIPMENT_RECORD, targetType) == 0x1fu, "REC-02: targetType debe residir en 0x1f");

/** @brief Capacidad máxima de la tabla global de equipamiento (`0x1c2` = 450 entradas). */
#define PG_MAX_EQUIPMENT_RECORDS 450u
/** @brief Tamaño fijo en bytes de cada registro en `DATA/PANZEQUP.EQP`. */
#define PG_EQP_DISK_RECORD_SIZE  50u
/** @brief Tamaño fijo en bytes de cada nombre geográfico en `DATA/MAPNAMES.STR`. */
#define PG_MAPNAME_RECORD_SIZE   20u

static PG_EQUIPMENT_RECORD g_5aca70_equipment[PG_MAX_EQUIPMENT_RECORDS];
static uint32_t            g_equipment_loaded_count = 0u;
static uint16_t            g_5ef830_mapname_count   = 0u;
static char               *g_5ef834_mapnames        = NULL;

/* Primitivas de archivo y memoria HCL (objeto global 0x5be030) */
extern PG_BOOL  hcl_file_open(void *file_obj, const char *filename, uint32_t mode);
extern size_t   hcl_file_read(void *file_obj, void *dst, size_t elem_size, size_t count);
extern void     hcl_file_close(void *file_obj);
extern void    *pg_alloc_array(uint32_t count, uint32_t elem_size);
extern void     pg_free_array(void *ptr);
extern void     pg_throw_error(void *err_obj);
extern void     pg_debug_printf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static uint8_t  g_5be030_file_obj[64];
static uint8_t  g_5c4fb0_err_obj[64];

/**
 * @brief Carga y valida la base de datos de equipamiento `DATA/PANZEQUP.EQP`.
 *
 * @details Lee el contador `uint16_t` inicial, rechaza cualquier archivo con
 * `count > PG_MAX_EQUIPMENT_RECORDS` (`450`) o lectura truncada, desempaqueta cada registro
 * de 50 B (`0x32`) en la estructura empaquetada de 56 B (`0x38`), garantiza la terminación NUL
 * de `name[20]` y aplica la normalización de `prestigeValue = 1` usando índices sin signo.
 *
 * @return `1` si todos los registros se leyeron y validaron correctamente; `0` ante fallo de
 * apertura, formato inválido (`count > 450`) o truncamiento del archivo.
 * @note VA original `0x49013b`. Remedia **SEC-01** (CWE-787 / CWE-195), **SEC-08** (CWE-170),
 * **SEC-09** (CWE-252 / CWE-457), **SEC-11** (CWE-195) y **REC-02** (CWE-843).
 */
uint32_t PG_LoadEquipmentDB(void) {
    uint16_t count = 0u;
    uint8_t  disk_rec[PG_EQP_DISK_RECORD_SIZE];

    memset(g_5aca70_equipment, 0, sizeof(g_5aca70_equipment));
    g_equipment_loaded_count = 0u;

    if (hcl_file_open(g_5be030_file_obj, "panzequp.eqp", 0u) == 0u) {
        return 0u;
    }

    if (hcl_file_read(g_5be030_file_obj, &count, sizeof(count), 1u) != 1u) {
        hcl_file_close(g_5be030_file_obj);
        return 0u;
    }

    /* SEC-01: rechazo explícito si count supera la capacidad de g_5aca70_equipment (450) */
    if ((uint32_t)count > PG_MAX_EQUIPMENT_RECORDS) {
        hcl_file_close(g_5be030_file_obj);
        return 0u;
    }

    for (uint32_t i = 0u; i < (uint32_t)count; ++i) {
        memset(disk_rec, 0, sizeof(disk_rec));
        if (hcl_file_read(g_5be030_file_obj, disk_rec, 1u, PG_EQP_DISK_RECORD_SIZE) != PG_EQP_DISK_RECORD_SIZE) {
            memset(g_5aca70_equipment, 0, sizeof(g_5aca70_equipment));
            g_equipment_loaded_count = 0u;
            hcl_file_close(g_5be030_file_obj);
            return 0u;
        }

        PG_EQUIPMENT_RECORD *rec = &g_5aca70_equipment[i];
        memset(rec, 0, sizeof(*rec));

        memcpy(rec->name, disk_rec + 0x00, sizeof(rec->name));
        rec->name[sizeof(rec->name) - 1u] = '\0'; /* SEC-08: garantiza terminación NUL */
        rec->unitClass        = (uint32_t)disk_rec[0x14];
        memcpy(rec->attackStats,  disk_rec + 0x15, sizeof(rec->attackStats));
        memcpy(rec->defenseStats, disk_rec + 0x19, sizeof(rec->defenseStats));
        rec->targetType       = (uint32_t)disk_rec[0x1c];
        rec->flags            = (uint16_t)((uint16_t)disk_rec[0x1d] | (uint16_t)((uint16_t)disk_rec[0x1e] << 8u));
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
        rec->shape            = (uint16_t)((uint16_t)disk_rec[0x2a] | (uint16_t)((uint16_t)disk_rec[0x2b] << 8u));
        rec->animShape        = (uint16_t)((uint16_t)disk_rec[0x2c] | (uint16_t)((uint16_t)disk_rec[0x2d] << 8u));
        rec->month            = disk_rec[0x2e];
        rec->year             = disk_rec[0x2f];
        rec->decay            = disk_rec[0x30];
        rec->transportable    = disk_rec[0x31];
    }

    hcl_file_close(g_5be030_file_obj);

    /* SEC-01 / SEC-11: normalización con índice sin signo uint32_t (elimina bug (int16_t)count < 0) */
    for (uint32_t i = 0u; i < (uint32_t)count; ++i) {
        uint32_t cls = g_5aca70_equipment[i].unitClass;
        if (cls > 15u || (cls > 10u && cls < 15u)) {
            g_5aca70_equipment[i].prestigeValue = 1u;
        }
    }

    g_equipment_loaded_count = (uint32_t)count;
    return 1u;
}

/**
 * @brief Vuelca por consola de depuración los registros de equipamiento con cadenas acotadas.
 *
 * @details Emplea precisión explícita `%.20s` (y copia acotada NUL-terminada) para impedir
 * lecturas fuera del campo `name[20]` hacia `unitClass`, incluso si la tabla se rellenara
 * externamente sin pasar por `PG_LoadEquipmentDB`.
 *
 * @note VA original `0x478f58`. Remedia **SEC-08** (CWE-170 / CWE-125).
 */
void PG_DumpEquipmentDB(void) {
    char safe_name[sizeof(g_5aca70_equipment[0].name) + 1u];

    for (uint32_t i = 0u; i < PG_MAX_EQUIPMENT_RECORDS; ++i) {
        const PG_EQUIPMENT_RECORD *e = &g_5aca70_equipment[i];
        memcpy(safe_name, e->name, sizeof(e->name));
        safe_name[sizeof(e->name)] = '\0';

        pg_debug_printf("Equipment (%d):  %10.20s, ", (int)i, safe_name);
        pg_debug_printf("\nDefense Type: ");
        pg_debug_printf(
            "  initiative: %4d  range: %4d  spotRange:  %4d  moveMedium: %4d  moveMode: %4d\n",
            (int)e->initiative, (int)e->range, (int)e->spotRange,
            (int)e->moveMedium, (int)e->moveMode);
        pg_debug_printf(
            "  maxMove: %4d  maxFuel: %4d  maxAmmo:  %4d  maxStrength: %4d\n",
            (int)e->maxMove, (int)e->maxFuel, (int)e->maxAmmo, (int)e->maxStrength);
        pg_debug_printf(
            "  prestigeValue: %4d  prestigeMultiple: %4d  shape:  %4d  animShape: %4d\n",
            (int)e->prestigeValue, (int)e->prestigeMultiple,
            (int)e->shape, (int)e->animShape);
        pg_debug_printf(
            "  year: %4d  month: %4d  decay:  %4d  transportable: %4d\n",
            (int)e->year, (int)e->month, (int)e->decay, (int)e->transportable);
    }
}

/**
 * @brief Libera de forma segura la tabla dinámica de nombres de mapa cargada por `PG_LoadMapNames`.
 *
 * @details Permite recargas limpias y cierre determinista sin fugas de memoria (**SEC-10**, CWE-401).
 */
void PG_FreeMapNames(void) {
    if (g_5ef834_mapnames != NULL) {
        pg_free_array(g_5ef834_mapnames);
        g_5ef834_mapnames = NULL;
    }
    g_5ef830_mapname_count = 0u;
}

/**
 * @brief Carga la tabla de nombres geográficos `DATA/MAPNAMES.STR` sin fugas ni lecturas parciales.
 *
 * @details Libera cualquier tabla previa antes de asignar una nueva, trata `count == 0` como
 * archivo vacío válido sin invocar `pg_alloc_array(0, 20)`, verifica que se lean todos los
 * registros completos y asegura terminador NUL en cada nombre de 20 bytes.
 *
 * @return `1` si la tabla se cargó correctamente (incluido archivo vacío con `count == 0`);
 * `0` si falla la apertura, la lectura o la reserva de memoria.
 * @note VA original `0x490500`. Remedia **SEC-08** (CWE-170), **SEC-09** (CWE-252 / CWE-457)
 * y **SEC-10** (CWE-401).
 */
uint32_t PG_LoadMapNames(void) {
    uint16_t new_count = 0u;

    if (hcl_file_open(g_5be030_file_obj, "mapnames.str", 0u) == 0u) {
        return 0u;
    }

    if (hcl_file_read(g_5be030_file_obj, &new_count, sizeof(new_count), 1u) != 1u) {
        hcl_file_close(g_5be030_file_obj);
        return 0u;
    }

    /* SEC-10: libera la tabla previa antes de reemplazarla */
    PG_FreeMapNames();

    /* Archivo vacío válido: evita llamar a pg_alloc_array(0, 20) y falsos errores */
    if (new_count == 0u) {
        hcl_file_close(g_5be030_file_obj);
        return 1u;
    }

    char *buf = (char *)pg_alloc_array((uint32_t)new_count, PG_MAPNAME_RECORD_SIZE);
    if (buf == NULL) {
        pg_throw_error(g_5c4fb0_err_obj);
        hcl_file_close(g_5be030_file_obj);
        return 0u;
    }

    size_t total_bytes = (size_t)new_count * (size_t)PG_MAPNAME_RECORD_SIZE;
    memset(buf, 0, total_bytes);

    if (hcl_file_read(g_5be030_file_obj, buf, PG_MAPNAME_RECORD_SIZE, (size_t)new_count) != (size_t)new_count) {
        pg_free_array(buf);
        hcl_file_close(g_5be030_file_obj);
        return 0u;
    }

    /* SEC-08: garantiza terminador NUL en cada entrada fija de 20 bytes */
    for (uint32_t i = 0u; i < (uint32_t)new_count; ++i) {
        buf[(size_t)i * PG_MAPNAME_RECORD_SIZE + (PG_MAPNAME_RECORD_SIZE - 1u)] = '\0';
    }

    hcl_file_close(g_5be030_file_obj);
    g_5ef834_mapnames      = buf;
    g_5ef830_mapname_count = new_count;
    return 1u;
}

/* ============================================================================
 * SUBSISTEMA 2: CATÁLOGO DE ESCENARIOS (DATA/SCENSTAT.BIN)
 * ============================================================================ */

extern uint8_t pg_4015f0_read_console_choice(void);

/** @brief Número fijo de escenarios en `DATA/SCENSTAT.BIN`. */
#define PG_SCENARIO_COUNT      38u
/** @brief Tamaño total del archivo `DATA/SCENSTAT.BIN` (`0x1b58` = 7 000 B). */
#define PG_SCENSTAT_FILE_SIZE  0x1b58u
/** @brief Longitud fija de cada título de escenario dentro de `SCENSTAT.BIN`. */
#define PG_SCENARIO_NAME_LEN   14u

/**
 * @brief Carga el catálogo `DATA/SCENSTAT.BIN` y lista los escenarios activos de forma acotada.
 *
 * @details Valida la lectura completa de `0x1b58` bytes y copia cada título de 14 bytes a un
 * búfer local terminado explícitamente en NUL antes de imprimirlo con `%.14s`.
 *
 * @return Identificador de escenario seleccionado por `pg_4015f0_read_console_choice`, o `0`
 * si falla la apertura o la lectura completa de `scenstat.bin`.
 * @note VA original `0x5303df`. Remedia **SEC-08** (CWE-170 / CWE-125) y **SEC-09** (CWE-252).
 */
uint16_t PG_LoadScenarioStats(void) {
    uint8_t buf[PG_SCENSTAT_FILE_SIZE];
    memset(buf, 0, sizeof(buf));

    if (hcl_file_open(g_5be030_file_obj, "scenstat.bin", 0u) == 0u) {
        return 0u;
    }

    size_t nread = hcl_file_read(g_5be030_file_obj, buf, sizeof(buf), 1u);
    hcl_file_close(g_5be030_file_obj);
    if (nread != 1u) {
        return 0u;
    }

    pg_debug_printf("Select the difficulty level:\n");
    pg_debug_printf("\tEASY    (0)\n");
    pg_debug_printf("\tMEDIUM  (1)\n");
    pg_debug_printf("\tHARD    (2)\n");
    pg_debug_printf("\tCUSTOM  (3)\n");

    (void)pg_4015f0_read_console_choice();

    for (uint32_t idx = 0u; idx < PG_SCENARIO_COUNT; ++idx) {
        if (buf[idx] == 1u) {
            char name_copy[PG_SCENARIO_NAME_LEN + 1u];
            memcpy(name_copy, &buf[0x28u + (size_t)idx * PG_SCENARIO_NAME_LEN], PG_SCENARIO_NAME_LEN);
            name_copy[PG_SCENARIO_NAME_LEN] = '\0';
            if (name_copy[0] != '\0') {
                pg_debug_printf("(%2d)  %.14s\n", (int)idx, name_copy);
            }
        }
    }

    return (uint16_t)pg_4015f0_read_console_choice();
}

/* ============================================================================
 * SUBSISTEMA 3: MOTOR GRÁFICO WING (hNativeOffScreenCanvas)
 * ============================================================================ */

/** @brief Dimensión máxima segura (en píxeles) aceptada por `WinG_InitDibSurface` (**SEC-04**). */
#define PG_WING_MAX_DIMENSION 16384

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

/**
 * @brief Superficie *offscreen* de renderizado 2D respaldada por WinG (`hNativeOffScreenCanvas`).
 *
 * @details Remediación **SEC-04** (CWE-681): `stride` pasa de `int16_t` a `int32_t` para evitar
 * truncados con anchos grandes y garantizar aritmética de punteros segura.
 */
typedef struct pg_wing_surface {
    PG_BITMAPINFO_256 dib_info;       /**< Cabecera DIB + tabla de 256 colores BGR. */
    PG_HBITMAP        hBitmap;        /**< Handle de sección DIB WinG. */
    PG_HBITMAP        hOldBitmap;     /**< Bitmap previo seleccionado en `hWinGDC`. */
    PG_HDC            hWinGDC;        /**< Contexto de dispositivo WinG. */
    uint8_t          *pBits;          /**< Puntero a fila 0 tras normalizar top/bottom. */
    uint8_t          *pBitsBase;      /**< Puntero base devuelto por `WinGCreateBitmap`. */
    int32_t           stride;         /**< Paso de línea en bytes (negativo si *bottom-up*). */
    int32_t           orientation;    /**< `+1` *bottom-up*, `-1` *top-down*. */
} PG_WING_SURFACE;

/** @brief Entrada de paleta lógica RGB (`PALETTEENTRY`). */
typedef struct pg_pal_entry {
    uint8_t peRed;
    uint8_t peGreen;
    uint8_t peBlue;
    uint8_t peFlags;
} PG_PAL_ENTRY;

/* APIs WinG y GDI importadas */
extern PG_BOOL     pg_imp_WinGRecommendDIBFormat(PG_BITMAPINFO_256 *pFormat);
extern PG_HDC      pg_imp_WinGCreateDC(void);
extern PG_HBITMAP  pg_imp_WinGCreateBitmap(PG_HDC hdc, const PG_BITMAPINFO_256 *pHeader, void **ppBits);
extern PG_UINT     pg_imp_WinGSetDIBColorTable(PG_HDC hdc, PG_UINT start, PG_UINT count, const void *pColors);
extern PG_BOOL     pg_imp_WinGBitBlt(PG_HDC dst, PG_INT x, PG_INT y, PG_INT w, PG_INT h, PG_HDC src, PG_INT sx, PG_INT sy);
extern PG_BOOL     pg_imp_BitBlt(PG_HDC dst, PG_INT x, PG_INT y, PG_INT w, PG_INT h, PG_HDC src, PG_INT sx, PG_INT sy, PG_DWORD rop);
extern PG_HANDLE   pg_imp_SelectObject(PG_HDC hdc, PG_HANDLE obj);
extern PG_BOOL     pg_imp_DeleteDC_sub(PG_HDC hdc);
extern PG_BOOL     pg_imp_DeleteObject_sub(PG_HANDLE obj);
extern PG_HDC      pg_imp_GetDC_sub(PG_HWND hwnd);
extern PG_INT      pg_imp_ReleaseDC_sub(PG_HWND hwnd, PG_HDC hdc);
extern PG_UINT     pg_imp_GetSystemPaletteEntries_sub(PG_HDC hdc, PG_UINT start, PG_UINT count, PG_PAL_ENTRY *entries);
extern PG_UINT     pg_imp_GetPaletteEntries_sub(PG_HPALETTE hpal, PG_UINT start, PG_UINT count, PG_PAL_ENTRY *entries);
extern void        pg_imp_OutputDebugStringA_sub(const char *s);

/**
 * @brief Inicializa de forma segura una superficie DIB WinG de 8/16/24/32 bpp.
 *
 * @details Valida dimensiones dentro de `[1..PG_WING_MAX_DIMENSION]` (eliminando `-INT32_MIN`
 * y desbordamientos en `bpp * width + 31`), calcula el *stride* en 64 bits hacia `int32_t`,
 * inicializa a cero los búferes de paleta del sistema y libera `hWinGDC`/`hBitmap` en cualquier
 * ruta de fallo para garantizar cero fugas de handles.
 *
 * @param surf Puntero a `PG_WING_SURFACE` destino.
 * @param width Ancho en píxeles (`1..16384`).
 * @param height Alto en píxeles (`1..16384`).
 * @param bpp Profundidad de color (`0` selecciona `8`; valores permitidos: `8`, `16`, `24`, `32`).
 * @param opt_palette Paleta opcional de 256 entradas (`NULL` consulta la paleta del sistema).
 * @return Puntero @p surf si tuvo éxito; `NULL` ante parámetros inválidos o error GDI/WinG.
 * @note VA original `0x54ced0`. Remedia **SEC-04** (CWE-190 / CWE-681 / CWE-787),
 * **SEC-09** (CWE-457) y **SEC-10** (CWE-404).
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

    /* SEC-04: valida dimensiones antes de cualquier negación o cálculo de stride */
    if (width <= 0 || height <= 0 ||
        width > PG_WING_MAX_DIMENSION || height > PG_WING_MAX_DIMENSION) {
        return NULL;
    }

    uint16_t eff_bpp = (bpp != 0u) ? bpp : 8u;
    if (eff_bpp != 8u && eff_bpp != 16u && eff_bpp != 24u && eff_bpp != 32u) {
        return NULL;
    }

    memset(surf, 0, sizeof(*surf));

    int32_t want_bottom_up = 1;
    if (pg_imp_WinGRecommendDIBFormat(&surf->dib_info) == 0u) {
        surf->dib_info.biSize         = 0x28u;
        surf->dib_info.biPlanes       = 1u;
        surf->dib_info.biBitCount     = eff_bpp;
        surf->dib_info.biCompression  = 0u; /* BI_RGB */
        surf->dib_info.biSizeImage    = 0u;
        surf->dib_info.biClrUsed      = 0u;
        surf->dib_info.biClrImportant = 0u;
        want_bottom_up                = 1;
    } else {
        want_bottom_up                = (surf->dib_info.biHeight >= 0) ? 1 : 0;
        surf->dib_info.biSize         = 0x28u;
        surf->dib_info.biPlanes       = 1u;
        surf->dib_info.biBitCount     = eff_bpp;
        surf->dib_info.biCompression  = 0u;
    }

    /* Seguro: height está en [1..16384], imposible negate-overflow */
    surf->dib_info.biWidth  = width;
    surf->dib_info.biHeight = (want_bottom_up != 0) ? height : -height;

    /* Relleno seguro de la paleta de 256 colores (RGB -> BGR) */
    if (opt_palette == NULL) {
        PG_PAL_ENTRY sys_pal[256];
        memset(sys_pal, 0, sizeof(sys_pal));
        PG_HDC screen_dc = pg_imp_GetDC_sub(NULL);
        if (screen_dc != NULL) {
            PG_UINT got = pg_imp_GetSystemPaletteEntries_sub(screen_dc, 0u, 256u, sys_pal);
            if (got > 256u) {
                got = 256u;
            }
            pg_imp_ReleaseDC_sub(NULL, screen_dc);
            for (uint32_t i = 0u; i < got; ++i) {
                surf->dib_info.bmiColors[i].rgbRed      = sys_pal[i].peRed;
                surf->dib_info.bmiColors[i].rgbGreen    = sys_pal[i].peGreen;
                surf->dib_info.bmiColors[i].rgbBlue     = sys_pal[i].peBlue;
                surf->dib_info.bmiColors[i].rgbReserved = 0u;
            }
        }
    } else {
        for (uint32_t i = 0u; i < 256u; ++i) {
            surf->dib_info.bmiColors[i].rgbRed      = opt_palette[i].peRed;
            surf->dib_info.bmiColors[i].rgbGreen    = opt_palette[i].peGreen;
            surf->dib_info.bmiColors[i].rgbBlue     = opt_palette[i].peBlue;
            surf->dib_info.bmiColors[i].rgbReserved = 0u;
        }
    }

    /* Cálculo de stride en 64 bits alineado a 32 bits (DWORD), sin truncado int16_t */
    uint64_t row_bits   = (uint64_t)eff_bpp * (uint64_t)(uint32_t)width + 31ULL;
    uint64_t raw_stride = (row_bits & ~31ULL) >> 3u;
    if (raw_stride == 0ULL || raw_stride > (uint64_t)INT32_MAX) {
        return NULL;
    }
    int32_t stride_i32 = (int32_t)raw_stride;

    surf->hWinGDC = pg_imp_WinGCreateDC();
    if (surf->hWinGDC == NULL) {
        return NULL;
    }

    void *bits = NULL;
    surf->hBitmap = pg_imp_WinGCreateBitmap(surf->hWinGDC, &surf->dib_info, &bits);
    if (surf->hBitmap == NULL || bits == NULL) {
        /* SEC-04 / SEC-10: liberación completa en ruta de error (cero fugas) */
        if (surf->hBitmap != NULL) {
            pg_imp_DeleteObject_sub(surf->hBitmap);
            surf->hBitmap = NULL;
        }
        pg_imp_DeleteDC_sub(surf->hWinGDC);
        surf->hWinGDC = NULL;
        return NULL;
    }

    surf->pBits      = (uint8_t *)bits;
    surf->pBitsBase  = (uint8_t *)bits;
    surf->hOldBitmap = (PG_HBITMAP)pg_imp_SelectObject(surf->hWinGDC, surf->hBitmap);
    surf->stride     = stride_i32;

    pg_imp_WinGSetDIBColorTable(surf->hWinGDC, 0u, 256u, surf->dib_info.bmiColors);

    if (want_bottom_up != 0) {
        surf->orientation = 1;
        surf->pBits       = surf->pBitsBase + (ptrdiff_t)(height - 1) * (ptrdiff_t)stride_i32;
        surf->stride      = -stride_i32;
    } else {
        surf->orientation = -1;
    }

    return surf;
}

/**
 * @brief Libera ordenadamente los recursos WinG asociados a una superficie `PG_WING_SURFACE`.
 *
 * @param surf Puntero a la superficie a destruir (ignora `NULL`).
 * @note Remedia **SEC-10** (CWE-404) permitiendo cierre determinista de `hBitmap` y `hWinGDC`.
 */
void WinG_DestroyDibSurface(PG_WING_SURFACE *surf) {
    if (surf == NULL) {
        return;
    }
    if (surf->hWinGDC != NULL && surf->hOldBitmap != NULL) {
        (void)pg_imp_SelectObject(surf->hWinGDC, surf->hOldBitmap);
        surf->hOldBitmap = NULL;
    }
    if (surf->hBitmap != NULL) {
        (void)pg_imp_DeleteObject_sub(surf->hBitmap);
        surf->hBitmap = NULL;
    }
    if (surf->hWinGDC != NULL) {
        (void)pg_imp_DeleteDC_sub(surf->hWinGDC);
        surf->hWinGDC = NULL;
    }
    surf->pBits     = NULL;
    surf->pBitsBase = NULL;
    surf->stride    = 0;
}

/**
 * @brief Sincroniza la tabla de color DIB desde una `HPALETTE` sin leer memoria de pila sin inicializar.
 *
 * @details Inicializa a cero los búferes locales, respeta exactamente el conteo devuelto por
 * `GetPaletteEntries` (acotado a `256`) y solo actualiza las entradas realmente obtenidas.
 *
 * @param hWinGDC Contexto WinG destino.
 * @param hPal Paleta lógica GDI origen.
 * @note VA original `0x548c35`. Remedia **SEC-09** (CWE-457 / CWE-252).
 */
void hNativeOffScreenCanvas_SyncPalette(PG_HDC hWinGDC, PG_HPALETTE hPal) {
    if (hWinGDC == NULL || hPal == NULL) {
        return;
    }

    PG_PAL_ENTRY src[256];
    uint8_t      dst_bgr[256 * 4];
    memset(src, 0, sizeof(src));
    memset(dst_bgr, 0, sizeof(dst_bgr));

    PG_UINT count = pg_imp_GetPaletteEntries_sub(hPal, 0u, 256u, src);
    if (count == 0u) {
        return;
    }
    if (count > 256u) {
        count = 256u;
    }

    for (uint32_t i = 0u; i < count; ++i) {
        dst_bgr[i * 4u + 0u] = src[i].peBlue;
        dst_bgr[i * 4u + 1u] = src[i].peGreen;
        dst_bgr[i * 4u + 2u] = src[i].peRed;
        dst_bgr[i * 4u + 3u] = 0u;
    }
    (void)pg_imp_WinGSetDIBColorTable(hWinGDC, 0u, count, dst_bgr);
}

/**
 * @brief Blitter polimórfico validado que selecciona entre `WinGBitBlt` y `BitBlt` (`SRCCOPY`).
 *
 * @param dst_dc Contexto destino (debe ser distinto de `NULL`).
 * @param dst_is_wing Distinto de `0` si el destino es una superficie WinG.
 * @param src_dc Contexto origen (debe ser distinto de `NULL`).
 * @param src_is_wing Distinto de `0` si el origen es una superficie WinG.
 * @param dst_x Coordenada X destino.
 * @param dst_y Coordenada Y destino.
 * @param w Ancho del rectángulo (debe ser `> 0`).
 * @param h Alto del rectángulo (debe ser `> 0`).
 * @param src_x Coordenada X origen.
 * @param src_y Coordenada Y origen.
 * @return `1` si el blitting tuvo éxito; `0` si los parámetros son inválidos o falla GDI/WinG.
 * @note VA original `0x56d607`. Añade validación defensiva de handles y dimensiones.
 */
PG_BOOL HCL_BlitSurface(
    PG_HDC dst_dc, uint8_t dst_is_wing,
    PG_HDC src_dc, uint8_t src_is_wing,
    int32_t dst_x, int32_t dst_y, int32_t w, int32_t h,
    int32_t src_x, int32_t src_y)
{
    if (dst_dc == NULL || src_dc == NULL || w <= 0 || h <= 0) {
        return 0u;
    }

    PG_BOOL ok;
    if (src_is_wing != 0u && dst_is_wing == 0u) {
        ok = pg_imp_WinGBitBlt(dst_dc, dst_x, dst_y, w, h, src_dc, src_x, src_y);
    } else {
        ok = pg_imp_BitBlt(dst_dc, dst_x, dst_y, w, h, src_dc, src_x, src_y, 0x00cc0020u /* SRCCOPY */);
        if (ok == 0u) {
            pg_throw_error(g_5c4fb0_err_obj);
        }
    }
    return ok;
}

/* ============================================================================
 * SUBSISTEMA 4: LÓGICA DE COMBATE TÁCTICO (0x5299d2)
 * ============================================================================ */

extern uint16_t pg_58f4e7_rand(void);
extern void     pg_403148_add_unit_xp(uint32_t xp_points, uint32_t side_idx);
extern void     pg_403030_show_combat_banner(void *wnd, uint32_t a, uint32_t b, uint32_t flag, const char *msg);

/** @brief Resultado acumulado de una salva de combate táctico 1d20. */
typedef struct pg_combat_result {
    uint8_t  kills;
    uint8_t  suppression;
    uint16_t attacker_xp;
    uint16_t defender_xp;
    uint8_t  recon_heavy_suppression;
} PG_COMBAT_RESULT;

/**
 * @brief Resuelve una salva de combate táctico 1d20 con aritmética saturada sin *wraparound*.
 *
 * @details Preserva íntegramente las reglas de *Panzer General* (compresión `(2*delta - 8)/5 + 4`
 * para `delta > 4`, 1 y 20 naturales, tabla de supresión/bajas, emboscada a reconocimiento y XP
 * `[1..15]` por baja), promoviendo los acumuladores a `uint32_t` y saturando el resultado final
 * a `UINT8_MAX` (`255`).
 *
 * @param attacker_strength Fuerza actual del atacante (número de tiradas 1d20).
 * @param attacker_attack Valor de ataque del atacante.
 * @param defender_defense Valor de defensa del defensor.
 * @param defender_strength Fuerza total del defensor.
 * @param defender_already_lost Bajas previas ya sufridas por el defensor.
 * @param supp_threshold Umbral mínimo de 1d20 para causar supresión.
 * @param kill_threshold Umbral mínimo de 1d20 para causar baja.
 * @param is_recon_ambush Distinto de `0` si aplica penalización de emboscada a reconocimiento.
 * @return Estructura `PG_COMBAT_RESULT` sin desbordamientos ni *wraparound*.
 * @note VA original `0x5299d2`. Remedia **SEC-11** (CWE-190).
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
    PG_COMBAT_RESULT res = { 0u, 0u, 0u, 0u, 0u };

    /* 1. Modificador ataque - defensa con compresión para delta > 4 (0x529a86..0x529a9c) */
    int32_t delta = (int32_t)attacker_attack - (int32_t)defender_defense;
    if (delta > 4) {
        delta = (2 * delta - 8) / 5 + 4;
    }

    /* 2. Bucle de tiradas 1d20 con acumuladores de 32 bits (SEC-11: sin wraparound uint8_t) */
    uint32_t kills     = 0u;
    uint32_t supp_half = 0u;

    for (uint32_t shot = 0u; shot < (uint32_t)attacker_strength; ++shot) {
        uint32_t r8   = (uint32_t)(pg_58f4e7_rand() & 0xffu);
        int32_t  roll = (int32_t)(((r8 * 20u) >> 8u) + 1u); /* [1..20] */

        if (roll != 1 && roll != 20) {
            roll += delta;
        }
        if (roll > 20) {
            roll = 20;
        }
        if (roll < 1) {
            roll = 1;
        }

        if (roll >= (int32_t)supp_threshold) {
            if (roll < (int32_t)kill_threshold) {
                supp_half += 2u;
            } else {
                kills     += 1u;
                supp_half += 1u;
            }
        }
    }

    /* 3. Acotación de bajas al remanente real del defensor */
    uint32_t remaining = (defender_strength > defender_already_lost)
        ? (uint32_t)(defender_strength - defender_already_lost)
        : 0u;
    if (kills > remaining) {
        kills = remaining;
    }

    uint32_t suppression = supp_half >> 1u;
    if (is_recon_ambush != 0u && (kills + suppression * 2u) > (uint32_t)defender_strength) {
        suppression *= 2u;
        res.recon_heavy_suppression = 1u;
    }
    if (suppression > (uint32_t)UINT8_MAX) {
        suppression = (uint32_t)UINT8_MAX;
    }

    /* 4. Experiencia de combate en aritmética de 32 bits */
    if (kills != 0u) {
        int32_t xp_per_kill = (int32_t)defender_defense + 6 - (int32_t)attacker_attack;
        if (xp_per_kill < 1) {
            xp_per_kill = 1;
        }
        if (xp_per_kill > 15) {
            xp_per_kill = 15;
        }
        uint32_t atk_xp = kills * (uint32_t)xp_per_kill;
        uint32_t def_xp = kills * 2u;
        res.attacker_xp = (atk_xp > (uint32_t)UINT16_MAX) ? (uint16_t)UINT16_MAX : (uint16_t)atk_xp;
        res.defender_xp = (def_xp > (uint32_t)UINT16_MAX) ? (uint16_t)UINT16_MAX : (uint16_t)def_xp;
    }

    res.kills       = (uint8_t)kills;
    res.suppression = (uint8_t)suppression;
    return res;
}

/* ============================================================================
 * SUBSISTEMA 5: MULTIMEDIA WINMM (WaveOut, MIDI sequencer y AVI avivideo)
 * ============================================================================ */

/** @brief Descriptor de formato PCM `WAVEFORMATEX` (11 025 Hz, 8 bits, mono). */
typedef struct pg_waveformatex {
    uint16_t wFormatTag;
    uint16_t nChannels;
    uint32_t nSamplesPerSec;
    uint32_t nAvgBytesPerSec;
    uint16_t nBlockAlign;
    uint16_t wBitsPerSample;
    uint16_t cbSize;
} PG_WAVEFORMATEX;

/** @brief Parámetros `MCI_OPEN_PARMS` / `MCI_ANIM_OPEN_PARMS` portables a 32/64 bits. */
typedef struct pg_mci_open_parms {
    uintptr_t   dwCallback;
    uint32_t    wDeviceID;
    const char *lpstrDeviceType;
    const char *lpstrElementName;
    const char *lpstrAlias;
    uint32_t    dwStyle;
    PG_HWND     hWndParent;
} PG_MCI_OPEN_PARMS;

/** @brief Parámetros `MCI_PLAY_PARMS` portables (`uintptr_t` para `dwCallback`). */
typedef struct pg_mci_play_parms {
    uintptr_t dwCallback;
    uint32_t  dwFrom;
    uint32_t  dwTo;
} PG_MCI_PLAY_PARMS;

/** @brief Parámetros `MCI_ANIM_WINDOW_PARMS` para ventana hija AVI. */
typedef struct pg_mci_anim_window_parms {
    uintptr_t   dwCallback;
    PG_HWND     hWnd;
    uint32_t    nCmdShow;
    const char *lpstrText;
} PG_MCI_ANIM_WINDOW_PARMS;

/** @brief Parámetros `MCI_STATUS_PARMS` portables (`uintptr_t` para `dwReturn`). */
typedef struct pg_mci_status_parms {
    uintptr_t dwCallback;
    uintptr_t dwReturn;
    uint32_t  dwItem;
    uint32_t  dwTrack;
} PG_MCI_STATUS_PARMS;

extern uint32_t pg_imp_waveOutOpen(PG_HANDLE *phwo, uint32_t uDeviceID, const PG_WAVEFORMATEX *pwfx, uintptr_t cb, uintptr_t inst, uint32_t fdwOpen);
extern uint32_t pg_imp_waveOutGetVolume(PG_HANDLE hwo, uint32_t *pdwVolume);
extern uint32_t pg_imp_waveOutClose(PG_HANDLE hwo);
extern uint32_t pg_imp_mciSendCommandA(uint32_t wDeviceID, uint32_t uMsg, uint32_t fdwCommand, void *dwParam);
extern PG_BOOL  pg_imp_mciGetErrorStringA(uint32_t fdwError, char *lpszErrorText, uint32_t cchErrorText);
extern PG_INT   pg_imp_MessageBoxA_sub(PG_HWND hwnd, const char *text, const char *caption, uint32_t type);
extern intptr_t pg_imp_SetWindowLongPtrA_sub(PG_HWND hwnd, int32_t nIndex, intptr_t dwNewLong);
extern PG_BOOL  pg_imp_MoveWindow_sub(PG_HWND hwnd, int32_t x, int32_t y, int32_t w, int32_t h, PG_BOOL repaint);
extern PG_BOOL  pg_imp_InvalidateRect_sub(PG_HWND hwnd, const void *rect, PG_BOOL erase);
extern PG_BOOL  pg_imp_UpdateWindow_sub(PG_HWND hwnd);

/**
 * @brief Consulta el volumen de salida `WaveOut` escalado a porcentaje (`0..100`).
 *
 * @return Porcentaje de volumen `0..100`, o `50` (`0x32`) si `waveOutOpen`/`waveOutGetVolume` falla.
 * @note VA original `0x56446b` (control sano sin fugas ni UB).
 */
uint8_t PG_GetWaveOutVolumePercent(void) {
    uint8_t         volume_pct = 50u;
    PG_HANDLE       hwo        = NULL;
    PG_WAVEFORMATEX wfx;

    memset(&wfx, 0, sizeof(wfx));
    wfx.wFormatTag      = 1u;      /* WAVE_FORMAT_PCM */
    wfx.nChannels       = 1u;
    wfx.nSamplesPerSec  = 0x2b11u; /* 11025 Hz */
    wfx.nAvgBytesPerSec = 0x2b11u;
    wfx.nBlockAlign     = 1u;
    wfx.wBitsPerSample  = 8u;
    wfx.cbSize          = 0u;

    if (pg_imp_waveOutOpen(&hwo, 0xffffffffu /* WAVE_MAPPER */, &wfx, 0u, 0u, 0u) == 0u) {
        if (hwo != NULL) {
            uint32_t raw_vol = 0u;
            if (pg_imp_waveOutGetVolume(hwo, &raw_vol) == 0u) {
                uint32_t left = raw_vol & 0xffffu;
                volume_pct    = (uint8_t)((left * 100u) / 0xffffu);
            }
            (void)pg_imp_waveOutClose(hwo);
        }
    }
    return volume_pct;
}

/** @brief Estado del reproductor MIDI `hMidiPlayer`. */
typedef struct pg_midi_player {
    uint8_t           is_playing;
    uint32_t          device_id;
    uint32_t          last_error;
    char              error_text[128];
    char              track_path[260];
    PG_MCI_OPEN_PARMS open_parms;
    PG_MCI_PLAY_PARMS play_parms;
    uint8_t           muted;
    PG_HWND           notify_hwnd;
} PG_MIDI_PLAYER;

/**
 * @brief Detiene y cierra el dispositivo MCI MIDI activo si está abierto.
 *
 * @param player Puntero al reproductor MIDI (ignora `NULL`).
 * @note Remedia **SEC-10** (CWE-404) garantizando el cierre explícito de dispositivos MCI.
 */
void PG_MidiClose(PG_MIDI_PLAYER *player) {
    if (player == NULL) {
        return;
    }
    if (player->is_playing != 0u) {
        (void)pg_imp_mciSendCommandA(player->device_id, 0x0804u /* MCI_CLOSE */, 0u, NULL);
        player->device_id  = 0u;
        player->is_playing = 0u;
    }
}

/**
 * @brief Abre e inicia la reproducción de una pista MIDI cerrando cualquier sesión previa.
 *
 * @details Antes de enviar `MCI_OPEN`, cierra el `device_id` activo si existía (eliminando la
 * fuga de dispositivo MCI en re-entrada), asegura que `track_path` esté NUL-terminado y acota
 * `error_text[128]`.
 *
 * @param player Puntero al objeto `PG_MIDI_PLAYER`.
 * @return `1` si la reproducción comenzó; `0` si @p player es `NULL`, silenciado, ruta vacía o error MCI.
 * @note VA original `0x53a87e`. Remedia **SEC-08** (CWE-170) y **SEC-10** (CWE-404).
 */
uint32_t PG_MidiPlayTrack(PG_MIDI_PLAYER *player) {
    if (player == NULL || player->muted != 0u) {
        return 0u;
    }

    player->track_path[sizeof(player->track_path) - 1u] = '\0';
    if (player->track_path[0] == '\0') {
        return 0u;
    }

    /* SEC-10: cierra dispositivo MIDI previo antes de abrir uno nuevo */
    PG_MidiClose(player);

    memset(&player->open_parms, 0, sizeof(player->open_parms));
    player->open_parms.lpstrDeviceType  = "sequencer";
    player->open_parms.lpstrElementName = player->track_path;

    player->last_error = pg_imp_mciSendCommandA(
        0u, 0x0803u /* MCI_OPEN */, 0x2200u /* MCI_OPEN_TYPE | MCI_OPEN_ELEMENT */,
        &player->open_parms);
    if (player->last_error != 0u) {
        memset(player->error_text, 0, sizeof(player->error_text));
        if (pg_imp_mciGetErrorStringA(player->last_error, player->error_text, (uint32_t)sizeof(player->error_text)) == 0u) {
            (void)snprintf(player->error_text, sizeof(player->error_text), "MCI error %u", player->last_error);
        }
        player->error_text[sizeof(player->error_text) - 1u] = '\0';
        (void)pg_imp_MessageBoxA_sub(NULL, player->error_text, "MIDI Open Error", 0x1010u);
        return 0u;
    }

    player->device_id = player->open_parms.wDeviceID;
    memset(&player->play_parms, 0, sizeof(player->play_parms));
    player->play_parms.dwCallback = (uintptr_t)player->notify_hwnd;

    player->last_error = pg_imp_mciSendCommandA(
        player->device_id, 0x0806u /* MCI_PLAY */, 1u /* MCI_NOTIFY */, &player->play_parms);
    if (player->last_error != 0u) {
        (void)pg_imp_mciSendCommandA(player->device_id, 0x0804u /* MCI_CLOSE */, 0u, NULL);
        player->device_id = 0u;
        memset(player->error_text, 0, sizeof(player->error_text));
        if (pg_imp_mciGetErrorStringA(player->last_error, player->error_text, (uint32_t)sizeof(player->error_text)) == 0u) {
            (void)snprintf(player->error_text, sizeof(player->error_text), "MCI error %u", player->last_error);
        }
        player->error_text[sizeof(player->error_text) - 1u] = '\0';
        (void)pg_imp_MessageBoxA_sub(NULL, player->error_text, "MIDI Play Error", 0x1010u);
        return 0u;
    }

    player->is_playing = 1u;
    return 1u;
}

/** @brief Estado del reproductor de vídeo AVI `hWinMovie`. */
typedef struct pg_win_movie {
    char        error_buf[256];
    uint32_t    last_error;
    uint32_t    device_id;
    uint32_t    is_playing;
    uint32_t    is_open;
    uint32_t    is_ready;
    PG_HWND     movie_hwnd;
    PG_HWND     parent_hwnd;
    const char *avi_path;
    char        alias[32];
} PG_WIN_MOVIE;

static uint32_t g_5f6be4_movie_seq = 0u;

/**
 * @brief Cierra el dispositivo MCI AVI activo asociado a un objeto `PG_WIN_MOVIE`.
 *
 * @param movie Puntero al objeto de vídeo (ignora `NULL`).
 * @note Remedia **SEC-10** (CWE-404) evitando fugas de dispositivo MCI en reapertura.
 */
void hWinMovie_Close(PG_WIN_MOVIE *movie) {
    if (movie == NULL) {
        return;
    }
    if (movie->is_open != 0u) {
        (void)pg_imp_mciSendCommandA(movie->device_id, 0x0804u /* MCI_CLOSE */, 0u, NULL);
        movie->device_id  = 0u;
        movie->is_open    = 0u;
        movie->is_playing = 0u;
        movie->movie_hwnd = NULL;
    }
}

/**
 * @brief Abre e incrusta una cinemática AVI (`"avivideo"`) con manejo acotado de errores y punteros de 64 bits.
 *
 * @details Remediaciones aplicadas:
 * - **SEC-03** (CWE-120 / CWE-787): usa `snprintf` para el alias `"Movie%u"` y formatea el error
 *   de `MCI_OPEN` desde un búfer intermedio de 240 B hacia `error_buf[256]` (`239 + 13 < 256`),
 *   eliminando por completo `wsprintfA` y `lstrcatA` y garantizando terminación NUL sin corromper
 *   `last_error`, `device_id` ni `is_playing`.
 * - **SEC-10** (CWE-404): cierra cualquier vídeo previo antes de abrir uno nuevo.
 * - **Portabilidad x86-64**: usa `pg_imp_SetWindowLongPtrA_sub` (`intptr_t`) en lugar de truncar
 *   el puntero @p movie a `int32_t`.
 *
 * @param movie Puntero al objeto `PG_WIN_MOVIE` (`is_ready != 0`, `avi_path` no vacío).
 * @return `1` si el vídeo se abrió correctamente; `0` ante error o parámetros inválidos.
 * @note VA original `0x5794a1`.
 */
uint32_t hWinMovie_Open(PG_WIN_MOVIE *movie) {
    if (movie == NULL || movie->is_ready == 0u ||
        movie->avi_path == NULL || movie->avi_path[0] == '\0') {
        return 0u;
    }

    hWinMovie_Close(movie);

    uint32_t seq = g_5f6be4_movie_seq++;
    (void)snprintf(movie->alias, sizeof(movie->alias), "Movie%u", seq);

    PG_MCI_OPEN_PARMS open_p;
    memset(&open_p, 0, sizeof(open_p));
    open_p.lpstrDeviceType  = "avivideo";
    open_p.lpstrElementName = movie->avi_path;
    open_p.lpstrAlias       = movie->alias;
    open_p.dwStyle          = 0x40000000u; /* WS_CHILD */
    open_p.hWndParent       = movie->parent_hwnd;

    movie->last_error = pg_imp_mciSendCommandA(0u, 0x0803u /* MCI_OPEN */, 0x32602u, &open_p);
    if (movie->last_error != 0u) {
        char raw_err[240];
        movie->is_ready = 0u;
        memset(raw_err, 0, sizeof(raw_err));
        memset(movie->error_buf, 0, sizeof(movie->error_buf));
        if (pg_imp_mciGetErrorStringA(movie->last_error, raw_err, (uint32_t)sizeof(raw_err)) == 0u) {
            (void)snprintf(raw_err, sizeof(raw_err), "MCI error %u", movie->last_error);
        }
        raw_err[sizeof(raw_err) - 1u] = '\0';
        (void)snprintf(movie->error_buf, sizeof(movie->error_buf), "%s -- MCI_OPEN\n", raw_err);
        return 0u;
    }

    movie->device_id  = open_p.wDeviceID;
    movie->is_playing = 0u;
    movie->is_open    = 1u;

    if (movie->parent_hwnd != NULL) {
        (void)pg_imp_SetWindowLongPtrA_sub(movie->parent_hwnd, -21 /* GWLP_USERDATA */, (intptr_t)movie);
    }

    PG_MCI_ANIM_WINDOW_PARMS win_p = { 0u, NULL, 5u /* SW_SHOW */, NULL };
    (void)pg_imp_mciSendCommandA(movie->device_id, 0x0841u /* MCI_WINDOW */, 0x40000u, &win_p);

    PG_MCI_STATUS_PARMS status_p = { 0u, 0u, 0x4001u /* MCI_ANIM_STATUS_HWND */, 0u };
    (void)pg_imp_mciSendCommandA(movie->device_id, 0x0814u /* MCI_STATUS */, 0x100u, &status_p);
    movie->movie_hwnd = (PG_HWND)status_p.dwReturn;

    if (movie->movie_hwnd != NULL) {
        (void)pg_imp_MoveWindow_sub(movie->movie_hwnd, 0, 0, 0, 0, 1u);
        (void)pg_imp_InvalidateRect_sub(movie->movie_hwnd, NULL, 0u);
        (void)pg_imp_UpdateWindow_sub(movie->movie_hwnd);
    }
    return 1u;
}
