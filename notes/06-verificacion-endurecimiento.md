# Verificación estática y dinámica del código endurecido (`hardened/`, `v1.1.0`)

Informe de verificación defensiva independiente sobre los tres módulos C endurecidos en `/home/administrador/Documentos/zword-game-decompile/hardened/`, manteniendo intacta la línea base fiel al binario de 1996 en `decompiled/`:

- [wing32_api.c](file:///home/administrador/Documentos/zword-game-decompile/hardened/wing32_api.c) (`1.225` líneas, autor `@zword-scout`).
- [winmain_and_loop.c](file:///home/administrador/Documentos/zword-game-decompile/hardened/winmain_and_loop.c) (`789` líneas, autor `@locator`).
- [game_subsystems.c](file:///home/administrador/Documentos/zword-game-decompile/hardened/game_subsystems.c) (`1.093` líneas, autor `@decompiler`).

> [!IMPORTANT]
> **Veredicto global: APROBADO AL 100 %**. Los 14 hallazgos `SEC-01`..`SEC-14`, los 3 defectos de portabilidad/reconstrucción `REC-01`..`REC-03` y la cota defensiva CWE-835 están completamente remediados y verificados con **0 errores**, **0 warnings** en GCC 15 `cc1` estricto + `-fanalyzer`, **0 traps UBSan**, **0 fallos `SIGSEGV`/guard-page**, **0 fugas de memoria o handles** y **87/87 aserciones estrictas (`CHECK`) aprobadas** sin regresiones funcionales.

---

## 1. Resumen cuantitativo: Antes (`decompiled/`) vs Después (`hardened/`)

| Métrica de calidad y seguridad | Línea base `decompiled/` (`v1.0.0`) | Versión endurecida `hardened/` (`v1.1.0`) | Delta |
| :--- | ---: | ---: | :--- |
| Líneas totales (3 módulos C con Javadoc) | 2.197 *(original)* / 2.665 *(Javadoc)* | **3.107** | +442 líneas (validaciones + helpers de limpieza + Javadoc) |
| Errores de compilación GCC 15 `cc1` | 0 | **0** | Sin regresiones |
| Warnings GCC 15 `cc1` estrictos + `-fanalyzer` | 10 *(7 tras Javadoc: `5 -Wpedantic`, `2 -Wcast-align`)* | **0** | **−100 %** (0 errores, 0 warnings) |
| Patrones `STR-01` (copias/formateo sin límite) | 6 (`wsprintfA`, `lstrcatA`) | **0** | **−100 %** (reemplazados por `snprintf`) |
| Patrones `PTR-01` (casts crudos / aritmética no portable) | 5 | **0** | **−100 %** |
| Traps reales GCC 15 UBSan (`-fsanitize=undefined`) | **2** (`type-mismatch-v1`, `negate-overflow`) | **0** | **−100 %** |
| Fallos de memoria (`SIGSEGV` / *guard page*) | **2** (`WinGCreateDC` NULL fn, `WinGGetDIBPointer` `BI_BITFIELDS`) | **0** | **−100 %** |
| Desbordamientos de pila/struct confirmados | **2** (+107 B en `msg_buf[512]`, +11 B en `error_buf[256]`) | **0** | **−100 %** |
| Fugas de memoria / handles detectadas dinámicamente | **4** (`HPALETTE`, `hWinGDC`, `MAPNAMES`, MCI MIDI) | **0** | **−100 %** |
| Aserciones estrictas de regresión + seguridad (`run_hardened_tests.py`) | N/A *(reproduce fallos en línea base)* | **87 / 87 PASS** | **100 % aprobado** |
| Integridad de línea base (`run_all_tests.py` sobre `decompiled/`) | PASS (`rc=0`) | **PASS (`rc=0`, intacto)** | `decompiled/` sin modificaciones |

---

## 2. Tabla comparativa de los 17 hallazgos (`SEC-01`..`SEC-14`, `REC-01`..`REC-03`) + CWE-835

| ID | Severidad / CWE | Módulo (VA original) | Antes en `decompiled/` (`v1.0.0`) | Después en `hardened/` (`v1.1.0`) | Evidencia verificada |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **SEC-01** | Crítica / CWE-787, CWE-195 | `game_subsystems.c` (`0x49013b` `PG_LoadEquipmentDB`) | Binario original sin cota `<= 450`; bucle de normalización usa `(int16_t)count`, omitiéndose si `count >= 32768`. | Rechaza explícitamente `count > 450` devolviendo `0`; normalización con índice `uint32_t` sin signo. | Casos `G2a`, `G2b`, `G2d`, `G2e`: `451` y `32768` retornan `0`; carga válida normaliza naval a `prestigeValue=1`. |
| **SEC-02** | Alta / CWE-121, CWE-125, CWE-457 | `wing32_api.c` (`0x200015d4` `wing32_verify_system_dir`) | `wsprintfA` hacia `msg_buf[512]` desborda **+107 B** con rutas largas; retorno truncado `260` lee `module_path[260]`; fallo de `GetSystemDirectoryA` deja `system_dir` sin inicializar. | Rechaza errores/truncados (`len == 0 \|\| len >= 260`), valida `pos >= 2` antes de `module_path[1]=':'` y usa `snprintf` acotado sobre `msg_buf[1024]`. | Casos `W2a`–`W2d`: mensaje de 618 B formateado limpiamente en `msg_buf[1024]`, truncado `260` y fallo `GetSystemDirectoryA` rechazados. |
| **SEC-03** | Alta / CWE-120, CWE-787 | `game_subsystems.c` (`0x5794a1` `hWinMovie_Open`) | `mciGetErrorStringA(..., 0xfe)` + `lstrcatA(" -- MCI_OPEN\n")` desborda `error_buf[256]` en **+11 B**, corrompiendo `last_error`, `device_id` e `is_playing`. | Usa búfer intermedio `raw_err[240]` y `snprintf` acotado hacia `error_buf[256]`, garantizando NUL y conservando sufijo. | Casos `G8f`–`G8h`: `last_error=275`, `device_id=0x11223344`, `is_playing=0x55667788` intactos y `error_buf[255]=='\0'`. |
| **SEC-04** | Alta / CWE-190, CWE-681, CWE-787 | `game_subsystems.c` (`0x54ced0` `WinG_InitDibSurface`) | `height=INT32_MIN` dispara **UBSan `negate-overflow`**; `width=32768` trunca `raw_stride` a `int16_t -32768` causando *underflow* de `pBits` (−32 KiB); fallo de bitmap fuga `hWinGDC`. | Valida `width`/`height` en `[1..16384]` y `bpp` en `{0,8,16,24,32}`; `stride` promovido a `int32_t` con aritmética `uint64_t`; libera `hWinGDC` en error + `WinG_DestroyDibSurface`. | Casos `G5a`–`G5i`: `INT32_MIN`, `32768` y `0` rechazados con **0 UBSan** y **0 fugas**; `640×480` *bottom-up* mantiene `stride=-640` exacto. |
| **SEC-05** | Alta / CWE-787, CWE-252, CWE-362 | `wing32_api.c` (`0x200014c0` `WinGGetDIBPointer`) | Sin comprobar `GetObjectA`, búfer global compartido `g_20003020_dibSection`, y `BI_BITFIELDS` provoca **`SIGSEGV` en *guard page*** sobre `BITMAPINFOHEADER` de 40 B. | Búfer local `ds_raw[84]` en pila, validación `GetObjectA >= 84`, y `WinGGetDIBPointerEx` con capacidad explícita (`>= 52 B` para máscaras; `WinGGetDIBPointer` acota a 40 B). | Casos `W4a`–`W4c`: **0 `SIGSEGV`** sobre 40 B con *guard page*, copia correcta de 3 máscaras con 52 B y `NULL` si `GetObjectA` falla. |
| **SEC-06** | Alta / CWE-125, CWE-787 | `wing32_api.c` (`0x200016ac` `WinGCreateHalftonePalette`) | Desplazamiento fijo `g_200051ac_halftone_rgb + 30` lee **+30 B fuera de límites** cuando `NUMRESERVED == 0`; índices sin cota para `NUMRESERVED < 0` o `> 256`. | Relleno base acotado por `i * 3` (`0..767`) y `half_res` validado estrictamente en `[0..128]` antes de consultar `GetSystemPaletteEntries`. | Caso `W5`: probado con `NUMRESERVED = 0`, `-10` y `500` con 0 UBSan, 0 faults y 0 fugas de DC/paleta. |
| **SEC-07** | Alta / CWE-476, CWE-191 | `wing32_api.c` (`0x20001000` `wing32_DllMain`) | Retorna `1` sin backend provocando **`SIGSEGV` por puntero de función NULL** en `WinGCreateDC`; doble `DETACH` con contador `0` hace *underflow* a `0xFFFFFFFF`. | Retorna `0` y limpia estado si no hay backend; valida `g_backend_ready` y punteros en las 9 exportaciones; protege `attach_count` contra *underflow* y *overflow*. | Casos `W0a`–`W0c` y `W6a`–`W6c`: retorna `FALSE`/`NULL` con **0 `SIGSEGV`** y re-inicializa limpiamente tras doble `DETACH`. |
| **SEC-08** | Media / CWE-170, CWE-125 | `game_subsystems.c` (`0x49013b`, `0x478f58`, `0x490500`, `0x5303df`) | Cadenas de ancho fijo sin NUL (`name[20]`, `MAPNAMES` 20 B, `SCENSTAT` 14 B) provocan *over-read* en `%10s` y `%s`. | Terminador NUL forzado en todos los cargadores y precisión acotada (`%10.20s`, `%.14s`) con copias locales terminadas en NUL. | Casos `G2c` y `G4a`: `g_dump_overread_detected == 0` en ambos subsistemas. |
| **SEC-09** | Media / CWE-252, CWE-457 | `game_subsystems.c` (`0x49013b`, `0x490500`, `0x5303df`, `0x548c35`) | Retornos de `hcl_file_read` y `GetPaletteEntries` ignorados; `SyncPalette` copia basura de pila (`0xAA`) en paletas de 16 colores. | Validación exacta de bytes/registros leídos en los 3 parsers; `SyncPalette` inicializa a cero y solo transfiere `count` real devuelto por `GetPaletteEntries`. | Casos `G2f`, `G3c`, `G4b`, `G6`: archivos truncados rechazados limpiamente; `SyncPalette` envía exactamente `16` entradas con 0 bytes sin inicializar. |
| **SEC-10** | Media / CWE-404, CWE-401 | `winmain_and_loop.c` (`0x54520e`) y `game_subsystems.c` (`0x490500`, `0x54ced0`, `0x53a87e`, `0x5794a1`) | 4 fugas confirmadas: `HPALETTE` si `GetDC==NULL`, `hWinGDC` si `CreateBitmap==NULL`, bloque previo en recarga de `MAPNAMES` y dispositivo MCI en re-entrada MIDI. | Retorno inmediato en `ClearSystemPalette` + handle `created_pal` preservado; liberación en error de `WinG_InitDibSurface`; helpers `PG_FreeMapNames`, `WinG_DestroyDibSurface`, `PG_MidiClose`, `hWinMovie_Close`. | Casos `M2a`–`M2b`, `G3a`–`G3d`, `G5e`, `G8c`–`G8j`: **0 fugas de memoria y 0 fugas de handles** en las 3 suites. |
| **SEC-11** | Media / CWE-190, CWE-195 | `game_subsystems.c` (`0x49013b`, `0x5299d2` `PG_ResolveCombatFire`) | `(int16_t)count < 0` en `PG_LoadEquipmentDB`; `uint8_t supp_half` envuelve a `4` con 130 impactos (`suppression=2`). | Índice `uint32_t` en `PG_LoadEquipmentDB`; acumuladores `uint32_t` con saturación explícita a `UINT8_MAX`/`UINT16_MAX` en `PG_ResolveCombatFire`. | Casos `G7a`–`G7c`: 130 impactos → `suppression=130`; 200 impactos con emboscada → saturado a `255`; combate normal 1d20 idéntico. |
| **SEC-12** | Media / CWE-252, CWE-457 | `winmain_and_loop.c` (`0x57cda6` `HCL_App_ProcessMessage`) | Solo comprueba `got_msg == 0`; ante error `-1` de `GetMessageA` despacha `PG_MSG` sin inicializar. | `PG_MSG msg = { 0 }` y manejo explícito tri-estado (`-1` → retorna `0` sin despachar; `0` → `WM_QUIT`; `>0` → despacha). | Casos `M3a`–`M3c`: `GetMessageA == -1` retorna `0` con `0` llamadas a `DispatchMessageA`. |
| **SEC-13** | Media / CWE-20, CWE-457 | `wing32_api.c` (`0x20002004` `WinGCreateHalftoneBrush`) | `ditherType > 2` con signo permite `-1`, omitiendo el algoritmo y usando `g_20003488_dither_buf` sin actualizar. | Rechaza `ditherType < 0 \|\| ditherType > 2`, valida índices LUT/cubo `6×6×6` y usa `dither_buf[64]` en pila inicializado a cero. | Casos `W3a`–`W3d`: `-1` y `3` devuelven `NULL` sin llamar a `create_dither_brush`; `1` funciona normalmente. |
| **SEC-14** | Baja / CWE-681, CWE-195 | `winmain_and_loop.c` (`0x584310` `HCL_MainWndProc`) | Cast `(uint16_t)` corrompe coordenadas negativas multimonitor (`-10 → 65526`). | Auxiliares portables `pg_get_x_lparam` / `pg_get_y_lparam` con extensión de signo + validación `hwnd != NULL`. | Casos `M4a`–`M4d`: `0xFFECFFF6` → `(-10, -20)` y `0x7FFF8000` → `(-32768, 32767)` exactos; `hwnd==NULL` retorna `0`. |
| **REC-01** | Alta (x64) / CWE-704, CWE-125 | `wing32_api.c` (`wing32_nt_GetDIBPointer`) | `*(void *const *)(dsBm + 0x14)` provoca **`-Wcast-align`** y **UBSan `type-mismatch-v1`** (lee 8 B invadiendo `dsBmih_biSize`). | Extracción de `uint32_t` vía `memcpy` desde `+0x14` + `wing32_u32_to_ptr` y resolución `GetProcAddress` vía `memcpy` (0 `-Wpedantic`). | **0 warnings `-Wcast-align`/`-Wpedantic`** y **0 traps UBSan** en `W4a`–`W4b`. |
| **REC-02** | Media / CWE-843 | `game_subsystems.c` (`PG_EQUIPMENT_RECORD`) | Sin empaquetado: `sizeof == 60` y `offsetof(targetType) == 0x20` (vs `56` y `0x1f` del binario). | `#pragma pack(push, 1)` + `_Static_assert(sizeof == 56 && offsetof(targetType) == 0x1f)` y campos MCI portables (`uintptr_t`). | Casos `G1a`–`G1b` y `G8i`: compilación y ejecución verifican `56` B, `0x1f` y paso intacto de punteros 64-bit (`SetWindowLongPtrA`). |
| **REC-03** | Baja / CWE-703, CWE-704 | `winmain_and_loop.c` (`0x57ce40`, `0x5838d6`, `0x584310`) | *Fallthrough* tras `hcl_55b93c_throw_exception` hacia `RegisterClassA`; cast de `int32_t` a puntero en `GetWindowLongA`. | `return 0u;` defensivo tras cada `throw`, validación previa de `lpfnWndProc`/dimensiones, unión C11 `PG_WNDPROC_REF` y guarda de ancho de puntero en `WM_GETMINMAXINFO`. | Casos `M6a`–`M6d`: clase vacía y `lpfnWndProc==NULL` retornan `0` con `0` llamadas a `RegisterClassA`. |
| **Extra** | Media / CWE-835 | `winmain_and_loop.c` (`0x468320` `HCL_FlushInputMessages`) | Bucle `while (1)` sin cota ante inundación continua de mensajes. | Cota defensiva `PG_MAX_FLUSH_ITERATIONS` (`4096`) e inicialización `PG_MSG = { 0 }`. | Casos `M7a`–`M7b`: drenado normal retorna `0`; cola infinita termina limpiamente retornando `1`. |

---

## 3. Salidas reales de verificación estática y dinámica

### 3.1. Auditoría estática (`c_sec_audit.py` + GCC 15 `cc1 -fanalyzer` estricto)

Comando ejecutado:
```bash
python3 security-tests/c_sec_audit.py hardened/ --cc1-check security-tests/include
```

```text
=== game_subsystems.c (1093 líneas) ===
  Total coincidencias de patrón: 88
    [ALLOC-01] (Alta | Win32-1996 | CWE-476 / CWE-401): 2x
    [FMT-01] (Media | Win32-1996 | CWE-134): 18x (exclusivamente snprintf y pg_debug_printf con literales acotados)
    [HANDLE-01] (Media | Win32-1996 | CWE-404): 17x (emparejados con cierres/destructores)
    [INT-01] (Media | Win32-1996 | CWE-190): 14x (protegidos con validación de rango / uint64_t / saturación)
    [IO-01] (Alta | Win32-1996 | CWE-20 / CWE-252): 14x (todos los retornos validados)
    [MEM-01] (Media | Win32-1996 | CWE-119 / CWE-787): 23x (memset/memcpy con tamaños fijos verificados)
  GCC 15 cc1 (-fanalyzer + strict): rc=0 errors=0 warnings=0 analyzer_cwe=0

=== wing32_api.c (1225 líneas) ===
  Total coincidencias de patrón: 52
    [FMT-01] (Media | Win32-1996 | CWE-134): 1x (snprintf acotado en msg_buf[1024])
    [HANDLE-01] (Media | Win32-1996 | CWE-404): 13x (liberaciones verificadas)
    [INT-01] (Media | Win32-1996 | CWE-190): 15x (acotados)
    [IO-01] (Alta | Win32-1996 | CWE-20 / CWE-252): 9x (todos validados)
    [MEM-01] (Media | Win32-1996 | CWE-119 / CWE-787): 14x (acotados)
  GCC 15 cc1 (-fanalyzer + strict): rc=0 errors=0 warnings=0 analyzer_cwe=0

=== winmain_and_loop.c (789 líneas) ===
  Total coincidencias de patrón: 4
    [HANDLE-01] (Media | Win32-1996 | CWE-404): 4x (emparejados en todas las rutas)
  GCC 15 cc1 (-fanalyzer + strict): rc=0 errors=0 warnings=0 analyzer_cwe=0
```

> [!NOTE]
> Las coincidencias restantes en `c_sec_audit.py` corresponden exclusivamente a puntos de inventario benignos (`snprintf`, `memset`/`memcpy` acotados, llamadas legítimas a E/S/handles cuyos retornos y liberaciones ya están validados). Se han eliminado al 100 % todos los patrones peligrosos (`STR-01 = 0`, `STR-02 = 0`, `PTR-01 = 0`, `ZWORD-01 = 0`).

### 3.2. Ejecución dinámica (`run_hardened_tests.py` + verificación de línea base `run_all_tests.py`)

Comando ejecutado:
```bash
python3 security-tests/run_hardened_tests.py
python3 security-tests/run_all_tests.py
```

```text
>>> [ESTATICO] GCC 15 cc1 estricto + -fanalyzer sobre hardened/wing32_api.c ...
[PASS-STATIC] hardened/wing32_api.c: 0 errores, 0 warnings.
>>> [DINAMICO] Compilando suite endurecida 'wing32_api' con -fsanitize=undefined -g ...
Built security-tests/build_hardened/libhardened_wing32_api.so successfully.
=== SANITIZER SUMMARY [hardened/wing32_api.c] ===
  UBSan events     : 0
  Memory faults    : 0
  Double frees     : 0
  Invalid frees    : 0
  Invalid handles  : 0
  Leaked allocs    : 0
  Leaked handles   : 0
[PASS-DYNAMIC] Suite endurecida 'wing32_api' paso al 100 %.

>>> [ESTATICO] GCC 15 cc1 estricto + -fanalyzer sobre hardened/winmain_and_loop.c ...
[PASS-STATIC] hardened/winmain_and_loop.c: 0 errores, 0 warnings.
>>> [DINAMICO] Compilando suite endurecida 'winmain_loop' con -fsanitize=undefined -g ...
Built security-tests/build_hardened/libhardened_winmain_loop.so successfully.
=== SANITIZER SUMMARY [hardened/winmain_and_loop.c] ===
  UBSan events     : 0
  Memory faults    : 0
  Double frees     : 0
  Invalid frees    : 0
  Invalid handles  : 0
  Leaked allocs    : 0
  Leaked handles   : 0
[PASS-DYNAMIC] Suite endurecida 'winmain_loop' paso al 100 %.

>>> [ESTATICO] GCC 15 cc1 estricto + -fanalyzer sobre hardened/game_subsystems.c ...
[PASS-STATIC] hardened/game_subsystems.c: 0 errores, 0 warnings.
>>> [DINAMICO] Compilando suite endurecida 'game_subsystems' con -fsanitize=undefined -g ...
Built security-tests/build_hardened/libhardened_game_subsystems.so successfully.
=== SANITIZER SUMMARY [hardened/game_subsystems.c] ===
  UBSan events     : 0
  Memory faults    : 0
  Double frees     : 0
  Invalid frees    : 0
  Invalid handles  : 0
  Leaked allocs    : 0
  Leaked handles   : 0
[PASS-DYNAMIC] Suite endurecida 'game_subsystems' paso al 100 %.

>>> Resultado global hardened: 0 fallo(s).
BASELINE run_all_tests.py: OK (rc=0)
```

---

## 4. Artefactos de prueba añadidos en `security-tests/`

- Orquestador estricto para `hardened/`: [run_hardened_tests.py](file:///home/administrador/Documentos/zword-game-decompile/security-tests/run_hardened_tests.py) (falla con código distinto de cero ante cualquier warning de `cc1`, error de compilación, regresión, trap UBSan, fault o fuga).
- Suites dinámicas estrictas (`87` aserciones `CHECK` totales):
  - [test_hardened_wing32_api.c](file:///home/administrador/Documentos/zword-game-decompile/security-tests/test_hardened_wing32_api.c) (`29` aserciones).
  - [test_hardened_winmain_loop.c](file:///home/administrador/Documentos/zword-game-decompile/security-tests/test_hardened_winmain_loop.c) (`21` aserciones).
  - [test_hardened_game_subsystems.c](file:///home/administrador/Documentos/zword-game-decompile/security-tests/test_hardened_game_subsystems.c) (`37` aserciones).
- Shims *freestanding* añadidos en [security-tests/include/](file:///home/administrador/Documentos/zword-game-decompile/security-tests/include/): `stdio.h`, `stdlib.h`, `limits.h`, `stdbool.h`, `stdarg.h`, `stdnoreturn.h` (resuelven contra `mini_libc.h` para compilar C11 moderno sin `libc6-dev`).
- Actualización de [c_sec_audit.py](file:///home/administrador/Documentos/zword-game-decompile/security-tests/c_sec_audit.py) con `-Wcast-align=strict`, `-isystem` y `-o /dev/null` para evitar generar archivos `.s` vacíos.
