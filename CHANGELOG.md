# Registro de cambios (Changelog)

Todos los cambios relevantes de este proyecto se documentan en este archivo.

El formato está basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) (versión 1.1.0), y este proyecto sigue el estándar de [Versionado Semántico (SemVer)](https://semver.org/lang/es/).

## [Unreleased]

## [1.1.0] - 2026-12-25

### Añadido

- Versión endurecida en C11 portátil bajo `hardened/` (manteniendo intacta la línea base fiel al binario de 1994–1996 en `decompiled/`), documentada con comentarios Javadoc/Doxygen en español:
  - `hardened/wing32_api.c` (1 225 líneas): validación de longitudes/truncados y `snprintf` acotado en `msg_buf[1024]` (`SEC-02`), nuevo helper `WinGGetDIBPointerEx` con capacidad explícita y extracción portátil vía `memcpy` sin casts desalineados (`SEC-05`, `REC-01`), validación de `NUMRESERVED`/`half_res` sin desplazamiento fijo `+30` (`SEC-06`), retorno `FALSE` sin backend + protección de `attach_count` + verificación de punteros en las 9 exportaciones (`SEC-07`), y validación de rango `ditherType` con búfer local inicializado a cero (`SEC-13`).
  - `hardened/winmain_and_loop.c` (789 líneas): retorno inmediato y preservación de `created_pal` en `hPalette_ClearSystemPalette` (`SEC-10`), manejo tri-estado de `GetMessageA` con `PG_MSG` inicializado (`SEC-12`), extracción con extensión de signo `pg_get_x_lparam`/`pg_get_y_lparam` (`SEC-14`), `return 0u;` defensivo tras `hcl_55b93c_throw_exception` + unión C11 `PG_WNDPROC_REF` (`REC-03`), cota `PG_MAX_FLUSH_ITERATIONS` (`4096`) en `HCL_FlushInputMessages` (`CWE-835`) e inicialización a cero de estructuras de pila (`CWE-457`).
  - `hardened/game_subsystems.c` (1 093 líneas): rechazo de `count > 450` y normalización con índice `uint32_t` (`SEC-01`), `snprintf` acotado en `hWinMovie_Open` (`SEC-03`), validación de dimensiones `[1..16384]` + `stride` `int32_t` en 64 bits + liberación en error (`SEC-04`), terminación NUL garantizada y precisión acotada (`%10.20s`, `%.14s`) (`SEC-08`), validación estricta de `hcl_file_read`/`GetPaletteEntries` (`SEC-09`), helpers de limpieza `PG_FreeMapNames`/`WinG_DestroyDibSurface`/`PG_MidiClose`/`hWinMovie_Close` (`SEC-10`), acumuladores `uint32_t` saturados en `PG_ResolveCombatFire` (`SEC-11`), y `#pragma pack(push, 1)` + `_Static_assert(sizeof == 56)` + campos `uintptr_t` (`REC-02`).
- Suite estricta de verificación estática y dinámica para `hardened/` en `security-tests/`:
  - `security-tests/run_hardened_tests.py` y las 3 suites `test_hardened_wing32_api.c` (29 aserciones `CHECK`), `test_hardened_winmain_loop.c` (21) y `test_hardened_game_subsystems.c` (37) — **87/87 PASS**, **0 UBSan**, **0 `SIGSEGV`**, **0 fugas**.
  - Cabeceras *freestanding* adicionales (`limits.h`, `stdarg.h`, `stdbool.h`, `stdio.h`, `stdlib.h`, `stdnoreturn.h`) en `security-tests/include/`.
- Informe comparativo completo *Antes (`decompiled/`) vs Después (`hardened/`)* en `notes/06-verificacion-endurecimiento.md` (**veredicto: APROBADO AL 100 %**).

### Cambiado

- Actualizado `docs/Doxyfile` a `PROJECT_NUMBER = "1.1.0"` añadiendo `../hardened` a `INPUT` e `INCLUDE_PATH`.
- Actualizados `README.md` y `docs/MANUAL.md` con la comparativa `decompiled/` vs `hardened/`, los enlaces a todos los nuevos archivos y los comandos `python3 security-tests/run_hardened_tests.py` y `python3 security-tests/c_sec_audit.py hardened/ --cc1-check security-tests/include`.
- Añadido `security-tests/build_hardened/` a `.gitignore`.

### Seguridad

- Remediados y verificados al 100 % los 14 hallazgos Win32 (`SEC-01`..`SEC-14`), los 3 defectos de portabilidad x86-64 (`REC-01`..`REC-03`) y el bucle sin cota `CWE-835` en `hardened/*.c`, reduciendo a **0** los warnings de GCC 15 `cc1 -fanalyzer`, los patrones `STR-01`/`PTR-01`, los traps UBSan, los fallos `SIGSEGV`/guard-page, los desbordamientos y las fugas de memoria/handles, sin regresión funcional y conservando intacta la línea base `decompiled/`.

## [1.0.0] - 2026-12-25

### Añadido

- Decompilación completa y reconstrucción en C documentada con comentarios Javadoc/Doxygen en español:
  - `decompiled/wing32_api.c`: `DllMain` (`0x20001000`), `wing32_verify_system_dir` (`0x200015d4`), las 10 exportaciones de `WING32.DLL` (`0x200011f0`..`0x200016ac`), tabla de despacho dual `0x2000502c..0x20005074` (Win32s UT16 y Win95/NT nativo) y mapa de 25 *thunks* IAT.
  - `decompiled/winmain_and_loop.c`: `WinMainCRTStartup` (`0x591016`), `PG_WinMain` (`0x57cbc0`), `hPalette_ClearSystemPalette` (`0x401a5f` → `0x54520e`), `HCL_RegisterWindowClass` (`0x57ce40`), `HCL_CreateMainWindow_Core` (`0x5838d6`), `HCL_App_ProcessMessage` (`0x57cda6`), `HCL_FlushInputMessages` (`0x468320`) y `HCL_MainWndProc` (`0x584310`, tabla doble `0x58613b` → `0x586117`).
  - `decompiled/game_subsystems.c`: 5 subsistemas del motor de `PG_original.EXE` — equipamiento `PANZEQUP.EQP` (`0x49013b`, `0x478f58`) y `MAPNAMES.STR` (`0x490500`), escenarios `SCENSTAT.BIN` (`0x5303df`), gráficos WinG (`0x54ced0`, `0x548c35`, `0x56d607`), combate táctico 1d20 (`0x5299d2`) y multimedia `WINMM` (`0x56446b`, `0x53a87e`, `0x5794a1`).
- Informe técnico cuantitativo de decompilación en `notes/02-decompilacion-motor.md` (evaluación de 23 funciones con `zword decompile --detail full`: 7 `complete` con `unk=0`, 85–97 % de instrucciones exactas en el resto; análisis de convenciones, tipos, tablas de salto no resueltas, bug `.bss` en `WING32.DLL`, opcodes `idiv`/`stosd`/`rep stosd` y *funclets* SEH).
- Informe de verificación cruzada independiente en `notes/04-verificacion.md` con veredicto global **APROBADO (0 discrepancias remanentes)** sobre `PG_original.EXE`, `WING32.DLL` y todos los archivos de datos en disco.
- Infraestructura completa de auditoría de seguridad estática y dinámica en `security-tests/` y reporte técnico en `notes/05-verificacion-codigo-seguro.md`:
  - Auditor estático CERT C / CWE + wrapper GCC 15 `cc1 -fanalyzer` (`security-tests/c_sec_audit.py`).
  - Compilador portable a `.so` con `-fsanitize=undefined` (`security-tests/build_so.sh`), runtimes `ubsan_rt.c` y `mem_guard_rt.c` (*Electric Fence* con páginas `PROT_NONE` y rastreador de handles) y cabeceras *freestanding* (`include/win32_wing_mock.h`, `include/mini_libc.h`).
  - 3 suites dinámicas (`test_wing32_api.c`, `test_winmain_loop.c`, `test_game_subsystems.c`) y runner `security-tests/run_all_tests.py` con 21 casos ejecutados (`W0`–`W6`, `M1`–`M7`, `G1`–`G8`) y 0 fallos de compilación/runner.

### Cambiado

- Estandarizada la documentación interna estilo Javadoc/Doxygen (`@file`, `@brief`, `@details`, `@param`, `@return`, `@note`, `@warning`) en todos los archivos C de `decompiled/` y en las cabeceras, runtimes y suites de `security-tests/` sin alterar ninguna línea de código ejecutable.
- Actualizados `README.md`, `docs/MANUAL.md` y `docs/Doxyfile` (`PROJECT_NUMBER = "1.0.0"`) con los resultados finales verificados de decompilación, verificación cruzada, auditoría de seguridad y comandos reproducibles.

### Corregido

- Corregidas en `notes/01-estructura-y-recursos.md` tres direcciones adicionales absorbidas inicialmente por `next_start` en `zword`: `hPalette::ClearSystemPalette()` (`0x54519f` → `0x54520e` vía ILT `0x401a5f`), inicialización WinG (`0x54ce80` → `0x54ced0`) y reproductor MCI MIDI (`0x53a85a` → `0x53a87e`).
- Corregido en `notes/03-evaluacion-zword-y-datos.md` el conteo de marcadores `ICON_` (presentes en 4 carpetas: `ART/`, `DATA/`, `DATA2/`, `SCENARIO/`) y los totales reales en disco: 39 vídeos `.MOV` en `MOVIES/` y 173 voces `.WAV` en `VOICE/` (total 454 archivos).
- Eliminados los 3 avisos `-Wcomment` de GCC (`/*` anidado dentro de comentarios) en `decompiled/wing32_api.c`, `decompiled/winmain_and_loop.c` y `decompiled/game_subsystems.c` durante la estandarización Javadoc.

### Seguridad

- Identificados y reproducidos dinámicamente 14 patrones de riesgo reales heredados del software Win32 original (1994–1996) —incluyendo desbordamientos de búfer en `wing32_verify_system_dir` (`CWE-121`), `hWinMovie_Open` (`CWE-120`/`CWE-787`), `PG_LoadEquipmentDB` (`CWE-787`/`CWE-195`) y `WinGGetDIBPointer` (`CWE-787`), *negate-overflow* UBSan y truncado `int16_t` en `WinG_InitDibSurface` (`CWE-190`/`CWE-681`), `SIGSEGV` por puntero nulo sin backend en `DllMain`/`WinGCreateDC` (`CWE-476`), *over-read* en `WinGCreateHalftonePalette` (`CWE-125`), *underflow* en doble `DETACH` (`CWE-191`), fugas de handles/memoria (`CWE-404`/`CWE-401`), lecturas sin inicializar (`CWE-457`) y *wraparound* `uint8_t` en combate (`CWE-190`)— junto con 3 defectos de portabilidad x86-64 (`REC-01` UBSan `type-mismatch-v1`, `REC-02` layout `PG_EQUIPMENT_RECORD`, `REC-03` *fallthrough* tras excepción) y su guía completa de remediación en `notes/05-verificacion-codigo-seguro.md`.

## [0.2.0] - 2026-12-25

### Añadido

- Triage estructural completo de `PG_original.EXE` en `notes/01-estructura-y-recursos.md`: análisis de las 7 secciones PE, 179 importaciones en 6 DLLs (`USER32`, `KERNEL32`, `GDI32`, `WINMM`, `WING32`, `comdlg32`), 86 recursos Win32 (`MAINMENU`, 1 178 cadenas `RT_STRING`, cursores e iconos), 8 340 cadenas indexadas y mapa de 15 funciones candidatas de alto valor.
- Evaluación empírica de `zword` v0.2.4 y correlación con los 454 archivos de datos del juego en `notes/03-evaluacion-zword-y-datos.md`:
  - *Sweep* completo de `PG_original.EXE` (`8 259` candidatos, `6 272` `complete`, `1 987` `partial`, `0` `failed`/`unsupported` en `24,31 s`).
  - Matriz empírica de `search_constants`, `search_bytes`, `search_instructions`, `resolve_data`, `caller_args`, `function_coverage`, `sweep-ranges` y confirmación del límite `unsupported` de `emulate_function` en PE32 `i386`.
  - Registro persistente en el *store* de `zword` (revisiones 1–4): `define_function` para `0x49013b` (`pg_load_panzequp_eqp`) y `0x490500` (`pg_load_mapnames_str`) elevando el índice a `8 261` funciones, anotación de `0x500750` (`pg_init_scenario_magic`) y globales (`g_mapnames_count`, `g_mapnames_table`, `g_equipment_table`), definición de `struct PgEquipDiskRecord` (50 B), firma `win32-x86` y exportación CSV vía `interop_export`.
  - Correlación verificada de los formatos `PANZEQUP.EQP`, `MAPNAMES.STR`, `GAME*.SCN`, contenedores *big-endian* `.DAT` (`Indx`/`Vers`/`CPal`/`RLEi`/`DSnd`), tablas `.TDB`, briefings `BDB*.BRF`, vídeos `.MOV` (RIFF AVI), `.MID` y `.WAV`.
- Manual completo de instalación, configuración, uso y resolución de problemas en `docs/MANUAL.md`.
- Configuración de Doxygen en español con soporte Javadoc para C en `docs/Doxyfile`.
- Creación de `CHANGELOG.md` siguiendo Keep a Changelog 1.1.0 y SemVer.

### Cambiado

- Reescrito `README.md` con la descripción completa del objetivo del proyecto, árbol de directorios actualizado, enlaces clicables a documentación e informes, tabla de binarios importados, resumen de hallazgos y guía rápida de inicio.

### Corregido

- Corregida en `notes/01-estructura-y-recursos.md` la dirección real del cargador de `panzequp.eqp` de `0x490129` (stub previo de 18 B) a `0x49013b` (prólogo SEH real).
- Precisado en `notes/01-estructura-y-recursos.md` el conteo de llamadas de `WndProc` (`0x584310`: 54 *callees* distintos y 147 sitios de llamada) y el límite final del bloque de *thunks* de `WING32.dll` (`0x552f4e`–`0x552f6b`, siendo `0x552f6c` relleno `0xcc`).

## [0.1.0] - 2026-12-25

### Añadido

- Estructura inicial del repositorio (`binaries/`, `notes/`, `decompiled/`, `.gitignore` y `README.md` inicial).
- Inventario técnico de capacidades reales de `zword` v0.2.4 en `notes/zword-capabilities.md` (configuración MCP `--tools compact`, 22 herramientas directas, catálogo de 171 operaciones, matriz de soporte por formato/arquitectura y checklist de pruebas en 9 fases).
- Extracción del instalador de *Panzer General* (`PANZERGEN_RPK_WIN_ENG.rar` + Inno Setup 5.5.0) en `binaries/panzergen/app/` y copia al *import root* `/home/administrador/zword/samples/`.
- Importación inicial al *store* de `zword` (`/home/administrador/zword/store`) de `PG_original.EXE`, `PG.EXE` y `WING32.DLL`.

[Unreleased]: https://github.com/local/zword-game-decompile/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/local/zword-game-decompile/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/local/zword-game-decompile/compare/v0.2.0...v1.0.0
[0.2.0]: https://github.com/local/zword-game-decompile/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/local/zword-game-decompile/releases/tag/v0.1.0
