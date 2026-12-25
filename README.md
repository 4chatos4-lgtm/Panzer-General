# Decompilación y análisis de *Panzer General* (1996) con `zword`

Proyecto integral de ingeniería inversa, decompilación, verificación cruzada independiente, auditoría de código seguro y documentación técnica para evaluar las capacidades reales de **`zword` v0.2.4** (`commit 69f50a754054`, `x86_64-unknown-linux-gnu`) sobre un juego clásico comercial de Windows: ***Panzer General* para Windows (1996, SSI)** (**`PG_original.EXE`** y **`WING32.DLL`**).

> **Estado del proyecto (`v1.0.0`):** Completado y verificado. Todas las fases —capacidades de `zword`, triage estructural, *sweep* completo, correlación de formatos de datos, decompilación en C de 23 funciones clave, verificación independiente (**APROBADO, 0 discrepancias**), auditoría de seguridad estática/dinámica (**21 casos ejecutados, 0 fallos de compilación/runner**) y documentación Javadoc/Doxygen— están finalizadas.

---

## Objetivo del proyecto

1. **Evaluar empíricamente `zword` v0.2.4** (servidor MCP `zword-mcp` y CLI `zword`) sobre ejecutables reales PE32 `i386` compilados con MSVC 2.x (1994–1996): precisión del pseudocódigo, rendimiento del *sweep* completo, sistema de anotaciones/tipos y limitaciones reales en 32 bits.
2. **Documentar la arquitectura de `PG_original.EXE` y `WING32.DLL`**: secciones PE, importaciones Win32/WinG/WinMM, recursos embebidos, cadenas, framework C++ multiplataforma (`HCL`/`ACE`/`pmac`) y correlación byte a byte con los 454 archivos de datos del juego.
3. **Reconstruir y verificar módulos clave en C** en [`decompiled/`](file:///home/administrador/Documentos/zword-game-decompile/decompiled/) con trazabilidad 1:1 a direcciones virtuales (`0x...`) y documentación estilo **Javadoc/Doxygen** en español.
4. **Auditar defensivamente la seguridad del código reconstruido** (CERT C / CWE) mediante análisis estático (`GCC 15 cc1 -fanalyzer` + `c_sec_audit.py`) y pruebas dinámicas instrumentadas (UBSan + páginas de guarda `PROT_NONE`) en [`security-tests/`](file:///home/administrador/Documentos/zword-game-decompile/security-tests/).

---

## Documentación principal

- **[Manual de Instalación y Uso (`docs/MANUAL.md`)](file:///home/administrador/Documentos/zword-game-decompile/docs/MANUAL.md)** — Requisitos, configuración de `zword` MCP/CLI, flujo completo de análisis, decompilación, verificación cruzada, ejecución de auditoría de seguridad, generación Doxygen y solución de problemas.
- **[Registro de Cambios (`CHANGELOG.md`)](file:///home/administrador/Documentos/zword-game-decompile/CHANGELOG.md)** — Historial versionado (`v0.1.0` → `v0.2.0` → `v1.0.0`) conforme a *Keep a Changelog 1.1.0* y *SemVer*.
- **[Configuración Doxygen (`docs/Doxyfile`)](file:///home/administrador/Documentos/zword-game-decompile/docs/Doxyfile)** — Perfil listo para generar la documentación HTML/XML en español desde comentarios Javadoc en `decompiled/` y `security-tests/`.

### Informes técnicos (`notes/`)

| Informe | Veredicto / Estado | Contenido principal |
| :--- | :---: | :--- |
| [notes/zword-capabilities.md](file:///home/administrador/Documentos/zword-game-decompile/notes/zword-capabilities.md) | Completado | Configuración real de `zword` v0.2.4, inventario de 22 herramientas directas + 171 totales, matriz de soporte por arquitectura (PE32+, PE32 `i386`, NE, MZ/LE/LX, consolas) y checklist de 9 fases. |
| [notes/01-estructura-y-recursos.md](file:///home/administrador/Documentos/zword-game-decompile/notes/01-estructura-y-recursos.md) | **APROBADO** | Triage estructural de `PG_original.EXE`: 7 secciones PE, 179 imports en 6 DLLs, 86 recursos PE (`MAINMENU` 53 ítems, 1 178 cadenas `RT_STRING`, cursores/iconos), 8 340 cadenas indexadas y mapa de 15+ funciones clave. |
| [notes/02-decompilacion-motor.md](file:///home/administrador/Documentos/zword-game-decompile/notes/02-decompilacion-motor.md) | **APROBADO** | Evaluación cuantitativa de 23 funciones (`zword decompile --detail full`: 7 `complete` con `unk=0`, resto 85–97 % exactas), análisis de convenciones, tipos, tablas de salto no resueltas, bug `.bss` de `WING32.DLL`, opcodes no modelados (`idiv`, `stosd`, `rep stosd`) y *funclets* SEH. |
| [notes/03-evaluacion-zword-y-datos.md](file:///home/administrador/Documentos/zword-game-decompile/notes/03-evaluacion-zword-y-datos.md) | **APROBADO** | *Sweep* completo de 8 259→8 261 funciones en 24,31 s, matriz empírica de herramientas avanzadas, anotaciones/tipos/`interop_export` y correlación con los 454 archivos (`.EQP`, `.STR`, `.SCN`, `.DAT`, `.TDB`, `.BRF`, 39 `.MOV`, 6 `.MID`, 173 `.WAV`). |
| [notes/04-verificacion.md](file:///home/administrador/Documentos/zword-game-decompile/notes/04-verificacion.md) | **APROBADO (0 discrepancias)** | Verificación cruzada independiente contra `zword` v0.2.4 y archivos originales en disco; 7 hallazgos iniciales detectados y resueltos al 100 %. |
| [notes/05-verificacion-codigo-seguro.md](file:///home/administrador/Documentos/zword-game-decompile/notes/05-verificacion-codigo-seguro.md) | Completado (21 casos) | Auditoría estática (`cc1 -fanalyzer` + `c_sec_audit.py`: 0 errores, 115 puntos auditados) y dinámica (UBSan + Guard-Page MemGuard): 14 patrones reales Win32 (1994–1996) + 3 defectos de reconstrucción x86-64 + guía de remediación. |

### Código C decompilado y documentado (`decompiled/`)

| Módulo | Funciones / Subsistemas cubiertos |
| :--- | :--- |
| [decompiled/wing32_api.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/wing32_api.c) | `DllMain` (`0x20001000`), `wing32_verify_system_dir` (`0x200015d4`), las 10 funciones exportadas de `WING32.DLL` (`0x200011f0`..`0x200016ac`), tabla de despacho dual `0x2000502c..0x20005074` (Win32s UT16 y Win95/NT nativo) y mapa de 25 *thunks* IAT. |
| [decompiled/winmain_and_loop.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/winmain_and_loop.c) | `WinMainCRTStartup` (`0x591016`), `PG_WinMain` (`0x57cbc0`), `hPalette_ClearSystemPalette` (`0x401a5f` → `0x54520e`), `HCL_RegisterWindowClass` (`0x57ce40`), `HCL_CreateMainWindow_Core` (`0x5838d6`), `HCL_App_ProcessMessage` (`0x57cda6`), `HCL_FlushInputMessages` (`0x468320`) y `HCL_MainWndProc` (`0x584310`, tabla doble `0x58613b` → `0x586117`). |
| [decompiled/game_subsystems.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c) | 5 subsistemas de `PG_original.EXE`: equipamiento `PANZEQUP.EQP` (`0x49013b`, `0x478f58`) y `MAPNAMES.STR` (`0x490500`), escenarios `SCENSTAT.BIN` (`0x5303df`), gráficos WinG (`0x54ced0`, `0x548c35`, `0x56d607`), combate táctico 1d20 (`0x5299d2`) y multimedia `WINMM` (`0x56446b`, `0x53a87e`, `0x5794a1`). |

### Infraestructura y pruebas de seguridad (`security-tests/`)

- Orquestación y auditoría: [run_all_tests.py](file:///home/administrador/Documentos/zword-game-decompile/security-tests/run_all_tests.py), [c_sec_audit.py](file:///home/administrador/Documentos/zword-game-decompile/security-tests/c_sec_audit.py), [build_so.sh](file:///home/administrador/Documentos/zword-game-decompile/security-tests/build_so.sh)
- Runtimes y cabeceras: [ubsan_rt.c](file:///home/administrador/Documentos/zword-game-decompile/security-tests/ubsan_rt.c), [mem_guard_rt.c](file:///home/administrador/Documentos/zword-game-decompile/security-tests/mem_guard_rt.c), [win32_wing_mock.h](file:///home/administrador/Documentos/zword-game-decompile/security-tests/include/win32_wing_mock.h), [mini_libc.h](file:///home/administrador/Documentos/zword-game-decompile/security-tests/include/mini_libc.h)
- Suites dinámicas (21 casos): [test_wing32_api.c](file:///home/administrador/Documentos/zword-game-decompile/security-tests/test_wing32_api.c) (`W0`–`W6`), [test_winmain_loop.c](file:///home/administrador/Documentos/zword-game-decompile/security-tests/test_winmain_loop.c) (`M1`–`M7`), [test_game_subsystems.c](file:///home/administrador/Documentos/zword-game-decompile/security-tests/test_game_subsystems.c) (`G1`–`G8`)

---

## Estructura del proyecto

```text
zword-game-decompile/
├── README.md                              # Visión general, enlaces y resultados verificados
├── CHANGELOG.md                           # Historial de versiones (Keep a Changelog 1.1.0 + SemVer)
├── .gitignore                             # Excluye binarios propietarios bajo binaries/
├── docs/
│   ├── MANUAL.md                          # Manual completo de instalación, uso y solución de problemas
│   └── Doxyfile                           # Configuración Doxygen (C / Javadoc / español)
├── binaries/                              # Binarios y datos extraídos (excluidos de Git)
│   ├── PANZERGEN_RPK_WIN_ENG.rar          # Archivo original del instalador (96,7 MB)
│   ├── panzergen_installer/               # Instalador Inno Setup 5.5.0 (Setup.exe, Setup-0/1.bin)
│   └── panzergen/app/                     # Instalación extraída: PG.EXE, _exe original/PG.EXE,
│                                          # WING32.DLL, ART/, DATA/, DATA2/, MOVIES/ (39),
│                                          # MUSIC/ (6), SCENARIO/ (38), VOICE/ (173) — 454 archivos
├── notes/                                 # Informes técnicos y resultados de verificación
│   ├── zword-capabilities.md              # Capacidades verificadas de zword v0.2.4
│   ├── 01-estructura-y-recursos.md        # Triage PE, imports, recursos y funciones candidatas
│   ├── 02-decompilacion-motor.md          # Informe técnico de decompilación (23 funciones)
│   ├── 03-evaluacion-zword-y-datos.md     # Sweep completo, pruebas empíricas y formatos de datos
│   ├── 04-verificacion.md                 # Verificación cruzada independiente (APROBADO)
│   └── 05-verificacion-codigo-seguro.md   # Auditoría de seguridad estática y dinámica (CERT C/CWE)
├── decompiled/                            # Código C reconstruido con documentación Javadoc/Doxygen
│   ├── wing32_api.c                       # API completa de WING32.DLL (10 exports + 2 backends)
│   ├── winmain_and_loop.c                 # Arranque CRT/WinMain, ventana, bucle y WndProc
│   └── game_subsystems.c                  # 5 subsistemas del motor de PG_original.EXE
└── security-tests/                        # Infraestructura y suites de verificación de seguridad
    ├── build_so.sh                        # Compilador GCC 15 cc1 -fsanitize=undefined + as + ld
    ├── c_sec_audit.py                     # Auditor estático CERT C / CWE + wrapper cc1 -fanalyzer
    ├── run_all_tests.py                   # Runner automático de las 3 suites dinámicas (21 casos)
    ├── mem_guard_rt.c                     # Runtime Electric Fence (PROT_NONE) y rastreador de handles
    ├── ubsan_rt.c                         # Runtime portable de captura de traps UBSan
    ├── test_wing32_api.c                  # Suite 1: casos W0..W6 sobre wing32_api.c
    ├── test_winmain_loop.c                # Suite 2: casos M1..M7 sobre winmain_and_loop.c
    ├── test_game_subsystems.c             # Suite 3: casos G1..G8 sobre game_subsystems.c
    └── include/
        ├── mini_libc.h                    # Declaraciones mínimas freestanding contra libc.so.6
        ├── win32_wing_mock.h              # Tipos portables Win32/WinG y API del sanitizador
        ├── stddef.h / stdint.h / string.h # Shims estándar para compilación sin libc6-dev
```

---

## Resumen de hallazgos verificados

### 1. Binarios analizados en `zword`

| Archivo | Formato / Arquitectura | Tamaño | `binary_id` (SHA-256 en *store*) | Rol |
| :--- | :--- | ---: | :--- | :--- |
| `PG_original.EXE` | PE32 `i386` (GUI 3.10, MSVC 2.55, 1996-04-10) | 2 135 040 B | `96db78216109671980eed3d683c732b48fbfb38154269e29adb9df24f1a4582b` | Ejecutable original sin parchear (objetivo principal) |
| `PG.EXE` | PE32 `i386` (GUI 3.10, idéntico a `Crack/1/PG.EXE`) | 2 135 040 B | `ccef68d89b0d5e20cb41f48ab777d749d076ecc9ac797765a159a85e608da4e9` | Variante instalada disponible para `diff_binaries` |
| `WING32.DLL` | PE32 `i386` DLL (GUI 3.10, MSVC 2.23, 1994-09-21) | 12 800 B | `bb1f552e2525e784b61d2fe0ca23f3402adec05aa5f92f4c1dfbea3966a84cbb` | Librería Microsoft WinG de renderizado 2D paletizado (8 bpp) |

### 2. Resultados de ingeniería inversa y `zword` v0.2.4

- **Triage PE y datos**: 179 importaciones en 6 DLLs, 0 exportaciones, 86 recursos PE (`MAINMENU` con 53 ítems, 1 178 cadenas `RT_STRING`), 8 340 cadenas indexadas y correlación completa con los 454 archivos de datos (`.EQP`, `.STR`, `.SCN`, `.DAT` *big-endian* `Indx`/`Vers`/`CPal`/`RLEi`/`DSnd`, `.TDB`, `BDB*.BRF`, 39 `.MOV` RIFF AVI, 6 `.MID`, 173 `.WAV` PCM 11 025 Hz 8-bit mono).
- ***Sweep* masivo y anotaciones**: `sweep-prepare` en **0,222 s** + `sweep-run --all` en **24,310 s** sobre **8 259 funciones** (`6 272` `complete` [75,94 %], `1 987` `partial` [24,06 %], `0` `failed`/`unsupported`; 67,50 % de `.text` decodificado). Con `define_function` sobre `0x49013b` y `0x490500`, el índice se reconstruyó a **8 261 funciones** en 198 ms.
- **Calidad de decompilación (23 funciones clave)**: 7 funciones alcanzaron `status=complete` con `unknown=0`, y el resto mostró entre **85 % y 97 %** de instrucciones exactas. Se identificaron limitaciones concretas en PE32 `i386`: ausencia de emulación/firmas/parches, tablas de salto no resueltas (`__jump_indirect`), opcodes `idiv`/`stosd`/`rep stosd` sin modelar, *funclets* SEH (`reads ebp/eax`) y el bug `overlapping PE file mappings` en el `.bss` de `WING32.DLL`.
- **Verificación cruzada**: `04-verificacion.md` aprobó el 100 % de los entregables con **0 discrepancias remanentes** (tras corregir 4 direcciones absorbidas por `next_start`, 2 precisiones menores y el conteo de `ICON_`).

### 3. Resultados de la auditoría de seguridad (estática y dinámica)

- **Estática**: `0` errores de sintaxis en GCC 15 `cc1` sobre 2 197 líneas de código reconstruido (y `0` avisos `-Wcomment` tras la estandarización Javadoc), con 115 puntos CERT C / CWE auditados manualmente.
- **Dinámica (`python3 security-tests/run_all_tests.py`)**: **21 casos ejecutados en 3 suites (`W0`–`W6`, `M1`–`M7`, `G1`–`G8`) con 0 fallos de compilación/runner**, confirmando:
  - **14 patrones reales heredados de Win32 (1994–1996)**: desbordamiento de pila en `wing32_verify_system_dir` (+107 B, `CWE-121`), desbordamiento en `hWinMovie_Open` (+11 B corrompiendo campos adyacentes, `CWE-120`/`CWE-787`), ausencia de cota `count <= 450` en `PG_LoadEquipmentDB` (`CWE-787`/`CWE-195`), trap **UBSan `negate-overflow`** + truncado `int16_t raw_stride` en `WinG_InitDibSurface` (`CWE-190`/`CWE-681`), `SIGSEGV` guard-page en `WinGGetDIBPointer` (`BI_BITFIELDS`, `CWE-787`), `SIGSEGV` por puntero nulo en `WinGCreateDC` sin backend (`CWE-476`), *over-read* en `WinGCreateHalftonePalette` (`CWE-125`), *underflow* en `DllMain` (`CWE-191`), fugas de handles/memoria (`CWE-404`/`CWE-401`), lecturas sin inicializar (`CWE-457`) y *wraparound* `uint8_t` en combate (`CWE-190`). `PG_GetWaveOutVolumePercent` se verificó como control sano.
  - **3 defectos de reconstrucción / portabilidad x86-64**: lectura desalineada de 8 B en `wing32_api.c` (**UBSan `type-mismatch-v1`**, `REC-01`), falta de empaquetado en `PG_EQUIPMENT_RECORD` (`sizeof == 60` vs `56`, `REC-02`) y *fallthrough* tras `hcl_55b93c_throw_exception` sin `_Noreturn` (`REC-03`).

---

## Guía rápida de inicio

Consulta el [Manual completo en `docs/MANUAL.md`](file:///home/administrador/Documentos/zword-game-decompile/docs/MANUAL.md) para instrucciones detalladas. En resumen:

1. **Colocar los binarios bajo el *import root* de `zword`**:
   ```bash
   mkdir -p /home/administrador/zword/samples /home/administrador/zword/store
   cp "binaries/panzergen/app/_exe original/PG.EXE" /home/administrador/zword/samples/PG_original.EXE
   cp "binaries/panzergen/app/_WINDOWS/System32/WING32.DLL" /home/administrador/zword/samples/WING32.DLL
   ```
2. **Inspeccionar y ejecutar el *sweep* completo con `zword`**:
   ```bash
   zword --store /home/administrador/zword/store --import-root /home/administrador/zword/samples inspect PG_original.EXE
   zword --store /home/administrador/zword/store sweep-prepare 96db78216109671980eed3d683c732b48fbfb38154269e29adb9df24f1a4582b
   zword --store /home/administrador/zword/store sweep-run --all 96db78216109671980eed3d683c732b48fbfb38154269e29adb9df24f1a4582b
   ```
3. **Ejecutar la auditoría estática y las 3 suites dinámicas de seguridad (21 casos)**:
   ```bash
   python3 security-tests/c_sec_audit.py decompiled/ --cc1-check security-tests/include
   python3 security-tests/run_all_tests.py
   ```
4. **Generar la documentación HTML/XML de la API desde comentarios Javadoc** (requiere `doxygen`):
   ```bash
   cd docs && doxygen Doxyfile
   ```
