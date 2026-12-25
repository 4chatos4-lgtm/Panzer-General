# Decompilación, endurecimiento y análisis de *Panzer General* (1996) con `zword`

Proyecto integral de ingeniería inversa, decompilación, verificación cruzada independiente, auditoría de código seguro, **endurecimiento en C moderno (`hardened/`)** y documentación técnica para evaluar las capacidades reales de **`zword` v0.2.4** (`commit 69f50a754054`, `x86_64-unknown-linux-gnu`) sobre un juego clásico comercial de Windows: ***Panzer General* para Windows (1996, SSI)** (**`PG_original.EXE`** y **`WING32.DLL`**).

> **Estado del proyecto (`v1.1.0`):** Completado y verificado al 100 %. La línea base fiel al binario de 1996 en `decompiled/` permanece intacta y verificada (**0 discrepancias**), y la nueva versión endurecida en `hardened/` remedia los **17 hallazgos (`SEC-01`..`SEC-14`, `REC-01`..`REC-03`) + CWE-835** con **0 errores, 0 warnings** en GCC 15 `cc1 -fanalyzer`, **0 traps UBSan**, **0 `SIGSEGV`/fugas** y **87/87 aserciones estrictas aprobadas**.

---

## Objetivo del proyecto

1. **Evaluar empíricamente `zword` v0.2.4** (servidor MCP `zword-mcp` y CLI `zword`) sobre ejecutables reales PE32 `i386` compilados con MSVC 2.x (1994–1996): precisión del pseudocódigo, rendimiento del *sweep* completo, sistema de anotaciones/tipos y limitaciones reales en 32 bits.
2. **Documentar la arquitectura de `PG_original.EXE` y `WING32.DLL`**: secciones PE, importaciones Win32/WinG/WinMM, recursos embebidos, cadenas, framework C++ multiplataforma (`HCL`/`ACE`/`pmac`) y correlación byte a byte con los 454 archivos de datos del juego.
3. **Mantener dos niveles de código C documentados con Javadoc/Doxygen**:
   - [`decompiled/`](file:///home/administrador/Documentos/zword-game-decompile/decompiled/) — Reconstrucción fiel 1:1 al binario original de 1994–1996 con trazabilidad exacta a direcciones virtuales (`0x...`).
   - [`hardened/`](file:///home/administrador/Documentos/zword-game-decompile/hardened/) — Implementación endurecida en C11 portátil que corrige todas las vulnerabilidades y defectos de portabilidad x86-64 preservando la lógica funcional del juego.
4. **Verificar defensivamente la seguridad** (CERT C / CWE) mediante análisis estático (`GCC 15 cc1 -fanalyzer` + `c_sec_audit.py`) y pruebas dinámicas instrumentadas (UBSan + páginas de guarda `PROT_NONE`) en [`security-tests/`](file:///home/administrador/Documentos/zword-game-decompile/security-tests/).

---

## Documentación principal

- **[Manual de Instalación y Uso (`docs/MANUAL.md`)](file:///home/administrador/Documentos/zword-game-decompile/docs/MANUAL.md)** — Requisitos, configuración de `zword` MCP/CLI, flujo completo de análisis, decompilación, verificación cruzada, ejecución de auditoría sobre `decompiled/` y `hardened/`, generación Doxygen y solución de problemas.
- **[Registro de Cambios (`CHANGELOG.md`)](file:///home/administrador/Documentos/zword-game-decompile/CHANGELOG.md)** — Historial versionado (`v0.1.0` → `v0.2.0` → `v1.0.0` → `v1.1.0`) conforme a *Keep a Changelog 1.1.0* y *SemVer*.
- **[Configuración Doxygen (`docs/Doxyfile`)](file:///home/administrador/Documentos/zword-game-decompile/docs/Doxyfile)** — Perfil listo para generar la documentación HTML/XML en español desde comentarios Javadoc en `decompiled/`, `hardened/` y `security-tests/`.

### Informes técnicos (`notes/`)

| Informe | Veredicto / Estado | Contenido principal |
| :--- | :---: | :--- |
| [notes/zword-capabilities.md](file:///home/administrador/Documentos/zword-game-decompile/notes/zword-capabilities.md) | Completado | Configuración real de `zword` v0.2.4, inventario de 22 herramientas directas + 171 totales, matriz de soporte por arquitectura (PE32+, PE32 `i386`, NE, MZ/LE/LX, consolas) y checklist de 9 fases. |
| [notes/01-estructura-y-recursos.md](file:///home/administrador/Documentos/zword-game-decompile/notes/01-estructura-y-recursos.md) | **APROBADO** | Triage estructural de `PG_original.EXE`: 7 secciones PE, 179 imports en 6 DLLs, 86 recursos PE (`MAINMENU` 53 ítems, 1 178 cadenas `RT_STRING`, cursores/iconos), 8 340 cadenas indexadas y mapa de 15+ funciones clave. |
| [notes/02-decompilacion-motor.md](file:///home/administrador/Documentos/zword-game-decompile/notes/02-decompilacion-motor.md) | **APROBADO** | Evaluación cuantitativa de 23 funciones (`zword decompile --detail full`: 7 `complete` con `unk=0`, resto 85–97 % exactas), análisis de convenciones, tipos, tablas de salto no resueltas, bug `.bss` de `WING32.DLL`, opcodes no modelados (`idiv`, `stosd`, `rep stosd`) y *funclets* SEH. |
| [notes/03-evaluacion-zword-y-datos.md](file:///home/administrador/Documentos/zword-game-decompile/notes/03-evaluacion-zword-y-datos.md) | **APROBADO** | *Sweep* completo de 8 259→8 261 funciones en 24,31 s, matriz empírica de herramientas avanzadas, anotaciones/tipos/`interop_export` y correlación con los 454 archivos (`.EQP`, `.STR`, `.SCN`, `.DAT`, `.TDB`, `.BRF`, 39 `.MOV`, 6 `.MID`, 173 `.WAV`). |
| [notes/04-verificacion.md](file:///home/administrador/Documentos/zword-game-decompile/notes/04-verificacion.md) | **APROBADO (0 discrepancias)** | Verificación cruzada independiente contra `zword` v0.2.4 y archivos originales en disco; 7 hallazgos iniciales detectados y resueltos al 100 %. |
| [notes/05-verificacion-codigo-seguro.md](file:///home/administrador/Documentos/zword-game-decompile/notes/05-verificacion-codigo-seguro.md) | Completado (21 casos) | Auditoría estática y dinámica sobre la línea base `decompiled/`: 14 patrones reales Win32 (1994–1996) + 3 defectos de reconstrucción x86-64 + guía de remediación. |
| [notes/06-verificacion-endurecimiento.md](file:///home/administrador/Documentos/zword-game-decompile/notes/06-verificacion-endurecimiento.md) | **APROBADO AL 100 % (87/87)** | Verificación estática y dinámica de `hardened/` (`v1.1.0`): tabla comparativa *Antes vs Después* para los 17 hallazgos + CWE-835, **0 errores/warnings**, **0 UBSan**, **0 `SIGSEGV`**, **0 fugas** y línea base intacta. |

### Código C reconstruido (`decompiled/`) y versión endurecida (`hardened/`)

| Módulo | Línea base fiel (1994–1996) | Versión endurecida (`v1.1.0`) | Subsistemas y remediaciones clave |
| :--- | :--- | :--- | :--- |
| API WinG (`WING32.DLL`) | [decompiled/wing32_api.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/wing32_api.c) | [hardened/wing32_api.c](file:///home/administrador/Documentos/zword-game-decompile/hardened/wing32_api.c) | `DllMain`, 10 exports y 2 backends. Remedia `SEC-02`, `SEC-05`, `SEC-06`, `SEC-07`, `SEC-13` y `REC-01` (`snprintf`, `WinGGetDIBPointerEx`, `memcpy` portátil, protección `attach_count`, validación de backend y paletas). |
| Arranque y bucle Win32 | [decompiled/winmain_and_loop.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/winmain_and_loop.c) | [hardened/winmain_and_loop.c](file:///home/administrador/Documentos/zword-game-decompile/hardened/winmain_and_loop.c) | `WinMainCRTStartup`, `PG_WinMain`, `ClearSystemPalette`, `WndProc` y bucles. Remedia `SEC-10`, `SEC-12`, `SEC-14`, `REC-03`, `CWE-835` y `CWE-457` (retorno tri-estado `GetMessageA`, extensión de signo `int16_t`, sin *fallthrough* ni fugas de `HPALETTE`). |
| 5 subsistemas del motor | [decompiled/game_subsystems.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c) | [hardened/game_subsystems.c](file:///home/administrador/Documentos/zword-game-decompile/hardened/game_subsystems.c) | `.EQP`/`.STR`/`.BIN`, WinG DIB, combate 1d20 y `WINMM`. Remedia `SEC-01`, `SEC-03`, `SEC-04`, `SEC-08`, `SEC-09`, `SEC-10`, `SEC-11` y `REC-02` (`count <= 450`, `snprintf` en MCI, `stride` `int32_t`, sin `-INT32_MIN`, saturación en combate, `packed` 56 B y destructores de recursos). |

### Infraestructura y pruebas de seguridad (`security-tests/`)

- Orquestación y auditoría: [run_all_tests.py](file:///home/administrador/Documentos/zword-game-decompile/security-tests/run_all_tests.py) (línea base `decompiled/`), [run_hardened_tests.py](file:///home/administrador/Documentos/zword-game-decompile/security-tests/run_hardened_tests.py) (suite estricta `hardened/`), [c_sec_audit.py](file:///home/administrador/Documentos/zword-game-decompile/security-tests/c_sec_audit.py), [build_so.sh](file:///home/administrador/Documentos/zword-game-decompile/security-tests/build_so.sh)
- Runtimes y cabeceras: [ubsan_rt.c](file:///home/administrador/Documentos/zword-game-decompile/security-tests/ubsan_rt.c), [mem_guard_rt.c](file:///home/administrador/Documentos/zword-game-decompile/security-tests/mem_guard_rt.c), [win32_wing_mock.h](file:///home/administrador/Documentos/zword-game-decompile/security-tests/include/win32_wing_mock.h), [mini_libc.h](file:///home/administrador/Documentos/zword-game-decompile/security-tests/include/mini_libc.h)
- Suites línea base (`decompiled/`, 21 casos): [test_wing32_api.c](file:///home/administrador/Documentos/zword-game-decompile/security-tests/test_wing32_api.c), [test_winmain_loop.c](file:///home/administrador/Documentos/zword-game-decompile/security-tests/test_winmain_loop.c), [test_game_subsystems.c](file:///home/administrador/Documentos/zword-game-decompile/security-tests/test_game_subsystems.c)
- Suites endurecidas (`hardened/`, 87 aserciones `CHECK`): [test_hardened_wing32_api.c](file:///home/administrador/Documentos/zword-game-decompile/security-tests/test_hardened_wing32_api.c) (29), [test_hardened_winmain_loop.c](file:///home/administrador/Documentos/zword-game-decompile/security-tests/test_hardened_winmain_loop.c) (21), [test_hardened_game_subsystems.c](file:///home/administrador/Documentos/zword-game-decompile/security-tests/test_hardened_game_subsystems.c) (37)

---

## Estructura del proyecto

```text
zword-game-decompile/
├── README.md                              # Visión general, enlaces y resultados verificados
├── CHANGELOG.md                           # Historial de versiones (Keep a Changelog 1.1.0 + SemVer)
├── .gitignore                             # Excluye binarios propietarios y artefactos de compilación
├── docs/
│   ├── MANUAL.md                          # Manual completo de instalación, uso y solución de problemas
│   └── Doxyfile                           # Configuración Doxygen (decompiled/, hardened/, security-tests/)
├── binaries/                              # Binarios y datos extraídos (excluidos de Git)
├── notes/                                 # 6 informes técnicos + capacidades de zword
│   ├── zword-capabilities.md
│   ├── 01-estructura-y-recursos.md
│   ├── 02-decompilacion-motor.md
│   ├── 03-evaluacion-zword-y-datos.md
│   ├── 04-verificacion.md
│   ├── 05-verificacion-codigo-seguro.md
│   └── 06-verificacion-endurecimiento.md
├── decompiled/                            # Línea base fiel al binario de 1994–1996 (intacta)
│   ├── wing32_api.c
│   ├── winmain_and_loop.c
│   └── game_subsystems.c
├── hardened/                              # Versión endurecida en C11 (v1.1.0, 0 warnings / 0 UB / 0 fugas)
│   ├── wing32_api.c
│   ├── winmain_and_loop.c
│   └── game_subsystems.c
└── security-tests/                        # Auditoría estática y suites dinámicas (base + endurecidas)
    ├── build_so.sh
    ├── c_sec_audit.py
    ├── run_all_tests.py                   # Ejecuta las 3 suites línea base sobre decompiled/ (21 casos)
    ├── run_hardened_tests.py              # Ejecuta verificación estática + dinámica sobre hardened/ (87 checks)
    ├── mem_guard_rt.c / ubsan_rt.c
    ├── test_{wing32_api,winmain_loop,game_subsystems}.c
    ├── test_hardened_{wing32_api,winmain_loop,game_subsystems}.c
    └── include/                           # Cabeceras freestanding y mocks deterministas Win32/WinG
```

---

## Resumen de resultados verificados

### 1. Binarios analizados con `zword` v0.2.4

| Archivo | Formato / Arquitectura | Tamaño | `binary_id` (SHA-256 en *store*) | Rol |
| :--- | :--- | ---: | :--- | :--- |
| `PG_original.EXE` | PE32 `i386` (GUI 3.10, MSVC 2.55, 1996-04-10) | 2 135 040 B | `96db78216109671980eed3d683c732b48fbfb38154269e29adb9df24f1a4582b` | Ejecutable original sin parchear |
| `PG.EXE` | PE32 `i386` (GUI 3.10, idéntico a `Crack/1/PG.EXE`) | 2 135 040 B | `ccef68d89b0d5e20cb41f48ab777d749d076ecc9ac797765a159a85e608da4e9` | Variante instalada (`diff_binaries`) |
| `WING32.DLL` | PE32 `i386` DLL (GUI 3.10, MSVC 2.23, 1994-09-21) | 12 800 B | `bb1f552e2525e784b61d2fe0ca23f3402adec05aa5f92f4c1dfbea3966a84cbb` | Librería Microsoft WinG (8 bpp) |

### 2. Ingeniería inversa, *sweep* y verificación cruzada

- **Triage y correlación de datos**: 179 imports en 6 DLLs, 86 recursos PE (`MAINMENU` 53 ítems, 1 178 cadenas `RT_STRING`), 8 340 cadenas indexadas y correlación completa con 454 archivos (`.EQP`, `.STR`, `.SCN`, `.DAT` *big-endian* `Indx`/`Vers`/`CPal`/`RLEi`/`DSnd`, `.TDB`, `BDB*.BRF`, 39 `.MOV`, 6 `.MID`, 173 `.WAV`).
- ***Sweep* y decompilación**: 8 259→8 261 funciones en 24,31 s (`0` fallos); 23 funciones clave decompiladas con `--detail full` (7 `complete` con `unknown=0`, resto 85–97 % exactas).
- **Verificación independiente**: `04-verificacion.md` aprobó el 100 % con **0 discrepancias remanentes**.

### 3. Comparativa de seguridad: `decompiled/` (`v1.0.0`) vs `hardened/` (`v1.1.0`)

| Métrica | `decompiled/` (`v1.0.0`) | `hardened/` (`v1.1.0`) |
| :--- | :---: | :---: |
| Warnings GCC 15 `cc1` estricto + `-fanalyzer` | 7 (`5 -Wpedantic`, `2 -Wcast-align`) | **0** |
| Patrones `STR-01` / `PTR-01` (`c_sec_audit.py`) | 6 / 5 | **0 / 0** |
| Traps reales UBSan (`-fsanitize=undefined`) | 2 (`type-mismatch-v1`, `negate-overflow`) | **0** |
| Fallos de memoria (`SIGSEGV` / *guard page*) | 2 | **0** |
| Desbordamientos de pila/struct confirmados | 2 (+107 B, +11 B) | **0** |
| Fugas de memoria / handles detectadas | 4 | **0** |
| Aserciones estrictas (`run_hardened_tests.py`) | N/A (línea base: 21 casos) | **87 / 87 PASS** |

---

## Guía rápida de inicio

Consulta el [Manual completo en `docs/MANUAL.md`](file:///home/administrador/Documentos/zword-game-decompile/docs/MANUAL.md) para instrucciones detalladas.

```bash
# 1. Auditoría estática sobre la línea base y la versión endurecida
python3 security-tests/c_sec_audit.py decompiled/ --cc1-check security-tests/include
python3 security-tests/c_sec_audit.py hardened/   --cc1-check security-tests/include

# 2. Suites dinámicas (UBSan + Guard-Page MemGuard)
python3 security-tests/run_all_tests.py       # Línea base decompiled/ (21 casos)
python3 security-tests/run_hardened_tests.py  # Versión endurecida hardened/ (87 aserciones CHECK)

# 3. Generación de documentación HTML/XML desde Javadoc (requiere doxygen)
cd docs && doxygen Doxyfile
```
