# Auditoría de código seguro (estática y dinámica) sobre el código C reconstruido de *Panzer General* (1996)

Informe defensivo de calidad y seguridad de código (CERT C / CWE) sobre los archivos C decompilados a partir de **`WING32.DLL`** (1994) y **`PG_original.EXE`** (1996) mediante `zword` v0.2.4:

- [wing32_api.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/wing32_api.c) (`757` líneas — `DllMain`, verificación de directorio, 10 exportaciones WinG y backends Win32s/NT).
- [winmain_and_loop.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/winmain_and_loop.c) (`601` líneas — `WinMainCRTStartup`, `WinMain`, `hPalette::ClearSystemPalette`, registro/creación de ventana, bucles `GetMessageA`/`PeekMessageA` y `WndProc`).
- [game_subsystems.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c) (`839` líneas — cargadores `PANZEQUP.EQP`/`MAPNAMES.STR`/`SCENSTAT.BIN`, motor gráfico WinG, resolución táctica 1d20 y multimedia `WINMM`).

> [!IMPORTANT]
> **Alcance estrictamente defensivo**: todas las pruebas se ejecutan sobre los archivos fuente C reconstruidos en `decompiled/` mediante *mocks* deterministas en memoria de Win32/WinG. No se han generado *exploits*, *payloads* ofensivos ni archivos maliciosos contra los binarios originales, ni se ha analizado DRM/comprobaciones de CD.

---

## 1. Inventario de herramientas y metodología de verificación

### 1.1. Herramientas disponibles en el entorno Linux (sin instalación de paquetes ni `sudo`)

| Categoría | Herramienta consultada | Estado | Observaciones / Uso aplicado |
| :--- | :--- | :--- | :--- |
| Compilador / Frontend C | `gcc` (driver), `clang` | **No instalado** | Ausentes del `PATH` y sin cabeceras `libc6-dev` (`/usr/include`). |
| Núcleo compilador GCC 15 | `/usr/libexec/gcc/x86_64-linux-gnu/15/cc1` + `cpp` (15.2.0) | **Disponible** | Utilizado directamente para análisis sintáctico estricto (`-Wall -Wextra -Wpedantic -Wconversion -Wformat=2 -Wshadow -Wnull-dereference -Wuninitialized -Warray-bounds=2 -Wcast-align=strict`), análisis estático **`-fanalyzer`** y generación de código x86-64 instrumentado con **`-fsanitize=undefined -g`**. |
| Ensamblador / Enlazador | GNU `as`, `ld` (`binutils`), `/usr/lib/x86_64-linux-gnu/libc.so.6` | **Disponible** | Ensamblado y enlazado en bibliotecas compartidas (`.so`) ejecutadas vía `python3` (`ctypes`) directamente contra los archivos reales de `decompiled/*.c`. |
| Analizadores externos | `cppcheck`, `clang-tidy`, `flawfinder`, `scan-build`, `splint`, `valgrind` | **No instalados** | Compensados mediante **GCC 15 `cc1 -fanalyzer`** + escáner estático dedicado CERT C / CWE ([c_sec_audit.py](file:///home/administrador/Documentos/zword-game-decompile/security-tests/c_sec_audit.py)). |
| Runtimes sanitizer del sistema | `libasan`, `libubsan` | **No instalados** | Sustituidos por runtimes propios portables en C dentro del sandbox: [ubsan_rt.c](file:///home/administrador/Documentos/zword-game-decompile/security-tests/ubsan_rt.c) (captura traps reales emitidos por `-fsanitize=undefined` con archivo/línea/columna) y [mem_guard_rt.c](file:///home/administrador/Documentos/zword-game-decompile/security-tests/mem_guard_rt.c) (asignador con páginas de guarda `mmap`/`mprotect(PROT_NONE)` estilo *Electric Fence*, detección de *overflow* de 1 byte, *use-after-free*, *double-free*, fugas de memoria/handles GDI/WinG y recuperación de `SIGSEGV`/`SIGFPE` vía `sigsetjmp`). |
| Automatización / Runner | `python3` 3.14.4 | **Disponible** | Orquestación estática ([c_sec_audit.py](file:///home/administrador/Documentos/zword-game-decompile/security-tests/c_sec_audit.py)) y ejecución de suites dinámicas ([run_all_tests.py](file:///home/administrador/Documentos/zword-game-decompile/security-tests/run_all_tests.py)). |

### 1.2. Artefactos de verificación creados en `security-tests/`

- Cabeceras *freestanding* y *mocks* Win32/WinG: [mini_libc.h](file:///home/administrador/Documentos/zword-game-decompile/security-tests/include/mini_libc.h), [win32_wing_mock.h](file:///home/administrador/Documentos/zword-game-decompile/security-tests/include/win32_wing_mock.h) y shims `<stdint.h>`/`<stddef.h>`/`<string.h>` que permiten compilar **los archivos `decompiled/*.c` sin modificar ni una sola línea**.
- Runtimes y scripts: [ubsan_rt.c](file:///home/administrador/Documentos/zword-game-decompile/security-tests/ubsan_rt.c), [mem_guard_rt.c](file:///home/administrador/Documentos/zword-game-decompile/security-tests/mem_guard_rt.c), [build_so.sh](file:///home/administrador/Documentos/zword-game-decompile/security-tests/build_so.sh), [c_sec_audit.py](file:///home/administrador/Documentos/zword-game-decompile/security-tests/c_sec_audit.py), [run_all_tests.py](file:///home/administrador/Documentos/zword-game-decompile/security-tests/run_all_tests.py).
- Suites dinámicas por módulo: [test_wing32_api.c](file:///home/administrador/Documentos/zword-game-decompile/security-tests/test_wing32_api.c), [test_winmain_loop.c](file:///home/administrador/Documentos/zword-game-decompile/security-tests/test_winmain_loop.c), [test_game_subsystems.c](file:///home/administrador/Documentos/zword-game-decompile/security-tests/test_game_subsystems.c).

---

## 2. Resultados de la verificación estática

### 2.1. Resumen cuantitativo por archivo

Comando ejecutado:
```bash
python3 security-tests/c_sec_audit.py decompiled/ --cc1-check security-tests/include
/usr/libexec/gcc/x86_64-linux-gnu/15/cc1 -quiet -fsyntax-only -O2 \
  -Wall -Wextra -Wpedantic -Wconversion -Wformat=2 -Wshadow \
  -Wnull-dereference -Wuninitialized -Warray-bounds=2 -Wcast-align=strict \
  -fanalyzer -isystem security-tests/include decompiled/<archivo>.c
```

| Archivo | Líneas | Errores `cc1` | Warnings `cc1` estrictos | Patrones CERT C / CWE (`c_sec_audit.py`) | Desglose principal de patrones |
| :--- | ---: | ---: | ---: | ---: | :--- |
| [wing32_api.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/wing32_api.c) | 757 | **0** | **8** (`5 -Wpedantic`, `2 -Wcast-align`, `1 -Wcomment`) | **37** | `HANDLE-01` (13), `INT-01` (9), `IO-01` (9), `FMT-01` (2), `STR-01` (2), `PTR-01` (2) |
| [winmain_and_loop.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/winmain_and_loop.c) | 601 | **0** | **1** (`1 -Wcomment`) | **6** | `HANDLE-01` (4), `PTR-01` (2) |
| [game_subsystems.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c) | 839 | **0** | **1** (`1 -Wcomment`) | **72** | `FMT-01` (15), `HANDLE-01` (15), `INT-01` (14), `IO-01` (14), `MEM-01` (7), `STR-01` (4), `ALLOC-01` (2), `PTR-01` (1) |
| **Total** | **2.197** | **0** | **10** | **115** | 0 errores de sintaxis; 10 advertencias de compilador; 115 puntos de auditoría inspeccionados manualmente. |

### 2.2. Salida literal de GCC 15 `cc1` (flags estrictos + `-fanalyzer`)

```text
--- FILE: game_subsystems.c ---
decompiled/game_subsystems.c:772:70: warning: ‘/*’ within comment [-Wcomment]
  772 |  * hWinMovie_Open (0x5794a1) — Reproductor de cinemáticas AVI (MOVIES/*.AVI)

--- FILE: wing32_api.c ---
decompiled/wing32_api.c:19:19: warning: ‘/*’ within comment [-Wcomment]
decompiled/wing32_api.c:311..313, 335..336: warning: ISO C forbids conversion of object pointer to function pointer type [-Wpedantic] (5 ocurrencias en wing_imp_GetProcAddress)
decompiled/wing32_api.c:495:15: warning: cast increases required alignment of target type [-Wcast-align]
  495 |     bmBits = *(void *const *)raw;
decompiled/wing32_api.c:512:31: warning: cast increases required alignment of target type [-Wcast-align]
  512 |             uint32_t *masks = (uint32_t *)((uint8_t *)pHeader + pHeader->biSize);

--- FILE: winmain_and_loop.c ---
decompiled/winmain_and_loop.c:217:50: warning: ‘/*’ within comment [-Wcomment]
```

> [!NOTE]
> El módulo `-fanalyzer` de GCC 15 no emitió alertas CWE automáticas adicionales sobre las unidades aisladas porque todas las funciones externas (`wing_imp_wsprintfA`, `pg_imp_lstrcatA_sub`, `hcl_file_read`, `pg_alloc_array`) son símbolos `extern` opacos sin atributos `__attribute__((malloc))` / `__attribute__((format))`. Por ello, la auditoría manual guiada por `c_sec_audit.py` y las **pruebas dinámicas enlazadas con mocks reales** (Sección 3) resultaron decisivas para confirmar todos los desbordamientos, fugas y lecturas sin inicializar.

### 2.3. Distinción entre patrones reales de Win32 (1994–1996) y artefactos de decompilación / reconstrucción

Una parte crítica de auditar código decompilado es no confundir limitaciones del decompilador o de la traducción a C x86-64 con defectos del binario original:

| Categoría | Ejemplos concretos verificados | Diagnóstico |
| :--- | :--- | :--- |
| **Patrones reales heredados del binario Win32 (1994–1996)** | `wing32_verify_system_dir` (`wsprintfA` en `msg_buf[512]`), `hWinMovie_Open` (`mciGetErrorStringA(..., 0xfe)` + `lstrcatA` en `error_buf[256]`), `PG_LoadEquipmentDB` (sin cota `count <= 450` en `0x49013b` y bucle `(int16_t)count`), `WinG_InitDibSurface` (`stride` en `int16_t` y `-height`), `WinGCreateHalftoneBrush` (`ditherType > 2` con signo), `WinGCreateHalftonePalette` (`rgb + 30` fijo), `hPalette_ClearSystemPalette` (no retorna si `GetDC == NULL`), `HCL_App_ProcessMessage` (no comprueba `GetMessageA == -1`), `HCL_MainWndProc` (`LOWORD`/`HIWORD` sin extensión de signo), `PG_ResolveCombatFire` (`uint8_t supp_half`), fugas en recarga de `MAPNAMES.STR` y `PG_MidiPlayTrack`. | **Defectos genuinos del software original de 1994–1996** (algunos con guardas parciales añadidas por `decompiler` como `i >= PG_MAX_EQUIPMENT_RECORDS` en `game_subsystems.c:142`). Deben remediarse al portar o reconstruir el motor. |
| **Defectos de reconstrucción / portabilidad C x86-64 (introducidos al traducir de i386 a C portable)** | 1. [wing32_api.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/wing32_api.c#L495): `*(void *const *)(dsBm + 0x14)` asume `sizeof(void *) == 4`; en x86-64 lee 8 bytes desalineados invadiendo `dsBmih_biSize` (**UBSan `type-mismatch-v1`**).<br>2. [game_subsystems.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c#L81-L106): `PG_EQUIPMENT_RECORD` carece de `#pragma pack(push, 1)`/`packed`, por lo que `sizeof == 60` y `offsetof(targetType) == 0x20` en lugar de `56` (`0x38`) y `0x1f`.<br>3. [winmain_and_loop.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/winmain_and_loop.c#L340-L363): `hcl_55b93c_throw_exception` no tiene `_Noreturn` ni `return 0;` tras invocarla, produciendo *fallthrough* en C (en MSVC++ lanzaba excepción SEH).<br>4. Casts `(int32_t)(uintptr_t)` en `SetWindowLongA`/`GetWindowLongA` ([game_subsystems.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c#L825), [winmain_and_loop.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/winmain_and_loop.c#L579)) que truncan punteros de 64 bits. | **No son bugs del binario i386 original** (o eran seguros en 32 bits), pero rompen la compilación/ejecución segura en 64 bits. |
| **Artefactos puros del pseudocódigo de `zword` v0.2.4** | Opcodes no modelados (`idiv` en `0x529a97`, `stosd`/`rep stosd` en `WING32.DLL` y `0x545239`), *funclets* SEH (`0x4904db`, `0x4905ef`), bug `.bss` de `WING32.DLL` (`overlapping PE file mappings`) y tablas de salto no resueltas (`__jump_indirect`). Además, los 3 avisos `-Wcomment` por `/*` dentro de comentarios explicativos. | Ya mitigados manualmente por `decompiler` al generar `decompiled/*.c`; sin impacto en la seguridad del código fuente final salvo los avisos menores `-Wcomment`. |

---

## 3. Resultados de la verificación dinámica (GCC 15 UBSan + Guard-Page MemGuard)

Las 3 suites se compilaron directamente enlazando los archivos reales de `decompiled/*.c` (sin modificar) con `-fPIC -O0 -g -fsanitize=undefined` mediante `python3 security-tests/run_all_tests.py` (**0 fallos de compilación ni del *runner***).

### 3.1. Matriz completa de casos ejecutados (21 casos: normales + bordes defensivos)

| Suite / Caso | Función bajo prueba (VA) | Escenario probado | Resultado observado (UBSan / MemGuard / Telemetría) |
| :--- | :--- | :--- | :--- |
| **W0** | `wing32_DllMain` (`0x20001000`) + `WinGCreateDC` | Fallo simultáneo de `GDI32` y `UTRegister` al cargar DLL | `DllMain` retorna `1` (TRUE) sin inicializar backend; `WinGCreateDC()` provoca **`SIGSEGV`** al invocar `g_20003008_UT16Thunk == NULL` (**CWE-476**). |
| **W1** | `wing32_api.c` (flujo completo) | `DllMain(ATTACH)` → APIs WinG (`DC`, `Recommend`, `Bitmap`, `ColorTable`, `BitBlt`, `StretchBlt`) → `DETACH` | **PASS limpio**: 0 UBSan, 0 faults, 0 fugas. `WinGRecommendDIBFormat(NULL)` retorna `0` de forma segura. |
| **W2** | `wing32_verify_system_dir` (`0x200015d4`) | Rutas de ~250 B (`module_path` + `system_dir`) y retorno truncado `0x104` | `wsprintfA` requiere **618 B (+1 NUL) en `msg_buf[512]`** → **desbordamiento de pila de +107 B confirmado (CWE-121)**; con retorno `260`, `p = module_path + 260` lee 1 byte fuera del búfer (`CWE-125`). |
| **W3** | `WinGCreateHalftoneBrush` (`0x20002004`) | `ditherType = -1` (entero con signo) | Elude `ditherType > 2`, omite todos los algoritmos (`algo_calls=0`) y pasa `g_20003488_dither_buf` sin inicializar a `create_dither_brush` (**CWE-20 / CWE-457**). |
| **W4** | `WinGGetDIBPointer` (`0x200014c0`) | Llamada normal en 64-bit + `BI_BITFIELDS` sobre `BITMAPINFOHEADER` de 40 B protegido con *guard page* | **1) Trap real `[UBSAN] wing32_api.c:495:12: type-mismatch-v1`** (carga desalineada de 8 B sobre `dsBm + 0x14`). **2) `[MEMGUARD] SIGSEGV`** al escribir 12 B de máscaras más allá de los 40 B del encabezado (**CWE-787**). |
| **W5** | `WinGCreateHalftonePalette` (`0x200016ac`) | `RC_PALETTE=1`, `SIZEPALETTE=256`, `NUMRESERVED=0` | `src = g_200051ac_halftone_rgb + 30` con `256` iteraciones (`256×3 = 768 B`) lee hasta offset `+798` sobre un array de `768` B (**lectura fuera de límites de +30 B, CWE-125**). |
| **W6** | `wing32_DllMain` (`0x20001000`) | `DLL_PROCESS_DETACH` con `attach_count == 0` | `prev - 1` produce *underflow* `uint32_t` (`0 → 0xFFFFFFFF`), provocando que el siguiente `ATTACH` omita la inicialización (**CWE-191**). |
| **M1** | `WinMainCRTStartup` → `PG_WinMain` → `ClearSystemPalette` | Arranque normal con línea de comandos entrecomillada | **PASS limpio**: `rc=0`, `bootstrap_calls=1`, 0 fugas, 0 UBSan. |
| **M2** | `hPalette_ClearSystemPalette` (`0x54520e`) | `GetDC(NULL)` devuelve `NULL` | Registra traza debug pero **no retorna**: crea `HPALETTE`, `SelectPalette(NULL, ...)` falla devolviendo `NULL`, sobrescribe `hpal = NULL` y **fuga el handle `HPALETTE`** (`leaked_handles=1`, `invalid_handles=2`, **CWE-404 / CWE-476**). |
| **M3** | `HCL_App_ProcessMessage` (`0x57cda6`) | `GetMessageA` devuelve `-1` (error Win32) | Trata `-1 != 0` como mensaje válido y despacha `PG_MSG` sin inicializar a `TranslateMessage` / `DispatchMessageA` (**CWE-252 / CWE-457**). |
| **M4** | `HCL_MainWndProc` (`0x584310`) | `WM_NCHITTEST` con coordenadas negativas multimonitor `(-10, -20)` (`0xFFECFFF6`) | `ScreenToClient` recibe `(65526, 65516)` en vez de `(-10, -20)` por cast `uint16_t` sin extensión de signo (**CWE-681 / CWE-195**). |
| **M5** | `WinMainCRTStartup` (`0x591016`) | 5 líneas de comando límite (`NULL`, `""`, `""`, `"sin_cerrar`, byte MBCS truncado) | **PASS limpio**: 5 casos completados sin crash ni UBSan. |
| **M6** | `HCL_RegisterWindowClass` (`0x57ce40`) | Nombre de clase vacío (`""`) | Tras `hcl_55b93c_throw_exception` continúa la ejecución (*fallthrough*) e invoca `RegisterClassA` con cadena vacía (artefacto de reconstrucción C sin `_Noreturn`). |
| **M7** | `HCL_FlushInputMessages` (`0x468320`) | 3 eventos pendientes en cola `PeekMessageA` | **PASS limpio**: drena y retorna `0` (sin límite superior si la cola se inunda indefinidamente, **CWE-835**). |
| **G1** | `PG_EQUIPMENT_RECORD` (`game_subsystems.c:81`) | Comprobación ABI de tamaño y desplazamiento de campos | `sizeof == 60` (original: `56 = 0x38`) y `offsetof(targetType) == 0x20` (original: `0x1f`) por falta de empaquetado (`packed`). |
| **G2** | `PG_LoadEquipmentDB` (`0x49013b`) + `PG_DumpEquipmentDB` (`0x478f58`) | `count = 32768` (`0x8000`), archivo truncado a 1 registro y `name[20]` sin NUL | 1) Guarda de `decompiler` evita desbordar los 450 slots (el binario original NO la tiene). 2) `(int16_t)32768 == -32768` **omite la normalización de prestigio** (`99` en lugar de `1`, **CWE-195**). 3) Retorno de `hcl_file_read` ignorado en archivo truncado (**CWE-252**). 4) `%10s` en `Dump` lee fuera de `name[20]` hacia `unitClass` (**CWE-170**). |
| **G3** | `PG_LoadMapNames` (`0x490500`) | Doble invocación + archivo vacío (`count = 0`) | Doble recarga **fuga el bloque previo** (`leaked_allocs=2`, **CWE-401**). Con `count=0` y `alloc(0)==NULL`, dispara error falso. |
| **G4** | `PG_LoadScenarioStats` (`0x5303df`) | Nombre de escenario de 14 B sin terminador NUL | `pg_debug_printf("(%2d)  %s\n", ...)` lee más allá del campo de 14 B invadiendo entradas adyacentes (**CWE-170 / CWE-125**). |
| **G5** | `WinG_InitDibSurface` (`0x54ced0`) | `surf=NULL`, `height=INT32_MIN` (top-down), `width=32768, height=2` (bottom-up) | 1) `surf=NULL` seguro. 2) `height=INT32_MIN`: **trap real `[UBSAN] game_subsystems.c:403:71: negate-overflow`** (**CWE-190**) + **fuga de handle `hWinGDC`** al fallar `WinGCreateBitmap` (**CWE-404**). 3) `width=32768`: `raw_stride` trunca a **`int16_t` `-32768`**, situando **`pBits` 32 KiB ANTES de `pBitsBase`** (**underflow de puntero, CWE-681 / CWE-787**). |
| **G6** | `hNativeOffScreenCanvas_SyncPalette` (`0x548c35`) | Paleta corta de 16 entradas (en vez de 256) | Retorno de `GetPaletteEntries` ignorado; las entradas `16..255` transfieren **basura de pila sin inicializar (`0xAA`)** a `WinGSetDIBColorTable` (**CWE-457 / CWE-252**). |
| **G7** | `PG_ResolveCombatFire` (`0x5299d2`) | `attacker_strength = 130` (supresión en todos los tiros) + bordes `strength=0` | `supp_half` (`uint8_t`) alcanza `260` y **envuelve a `4`**, devolviendo `suppression = 2` en vez de `130` (**CWE-190**). Casos `strength=0` y `already_lost > def_str` seguros. |
| **G8** | `PG_GetWaveOutVolumePercent` (`0x56446b`), `PG_MidiPlayTrack` (`0x53a87e`), `hWinMovie_Open` (`0x5794a1`) | Control sano WaveOut, re-entrada MIDI y error MCI largo (253 B) en AVI | 1) WaveOut: **control sano** (0 fugas). 2) MIDI x2: **fuga de dispositivo MCI** (`2` abiertos sin cerrar el 1.º, **CWE-404**). 3) AVI: `lstrcatA(" -- MCI_OPEN\n")` tras `0xfe` **desborda `error_buf[256]` en +11 B**, corrompiendo `last_error=0x49434d20`, `device_id=0x45504f5f` y `is_playing=0x00000a4e` (**CWE-120 / CWE-787**). |

### 3.2. Extracto literal de la salida real de ejecución (`run_all_tests.py`)

```text
[W0] DllMain sin backend GDI32 ni UTRegister -> puntero de funcion NULL en WinGCreateDC
[MEMGUARD] FAULT in 'WinGCreateDC_null_UT16Thunk': signal 11 (SIGSEGV (Memory Fault / Guard Page / NULL Deref))

[W2] wing32_verify_system_dir: rutas largas (~250 B c/u) y truncado 0x104
[DEFENSIVE-CHECK] wing_imp_wsprintfA DETECTO DESBORDAMIENTO DE PILA: necesita 618 bytes (+1 NUL) en msg_buf[512] (+107 B de exceso)

[W4] WinGGetDIBPointer: desalineacion/over-read 64-bit y BI_BITFIELDS sobre buffer de 40 B
[UBSAN] /home/administrador/Documentos/zword-game-decompile/decompiled/wing32_api.c:495:12: type-mismatch-v1 (misaligned-or-insufficient-object ptr=0x77c4af573914 align=8 type='void *')
[MEMGUARD] FAULT in 'WinGGetDIBPointer_BI_BITFIELDS_40B': signal 11 (SIGSEGV (Memory Fault / Guard Page / NULL Deref))

[M2] hPalette_ClearSystemPalette cuando GetDC(NULL) falla (NULL)
[MEMGUARD] INVALID-HANDLE (nil)
  debug_msgs=1 leaked_handles=1 invalid_handles=2 -> FUGA DE HPALETTE CONFIRMADA (CWE-404 / CWE-476)

[G5] WinG_InitDibSurface: casos limite (NULL, height=INT32_MIN, width=32768, width=0)
[UBSAN] /home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c:403:71: negate-overflow (val=-2147483648)
  width=32768, height=2 (bottom-up): stride=-32768, pBits-pBitsBase=-32768 -> UNDERFLOW DE PUNTERO pBits<pBitsBase CONFIRMADO

[G8] hWinMovie_Open(error MCI largo 253B + 13B lstrcatA en error_buf[256]):
  ret=0, last_error=0x49434d20 (esperado 0x00000113), device_id=0x45504f5f (esperado 0x11223344), is_playing=0x00000a4e (esperado 0x55667788)
  -> CORRUPCION DE CAMPOS ADYACENTES EN STRUCT CONFIRMADA (+11 B OVERFLOW, CWE-120/CWE-787)!
```

---

## 4. Catálogo de hallazgos clasificados por severidad y CWE

| ID | Severidad | CWE / CERT C | Origen | Ubicación (archivo:línea / VA) | Descripción técnica e impacto defensivo |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **SEC-01** | **Crítica** | CWE-787 / ARR30-C | Win32-1996 (original) | [game_subsystems.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c#L139-L144) (`0x49013b`) | En el binario original, `PG_LoadEquipmentDB` lee `count` (`uint16_t`, 0..65.535) de `PANZEQUP.EQP` e indexa `g_5aca70_equipment[i]` (450 entradas) sin cota superior. Un archivo con `count > 450` sobrescribe memoria global `.bss`/`.data`. *(La reconstrucción C ya añade `if (i >= 450) break;`, pero debe devolverse error explícito).* |
| **SEC-02** | **Alta** | CWE-121 / STR31-C | Win32-1996 | [wing32_api.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/wing32_api.c#L258) (`0x200015d4`) | `wing32_verify_system_dir` formatea dos rutas de hasta 259 B en una plantilla de 119 B mediante `wsprintfA` hacia `msg_buf[512]` (hasta 637 B). Confirmado dinámicamente un exceso de **+107 B en pila**. Además, si `GetModuleFileNameA` trunca (`len == 260`), `*p` lee `module_path[260]` (CWE-125) y si `GetSystemDirectoryA` falla, `system_dir` queda sin inicializar (CWE-457). |
| **SEC-03** | **Alta** | CWE-120, CWE-787 / STR31-C | Win32-1996 | [game_subsystems.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c#L818-L819) (`0x5794a1`) | `hWinMovie_Open` llama a `mciGetErrorStringA(..., movie->error_buf, 0xfe)` (hasta 253 B + NUL) y concatena 13 B con `lstrcatA(..., " -- MCI_OPEN\n")` sobre `error_buf[256]`. Confirmado **desbordamiento de +11 B** que corrompe `last_error`, `device_id` e `is_playing` dentro de `PG_WIN_MOVIE`. |
| **SEC-04** | **Alta** | CWE-190, CWE-681, CWE-787 / INT31-C, INT32-C | Win32-1996 | [game_subsystems.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c#L403-L435) (`0x54ced0`) | `WinG_InitDibSurface` presenta tres fallos aritméticos graves: (1) `-height` dispara **UBSan `negate-overflow`** si `height == INT32_MIN`; (2) `raw_stride` se trunca a `int16_t` (para `width >= 32768` a 8 bpp se vuelve `-32768`), moviendo `pBits` **32 KiB antes de `pBitsBase`** (underflow de búfer de píxeles); (3) falta comprobar `width > 0` y desbordamiento en `bpp * width + 31`. |
| **SEC-05** | **Alta** | CWE-787, CWE-252 / ARR38-C | Win32-1996 | [wing32_api.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/wing32_api.c#L492-L517) (`0x200014c0`) | `wing32_nt_GetDIBPointer` no comprueba el retorno de `GetObjectA`, usa el búfer estático `g_20003020_dibSection` (no reentrante, CWE-362) y, si `biCompression == BI_BITFIELDS`, escribe 12 B en `(uint8_t*)pHeader + pHeader->biSize` sin validar tamaño ni capacidad del destino (**`SIGSEGV` en *guard page* confirmado**). |
| **SEC-06** | **Alta** | CWE-125, CWE-787 / ARR30-C | Win32-1996 | [wing32_api.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/wing32_api.c#L599-L616) (`0x200016ac`) | `WinGCreateHalftonePalette` asume implícitamente `NUMRESERVED == 20` (`half_res == 10`): si `NUMRESERVED == 0`, `src = g_200051ac_halftone_rgb + 30` avanza `256×3` bytes y lee **30 B más allá del array de 768 B**. Si `NUMRESERVED < 0` o `> 256`, indexa `palPalEntry[256 - half_res]` fuera de rango. |
| **SEC-07** | **Alta** | CWE-476, CWE-191 / EXP34-C | Win32-1996 | [wing32_api.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/wing32_api.c#L291-L359) (`0x20001000`) | `wing32_DllMain` retorna `1` incluso si ni `GDI32!CreateDIBSection` ni `UTRegister` se resuelven, dejando `g_20003008_UT16Thunk == NULL` (**`SIGSEGV` confirmado** en `WinGCreateDC`). En `DLL_PROCESS_DETACH`, decrementar `g_20005074_attach_count` cuando vale `0` produce *underflow* a `0xFFFFFFFF`. |
| **SEC-08** | **Media** | CWE-170, CWE-125 / STR32-C | Win32-1996 | [game_subsystems.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c#L150-L205), [L270-L273](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c#L270-L273) | Ni `PG_LoadEquipmentDB` (`name[20]`), ni `PG_LoadMapNames` (20 B), ni `PG_LoadScenarioStats` (14 B) fuerzan terminador NUL ni usan especificador de precisión (`%.20s` / `%.14s`). Confirmado *over-read* hacia campos adyacentes en `PG_DumpEquipmentDB` (`%10s` es ancho mínimo, no máximo) y `PG_LoadScenarioStats` (`%s`). |
| **SEC-09** | **Media** | CWE-252, CWE-457 / ERR33-C, EXP33-C | Win32-1996 | [game_subsystems.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c#L139), [L227](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c#L227), [L257](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c#L257), [L457](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c#L457) | Lecturas de archivo (`hcl_file_read`) y consultas de paleta (`GetPaletteEntries`) sin validar el número de elementos devueltos. En archivos truncados o paletas de <256 entradas, se procesan o copian a WinG **bytes de pila sin inicializar** (confirmado `0xAA` en `SyncPalette`). |
| **SEC-10** | **Media** | CWE-404, CWE-401 / FIO42-C, MEM31-C | Win32-1996 | [winmain_and_loop.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/winmain_and_loop.c#L298-L311), [game_subsystems.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c#L228), [L423](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c#L423), [L736](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c#L736) | Fugas confirmadas dinámicamente en 4 puntos: (1) `hPalette_ClearSystemPalette` fuga `HPALETTE` si `GetDC(NULL) == NULL`; (2) `WinG_InitDibSurface` fuga `hWinGDC` si `WinGCreateBitmap` devuelve `NULL`; (3) `PG_LoadMapNames` fuga el búfer global al recargar sin `free`; (4) `PG_MidiPlayTrack` fuga `device_id` MCI si se invoca de nuevo sin `MCI_CLOSE`. |
| **SEC-11** | **Media** | CWE-190, CWE-195 / INT30-C, INT31-C | Win32-1996 | [game_subsystems.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c#L173), [L540-L547](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c#L540-L547) | Dos errores aritméticos confirmados: (1) en `PG_LoadEquipmentDB`, `(int16_t)count` es negativo para `count >= 32768`, omitiendo la normalización de `prestigeValue`; (2) en `PG_ResolveCombatFire`, `uint8_t supp_half` envuelve a partir de 128 disparos de supresión (`260 → 4`, resultando `suppression=2` en vez de `130`). |
| **SEC-12** | **Media** | CWE-252, CWE-457 / ERR33-C | Win32-1996 | [winmain_and_loop.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/winmain_and_loop.c#L447-L462) (`0x57cda6`) | `HCL_App_ProcessMessage` solo compara `got_msg == 0`, ignorando el valor de error `-1` de `GetMessageA` y enviando una estructura `PG_MSG` sin inicializar a `TranslateMessage` / `DispatchMessageA`. |
| **SEC-13** | **Media** | CWE-20, CWE-457 / EXP33-C | Win32-1996 | [wing32_api.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/wing32_api.c#L444-L479) (`0x20002004`) | `wing32_nt_CreateHalftoneBrush` valida `ditherType > 2` sobre `WING_INT` con signo: cualquier valor negativo (`-1`) elude la comprobación y utiliza el búfer global `g_20003488_dither_buf` sin actualizar. |
| **SEC-14** | **Baja** | CWE-681, CWE-195 / INT31-C | Win32-1996 | [winmain_and_loop.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/winmain_and_loop.c#L587-L588) (`0x584310`) | Extracción de coordenadas de ratón mediante `(uint16_t)` en lugar de `(int16_t)` (`GET_X_LPARAM`/`GET_Y_LPARAM`): las coordenadas negativas multimonitor se corrompen (`-10 → 65526`). |
| **REC-01** | **Alta (Port x64)** | CWE-704, CWE-125 / EXP36-C | Reconstrucción C x64 | [wing32_api.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/wing32_api.c#L495) | `*(void *const *)(dsBm + 0x14)` dispara **`-Wcast-align`** y **UBSan `type-mismatch-v1`** en x86-64, desbordando `dsBm[24]` en 4 bytes hacia `dsBmih_biSize`. |
| **REC-02** | **Media (Layout)** | CWE-843 / EXP39-C | Reconstrucción C | [game_subsystems.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c#L81-L106) | `PG_EQUIPMENT_RECORD` carece de empaquetado de 1 byte: el compilador inserta relleno antes de `targetType` (`offset 0x20`, `sizeof == 60` vs `0x1f` y `56` B del binario original). |
| **REC-03** | **Baja (Control)** | CWE-703 / MSC37-C | Reconstrucción C | [winmain_and_loop.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/winmain_and_loop.c#L340-L363) | `hcl_55b93c_throw_exception` no está marcada `_Noreturn` ni seguida de `return 0;`, causando *fallthrough* hacia `RegisterClassA` con nombre de clase vacío. Adicionalmente, truncado de punteros de 64 bits en `SetWindowLongA`/`GetWindowLongA` (`(int32_t)(uintptr_t)`). |

---

## 5. Guía concreta de remediación y endurecimiento

Para evolucionar el código reconstruido hacia un port C moderno y seguro (32/64 bits, libre de UB y apto para compilar con sanitizers), aplicar las siguientes medidas concretas:

### 5.1. Cadenas y formateo acotado (`SEC-02`, `SEC-03`, `SEC-08`)
1. **`wing32_verify_system_dir` (`wing32_api.c`)**:
   - Verificar `len > 0 && len < sizeof(module_path)` tras `GetModuleFileNameA` (rechazar rutas truncadas) y `sys_len > 0 && sys_len < sizeof(system_dir)` tras `GetSystemDirectoryA`.
   - Comprobar `len >= 2` antes de asignar `module_path[1] = ':'`.
   - Reemplazar `wsprintfA(msg_buf, ...)` por `snprintf(msg_buf, sizeof(msg_buf), ...)` y ampliar `msg_buf` a `1024` bytes.
2. **`hWinMovie_Open` (`game_subsystems.c`)**:
   - Reducir el límite de `mciGetErrorStringA` o usar `snprintf`:
     ```c
     char raw_err[240];
     if (!pg_imp_mciGetErrorStringA(movie->last_error, raw_err, sizeof(raw_err))) {
         snprintf(raw_err, sizeof(raw_err), "MCI error %u", movie->last_error);
     }
     snprintf(movie->error_buf, sizeof(movie->error_buf), "%s -- MCI_OPEN\n", raw_err);
     ```
3. **Cadenas de ancho fijo en parsers (`PANZEQUP.EQP`, `MAPNAMES.STR`, `SCENSTAT.BIN`)**:
   - Garantizar terminación NUL explícita (`rec->name[sizeof(rec->name) - 1] = '\0'`) o imprimir siempre con precisión acotada (`%.20s` en `PG_DumpEquipmentDB`, `%.14s` en `PG_LoadScenarioStats`).

### 5.2. Validación de archivos de datos y memoria (`SEC-01`, `SEC-09`, `SEC-10`, `SEC-11`)
1. **`PG_LoadEquipmentDB`**:
   - Comprobar el retorno exacto de `hcl_file_read` en cabecera (`== 1`) y en cada registro (`== 0x32`). Si `count > PG_MAX_EQUIPMENT_RECORDS`, cerrar el archivo y retornar `0` (error de formato).
   - Cambiar el índice del bucle de normalización de `int16_t` a `uint32_t` acotado por `loaded_count` (`<= PG_MAX_EQUIPMENT_RECORDS`).
2. **`PG_LoadMapNames`**:
   - Liberar `g_5ef834_mapnames` si ya estaba asignado antes de recargar (`free(g_5ef834_mapnames); g_5ef834_mapnames = NULL;`).
   - Tratar `count == 0` sin llamar a `pg_alloc_array(0, 20)` y verificar que `hcl_file_read` lea exactamente `count` bloques (inicializando a cero en caso contrario).
3. **`PG_ResolveCombatFire`**:
   - Promover `supp_half` y el acumulador intermedio de supresión a `uint32_t`, saturando el resultado final a `UINT8_MAX` (`255`) antes de escribir en `res.suppression`. Validar `supp_threshold <= kill_threshold`.

### 5.3. Gráficos WinG, aritmética de dimensiones y gestión de handles (`SEC-04`, `SEC-05`, `SEC-06`, `SEC-07`, `SEC-10`, `SEC-13`)
1. **`WinG_InitDibSurface`**:
   - Validar dimensiones antes de cualquier aritmética: `if (width <= 0 || height <= 0 || width > 16384 || height > 16384) return NULL;` (elimina el UB `-INT32_MIN` y el desbordamiento de `bpp * width + 31`).
   - Cambiar `int16_t stride` a **`int32_t stride`** (o `ptrdiff_t`) y calcular con aritmética de 64 bits:
     ```c
     uint64_t row_bits = (uint64_t)surf->dib_info.biBitCount * (uint64_t)width + 31ULL;
     uint64_t raw_stride = (row_bits & ~31ULL) >> 3;
     ```
   - Comprobar `hWinGDC != NULL` y `hBitmap != NULL`; si `WinGCreateBitmap` falla, invocar `DeleteDC(surf->hWinGDC)` y retornar `NULL` sin fuga de handle.
2. **`hNativeOffScreenCanvas_SyncPalette`**:
   - Inicializar `PG_PAL_ENTRY src[256] = { 0 };` y usar el valor devuelto `n = GetPaletteEntries(hPal, 0, 256, src)` como límite real del bucle y de `WinGSetDIBColorTable`.
3. **`hPalette_ClearSystemPalette`**:
   - Retornar inmediatamente `0` si `screen_dc == NULL`. Conservar el handle original `hpal` en una variable aparte para asegurar `DeleteObject(hpal)` aunque `SelectPalette` falle.
4. **`WING32.DLL` (`DllMain`, `WinGCreateHalftoneBrush`, `WinGCreateHalftonePalette`, `WinGGetDIBPointer`)**:
   - Retornar `FALSE` en `DllMain` si ninguno de los dos backends se inicializa; comprobar `g_20005074_attach_count > 0` antes de decrementar en `DETACH`.
   - Validar `(uint32_t)ditherType > 2u` (o `ditherType < 0 || ditherType > 2`) en `WinGCreateHalftoneBrush`.
   - Validar `reserved >= 0 && reserved <= 256 && reserved <= total_entries` y calcular `src = g_200051ac_halftone_rgb + (size_t)half_res * 3u` en `WinGCreateHalftonePalette` (en vez de `+ 30` fijo).
   - Comprobar `GetObjectA(hbmp, sizeof(DIBSECTION), &ds) == sizeof(DIBSECTION)` usando variable local en pila (eliminando la condición de carrera global) y exigir un parámetro explícito de tamaño de búfer `header_cap` antes de escribir las 3 máscaras `BI_BITFIELDS`.
5. **Bucle de mensajes y ventana (`SEC-12`, `SEC-14`)**:
   - Comprobar `if (got_msg == (PG_BOOL)-1) return 0;` antes de `TranslateMessage`/`DispatchMessageA` en `HCL_App_ProcessMessage`.
   - Extraer coordenadas con extensión de signo: `pt.x = (int32_t)(int16_t)(lParam & 0xffff); pt.y = (int32_t)(int16_t)(((uint32_t)lParam >> 16) & 0xffffu);`.
   - Cerrar el dispositivo previo (`MCI_CLOSE`) en `PG_MidiPlayTrack` cuando `player->is_playing != 0`.

### 5.4. Correcciones de reconstrucción y portabilidad x86-64 (`REC-01`, `REC-02`, `REC-03`)
1. En [wing32_api.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/wing32_api.c#L495), sustituir `*(void *const *)(dsBm + 0x14)` por un campo tipado `void *bmBits` dentro de una estructura `BITMAP` nativa (o `memcpy` seguro para representación fija de 32 bits) para eliminar el UB de alineación y el *over-read* en 64 bits.
2. En [game_subsystems.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c#L81), declarar `PG_EQUIPMENT_RECORD` con `#pragma pack(push, 1)` / `#pragma pack(pop)` (o `__attribute__((packed))`) si se desea coincidencia binaria exacta de `56` bytes (`_Static_assert(sizeof(PG_EQUIPMENT_RECORD) == 56, "...");`).
3. En [winmain_and_loop.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/winmain_and_loop.c#L172), anotar `hcl_55b93c_throw_exception` con `_Noreturn` (o añadir `return 0;` explícito tras cada llamada) y migrar `GetWindowLongA`/`SetWindowLongA(..., GWL_USERDATA)` a `GetWindowLongPtrA`/`SetWindowLongPtrA`.
4. Perfil de compilación endurecida recomendado para el código portado:
   ```text
   -std=c11 -Wall -Wextra -Wpedantic -Wconversion -Wformat=2 -Wshadow \
   -Wnull-dereference -Warray-bounds=2 -Wcast-align=strict -fanalyzer \
   -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fsanitize=address,undefined
   ```

---

## 6. Reproducción de la auditoría

Desde la raíz del proyecto `/home/administrador/Documentos/zword-game-decompile/`:

```bash
# 1. Auditoría estática CERT C / CWE + GCC 15 cc1 (-fanalyzer y warnings estrictos)
python3 security-tests/c_sec_audit.py decompiled/ --cc1-check security-tests/include

# 2. Compilación y ejecución dinámica (UBSan + Guard-Page MemGuard) sobre decompiled/*.c
python3 security-tests/run_all_tests.py
```
