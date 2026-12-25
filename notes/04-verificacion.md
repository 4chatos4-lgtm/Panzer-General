# Informe de verificación independiente (`zword` v0.2.4 sobre *Panzer General*, 1996)

Verificación cruzada e independiente ejecutada sobre todos los entregables del *swarm* relativos a **`PG_original.EXE`** y **`WING32.DLL`**, contrastando directamente las afirmaciones, direcciones virtuales (`0x...`), métricas, tablas binarias y archivos C reconstruidos contra salidas reales de **`zword` v0.2.4** (`/home/administrador/.local/bin/zword` sobre el *store* `/home/administrador/zword/store`) y contra los bytes originales en disco bajo `/home/administrador/Documentos/zword-game-decompile/binaries/panzergen/app/`.

---

## 1. Veredicto global

- **Estado final**: **APROBADO (sin discrepancias abiertas)**
- **Cobertura de verificación**: 100 % de los entregables previstos (`01-estructura-y-recursos.md`, `02-decompilacion-motor.md`, `decompiled/wing32_api.c`, `decompiled/winmain_and_loop.c`, `decompiled/game_subsystems.c` y `03-evaluacion-zword-y-datos.md`).
- **Integridad de los binarios analizados**:
  - `PG_original.EXE`: SHA-256 `96db78216109671980eed3d683c732b48fbfb38154269e29adb9df24f1a4582b` (2 135 040 B) — confirmado presente en `zword catalog` y coincidente byte a byte con `binaries/panzergen/app/_exe original/PG.EXE`; `function-at 0x591016` resuelve `WinMainCRTStartup` (`0x591016`–`0x5911d5`).
  - `WING32.DLL`: SHA-256 `bb1f552e2525e784b61d2fe0ca23f3402adec05aa5f92f4c1dfbea3966a84cbb` (12 800 B) — confirmado presente en `zword catalog` y coincidente byte a byte con `binaries/panzergen/app/_WINDOWS/System32/WING32.DLL`; `function-at 0x20001000` resuelve `DllMain` (`0x20001000`–`0x200015d4`).
- **Cumplimiento de alcance y políticas**:
  - Todos los informes y comentarios de los archivos `.c` están redactados en **español**.
  - **Cero direcciones inventadas**: toda dirección muestreada corresponde a bytes/símbolos reales en `PG_original.EXE` o `WING32.DLL`.
  - **Cero análisis de cracks o DRM**: todos los archivos se ciñen estrictamente a la arquitectura del juego, recursos PE, motor gráfico WinG, lógica táctica, multimedia y formatos de datos.

### Resumen de entregables verificados

| Entregable | Autor | Verificación inicial | Discrepancias halladas | Re-verificación | Veredicto |
| :--- | :--- | :--- | :---: | :--- | :--- |
| [01-estructura-y-recursos.md](file:///home/administrador/Documentos/zword-game-decompile/notes/01-estructura-y-recursos.md) | `zword-scout` | Parcial (requirió ajustes) | 6 (4 direcciones absorbidas por `next_start` + 2 precisiones menores) | Todas corregidas (#15 y #22) | **APROBADO** |
| [02-decompilacion-motor.md](file:///home/administrador/Documentos/zword-game-decompile/notes/02-decompilacion-motor.md) + `decompiled/*.c` | `decompiler` | Aprobado a la primera | 0 | N/A | **APROBADO** |
| [03-evaluacion-zword-y-datos.md](file:///home/administrador/Documentos/zword-game-decompile/notes/03-evaluacion-zword-y-datos.md) | `locator` | Parcial (1 ajuste menor) | 1 (conteo de `ICON_` en `MOVIES`/`VOICE`) | Corregida (#18) | **APROBADO** |

---

## 2. Pruebas cruzadas independientes ejecutadas

### 2.1. Verificación de `01-estructura-y-recursos.md` (`zword-scout`)

Se contrastaron de forma independiente las secciones 1 a 4 con `zword inspect --pe-detail`, `zword pe-imports`, `zword pe-exports`, `zword pe-delay-imports`, `zword resources --decode`, `zword function-coverage`, `zword function-at`, `zword callers`, `zword callees`, `zword find-string`, `zword instructions-at` y `zword decompile`:

- **Cabeceras PE y mapa de secciones**:
  - Confirmados `PE32` (`0x014c`, `i386`), subsistema `windows_gui` (`3.10`), `image_base: 0x400000`, `entry: 0x591016`, linker `2.55`, timestamp COFF `829116083` (`Wed Apr 10 06:01:23 UTC 1996`), depuración CodeView `NB10` (`C:\pmac\Source\pwin.pdb`, junto con entradas `misc` y `fpo`).
  - Confirmadas las 7 secciones (`.text`, `.bss`, `.rdata`, `.data`, `.idata`, `.rsrc`, `.reloc`) con direcciones virtuales, tamaños y offsets de archivo exactos.
- **Imports, exports y delay-imports**:
  - `pe-imports`: **179** registros exactos repartidos en 6 DLLs — `USER32.dll` (67), `KERNEL32.dll` (62), `GDI32.dll` (29), `WINMM.dll` (14), `WING32.dll` (5), `comdlg32.dll` (2).
  - `pe-exports`: **0** registros. `pe-delay-imports`: **0** registros.
- **Recursos PE (`zword resources --decode`)**:
  - Confirmados **86** recursos totales: `RT_MENU` (`MAINMENU`, **53** ítems), `RT_STRING` (**76** bloques, **1 178** cadenas totales; bloque `63` ID `1004` = `All Files|*.*|Scenarios|*.scn|Maps|*.set|`, bloques `313`–`387` IDs `5000`–`6176` comenzando por `Narrator Strings`), `RT_GROUP_CURSOR`/`RT_CURSOR` (`PURCHASE`, `TARGCUR.CUR`, `WATCH.CUR`), `RT_GROUP_ICON`/`RT_ICON` (`AACEICON`, 2 iconos).
- **Tabla ILT y thunks IAT (`instructions-at`)**:
  - `0x401000`: confirmada secuencia de saltos `e9 <rel32>` de 5 bytes (`0x401000`, `0x401005`, `0x40100a`, ...).
  - `0x552f4e`–`0x552f6b`: confirmados 5 thunks `ff 25 ...` (`WING32.dll`), seguidos de padding `0xcc` desde `0x552f6c`.
  - `0x59aa2a`: confirmados thunks `ff 25 ...` contiguos agrupados bajo `RtlUnwind`.
- **Muestreo de las 15 funciones candidatas y cadenas clave**:
  - Confirmados con `callees`/`callers`/`find-string`/`decompile`: `0x591016` → `0x57cbc0` (`WinMain`, `GetVersionExA`, `FindWindowA`), `0x57ce40` (`RegisterClassA`), `0x57cda6` (`GetMessageA`/`TranslateMessage`/`DispatchMessageA`, `WM_KEYDOWN 0x100`/`VK_RETURN 0x0d`), `0x584310` (`WndProc`, único llamador real de `BeginPaint` junto al bloque IAT `0x59aa2a`, 54 callees únicos / 147 sitios de llamada / 62 llamadas con argumentos inferidos en `decompile`), `0x548eba` (`hNativeOffScreenCanvas::PrepareOffscreenDib`, `WinGRecommendDIBFormat`), `0x54893b` (`WinGCreateDC`/`WinGCreateBitmap`), `0x54ced0` (inicialización WinG completa tras corregir `0x54ce80`), `0x54a1dc` (`WinGBitBlt`/`BitBlt`), `0x545486` (`hPalette::NativeCreate`), `0x54520e` (`hPalette::ClearSystemPalette` vía ILT `0x401a5f`, tras corregir `0x54519f`), `0x4d95e9` / `0x4db065` (`PG.INI`), `0x49013b` (`panzequp.eqp`, tras corregir `0x490129`), `0x49078a` / `0x490cec` (`groupData8`/`dataMapArray`), `0x497c16` (`attacks the %s`), `0x4169db` (`MAJOR VICTORY`), `0x53aac0` / `0x53a87e` (`Track%d.mid` / `mciSendCommandA`, tras corregir `0x53a85a`), `0x54efb5` (`waveOut*`), `0x5782a5` (`hWinSound`), `0x578d48` / `0x4c307d` (`hWinMovie` / `Error Playing Movie`).

---

### 2.2. Verificación de `02-decompilacion-motor.md` y `decompiled/*.c` (`decompiler`)

Se revisaron íntegros [02-decompilacion-motor.md](file:///home/administrador/Documentos/zword-game-decompile/notes/02-decompilacion-motor.md), [wing32_api.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/wing32_api.c), [winmain_and_loop.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/winmain_and_loop.c) y [game_subsystems.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c), contrastándolos con `zword` y los bytes crudos de ambos ejecutables:

- **`WING32.DLL` (`wing32_api.c`)**:
  - Confirmado el error real en `zword pe-imports` y `zword pe-exports`: `{"status":"malformed","diagnostic":"overlapping PE file mappings"}`, originado por la sección `.bss` (`rva=0x3000`, `raw_offset=0`, `raw_size=2560`, `characteristics=0xd0000080`, linker `2.23`, timestamp `780181047`).
  - Verificados directamente en `.data` los **9 pares de punteros** de la tabla de despacho `0x2000502c..0x20005074` (`0x20001308`/`0x20001460` hasta `0x20001448`/`0x20001580`): **18 de 18 punteros coinciden exactamente**.
  - Verificados en `instructions-at` los opcodes no modelados: `stosd` (`ab`) en `0x20001346` y `rep stosd` (`f3 ab`) en `0x20001476`.
  - Verificado un detalle histórico sorprendente fielmente recogido en `wing32_api.c`: tanto `0x200013b8` (`WinGGetDIBColorTable` UT16, `0x200013d0: 68 ee 03 00 00`) como `0x200013e8` (`WinGSetDIBColorTable` UT16, `0x20001400: 68 ee 03 00 00`) empujan realmente `0x3ee` en la DLL original de 1994.
- **Tabla cuantitativa de 23 funciones (`02-decompilacion-motor.md` §1)**:
  - Se ejecutó `zword decompile --detail full` sobre las 23 funciones y se comprobaron al detalle **12 funciones representativas** de ambos binarios (`0x20001000`, `0x200016ac`, `0x20002004`, `0x591016`, `0x57cbc0`, `0x584310`, `0x49013b`, `0x5299d2`, `0x527417`, `0x56446b`, `0x5794a1`, `0x53a87e`): **100 % de coincidencia exacta** en `status`, `ssa_status`, `min_confidence`, `blocks`, `recorded_instructions`, `rendered_exact`, `rendered_partial`, `rendered_opaque` y `unknown_count`.
- **Tablas de salto, ILT, opcodes y lógica reconstruida (`winmain_and_loop.c`, `game_subsystems.c`)**:
  - Verificada la tabla de salto doble en `HCL_MainWndProc` (`0x584310`): tabla de índices en `0x58613b` (`[0, 1, 2, 8, 3, 4, 5, 8, 8, 8, 8, 8, 8, 8, 6, 7]`) y tabla de 9 punteros en `0x586117` (`0x584379`, `0x584668`, `0x585194`, `0x584f04`, `0x584821`, `0x584763`, `0x5845cc`, `0x584671`, `0x586326`). Coincidencia **100 % exacta**.
  - Verificado el ILT `0x401a5f` (`e9 aa 37 14 00` → `0x54520e`, `hPalette::ClearSystemPalette`) y el `rep stosd` (`f3 ab`) en `0x545239`.
  - Verificado `idiv ecx` (`f7 f9`) en `0x529a97` seguido de `add eax, 4` (`83 c0 04`) en `0x529a99` dentro de `PG_ResolveCombatFire` (`0x5299d2`).
  - Verificado el pseudocódigo real de `0x49013b` (`PG_LoadEquipmentDB`, incluida la normalización de `prestigeValue = 1` en `0x5aca9e` para `cls > 0xf || (cls > 0xa && cls < 0xf)`), `0x5303df` (`scenstat.bin`), `0x54ced0`, `0x56446b` (síntesis automática de `struct s_56446b_1` equivalente a `WAVEFORMATEX`) y `0x53a87e`.
  - Verificadas 10 cadenas literales en `.data` (`0x5eaf48` `"HCLWindow"`, `0x5f4b44` `"Game Selection Options"`, `0x5f6c9c` `"Allied General"`, `0x5f6cfc` `"ACE Pane"`, `0x5f6d08` `"AACEICON"`, `0x5f6108` `"hPalette::ClearSystemPalette() - NULL DC 'ScreenDC'\n"`, `0x5f5abc` `"scenstat.bin"`, `0x5f58b8` `"Recon recieves heavy suppression fire"`, `0x5f5d28` `"sequencer"`, `0x5f6c54` `"avivideo"`): **10 de 10 exactas**.

---

### 2.3. Verificación de `03-evaluacion-zword-y-datos.md` (`locator`)

Se contrastaron todas las métricas de `zword` y los formatos de archivos de datos en disco:

- **Sweep completo (`d11bfcfc0a694830b4920da9348da104a7e0d25472ac4a4ea8be07df4c7b46e6`)**:
  - `zword sweep-progress`: confirmados exactamente `candidate_count: 8259`, `pending: 0`, `complete: 6272` (`75,94 %`), `partial: 1987` (`24,06 %`), `unsupported: 0`, `failed: 0`, `decoded_bytes: 1132902`, `decoded_instructions: 316052`, `scanned_bytes: 1324740`, `unexplored_bytes: 545522`, `unexplored_range_count: 3144`.
  - `zword sweep-ranges`: confirmados los primeros 3 huecos ILT (`0x40100a`–`0x40100f`, `0x401014`–`0x401019`, `0x40101e`–`0x40102d`).
- **Herramientas avanzadas de búsqueda y análisis**:
  - `search-const` (`--budget-ms 15000`): confirmados **4** hits de `0x496e6478` (`Indx`: `0x547362`, `0x5473d2`, `0x547468`, `0x54dc88`), **4** hits de `0x4350616c` (`CPal`: `0x54dc63`, `0x54d831`, `0x549e2f`, `0x54bcfb`) y **1** hit de `0x44536e64` (`DSnd`: `0x5469a2`).
  - `search-bytes`: confirmados `ScenarioFile` en `0x5f4da4` e `Indx` LE (`78 64 6e 49`) en `0x547363`, `0x5473d3`, `0x547469`, `0x54dc8b`.
  - `search-insns` (`--budget-ms 15000`): confirmados `status: "complete"`, **3** hits de `call ->CreateFileA` (`0x57af47`, `0x58798d`, `0x597b58`) y **6** hits de `call ->WinGBitBlt` (`0x54aa2d`, `0x54add2`, `0x54b52b`, `0x54b5d7`, `0x54b6bd`, `0x56d726`).
  - `caller-args CreateFileA --arg 1`: confirmado sitio `0x57af47` (`expression: "[entry_sp-0x10]+0x10"`, confianza `high`).
  - `emulate 0x500750`: confirmado rechazo `unsupported` con mensaje explícito para `pe i386`.
- **Anotaciones, `define_function`, tipos e `interop-export` (rev. 1–4)**:
  - Confirmado el índice reconstruido en `8 261` funciones (`function-coverage`), definiciones de usuario en `0x49013b` (`pg_load_panzequp_eqp`) y `0x490500` (`pg_load_mapnames_str`), renombrado en `0x500750` (`pg_init_scenario_magic`), globales `g_mapnames_count`/`g_mapnames_table`/`g_equipment_table`, tipo `struct PgEquipDiskRecord` (50 B, alineación 1, `win32-x86`), firma `uint32_t pg_load_mapnames_str(void)` reflejada al instante en `decompile pg_load_mapnames_str`, y exportación `interop-export --format csv` (`945` bytes).
- **Verificación directa de archivos de datos en disco (`binaries/panzergen/app/`)**:
  - `DATA/PANZEQUP.EQP`: 21 902 B, `uint16 LE = 438`, `2 + 438×50 = 21 902`, primer registro `RESERVED`.
  - `DATA/MAPNAMES.STR`: 31 402 B, `uint16 LE = 1570`, `2 + 1570×20 = 31 402`, primer registro `Clear`.
  - `SCENARIO/GAME001.SCN`: cabecera ASCII `ScenarioFile`.
  - Contenedores *big-endian* `Indx`: `SPLASH.DAT` (4 entradas), `ART.DAT` (715), `TILEART.DAT` (919), `COMBATA.DAT` (2 468); `FRAMES.DAT` (`VersVers` + `CPal`) y `SOUNDS.DAT` (`VersVers` + `DSnd`).
  - `DATA/SCENARIO.TDB`: cabecera `.00010.00000038.`.
  - `DATA2/BDB0001.BRF`: 604 B = `4 + 3×200`.
  - `MOVIES/001.MOV`: `RIFF....AVI LIST....hdrl`.
  - `MUSIC/TRACK0.MID`: cabecera `MThd`.
  - `VOICE/PANZ0001.WAV`: RIFF WAVE PCM, 1 canal (mono), 8 bits, 11 025 Hz.
  - Cadenas cruzadas en `PG_original.EXE`: `BDB%s.BRF` (`0x5f31f0` → `0x4c1e3a`), `%s.MOV` (`0x5f32ec` → `0x4c371e`), `001.MOV` (`0x5f47e0` → `0x4db065`).

---

## 3. Registro de discrepancias detectadas y resueltas

Todas las discrepancias detectadas durante la verificación independiente fueron reportadas directamente a sus autores en el tablero del *swarm*, corregidas por ellos y re-verificadas en disco:

| # | Archivo afectado | Autor | Discrepancia detectada | Resolución verificada |
| :-: | :--- | :--- | :--- | :--- |
| 1 | `01-estructura-y-recursos.md` | `zword-scout` | Atribuía el cargador de `panzequp.eqp` a `0x490129`, que es un *stub* de 18 B (`mov al, 1; ret`); el cuerpo real comienza en **`0x49013b`** (absorbido por `next_start` antes de `define_function`). | Corregido a **`0x49013b`** en secciones 3 y 4 #11 (#13 → #15). |
| 2 | `01-estructura-y-recursos.md` | `zword-scout` | Indicaba «62 llamadas internas/API» en `0x584310` (`WndProc`), mezclando el contador de `decompile` (*62 calls with inferred arguments*) con los resultados de `callees` (54 callees distintos, 147 sitios de llamada). | Precisado en sección 4 #5 (#13 → #15). |
| 3 | `01-estructura-y-recursos.md` | `zword-scout` | Rango de los 5 thunks IAT de `WING32.dll` indicado como `0x552f4e`–`0x552f70` cuando `0x552f6c` ya es padding `0xcc`. | Corregido a **`0x552f4e`–`0x552f6b`** en sección 1 (#13 → #15). |
| 4 | `01-estructura-y-recursos.md` | `zword-scout` | Atribuía `hPalette::ClearSystemPalette()` a `0x54519f` (bucle de copia de paleta previo) en lugar de **`0x54520e`** (vía ILT `0x401a5f`), absorbida por `next_start`. | Corregido a **`0x54520e`** en secciones 3 y 4 #9 (#21 → #22). |
| 5 | `01-estructura-y-recursos.md` | `zword-scout` | Atribuía la inicialización WinG completa a `0x54ce80` (*deleting destructor* de 4 líneas) en lugar de **`0x54ced0`**, absorbida por `next_start`. | Corregido a **`0x54ced0`** en sección 4 #7 (#21 → #22). |
| 6 | `01-estructura-y-recursos.md` | `zword-scout` | Atribuía el controlador MCI MIDI (`mciSendCommandA`) a `0x53a85a` (*setter* de 1 byte `ecx[0x31f] = arg`) en lugar de **`0x53a87e`**, absorbida por `next_start`. | Corregido a **`0x53a87e`** en sección 4 #15 (#21 → #22). |
| 7 | `03-evaluacion-zword-y-datos.md` | `locator` | Afirmaba que las 7 carpetas de datos contenían un marcador `ICON_` de 0 B y restaba 1 a `MOVIES` (38) y `VOICE` (172); en disco solo 4 carpetas (`ART/`, `DATA/`, `DATA2/`, `SCENARIO/`) tienen `ICON_`, mientras `MOVIES/` tiene **39** `.MOV` y `VOICE/` tiene **173** `.WAV` (total 454). | Corregido en la sección 4 (#17 → #18). |

**Discrepancias remanentes**: **0**.

---

## 4. Conclusión técnica de la verificación

El ejercicio de verificación cruzada confirma una consistencia sobresaliente entre los tres ejes de trabajo (triage estructural, decompilación del motor/WinG y evaluación avanzada + correlación de datos) y saca a la luz una lección operativa crítica al usar **`zword` v0.2.4 en PE32 `i386` (MSVC 2.x)**:

- En binarios de 32 bits sin `.pdata`, **`find-string` y `callers` atribuyen con frecuencia referencias al inicio de una función pequeña previa** cuando el cuerpo real que sigue (por ejemplo con prólogo SEH o llamado indirectamente) no fue indexado (`extent: next_start`). Este patrón explicó 4 de las 6 correcciones aplicadas en `01-estructura-y-recursos.md` (`0x490129`→`0x49013b`, `0x54519f`→`0x54520e`, `0x54ce80`→`0x54ced0`, `0x53a85a`→`0x53a87e`) y se resuelve de forma determinista combinando `instructions-at` (búsqueda del prólogo `55 8b ec`) con `decompile --assume-entry` y `define_function`.
- Todos los artefactos finales en `notes/` (`01` a `04`) y `decompiled/` (`wing32_api.c`, `winmain_and_loop.c`, `game_subsystems.c`) quedan completamente validados y listos para el cierre del proyecto y la fase final de documentación.
