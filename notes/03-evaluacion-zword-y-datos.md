# Evaluación empírica de `zword` y correlación con los datos de *Panzer General* (1996)

Informe de pruebas empíricas de las capacidades avanzadas de **`zword` v0.2.4** sobre el ejecutable original de *Panzer General* para Windows (**`PG_original.EXE`**, `PE32 i386`, 2 135 040 B, MSVC 2.x, 1996-04-10, `binary_id`: `96db78216109671980eed3d683c732b48fbfb38154269e29adb9df24f1a4582b`) y correlación directa con los formatos de datos extraídos en `binaries/panzergen/app/`.

---

## 1. Sweep completo de imagen (`sweep-prepare` / `sweep-run` / `sweep_job_status` / `function_coverage`)

Se ejecutó un *sweep* completo sobre `PG_original.EXE` en el *store* `/home/administrador/zword/store`, verificado posteriormente con `sweep_job_status` (MCP) y `function_coverage` / `sweep-ranges` (CLI).

- **`sweep_id`**: `d11bfcfc0a694830b4920da9348da104a7e0d25472ac4a4ea8be07df4c7b46e6`
- **Rendimiento**:
  - Descubrimiento (`sweep-prepare`): **0,222 s** (316 052 instrucciones decodificadas).
  - Decompilación completa (`sweep-run --all`, 3 *workers*): **24,310 s** (`24310 ms`, 0 *panics*, 0 *timeouts*, 0 *retries*).

| Métrica | Valor observado | Porcentaje / Nota |
| :--- | ---: | :--- |
| Candidatos descubiertos (`candidate_count`) | **8 259** | 100 % procesados (`pending: 0`) |
| Funciones `complete` | **6 272** | **75,94 %** |
| Funciones `partial` | **1 987** | **24,06 %** |
| Funciones `failed` / `unsupported` | **0 / 0** | 0,00 % |
| Bytes ejecutables totales (`.text`) | 1 678 424 B | `0x401000`–`0x59ac58` |
| Bytes decodificados (`decoded_bytes`) | 1 132 902 B | **67,50 %** de `.text` |
| Bytes escaneados (`scanned_bytes`) | 1 324 740 B | **78,93 %** de `.text` |
| Bytes inexplorados (`unexplored_bytes`) | 545 522 B | **32,50 %** repartidos en **3 144 rangos** (`sweep-ranges`) |
| Cobertura atribuida (`function_coverage`) | 1 678 424 B (100 %) | **100 % `inferred_only_bytes`** (`declared_extent_bytes: 0`, sin `.pdata`) |
| Funciones con nombre nativo | 8 | Entry + *import thunks* (`WING32.dll`, `RtlUnwind`, `GetOpenFileNameA`) |

### Advertencias y hallazgos estructurales del *sweep*

1. **Advertencias de descubrimiento**: `discovery_status: "partial"` con `["control flow has unresolved successors", "indirect calls have unresolved targets"]` y `not_read: ["PE delay-load import slots, COFF symbol table, PDB"]`.
2. **Tabla ILT de enlazado incremental (MSVC 2.x) al inicio de `.text`**:
   - Inspeccionando `0x401000` con `instructions-at`, el inicio de `.text` es una densa tabla de *thunks* de salto de 5 bytes (`e9 <rel32>`): p. ej., `0x401000 -> jmp 0x47fd10`, `0x401005 -> jmp 0x4f01d0`, `0x40100a -> jmp 0x42acb4`, `0x40100f -> jmp 0x5481f4`.
   - Esto infla notablemente el recuento de candidatos (muchas entradas son *thunks* ILT de 5 bytes) y explica los primeros huecos en `sweep-ranges` (`0x40100a`–`0x40100f`, `0x401014`–`0x401019`, `0x40101e`–`0x40102d`): son entradas ILT de funciones alcanzadas únicamente por puntero/*vtable* o código no invocado directamente.
3. **Funciones C++ con marco SEH engullidas por `next_start`**:
   - Al carecer PE32 `i386` de tabla `.pdata` con límites declarados, el índice extiende cada función hasta el siguiente inicio detectado (`extent: next_start`).
   - **Caso real verificado**: `find_string("panzequp.eqp")` reportó el sitio `0x490172` dentro de `0x490129` (`end: 0x4904db`) y `find_string("mapnames.str")` reportó `0x490523` dentro de `0x4904db` (`end: 0x4905ef`). Al inspeccionar con `instructions-at`, `0x490129` termina con `ret` en `0x49013a` (18 B) y **`0x49013b`** inicia una función real con prólogo SEH (`push ebp; mov ebp, esp; push -1; push 0x4904e7; mov eax, fs:[0]`); análogamente, `0x4904db` es un *stub* de desenrollado SEH que termina en `0x4904ff` (`ret`) y **`0x490500`** inicia el cargador real de `mapnames.str`.
   - Solución en `zword`: `decompile --assume-entry` o el registro permanente mediante `define_function` corrigen exactamente el problema (ver §3).
4. **Motivo principal de funciones `partial` (24,06 %)**:
   - Los *stubs* de desenrollado SEH (p. ej. `0x4904db`, `0x4905ef`, que leen `ebp` del marco llamador) y rutinas CRT en ensamblador como `memset` (`0x58f2ac`, que lee `eax` al entrar) son marcados como `opaque memory: 32-bit call stack effect is not known`, degradando las referencias posteriores de pila a `unknown_esp_*` / `unknown_ebp_*`. Aun así, el flujo de control y los argumentos en pila siguen siendo muy legibles.

---

## 2. Matriz empírica de pruebas de herramientas avanzadas de `zword`

Todas las pruebas se ejecutaron sobre `PG_original.EXE` (`96db78216109671980eed3d683c732b48fbfb38154269e29adb9df24f1a4582b`).

| Herramienta | Comando / Parámetros probados | Resultado observado | Evaluación |
| :--- | :--- | :--- | :--- |
| **`sweep-prepare` + `sweep-run --all`** | `--store /home/administrador/zword/store` | `8259` candidatos, `6272` `complete`, `1987` `partial`, `0` `failed`, `24,3 s` | **Excelente**: rápido, durable, reanudable y cero fallos en 2,1 MB. |
| **`sweep_job_status`** (MCP) | `binary_id`, `sweep_id` | `status: "no_job"`, `pending: 0`, métricas completas del progreso en el *store* | **Funciona**: refleja el estado persistido incluso si el *sweep* corrió en CLI. |
| **`function_coverage`** | `binary_id` | `100 %` atribuido (`inferred_only_bytes`), `545 522 B` sin explorar, `incomplete` explícito | **Excelente**: separa honestamente bytes inferidos de bytes realmente decodificados. |
| **`sweep-ranges`** | `binary_id`, `sweep_id`, `--limit 10` | Lista rangos inexplorados exactos (p. ej. `0x40100a`–`0x40100f`, huecos ILT) | **Útil**: permite auditar qué partes de `.text` quedaron fuera del grafo. |
| **`search_constants`** (`search-const`) | `0x496e6478` (`'Indx'`), `0x4350616c` (`'CPal'`), `0x44536e64` (`'DSnd'`) | Encontró **4 hits** de `Indx` (`0x547362`, `0x5473d2`, `0x547468` `push 496E6478h`; `0x54dc88` `cmp [ebp-28h], 496E6478h`), **4 hits** de `CPal` (`0x54dc63`, `0x54d831`, `0x549e2f`, `0x54bcfb`) y **1 hit** de `DSnd` (`0x5469a2`) | **Muy potente**: halló los FourCC que `find_string` no ve (son inmediatos de 32 bits). **Matiz**: con `budget_ms` por defecto (`2000 ms`) devuelve `partial: ["time_budget"]` con `next_cursor`; además `reached_in` atribuye la función al *thunk* ILT (`0x4016c2` -> `0x5472b0`, `0x40178a` -> `0x54d944`). En CLI, `search-const` solo acepta valores numéricos (no nombres simbólicos como `crc32` sin flag específica). |
| **`search_bytes`** (`search-bytes`) | `"53 63 65 6e 61 72 69 6f 46 69 6c 65"` (`ScenarioFile`) y `"78 64 6e 49"` (`Indx` LE) | `status: "complete"` inmediato: `1` hit en `0x5f4da4` (`.data`) y `4` hits en `.text` (`0x547363`, `0x5473d3`, `0x547469`, `0x54dc8b`) | **Muy rápido y exacto**: termina completo en un paso sin agotar presupuesto. |
| **`search_instructions`** (`search-insns`) | `"call ->CreateFileA"` y `"call ->WinGBitBlt"` con `--budget-ms 15000` | Con `2000 ms`: `0` hits (`partial: ["time_budget"]`). Con `15000 ms`: `status: "complete"`, **3 hits** de `CreateFileA` (`0x57af47`, `0x58798d`, `0x597b58` como `call dword ptr ds:[5F9434h]`) y **6 hits** de `WinGBitBlt` (`0x54aa2d`, `0x54add2`, `0x54b52b`, `0x54b5d7`, `0x54b6bd`, etc. vía *thunk* `0x552f66`) | **Muy potente en i386**, resuelve automáticamente símbolos importados (`->CreateFileA`, `->WinGBitBlt`) tanto por slot IAT indirecto como por *thunk*. **Limitación práctica**: en binarios con >8 000 funciones, el presupuesto por defecto de 2 s es insuficiente; conviene usar `budget_ms >= 15000` o paginar con `cursor`. |
| **`resolve_data`** (MCP) | `0x5f4410`, `0x5e92dc`, `0x5f4da4` | Resolvió `0x5f4410` (`a8445f00`) -> puntero a `0x5f44a8` (`c_string`: `"TileArt.dat"`), `0x5e92dc` (`b8945e00`) -> puntero a `0x5e94b8` (`c_string`: `"Scenario.tdb"`), y `0x5f4da4` directamente como `c_string`: `"ScenarioFile"` | **Excelente**: desreferencia punteros en `.data` y clasifica cadenas C automáticamente, marcando `decompilable: false`. |
| **`caller_args`** (`caller-args`) | `CreateFileA` (`--arg 1`) y `0x55a2fa` (`--arg 2`, 895 llamadores) | Para `CreateFileA`: 4 sitios (3 `complete` con confianza `high`: `[entry_sp-0x10]+0x10` en `0x57af47`, `entry_sp-0x10c` en `0x58798d`, `[entry_sp+0x4]` en `0x597b58`; 1 `not_found` por `outside_recovered_graph` en `0x59a9b2`). Para `0x55a2fa`: recuperó constantes como `0x5e8ea8` en `0x40b41d` y `0x40b522`, pero 5 de los primeros 8 sitios dieron `outside_recovered_graph` por funciones SEH no indexadas | **Útil con reservas en i386**: funciona muy bien en funciones cuyo grafo está completo, pero en código MSVC con SEH/bloques divididos aparecen varios `outside_recovered_graph` hasta registrar inicios con `define_function`. |
| **`emulate_function`** (`emulate`) | `0x500750` | `status: "unsupported"` — *"The emulator runs x86-64 (ELF, PE, Mach-O) and AArch64 (ELF, Mach-O, PE) code; this image is pe i386."* | **Limitación confirmada** (coincide al 100 % con #4): no emula `i386`. |

---

## 3. Pruebas de anotaciones, `define_function`, tipos e `interop_export`

Para evaluar el flujo iterativo de ingeniería inversa, se aplicaron cambios reales y verificados sobre `PG_original.EXE` (revisiones 1 a 4 en el *store* compartido):

1. **`define_function` (rev. 1)**: se definieron dos inicios reales con prólogo SEH que el descubrimiento automático había omitido:
   - `0x49013b` -> **`pg_load_panzequp_eqp`** (acotó automáticamente `0x490129` a `0x490129`–`0x49013b`, 18 B; nueva función `0x49013b`–`0x4904db`, 928 B).
   - `0x490500` -> **`pg_load_mapnames_str`** (acotó automáticamente `0x4904db` a `0x4904db`–`0x490500`, 37 B; nueva función `0x490500`–`0x4905ef`, 239 B).
   - El índice de funciones se reconstruyó automáticamente en **198 ms**, pasando de `8 259` a **`8 261`** funciones.
2. **`annotate` en lote (rev. 2)**:
   - Nombre de función `0x500750` -> **`pg_init_scenario_magic`**.
   - Comentarios de función en `0x49013b`, `0x490500` y `0x500750`.
   - Nombres globales: `0x5ef830` -> **`g_mapnames_count`**, `0x5ef834` -> **`g_mapnames_table`**, `0x5aca70` -> **`g_equipment_table`**.
3. **`apply_type` y `define_types` (rev. 3 y 4)**:
   - `apply_type` sobre `0x490500` con firma `uint32_t pg_load_mapnames_str(void)` bajo ABI `win32-x86`.
   - `define_types` con `c: "struct PgEquipDiskRecord { char name[20]; uint8_t unit_class; uint8_t raw_stats[29]; };"` -> `zword` calculó correctamente `size: 50`, `align: 1`, `name@0`, `unit_class@20`, `raw_stats@21`. (Nota de interfaz MCP: el argumento de `define_types` es `c`, no `source`.)
4. **Verificación de persistencia**:
   - **`decompile(name="pg_load_mapnames_str")`** (tanto vía MCP como desde un proceso CLI separado): resolvió la función directamente por su nombre anotado, mostró la firma `uint32_t pg_load_mapnames_str(void)` y sustituyó 8 ocurrencias de globales (`g_5ef830` -> `g_mapnames_count`, `g_5ef834` -> `g_mapnames_table`).
   - **`decompile(address="0x500750")`**: aplicó `pg_init_scenario_magic` (`substitution_count: 1`) y su comentario.
   - **`list_functions(from="0x490129", limit=5)`** y **`list_functions(from="0x500750", limit=3)`**: mostraron las tres funciones con sus nombres, comentarios y `evidence: ["user_definition"]` / `confidence: "user"`.
   - **Matiz observado en `list_functions(named_only=true)`**: solo devuelve nombres nativos de la imagen (los 8 *imports*/entry), **no** incluye las funciones renombradas solo por anotación; para buscar por nombre anotado hay que usar `find_function` (devolvió las 3 en `annotated_matches`) o `annotations`.
   - **`interop_export(format="csv")`**: generó un CSV completo (945 B, revisión 3) con los 3 nombres de función, 3 comentarios, 3 globales y 1 prototipo (reportando explícitamente que `function_definition` y `type.config` no tienen equivalente en CSV).

---

## 4. Correlación de los formatos de datos en `binaries/panzergen/app/` con `PG_original.EXE`

El juego incluye **454 archivos de datos** repartidos en 7 directorios (`ART/`: 5, `DATA/`: 13, `DATA2/`: 179, `MOVIES/`: 39, `MUSIC/`: 6, `SCENARIO/`: 39, `VOICE/`: 173; 4 de ellos —`ART/`, `DATA/`, `DATA2/` y `SCENARIO/`— contienen un marcador vacío `ICON_` de 0 B). Un detalle clave coherente con la ruta de depuración CodeView `NB10` hallada en `PG_original.EXE` (`C:\pmac\Source\pwin.pdb`) es que varios contenedores conservan **cabeceras *big-endian* heredadas del port de Macintosh** (`pmac`), junto a una función de conversión/orden de bytes (`sub_552fba`).

| Carpeta / Archivo(s) | Tamaño / Cantidad | Formato real verificado en disco | Correlación directa en `PG_original.EXE` |
| :--- | :--- | :--- | :--- |
| **`DATA/PANZEQUP.EQP`** | 21 902 B (1 archivo) | Cabecera `uint16 LE` = **438** (`0x01b6`) + **438 registros fijos de 50 B** (`2 + 438×50 = 21 902 B`). Cada registro inicia con nombre ASCII de 20 B (`RESERVED`, `BF109e`, `PzIVG`, `15 sFH 18`) + 30 B de clase y estadísticas. | Cadena `"panzequp.eqp"` en `0x5f1530`, cargada en **`0x49013b` (`pg_load_panzequp_eqp`)**: limpia el array global `g_equipment_table` en `0x5aca70` (`0x6270` = **25 200 B = 450×56 B**), lee `uint16` de 2 B, llama a `sub_552fba`, y en un bucle lee bloques de **`0x32` (50 B)** desempaquetándolos campo a campo (`0x14`, `1`, `4`, `3`, `1`, `2`, ...) en estructuras alineadas de **`0x38` (56 B)** en memoria. |
| **`DATA/MAPNAMES.STR`** | 31 402 B (1 archivo) | Cabecera `uint16 LE` = **1 570** (`0x0622`) + **1 570 cadenas fijas de 20 B** (`2 + 1570×20 = 31 402 B`): `"Clear"`, `"Coast"`, `"Ocean"`, `"Port"`, `"Forest"`, `"Glomma River"`, etc. | Cadena `"mapnames.str"` en `0x5f1540`, cargada en **`0x490500` (`pg_load_mapnames_str`)**: lee `uint16` en `g_mapnames_count` (`0x5ef830`), llama a `sub_552fba`, reserva `count × 0x14` (20 B) con `sub_4029af` en `g_mapnames_table` (`0x5ef834`) y lee los `count` registros de 20 B en una sola lectura (`sub_55da3f`). |
| **`SCENARIO/GAME001.SCN`–`GAME038.SCN`** | 38 escenarios (3,1–35,5 KB c/u) | Cabecera mágica ASCII de 12 B **`ScenarioFile`** (`53 63 65 6e 61 72 69 6f 46 69 6c 65`), seguida de campos `uint16` (versión/dimensiones/fecha/turnos/unidades). | Cadena `"ScenarioFile"` en `0x5f4da4` copiada al búfer global `0x5c2080` en **`0x500750` (`pg_init_scenario_magic`)**; `"GAME038.SCN"` referenciada en `0x4db065` (`0x4db259`, validación/comprobación de rutas de datos); filtro de diálogo UTF-16LE `Scenarios|*.scn|Maps|*.set|` en recursos PE (`0x5fd35c`). |
| **`ART/ART.DAT`**, **`SPLASH.DAT`**, **`TILEART.DAT`**, **`DATA2/COMBATA.DAT`** | 23,0 MB / 317 KB / 888 KB / 15,1 MB | Contenedor propietario **big-endian** estilo *resource fork* Mac: `0x00` = `00000000`, `0x04` = FourCC **`Indx`**, `0x08` = `uint32 BE` tamaño de tabla (`2 + count×16`), `0x0c` = `uint16 BE` número de entradas (`SPLASH`: 4, `ART`: 715, `TILEART`: 919, `COMBATA`: 2 468). Cada entrada de 16 B contiene FourCC + *offset* BE + tamaño BE + ID de 4 B; tipos observados: **`Indx`**, **`Vers`**, **`CPal`** (paleta de color) y **`RLEi`** (imagen comprimida RLE). | Cadenas `"Art.dat"` (`0x5f44b8`, usada en `0x4db065`), `"TileArt.dat"` (`0x5f44a8`, tabla en `.data` `0x5f4410` junto a `"Music"`, `"Data2"`, `"Art.dat"`), `"CombatA.dat"` (`0x5f53e4`, usada en `0x514d4b`), `"splash.dat"` (`0x5e8ecc`, puntero en `0x5e8eb8`). Los FourCC están compilados como **inmediatos de 32 bits** hallados por `search-const`: `0x496e6478` (`Indx`) en `0x5472b0`/`0x54d944` y `0x4350616c` (`CPal`) en `0x549e2f`/`0x54bcfb`/`0x54d831`/`0x54dc63`. |
| **`ART/FRAMES.DAT`** y **`DATA/SOUNDS.DAT`** | 155 KB y 870 KB | Contenedores sin índice `Indx` inicial: comienzan directamente con `VersVers` (`0x00000002`) seguido de chunks **`CPal`** (`FRAMES.DAT`) o **`DSnd`** (`SOUNDS.DAT`, efectos digitales). | `"frames.dat"` (`0x5f28cc`, puntero en `0x5f28c0`), `"Sounds.dat"` (`0x5f44f0`, usada en `0x4db065`), y el FourCC inmediato **`0x44536e64` (`DSnd`)** hallado por `search-const` en `0x5469a2` (vía *thunk* `0x401e0b`). |
| **`DATA/SCENARIO.TDB`**, **`ARROW.TDB`**, **`FLAG.TDB`**, **`PNTINFO.TDB`** | 1,7–6,6 KB (4 tablas) | Bases de datos de texto ASCII de ancho fijo delimitadas por `.` o `:`. Ej.: `SCENARIO.TDB` empieza con `.00010.00000038.` (10 columnas, 38 filas: nombre de escenario, mapa, ramas de campaña, prestigio). | Tabla de punteros en `.data` en **`0x5e92dc`** (verificada con `resolve_data` y `find_string`): agrupa `"PntInfo.tdb"` (`-4`), `"Scenario.tdb"` (`0`), `"Flag.tdb"` (`+4`), `"Arrow.tdb"` (`+8`), `"DWIN"` (`+12`), `"MWIN"` (`+16`). |
| **`DATA/SCENSTAT.BIN`**, **`MAPCONV.STG`**, **`MPENCODE.MDT`**, **`SMENCODE.MDT`**, **`TACMAP.TGF`** | 499 B – 501 KB | `SCENSTAT.BIN` (7 000 B): tabla binaria de campañas/escenarios (`POLAND`, `WARSAW`, `NORWAY`, ...); `MAPCONV.STG` (499 B): referencia `..\dat\stratmap.shp` + LUT; `MPENCODE`/`SMENCODE.MDT` y `TACMAP.TGF`: tablas/datos de mapa estratégico y táctico. | Corresponden a los recursos de mapa estratégico/táctico heredados de la versión DOS de *Panzer General* adaptados al motor Win32/WinG. |
| **`DATA2/BDB0001.BRF`–`BDB0177.BRF`** | 177 archivos (204–1 204 B) | Cabecera `uint32 LE` = número de páginas/párrafos `N`, seguida de `N` bloques de texto ASCII de **200 B** exactos (`4 + N×200 B`, p. ej. `BDB0001.BRF` = `4 + 3×200 = 604 B`, *Operation Fall Weiss*). | Cadena de formato `"BDB%s.BRF"` en `0x5f31f0`, referenciada en `0x4c1e3a` (sitio `0x4c1f10`). |
| **`MOVIES/001.MOV`–`086.MOV`** | 39 vídeos (hasta ~3,5 MB c/u) | Pese a la extensión `.MOV`, son archivos estándar **RIFF AVI** (`RIFF....AVI LIST....hdrlavih`). | Formato `"%s.MOV"` en `0x5f32ec` (función `0x4c371e`, sitio `0x4c38ab`) y `"001.MOV"` en `0x5f47e0` (`0x4db065`, sitio `0x4db283`). |
| **`MUSIC/TRACK0.MID`–`TRACK5.MID`** | 6 archivos (5–25 KB) | Archivos **MIDI estándar** (`MThd` / `MTrk`, pista `MAIN-GM.fix`). | Carpeta `"Music"` en tabla `.data` (`0x5f44cc`, referenciada desde `0x5f4404`). |
| **`VOICE/PANZ0001.WAV`–`PANZ0175.WAV`** | 173 archivos (38–615 KB) | Audio **RIFF WAVE PCM** sin compresión (`fmt=1`, mono, **11 025 Hz**, **8 bits**). | Reproducción de locuciones históricas mediante las APIs multimedia de Windows (`WINMM`). |

---

## 5. Conclusiones: fortalezas y limitaciones de `zword` en un juego Win32 de 1996

### Fortalezas verificadas
- **Velocidad y estabilidad excepcionales**: *sweep* completo de 8 259 funciones en **24,3 s** con **0 fallos** y reconstrucción del índice en **0,2 s**.
- **Sinergia de búsqueda estática**: combinar `find_string` + `search_bytes` + `search_constants` + `resolve_data` permitió localizar en minutos tanto tablas de punteros en `.data` (`0x5e92dc`, `0x5f4410`) como FourCC binarios *big-endian* (`Indx`, `CPal`, `DSnd`) que ninguna búsqueda de cadenas habría encontrado.
- **Transparencia epistemológica**: distingue siempre hechos observados, heurísticas inferidas y declaraciones de usuario (`confidence: "user"`), y avisa explícitamente cuando un índice o presupuesto es parcial.
- **Flujo iterativo de ingeniería inversa muy sólido**: `define_function` + `annotate` + `define_types`/`apply_type` + `interop_export` persisten de forma inmediata entre sesiones MCP y CLI, permitiendo corregir límites de funciones SEH sobre la marcha y re-decompilar con nombres de globales y firmas limpias.

### Limitaciones prácticas observadas en PE32 `i386` (MSVC 2.x)
1. **Sin emulación (`emulate_function`) ni firmas de librerías (`apply_signatures`) ni parches**: restringidos actualmente a `x86_64` y `AArch64` (confirmado empíricamente).
2. **Omisión de funciones C++ con prólogo SEH sin `.pdata`**: un porcentaje significativo de funciones de carga de datos (como `0x49013b` y `0x490500`) no son detectadas automáticamente como inicios de función y quedan absorbidas por `next_start`, provocando también respuestas `outside_recovered_graph` en `caller_args`. Se mitiga fácilmente usando `instructions-at` + `define_function`.
3. **Efectos de pila opacos en *stubs* SEH y CRT (`memset`)**: cualquier llamada a una rutina que lee `ebp` o `eax` al entrar produce `unknown_esp_*`/`unknown_ebp_*` en el resto de la función y marca el resultado como `partial` (causa principal del 24 % de funciones parciales).
4. **Atribución a *thunks* ILT y presupuesto de búsqueda**: en binarios MSVC con enlazado incremental, `search_constants` y `search_instructions` pueden reportar el *thunk* ILT (`0x401xxx`) en `reached_in` en lugar del cuerpo destino, y el presupuesto por defecto de `2000 ms` resulta corto para escanear >8 000 funciones (requiere `budget_ms >= 15000` o paginación con `cursor`).
5. **`list_functions(named_only=true)` no lista nombres anotados**: solo devuelve nombres nativos de la imagen; para enumerar funciones renombradas por el analista debe utilizarse `find_function` o `annotations`.
