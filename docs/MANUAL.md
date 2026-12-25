# Manual de Instalación y Uso — Proyecto `zword-game-decompile`

Guía completa de instalación, configuración, operación y resolución de problemas para reproducir el análisis, la decompilación, la verificación cruzada, las pruebas de seguridad y la generación de documentación de ***Panzer General* (Win32, 1996)** mediante **`zword` v0.2.4**.

---

## Tabla de contenidos

1. [Requisitos del sistema](#1-requisitos-del-sistema)
2. [Instalación y configuración paso a paso](#2-instalación-y-configuración-paso-a-paso)
3. [Manual de uso detallado](#3-manual-de-uso-detallado)
   - [3.1 Importación e inspección inicial](#31-importación-e-inspección-inicial)
   - [3.2 Triage de PE, recursos, cadenas y patrones](#32-triage-de-pe-recursos-cadenas-y-patrones)
   - [3.3 Ejecución del sweep completo](#33-ejecución-del-sweep-completo)
   - [3.4 Anotaciones, `define_function`, tipos e interoperabilidad](#34-anotaciones-define_function-tipos-e-interoperabilidad)
   - [3.5 Flujo de decompilación y análisis del grafo](#35-flujo-de-decompilación-y-análisis-del-grafo)
   - [3.6 Verificación cruzada independiente](#36-verificación-cruzada-independiente)
   - [3.7 Pruebas de seguridad estáticas y dinámicas](#37-pruebas-de-seguridad-estáticas-y-dinámicas)
   - [3.8 Generación de documentación del código (Javadoc / Doxygen)](#38-generación-de-documentación-del-código-javadoc--doxygen)
4. [Solución de problemas frecuentes](#4-solución-de-problemas-frecuentes)

---

## 1. Requisitos del sistema

### Entorno base

- **Sistema operativo**: Linux `x86_64` nativo o Windows con **WSL2** (probado en `Linux 6.18.58.1-microsoft-standard-WSL2 x86_64`).
- **Espacio en disco**: al menos 500 MB libres (paquete original RAR de ~97 MB + instalación extraída + *store* de `zword` + artefactos de compilación y Doxygen).

### Herramientas necesarias

| Herramienta | Propósito | Obligatoria |
| :--- | :--- | :---: |
| **`zword` y `zword-mcp` v0.2.4** | Motor de análisis binario, *sweep*, decompilación y servidor MCP (`/home/administrador/.local/bin/zword` y `zword-mcp`). | Sí |
| **`unrar` (o `7z`) e `innoextract`** | Extracción del archivo RAR v5 (`PANZERGEN_RPK_WIN_ENG.rar`) y del instalador Inno Setup 5.5.0 (`Setup.exe` + `Setup-0/1.bin`). | Solo para extracción inicial |
| **`python3`** | Ejecución del auditor estático (`security-tests/c_sec_audit.py`) y arneses de pruebas dinámicas vía `ctypes`. | Sí (para seguridad) |
| **`gcc` o `clang` (con ASan/UBSan)** | Compilación de módulos en `decompiled/` y pruebas de seguridad con `-fsanitize=address,undefined`. *Nota*: en entornos mínimos sin driver `gcc` ni `libc6-dev`, el script `security-tests/build_so.sh` funciona directamente con `/usr/libexec/gcc/x86_64-linux-gnu/15/cc1`, `as` y `ld`. | Sí (para seguridad) |
| **`doxygen`** (opcional, `>= 1.9`) | Generación de la documentación HTML/XML de la API a partir de los comentarios estilo Javadoc usando `docs/Doxyfile`. | Opcional |

Ejemplo de instalación de dependencias en Debian/Ubuntu/WSL2:

```bash
sudo apt update
sudo apt install -y unrar innoextract python3 gcc clang doxygen graphviz
```

---

## 2. Instalación y configuración paso a paso

### Paso 1: Crear los directorios de trabajo de `zword`

`zword` separa el almacén persistente de análisis (`--store`) del directorio confinado desde el que acepta importar binarios (`--import-root`):

```bash
mkdir -p /home/administrador/zword/store
mkdir -p /home/administrador/zword/samples
```

### Paso 2: Configurar el servidor MCP `zword-mcp`

Verifica o añade la entrada del servidor `zword` en `/home/administrador/.gemini/config/mcp_config.json`:

```json
{
  "mcpServers": {
    "zword": {
      "command": "/home/administrador/.local/bin/zword-mcp",
      "args": [
        "--store", "/home/administrador/zword/store",
        "--import-root", "/home/administrador/zword/samples",
        "--tools", "compact"
      ]
    }
  }
}
```

**Significado de los parámetros**:
- `--store`: ruta donde se persisten los binarios importados, índices, resultados de *sweep*, anotaciones y tipos. Se comparte entre el servidor MCP y la CLI `zword`.
- `--import-root`: directorio confinado obligatorio para importar archivos. Sin el flag opcional `--allow-path-open`, `zword` rechaza cualquier ruta fuera de este directorio.
- `--tools compact`: expone 22 herramientas directas y permite descubrir e invocar las 171 operaciones totales mediante `discover_tools` + `invoke_read_tool` / `invoke_tool`.
- *Flags opcionales deshabilitados por defecto*: `--enable-debugger` (habilita `debug_*`) y `--patch-output-dir <dir>` (habilita `patch_write` en arquitecturas soportadas).

### Paso 3: Extraer los binarios del juego y copiarlos al *import root*

Partiendo del archivo original `PANZERGEN_RPK_WIN_ENG.rar` copiado en `binaries/`:

```bash
cd /home/administrador/Documentos/zword-game-decompile

# 1. Extraer el instalador Inno Setup del RAR
mkdir -p binaries/panzergen_installer binaries/panzergen
unrar x binaries/PANZERGEN_RPK_WIN_ENG.rar binaries/panzergen_installer/

# 2. Extraer el contenido de la aplicación sin ejecutar Windows
innoextract -d binaries/panzergen binaries/panzergen_installer/Setup.exe

# 3. Copiar los binarios objetivo al import-root de zword
cp "binaries/panzergen/app/_exe original/PG.EXE" /home/administrador/zword/samples/PG_original.EXE
cp "binaries/panzergen/app/PG.EXE"               /home/administrador/zword/samples/PG.EXE
cp "binaries/panzergen/app/_WINDOWS/System32/WING32.DLL" /home/administrador/zword/samples/WING32.DLL
```

> **Nota de repositorio**: la carpeta `binaries/` está ignorada en `.gitignore` para evitar versionar archivos propietarios del juego.

---

## 3. Manual de uso detallado

Todas las operaciones siguientes pueden realizarse tanto desde un cliente MCP (herramientas `zword`) como desde la CLI (`zword --store /home/administrador/zword/store ...`). A lo largo del manual se usa el `binary_id` de `PG_original.EXE`:

```bash
export ZWORD_STORE="/home/administrador/zword/store"
export ZWORD_SAMPLES="/home/administrador/zword/samples"
export PG_ID="96db78216109671980eed3d683c732b48fbfb38154269e29adb9df24f1a4582b"
```

### 3.1 Importación e inspección inicial

1. **Comprobar el estado del *store***:
   - MCP: `list_store()`
   - CLI: `zword --store "$ZWORD_STORE" store list`
2. **Importar un binario desde `--import-root`**:
   - MCP: `import_artifact(path="PG_original.EXE")`
   - Devuelve `binary_id`, formato (`pe32`), arquitectura (`i386`), `image_base` (`0x400000`) y punto de entrada (`0x591016`).
3. **Inspeccionar cabeceras PE, secciones y depuración**:
   - MCP: `inspect_artifact(binary_id=PG_ID, include_headers=true)`
   - CLI: `zword --store "$ZWORD_STORE" --import-root "$ZWORD_SAMPLES" inspect PG_original.EXE`
   - Permite verificar que el ejecutable no está empaquetado (sin secciones UPX/RWX), leer el timestamp COFF (`1996-04-10`), el enlazador (`MSVC 2.55`) y el registro CodeView `NB10` (`C:\pmac\Source\pwin.pdb`).

### 3.2 Triage de PE, recursos, cadenas y patrones

En modo `--tools compact`, las herramientas especializadas de PE se invocan a través de `invoke_read_tool` o `invoke_tool` (previa consulta opcional con `discover_tools`):

- **Importaciones, exportaciones y delay-imports**:
  - `invoke_read_tool("read_pe_imports", {"binary_id": PG_ID})` → enumera las 179 funciones en `USER32`, `KERNEL32`, `GDI32`, `WINMM`, `WING32` y `comdlg32`.
  - `invoke_read_tool("read_pe_exports", {"binary_id": WING32_ID})` → verifica las funciones exportadas por `WING32.DLL`.
- **Recursos Win32 decodificados**:
  - `invoke_read_tool("read_pe_resources", {"binary_id": PG_ID, "decode": true})` → decodifica el menú `MAINMENU`, los 76 bloques `RT_STRING` (1 178 cadenas), cursores (`PURCHASE`, `TARGCUR.CUR`, `WATCH.CUR`) e icono `AACEICON`.
- **Búsqueda de cadenas y referencias**:
  - `find_string(binary_id=PG_ID, text="panzequp.eqp", ignore_case=true, decompile_rows=2)` → devuelve la dirección de la cadena y los sitios de código que la referencian.
  - `invoke_tool("search_strings", {"binary_id": PG_ID, "limit": 64})` → explora las 8 340 cadenas indexadas sin requerir referencias.
- **Búsqueda de constantes binarias, bytes e instrucciones**:
  - `search_constants(binary_id=PG_ID, value="0x496e6478", budget_ms=15000)` → localiza FourCC *big-endian* compilados como inmediatos (`'Indx'`, `'CPal'`, `'DSnd'`).
  - `invoke_tool("search_bytes", {"binary_id": PG_ID, "pattern": "53 63 65 6e 61 72 69 6f 46 69 6c 65"})` → busca secuencias hexadecimales con soporte de comodines (`??`).
  - `search_instructions(binary_id=PG_ID, pattern="call ->WinGBitBlt", budget_ms=15000)` → encuentra todas las llamadas a un import (tanto por slot IAT como por *thunk*).
  - `invoke_read_tool("resolve_data", {"binary_id": PG_ID, "address": "0x5e92dc"})` → desreferencia punteros en `.data` (p. ej. tabla de nombres `.tdb`) hasta 4 saltos.

### 3.3 Ejecución del *sweep* completo

El *sweep* analiza y decompila de forma durable todas las funciones descubiertas del binario:

- **Vía MCP**:
  1. Lanzar: `invoke_tool("start_sweep", {"binary_id": PG_ID})` → devuelve `sweep_id`.
  2. Monitorizar hasta que `pending == 0`: `invoke_read_tool("sweep_job_status", {"binary_id": PG_ID, "sweep_id": SWEEP_ID, "wait_ms": 5000})`.
  3. Auditar cobertura y huecos:
     - `invoke_tool("function_coverage", {"binary_id": PG_ID})`
     - `invoke_read_tool("read_sweep_ranges", {"binary_id": PG_ID, "sweep_id": SWEEP_ID, "limit": 20})`
- **Vía CLI**:
  ```bash
  zword --store "$ZWORD_STORE" sweep-prepare "$PG_ID"
  zword --store "$ZWORD_STORE" sweep-run --all "$PG_ID"
  zword --store "$ZWORD_STORE" sweep-ranges "$PG_ID" <sweep_id> --limit 20
  ```

En `PG_original.EXE`, `sweep-prepare` tarda ~0,22 s y `sweep-run --all` completa las 8 259 funciones en ~24,3 s sin fallos.

### 3.4 Anotaciones, `define_function`, tipos e interoperabilidad

El *store* de `zword` soporta ingeniería inversa iterativa persistente:

1. **Corregir inicios de función no detectados (p. ej. prólogos SEH en MSVC)**:
   ```json
   invoke_tool("define_function", {
     "binary_id": "<PG_ID>",
     "address": "0x49013b",
     "name": "pg_load_panzequp_eqp"
   })
   ```
   El índice se reconstruye automáticamente (~200 ms) y recorta la función anterior englobadora (`0x490129`).
2. **Renombrar funciones, globales y añadir comentarios**:
   ```json
   invoke_tool("annotate", {
     "binary_id": "<PG_ID>",
     "edits": [
       {"kind": "function_name", "address": "0x500750", "name": "pg_init_scenario_magic"},
       {"kind": "global_name", "address": "0x5ef830", "name": "g_mapnames_count"},
       {"kind": "function_comment", "address": "0x490500", "comment": "Carga DATA/MAPNAMES.STR"}
     ]
   })
   ```
3. **Definir estructuras y aplicar prototipos (`win32-x86`)**:
   - `invoke_tool("define_types", {"binary_id": PG_ID, "c": "struct PgEquipDiskRecord { char name[20]; uint8_t unit_class; uint8_t raw_stats[29]; };"})` *(ojo: el parámetro se llama `c`, no `source`)*.
   - `invoke_tool("apply_type", {"binary_id": PG_ID, "address": "0x490500", "abi": "win32-x86", "signature": "uint32_t pg_load_mapnames_str(void)"})`
4. **Exportar anotaciones a formatos externos (CSV, IDA, Ghidra)**:
   - `invoke_tool("interop_export", {"binary_id": PG_ID, "format": "csv"})`

### 3.5 Flujo de decompilación y análisis del grafo

1. **Localizar funciones**: `find_function` (incluye coincidencias anotadas en `annotated_matches`), `function_at(address="0x...")` o `list_functions(from="0x490129", limit=16)`.
2. **Decompilar con verificación de bytes e inmediatos**:
   - `decompile(binary_id=PG_ID, address="0x490500", instruction_limit=48, immediates=true)` (o en CLI `zword --store "$ZWORD_STORE" decompile "$PG_ID" 0x490500 --detail full`).
   - Si el pseudocódigo es largo y está paginado, continuar con `read_decompilation` usando el `artifact_id` devuelto.
   - Si sospechas que una dirección dentro de otra función es en realidad una entrada independiente, inspecciona primero el prólogo con `instructions_at(binary_id=PG_ID, address="0x...", limit=16)` y regístrala con `define_function` (o prueba `zword decompile --assume-entry` en CLI).
3. **Trazar dependencias**:
   - `callers` / `callees` para navegar el grafo de llamadas.
   - `xrefs` para localizar accesos a globales y cadenas.
   - `caller_args(binary_id=PG_ID, target="CreateFileA", arg=1)` e `invoke_tool("value_origin", ...)` para rastrear los valores concretos pasados en cada llamada.
4. **Reconstruir código C en `decompiled/`**:
   - Los módulos reconstruidos del proyecto son [`decompiled/wing32_api.c`](file:///home/administrador/Documentos/zword-game-decompile/decompiled/wing32_api.c), [`decompiled/winmain_and_loop.c`](file:///home/administrador/Documentos/zword-game-decompile/decompiled/winmain_and_loop.c) y [`decompiled/game_subsystems.c`](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c), respaldados por las métricas de 23 funciones clave en [`notes/02-decompilacion-motor.md`](file:///home/administrador/Documentos/zword-game-decompile/notes/02-decompilacion-motor.md) (7 `complete` con `unknown=0`, y 85–97 % de instrucciones exactas en el resto).
   - Conservar siempre en comentarios Javadoc/Doxygen la dirección virtual exacta (`0x...`), el tamaño/rango verificado en `PG_original.EXE` o `WING32.DLL`, los artefactos de `zword` y las advertencias de seguridad relevantes (`@warning`).

### 3.6 Verificación cruzada independiente

Para garantizar que ningún hallazgo o archivo reconstruido contenga direcciones inventadas o desplazamientos erróneos (como se aplicó en [`notes/04-verificacion.md`](file:///home/administrador/Documentos/zword-game-decompile/notes/04-verificacion.md), cerrado como **APROBADO con 0 discrepancias**):

1. **Contrastar direcciones VA y desensamblado**: comprobar cada dirección citada (`0x...`) mediante `function_at`, `instructions_at`, `decompile --detail full` y `read_native_bytes` directamente contra el binario en el *store*.
2. **Contrastar formatos de datos contra disco**: verificar tamaños de cabeceras y registros en `binaries/panzergen/app/` (p. ej. `PANZEQUP.EQP` = `2 + 438×50 = 21 902 B`, `MAPNAMES.STR` = `2 + 1 570×20 = 31 402 B`, `BDB0001.BRF` = `4 + 3×200 = 604 B`, 39 `.MOV`, 173 `.WAV`, total 454 archivos) frente a los desplazamientos y bucles de lectura en el pseudocódigo.
3. **Contrastar métricas de `zword`**: cotejar los recuentos de `read_pe_imports`, `read_pe_resources`, `sweep_job_status` y `function_coverage` antes de publicar cualquier resumen.

### 3.7 Pruebas de seguridad estáticas y dinámicas (`decompiled/` y `hardened/`)

La carpeta [`security-tests/`](file:///home/administrador/Documentos/zword-game-decompile/security-tests/) agrupa la infraestructura defensiva completa tanto para la línea base fiel al binario original (`decompiled/`, informe [`notes/05-verificacion-codigo-seguro.md`](file:///home/administrador/Documentos/zword-game-decompile/notes/05-verificacion-codigo-seguro.md)) como para la versión endurecida en C11 (`hardened/`, informe [`notes/06-verificacion-endurecimiento.md`](file:///home/administrador/Documentos/zword-game-decompile/notes/06-verificacion-endurecimiento.md)):

#### A. Análisis estático (CERT C / CWE + GCC 15 `cc1 -fanalyzer`)

Ejecuta el auditor estático sobre ambos directorios:

```bash
# Línea base fiel al binario (1994-1996)
python3 security-tests/c_sec_audit.py decompiled/ --cc1-check security-tests/include

# Versión endurecida v1.1.0 (0 errores, 0 warnings, 0 STR-01 / PTR-01)
python3 security-tests/c_sec_audit.py hardened/   --cc1-check security-tests/include
```

Para ejecutar manualmente GCC 15 `cc1` con todos los *flags* estrictos y `-fanalyzer` sobre un archivo concreto:

```bash
/usr/libexec/gcc/x86_64-linux-gnu/15/cc1 -quiet -fsyntax-only -O2 \
  -Wall -Wextra -Wpedantic -Wconversion -Wformat=2 -Wshadow \
  -Wnull-dereference -Wuninitialized -Warray-bounds=2 -Wcast-align=strict \
  -fanalyzer -isystem security-tests/include hardened/game_subsystems.c
```

#### B. Ejecución automática de las suites dinámicas (UBSan + Guard-Page MemGuard)

**Opción 1 — Runners completos incluidos (recomendado; funcionan sin driver `gcc` ni `libc6-dev`)**:

```bash
# 1. Línea base decompiled/ (3 suites, 21 casos W0..W6, M1..M7, G1..G8 — reproduce fallos originales)
python3 security-tests/run_all_tests.py

# 2. Versión endurecida hardened/ (verificación estática + 3 suites, 87 aserciones CHECK — 0 UB, 0 faults, 0 fugas)
python3 security-tests/run_hardened_tests.py
```

Para compilar manualmente una biblioteca compartida de prueba:

```bash
bash security-tests/build_so.sh /tmp/libhardened_wing32.so hardened/wing32_api.c security-tests/test_hardened_wing32_api.c
```

**Opción 2 — En sistemas con `gcc` o `clang` completos (ASan + UBSan)**:

```bash
clang -std=c11 -Wall -Wextra -Wpedantic -g -O1 \
  -fsanitize=address,undefined -fno-omit-frame-pointer \
  -Isecurity-tests/include -Ihardened \
  hardened/wing32_api.c security-tests/test_hardened_wing32_api.c \
  -o /tmp/pg_sanitized_test

/tmp/pg_sanitized_test
```

### 3.8 Generación de documentación del código (Javadoc / Doxygen)

Todos los archivos de `decompiled/` (`wing32_api.c`, `winmain_and_loop.c`, `game_subsystems.c`), la versión endurecida en `hardened/` (`wing32_api.c`, `winmain_and_loop.c`, `game_subsystems.c`) y los componentes de `security-tests/` (`include/win32_wing_mock.h`, `ubsan_rt.c`, `mem_guard_rt.c`, `test_*.c`, `test_hardened_*.c`) están documentados en español siguiendo el estándar **Javadoc/Doxygen** (`@file`, `@brief`, `@details`, `@param`, `@return`, `@note`, `@warning`):

```c
/**
 * @brief Carga la base de datos de equipamiento `DATA/PANZEQUP.EQP` en `g_5aca70_equipment`.
 *
 * @return `1` si el archivo se abrió y procesó; `0` si falló `hcl_file_open`.
 * @note VA `0x49013b` (prólogo SEH real tras el stub de 18 B `0x490129`).
 * @warning SEC-01 (CWE-787 / CWE-195 / CWE-252): el binario original NO acota `i < 450`.
 */
```

Para generar la documentación HTML y XML usando [`docs/Doxyfile`](file:///home/administrador/Documentos/zword-game-decompile/docs/Doxyfile) (requiere tener instalado `doxygen`, opcional en el entorno de análisis):

```bash
cd /home/administrador/Documentos/zword-game-decompile/docs
doxygen Doxyfile
```

La salida se generará en `docs/api/html/index.html` y `docs/api/xml/`.

---

## 4. Solución de problemas frecuentes

### Error al importar: ruta rechazada por `--import-root`

- **Síntoma**: `import_artifact` falla indicando que el archivo está fuera del *import root* permitido.
- **Causa**: `mcp_config.json` no incluye `--allow-path-open`, por lo que `zword` rechaza rutas en `binaries/` o `/tmp/`.
- **Solución**: copia el archivo dentro de `/home/administrador/zword/samples/` y pasa la ruta relativa (ej. `"PG_original.EXE"`) o absoluta dentro de ese directorio.

### Respuestas `status: "preparing"` o `partial: ["time_budget"]`

- **Síntoma**: `list_functions` devuelve `preparing`, o `search_instructions` / `search_constants` devuelven 0 resultados con `partial: ["time_budget"]`.
- **Causa**: en ejecutables grandes (>8 000 funciones como `PG_original.EXE`), el presupuesto por defecto de `2000 ms` no basta para completar el escaneo en un solo paso.
- **Solución**:
  - Repite la llamada si el estado es `preparing` (o ejecuta `prepare_binary` / `sweep-prepare` primero).
  - Aumenta `budget_ms` a `15000` o superior (`--budget-ms 15000` en CLI), o pagina usando el `next_cursor` devuelto.

### `emulate_function`, `apply_signatures`, `patch` o `find_string_references` devuelven `unsupported`

- **Síntoma**: error `status: "unsupported"` al emular o buscar firmas en `PG_original.EXE` o `WING32.DLL`.
- **Causa**: limitación arquitectónica confirmada de `zword` v0.2.4 en imágenes **PE32 `i386`** (32 bits); la emulación, las firmas estáticas y el parcheo están implementados solo para `x86_64` y `AArch64`.
- **Alternativa recomendada**:
  - En lugar de `find_string_references`, usa `find_string`.
  - En lugar de `emulate_function`, reconstruye la función en `decompiled/` y verifícala dinámicamente mediante los arneses en `security-tests/`.

### Funciones C++ con prólogo SEH engullidas por la función anterior (`next_start`) y `outside_recovered_graph`

- **Síntoma**: `find_string` reporta una referencia dentro de una función pequeña anterior (ej. `panzequp.eqp` dentro de `0x490129`, o `mapnames.str` dentro de `0x4904db`), o `caller_args` devuelve `outside_recovered_graph`.
- **Causa**: los PE32 `i386` no tienen tabla `.pdata` con límites de función declarados; si una función MSVC comienza con un prólogo SEH (`push ebp; mov ebp, esp; push -1; push <handler>; mov eax, fs:[0]`) no alcanzado directamente por el descubrimiento inicial, `zword` extiende el rango de la función previa hasta `next_start`.
- **Solución**:
  1. Inspecciona los bytes alrededor del sitio con `instructions_at` para localizar el `ret` previo y el prólogo `push ebp; mov ebp, esp` real (ej. `0x49013b` y `0x490500`).
  2. Registra el inicio permanentemente con `invoke_tool("define_function", {"binary_id": ..., "address": "0x49013b", "name": "..."})`.
  3. Vuelve a ejecutar `decompile` o `caller_args`.

### Variables `unknown_esp_*` / `unknown_ebp_*` y funciones `partial`

- **Síntoma**: ~24 % de las funciones del *sweep* aparecen como `partial` y muestran `unknown_esp_*` tras ciertas llamadas.
- **Causa**: llamadas a *stubs* de desenrollado SEH (que leen `ebp` del marco llamador) o rutinas CRT en ensamblador como `memset` (`0x58f2ac`), cuyo efecto exacto sobre la pila de 32 bits se marca como `opaque memory`.
- **Solución**: el flujo de control y los parámetros antes de la llamada siguen siendo válidos; contrasta las líneas posteriores con `decompile(..., instruction_limit=..., immediates=true)` o `instructions_at` para verificar desplazamientos de pila reales.

### Falsas funciones de usuario en tabla ILT (`0x401000+`) y bloques de *thunks* IAT (`0x552f4e`, `0x59aa2a`)

- **Síntoma**: `search_constants` o `callers` apuntan a direcciones en `0x401xxx`, o `0x59aa2a` parece una función gigante de *imports*.
- **Causa**: MSVC 2.x genera una tabla ILT de saltos `jmp rel32` (5 bytes) al inicio de `.text` y bloques contiguos de `jmp dword ptr [iat]` (`ff 25 ...`) en `0x552f4e`–`0x552f6b` (`WING32.dll`) y `0x59aa2a`–`0x59ac58`.
- **Solución**: sigue el salto `jmp` del *thunk* ILT con `instructions_at` para analizar el cuerpo real de la función, y no decompiles los bloques de *thunks* IAT como lógica del juego.

### `list_functions(named_only=true)` no muestra funciones renombradas por el usuario

- **Síntoma**: tras usar `annotate` o `define_function`, `list_functions(named_only=true)` solo devuelve las 8 funciones con nombre nativo del binario.
- **Solución**: utiliza `find_function(binary_id=..., name="pg_", contains=true)` (que devuelve `annotated_matches`) o `invoke_read_tool("annotations", {"binary_id": ...})`.

### Error `overlapping PE file mappings` en `WING32.DLL`

- **Síntoma**: `read_pe_imports` y `read_pe_exports` sobre `WING32.DLL` devuelven `{"status":"malformed","diagnostic":"overlapping PE file mappings"}`.
- **Causa**: bug del parser PE de `zword` v0.2.4 ante ejecutables MSVC 2.23 cuya sección `.bss` (`IMAGE_SCN_CNT_UNINITIALIZED_DATA`) declara `PointerToRawData = 0` y `SizeOfRawData = 2560`.
- **Solución**: `decompile --assume-entry` e `instructions-at` siguen funcionando sobre `.text`; los *thunks* IAT (`0x2000217c..0x2000220c`) y la tabla de exportaciones (`.edata` en `RVA 0x7000`) pueden verificarse directamente en los bytes PE, tal como documenta [`decompiled/wing32_api.c`](file:///home/administrador/Documentos/zword-game-decompile/decompiled/wing32_api.c).

### Opcodes x86-32 no modelados (`idiv`, `stosd`, `rep stosd`) y tablas de salto (`__jump_indirect`)

- **Síntoma**: aparecen expresiones `__opaque(...)` (p. ej. `idiv` en `0x529a97`, `stosd` en `0x20001346`, `rep stosd` en `0x20001476` y `0x545239`) o `__jump_indirect(...)` en `switch` MSVC (`0x584310`, `0x478f58`, `0x5303df`).
- **Solución**: usa `instructions_at` para decodificar las instrucciones exactas y `read_native_bytes` para inspeccionar las tablas de índices/punteros en `.text` (ej. `0x58613b` → `0x586117` en `HCL_MainWndProc`).
