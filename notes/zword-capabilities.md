# Capacidades reales de `zword` y plan de pruebas de decompilación

Documento técnico basado en la inspección directa de **`zword` v0.2.4** (`commit 69f50a754054`, `x86_64-unknown-linux-gnu`), los 22 esquemas MCP en `/home/administrador/.gemini/antigravity/mcp/zword/`, el catálogo completo de 171 operaciones de `zword-mcp` y pruebas empíricas sobre formatos binarios.

---

## 1. Configuración real instalada e *import root*

Configuración activa en `/home/administrador/.gemini/config/mcp_config.json`:

- **Servidor**: `/home/administrador/.local/bin/zword-mcp` (CLI complementaria en `/home/administrador/.local/bin/zword`).
- **Store**: `/home/administrador/zword/store` (actualmente **vacío**, 0 binarios importados en `list_store`).
- **Import root**: `/home/administrador/zword/samples` (actualmente **vacío**).
  - **Restricción clave**: NO está activado `--allow-path-open`. Por tanto, `zword` solo abrirá archivos ubicados **dentro de `/home/administrador/zword/samples/`** (rutas relativas o absolutas dentro de ese directorio; el confinamiento rechaza escapes fuera del root). Los ejecutables copiados solo en `binaries/` deberán copiarse también a `/home/administrador/zword/samples/` para analizarlos vía MCP.
- **Modo de herramientas**: `--tools compact` — expone **22 herramientas directas** y permite descubrir y ejecutar las **171 totales** mediante `discover_tools` + `invoke_read_tool` (si `readOnlyHint: true`) o `invoke_tool` (resto).
- **Funciones deshabilitadas por defecto en esta config**:
  - Depuración en vivo (`debug_*`): requiere `--enable-debugger`.
  - Escritura de binarios parcheados (`patch_write`): requiere `--patch-output-dir`.

> **Regla de operación de `zword`**: casi todas las herramientas *one-call* importan un archivo al pasar `path` en el primer uso (no es obligatorio llamar antes a `import_artifact`). Si una operación devuelve `status: "preparing"`, repetir la llamada o subir `budget_ms` (por defecto `2000` ms). Todo lo inferido (pseudocódigo, límites de funciones, xrefs) se separa explícitamente de los bytes observados; un resultado `partial` o lista vacía nunca prueba ausencia.

---

## 2. Inventario de herramientas útiles para un juego antiguo

### A. Herramientas directas (22 en modo `compact`)

| Categoría | Herramienta | Uso principal |
| :--- | :--- | :--- |
| **Store e ingesta** | `list_store` | Lista binarios, sweeps e índices ya guardados en el store. |
| | `import_artifact` | Importa un archivo bajo el *import root* y devuelve `binary_id`, tipo, arquitectura, `entry` e `image_base`. |
| | `inspect_artifact` | Inspecciona cabeceras (`include_headers: true` para PE completo), secciones, slices o miembros de contenedores (ZIP/ISO/XDVDFS/XBE). |
| **Descubrimiento y código** | `list_functions` | Enumera funciones por dirección sin necesitar sweep (`named_only`, `from`, `limit` hasta 256). |
| | `find_function` | Busca funciones, imports, thunks o símbolos de datos por nombre (`contains`, `ignore_case`). |
| | `function_at` | Devuelve la función (o `data_symbol`) que contiene una dirección virtual hex. |
| | `decompile` | Decompila por `name`, `address`, `entry: true` o `export`. `instruction_limit` + `instruction_address` + `immediates: true` añaden bytes y constantes decimales. |
| | `read_decompilation` | Relee páginas de pseudocódigo guardado por `binary_id` + `address` + `artifact_id`. |
| | `instructions_at` | Decodifica hasta 64 instrucciones secuenciales con bytes originales y offsets de archivo (útil para huecos). |
| **Cadenas y patrones** | `find_string` | Busca texto (ASCII/UTF-8/UTF-16LE) y las funciones/sitios (`sites`) que lo referencian; soporta `decompile_rows`. |
| | `search_instructions` | Busca patrones de instrucciones (`call ->CreateFileW`, `mov r32, imm`, etc.) en x86-64, i386 y AArch64. |
| | `search_constants` | Busca constantes por valor (`0x...`/decimal) o nombre conocido (`crc32`, `zlib`, `aes_sbox`, etc.; `list: true` las enumera). |
| **Grafo y referencias** | `xrefs` | Todas las referencias de código y datos hacia un símbolo o dirección (`decompile_rows`, `with_target`). |
| | `callers` / `callees` | Llamadores y llamados directos (llamadas, tail-jumps, slots de importación). |
| | `caller_args` | Infiere los valores pasados en el argumento `arg` (1..32) en cada sitio de llamada. |
| **C++ / Metadatos / Emulación** | `read_class` | Detalle de una clase C++ (bases, vtables, slots, constructores) por nombre o dirección. |
| | `metadata` | Metadatos Objective-C/Swift (solo Mach-O). |
| | `emulate_function` | Ejecuta una función sobre el IR levantado con argumentos/buffers/stubs (**solo x86-64 y AArch64**). |
| **Meta-herramientas** | `discover_tools` | Busca entre las 171 herramientas (`query` por palabras, o sin `query` para paginar todas; `name` exacto devuelve el esquema completo). |
| | `invoke_read_tool` / `invoke_tool` | Invoca herramientas ocultas (`invoke_read_tool` solo las `readOnlyHint: true`; `invoke_tool` cualquiera). |

### B. Herramientas ocultas clave (`discover_tools` → `invoke_tool` / `invoke_read_tool`)

- **PE específico (Windows)**:
  - `read_pe_imports` (`ro`), `read_pe_delay_imports` (`ro`), `read_pe_exports` (`ro`): tablas de imports, delay-imports y exports con offsets y VA.
  - `read_pe_resources` (`ro`): árbol de recursos PE (`.exe`/`.dll`/`.mui`) con `decode: true` para **string tables, message tables, version info, manifests, dialogs y menus**, además de volcado hex (`hex_offset`/`hex_length`).
- **Búsqueda y lectura de datos / bytes**:
  - `search_strings`: pagina o filtra **todas** las cadenas indexadas (sin exigir referencias).
  - `search_bytes`: busca patrones hex con comodines (`??`, nibbles `4?`) en memoria mapeada, archivo completo (`scope: "file"`) o sección.
  - `resolve_data`: inspecciona símbolos o direcciones de datos y sigue punteros hasta 4 saltos.
  - `read_native_bytes` / `read_artifact_bytes` (`ro`): lee bytes crudos por VA o por offset de archivo.
- **Flujo de datos e inspección fina**:
  - `value_origin` / `value_uses`: flujo de datos hacia atrás/adelante dentro de una función (`arg:N`, `target`, `return`, `param:N`, `result`).
  - `function_coverage`: cuantifica cobertura de bytes ejecutables atribuidos a funciones.
  - `list_classes`: enumera clases C++ (RTTI + heurística `vtable_store`).
- **Sweep completo (análisis durable en segundo plano)**:
  - `prepare_binary` / `preparation_status` (`ro`): preconstruye índices de funciones, xrefs y strings.
  - `start_sweep` → `sweep_job_status` (`ro`) / `cancel_sweep`: decompila todo el binario en segundo plano de forma reanudable.
  - `find_functions`, `read_sweep_page` (`ro`), `read_sweep_ranges` (`ro`), `read_pinned_function` (`ro`), `read_decompilation_diagnostics` (`ro`): consultan resultados y huecos del sweep.
- **Documentación, tipos, símbolos e interop**:
  - `annotate` / `annotations` / `define_function`: guarda nombres de funciones, variables locales, globales, comentarios, notas, tags y nuevos inicios de función (aparecen automáticamente en `decompile`/`xrefs`).
  - `define_types` / `apply_type` / `types` / `remove_types`: define `struct`/`union`/`enum`/`typedef` con ABI real (incluye x86 32-bit, Win64, SysV, AArch64, ARM32) y los aplica al pseudocódigo.
  - `load_debug_info`: carga PDB (PE) o DWARF (ELF) locales bajo el *import root*.
  - `interop_import` / `interop_export` / `i64_inspect` (`ro`): importa/exporta anotaciones con IDA (`.idc`, `.map`, IDAPython, `.i64`), Ghidra (XML/script) y CSV.
- **Firmas, parches, comparación y emulación avanzada**:
  - `emulate_until`: emula hasta alcanzar una dirección `until` y vuelca registros/memoria (**solo x86-64/AArch64**).
  - `apply_signatures` / `signature_matches`: identifica funciones estáticas de librería (**solo x86-64/AArch64**).
  - `diff_binaries`: compara dos versiones del binario (x86-64, i386, AArch64).
  - `assemble`, `patch`, `patches`, `patch_preview`, `patch_write`: parcheo y diff de pseudocódigo (**solo x86-64/AArch64**; `patch_write` deshabilitado en la config actual).
- **Contenedores, consolas clásicas y bytecode** (si el juego no fuera PE estándar):
  - `materialize_member`: extrae miembros de ZIP, ISO 9660, Xbox XDVDFS, APK/IPA/IPSW al store.
  - PlayStation 1/2 y Xbox: análisis nativo de **Xbox XBE**, **PS-X EXE (MIPS-I)**, **PS2 R5900 ELF32**, además de `scan_ps_tim`/`decode_ps_tim` (texturas TIM→PNG), `scan_ps_vag`/`decode_ps_vag` y `inspect_xa_audio`/`decode_xa_audio` (audio→WAV).
  - Bytecode gestionado: familias `cil_*` (.NET PE), `jvm_*` (Java), `dex_*` (Android), `wasm_*` (WebAssembly).

---

## 3. Formatos binarios, arquitecturas y limitaciones críticas

Verificado empíricamente con `zword 0.2.4`:

| Formato / Arquitectura | Estado en `zword` | Qué funciona | Limitaciones importantes |
| :--- | :--- | :--- | :--- |
| **PE32+ (`x86_64`), ELF / Mach-O (`x86_64`, `AArch64`)** | **Soporte completo** | Todo: decompilación, strings, xrefs, sweep, emulación, firmas de librerías, RTTI/clases, tipos, `diff_binaries`, `assemble`/`patch`. | `debug_*` y `patch_write` requieren flags extra en `mcp_config.json`. |
| **PE32 (`i386`, 32-bit Windows — típico juego retro de PC)** | **Soporte alto (estático)** | `inspect_artifact`, `decompile`, `list_functions`, `find_function`, `find_string`, `search_strings`, `xrefs`, `callers`/`callees`, `caller_args`, `search_instructions`, `search_constants`, `search_bytes`, `read_pe_imports`/`exports`/`resources`, `start_sweep`, `annotate`, `define_types`/`apply_type`, `load_debug_info` (PDB), `diff_binaries`. | **No soportado en `i386`**: `emulate_function`/`emulate_until`, `apply_signatures`, `assemble`/`patch` (ni siquiera `bytes`/`fill`), y `find_string_references` (usar `find_string` en su lugar). MSVC RTTI en `list_classes` está orientado a PE x64. |
| **Win16 `NE` (`x86_16`, Windows 3.x / OS/2)** | **Soporte parcial** | `inspect_artifact`, `decompile` (linealizado por segmentos de 64 KiB, ej. `0x10000`), `xrefs`, `sweep-prepare`, `instructions_at`, `search_bytes` (`scope: "file"`). | Sin `find_string`, `search_strings`, `search_instructions`, emulación ni parches. Algunas formas 16-bit (como `retf`) salen como `__unknown_continuation()`. |
| **DOS 16-bit puro (`MZ` sin PE/NE) y `.COM`** | **No soportado** | Ningún análisis nativo (`MZ` puro falla con `Unknown MS-DOS file`; `.COM` da `kind: "unknown"`). | Solo lectura/búsqueda cruda de bytes (`read_artifact_bytes` / `search_bytes` con `scope: "file"`). Requeriría herramienta externa (Ghidra/radare2/IDA). |
| **DOS/Win9x 32-bit `LE` (DOS/4GW) y OS/2 `LX`** | **No soportado** | `inspect_artifact` parsea la cabecera en `legacy_executable`, pero marca `image_status: "unsupported"`. | No desensambla ni decompila. |
| **ARM32 (ELF/PE/Mach-O)** | **Parcial** | Decompilación, `list_functions`, `xrefs` de control, `start_sweep`. | Sin emulación, sin `search_instructions`, sin referencias de datos en `find_string`. |
| **Consolas (`XBE`, `PS-X EXE`, `PS2 R5900`) y Bytecode (`CIL`, `JVM`, `DEX`, `WASM`)** | **Soportado** | Decompilación, sweeps dedicados y (en PS1) extracción de TIM/VAG/CD-XA. | Sin emulación ni `apply_signatures`. |

> **Nota sobre ejecutables empaquetados / comprimidos (UPX, SecuROM, SafeDisc, etc.)**: si el juego es PE32 pero está empaquetado/ofuscado, el análisis estático solo verá el *stub* del desempaquetador y casi ninguna cadena/import real; habrá que verificar primero entropía/secciones/imports en `inspect_artifact` y `read_pe_imports`.

---

## 4. Checklist de pruebas paso a paso para evaluar `zword`

Ejecutar en orden una vez copiado el ejecutable principal (y DLLs relevantes) dentro de `/home/administrador/zword/samples/`:

1. **Preparación e importación**
   - [ ] Verificar con `list_store` el estado inicial.
   - [ ] Llamar a `import_artifact(path="<archivo_en_samples>")` y anotar `binary_id`, `kind`, `architecture`, `entry`, `image_base`.
   - [ ] Llamar a `inspect_artifact(binary_id=..., include_headers=true)` para revisar secciones (nombres sospechosos tipo UPX, permisos RWX), cabeceras PE y si detecta PDB local.
   - [ ] Si es un contenedor (ZIP/ISO/XDVDFS), listar miembros con `inspect_artifact` y extraer el ejecutable con `invoke_tool("materialize_member", ...)`.

2. **Superficie del binario (imports, exports y recursos PE)**
   - [ ] Invocar `invoke_read_tool("read_pe_imports", {"binary_id": ...})` para identificar APIs del motor (DirectDraw/Direct3D/DirectSound/DirectInput, OpenGL, SDL, WinMM, GDI, `CreateFileA/W`, etc.) y comprobar si el binario está desempaquetado.
   - [ ] Invocar `invoke_read_tool("read_pe_exports", {"binary_id": ...})` (especialmente en DLLs).
   - [ ] Invocar `invoke_read_tool("read_pe_resources", {"binary_id": ..., "decode": true})` para extraer tablas de cadenas, menús, diálogos, versión y manifiesto.

3. **Cadenas y pistas de alto nivel**
   - [ ] Probar `find_string(binary_id=..., text="<término del juego/error/.dat/.wav>", ignore_case=true, decompile_rows=2)`.
   - [ ] Probar `invoke_tool("search_strings", {"binary_id": ..., "limit": 64})` para muestrear el catálogo general de cadenas (ASCII y UTF-16LE) y detectar nombres de niveles, archivos de datos, comandos o mensajes de depuración.
   - [ ] Si el binario fuera Win16 NE o fallara el índice de strings, usar `invoke_tool("search_bytes", {"binary_id": ..., "scope": "file", ...})`.

4. **Inventario de funciones y cobertura**
   - [ ] Llamar a `list_functions(binary_id=..., limit=64)` (y repetir si devuelve `preparing`) para comprobar cuántas funciones descubre automáticamente.
   - [ ] Llamar a `invoke_tool("function_coverage", {"binary_id": ...})` para evaluar qué porcentaje del código ejecutable queda cubierto o sin decodificar.
   - [ ] Probar `find_function(binary_id=..., name="WinMain", contains=true, ignore_case=true)` o buscar un import clave (ej. `CreateWindowExA`, `CreateFileA`).

5. **Decompilación y verificación byte a byte**
   - [ ] Decompilar el punto de entrada con `decompile(binary_id=..., entry=true, instruction_limit=24, immediates=true)`.
   - [ ] Decompilar 2–3 funciones reales del juego encontradas vía `find_string` (usando `instruction_address` desde `sites[0]`) y evaluar legibilidad del pseudocódigo, tipos inferidos, confianza (`confidence`) y si requiere paginación (`next_call` / `read_decompilation`).
   - [ ] Si hay clases C++, probar `invoke_tool("list_classes", {"binary_id": ...})` y `read_class`.

6. **Referencias cruzadas, grafo de llamadas y flujo de datos**
   - [ ] Llamar a `callers` sobre un import clave (p. ej. apertura de archivos o inicialización gráfica) con `decompile_rows=2`.
   - [ ] Llamar a `callees` sobre la función principal de carga o bucle principal.
   - [ ] Llamar a `xrefs` sobre una cadena o dirección global relevante.
   - [ ] Probar `caller_args` (ej. `arg: 1` en llamadas a carga de recursos) e `invoke_tool("value_origin", ...)` para verificar si reconstruye rutas/constantes pasadas como argumentos.
   - [ ] Probar `search_constants` (p. ej. `name: "crc32"` o `value` de una resolución/magic) y `search_instructions` (si es x86-64/i386/AArch64).

7. **Anotaciones y tipos (flujo iterativo de ingeniería inversa)**
   - [ ] Probar `invoke_tool("annotate", ...)` renombrando una función y una variable local, y confirmar que `decompile` refleja los nombres al instante.
   - [ ] Probar `invoke_tool("define_types", ...)` + `invoke_tool("apply_type", ...)` con una estructura sencilla del juego y comprobar si el pseudocódigo sustituye desplazamientos `*(T*)(p + 0x...)` por `p->campo`.

8. **Emulación (condicional a arquitectura)**
   - [ ] **Solo si es `x86_64` o `AArch64`**: elegir una función pura pequeña (checksum, decodificador de cadenas, hash) y probar `emulate_function` (y `invoke_tool("emulate_until", ...)` si aplica) con `args` y `builtin_stubs: true`.
   - [ ] **Si es `i386` (32-bit PE) o `x86_16` (NE)**: registrar explícitamente el rechazo esperado (`status: "unsupported"`) sin perder tiempo intentando forzar emulación.

9. **Sweep completo en segundo plano**
   - [ ] Lanzar `invoke_tool("start_sweep", {"binary_id": ...})` y monitorizar con `invoke_read_tool("sweep_job_status", {"binary_id": ..., "sweep_id": ..., "wait_ms": 5000})`.
   - [ ] Inspeccionar métricas finales (`complete`, `partial`, `failed`, `unsupported`), revisar huecos con `invoke_read_tool("read_sweep_ranges", ...)` y probar búsqueda sobre el sweep con `invoke_tool("find_functions", ...)`.
   - [ ] Probar `invoke_tool("interop_export", {"binary_id": ..., "format": "csv"})` para validar la portabilidad del trabajo anotado.
