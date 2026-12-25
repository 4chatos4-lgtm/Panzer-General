# Informe técnico de decompilación del motor de Panzer General (1996) con `zword` v0.2.4

Evaluación empírica de la calidad del decompilador `zword` v0.2.4 sobre dos ejecutables **PE32 i386** reales compilados con **Microsoft Visual C++ 2.x (1994–1996)**:

- **`WING32.DLL`** (`bb1f552e2525e784b61d2fe0ca23f3402adec05aa5f92f4c1dfbea3966a84cbb`, 12.800 B, `ImageBase = 0x20000000`, `entry = 0x20001000`, linker `2.23`, 1994): librería gráfica Microsoft WinG (10 funciones exportadas + 2 backends).
- **`PG_original.EXE`** (`96db78216109671980eed3d683c732b48fbfb38154269e29adb9df24f1a4582b`, 2.135.040 B, `ImageBase = 0x400000`, `entry = 0x591016`, linker `2.55`, 1996): binario principal de **Panzer General** para Windows 95, escrito en C++ sobre el framework **HCL/ACE** (*Halestorm Class Library*, compartido con *Allied General*).

Archivos C reconstruidos y documentados en español:
- [wing32_api.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/wing32_api.c) — Decompilación completa de `WING32.DLL` (`DllMain`, las 10 funciones exportadas, el backend nativo Win95/NT y los thunks Win32s UT16).
- [winmain_and_loop.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/winmain_and_loop.c) — Arranque completo `WinMainCRTStartup` (`0x591016`) → `WinMain` (`0x57cbc0`), `hPalette::ClearSystemPalette` (`0x401a5f` → `0x54520e`), registro/creación de ventana (`0x57ce40`, `0x5838d6`), bucles `GetMessageA`/`PeekMessageA` (`0x57cda6`, `0x468320`) y `WndProc` principal (`0x584310`).
- [game_subsystems.c](file:///home/administrador/Documentos/zword-game-decompile/decompiled/game_subsystems.c) — Cinco subsistemas reales del motor: carga y estructura de `PANZEQUP.EQP` (`0x49013b`, `0x478f58`) + `MAPNAMES.STR` (`0x490500`), estadísticas `SCENSTAT.BIN` (`0x5303df`), superficies y blitting WinG (`0x548eba`, `0x54ced0`, `0x548c35`, `0x56d607`), resolución táctica de combate 1d20 (`0x5299d2`) y audio/vídeo `WINMM` (`0x56446b`, `0x53a87e`, `0x5794a1`).

---

## 1. Métricas cuantitativas de decompilación (`zword decompile --detail full`)

Se ejecutó `zword decompile --detail full` sobre **23 funciones clave** de ambos binarios para medir cobertura de instrucciones, estado del IR/SSA, confianza mínima y artefactos no modelados:

| Dirección | Función / Subsistema | `status` | `ssa_status` | `min_conf` | Bloques | Insns (exact / part / opq) | `unknown` | `unmodeled` |
| :--- | :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: |
| `0x20001000` | `WING32!DllMain` | `partial` | `partial` | `low` | 23 | 139 (118 / 21 / 0) | 22 | 0 |
| `0x200016ac` | `WING32!WinGCreateHalftonePalette` | `partial` | `partial` | `low` | 12 | 98 (89 / 9 / 0) | 11 | 0 |
| `0x20002004` | `WING32!WinGCreateHalftoneBrush` (NT) | `partial` | `partial` | `low` | 22 | 111 (105 / 6 / 0) | 8 | 0 |
| `0x591016` | `WinMainCRTStartup` | `partial` | `partial` | `low` | 19 | 101 (87 / 14 / 0) | 9 | 0 |
| `0x57cbc0` | `WinMain` | **`complete`** | **`complete`** | `medium` | 15 | 81 (73 / 8 / 0) | **0** | 0 |
| `0x57ce40` | `HCL_RegisterWindowClass` (`RegisterClassA`) | **`complete`** | **`complete`** | `medium` | 8 | 63 (56 / 7 / 0) | **0** | 0 |
| `0x57cda6` | `HCL_App_ProcessMessage` (`GetMessageA`) | **`complete`** | **`complete`** | `medium` | 11 | 44 (40 / 4 / 0) | **0** | 0 |
| `0x468320` | `HCL_FlushInputMessages` (`PeekMessageA`) | **`complete`** | **`complete`** | `medium` | 6 | 31 (29 / 2 / 0) | **0** | 0 |
| `0x5838d6` | `HCL_CreateMainWindow` (`CreateWindowExA`) | `partial` | `partial` | `low` | 20 | 217 (189 / 28 / 0) | 20 | 0 |
| `0x584310` | `HCL_MainWndProc` (`WndProc` principal) | `partial` | `partial` | `low` | 172 | 917 (811 / 104 / 2) | 64 | **44** |
| `0x49013b` | `PG_LoadEquipmentDB` (`panzequp.eqp`) | `partial` | `partial` | `low` | 14 | 315 (277 / 38 / 0) | 32 | 0 |
| `0x478f58` | `PG_DumpEquipmentDB` (volcado 450 equipos) | `partial` | `partial` | `medium` | 14 | 194 (186 / 8 / 0) | 2 | 0 |
| `0x490500` | `PG_LoadMapNames` (`mapnames.str`) | `partial` | `partial` | `low` | 6 | 69 (59 / 10 / 0) | 9 | 0 |
| `0x5303df` | `PG_LoadScenarioStats` (`scenstat.bin`) | `partial` | `partial` | `low` | 16 | 127 (112 / 15 / 0) | 8 | 0 |
| `0x54893b` | `hNativeOffScreenCanvas::Create` (WinG) | `partial` | `partial` | `low` | 7 | 120 (103 / 17 / 0) | 16 | 0 |
| `0x548eba` | `hNativeOffScreenCanvas::PrepareOffscreenDib` | `partial` | `partial` | `low` | 18 | 191 (177 / 14 / 0) | 14 | 0 |
| `0x54ced0` | `WinG_InitDibSurface` (DIB + paleta) | `partial` | `partial` | `low` | 32 | 261 (248 / 13 / 0) | 14 | 0 |
| `0x56d607` | `HCL_BlitSurface` (`WinGBitBlt`/`BitBlt`) | `partial` | `partial` | `low` | 19 | 215 (190 / 25 / 0) | 11 | 0 |
| `0x5299d2` | `PG_ResolveCombatFire` (1d20 + supresión) | `partial` | `partial` | `low` | 60 | 422 (410 / 10 / 2) | 9 | **2** |
| `0x527417` | `PG_ExecuteCombat` (`RUGGED DEFENSE!`) | `partial` | `partial` | `low` | 409 | 2.391 (2.216 / 168 / 7) | 89 | **19** |
| `0x56446b` | `PG_GetWaveOutVolumePercent` (`waveOutOpen`) | **`complete`** | **`complete`** | `medium` | 8 | 59 (54 / 5 / 0) | **0** | 0 |
| `0x5794a1` | `hWinMovie::Open` (`mciSendCommandA` AVI) | **`complete`** | **`complete`** | `low` | 6 | 150 (139 / 11 / 0) | **0** | 0 |
| `0x53a87e` | `PG_MidiPlayTrack` (`mciSendCommandA` MIDI) | **`complete`** | **`complete`** | `medium` | 12 | 115 (105 / 10 / 0) | **0** | 0 |

**Balance cuantitativo**: 7 de las 23 funciones alcanzaron **`status=complete` y `unknown_count=0`** con pseudocódigo C prácticamente listo para leer; en el resto, el porcentaje de instrucciones renderizadas exactamente oscila entre el **85 % y el 97 %** (por ejemplo, `2.216 / 2.391 = 92,7 %` incluso en la función gigante de combate `0x527417` de 9,5 KB).

---

## 2. Evaluación detallada por dimensión técnica

### 2.1. Recuperación de prototipos y convenciones de llamada (`__stdcall`, `__cdecl`, `__thiscall`)

**Fortalezas sobresalientes**:
- `zword` incorpora una biblioteca de prototipos Win32 sólida para `KERNEL32.dll`, `USER32.dll`, `GDI32.dll` y `WINMM.dll`. Cuando no hay efectos opacos previos en la pila, distingue con gran precisión entre `__stdcall` (limpieza por el llamado, ej. `FindWindowA`, `GetVersionExA`, `RegisterClassA`, `GetMessageA`, `PeekMessageA`, `waveOutOpen`, `mciSendCommandA`), `__cdecl` (limpieza por el llamador, ej. `wsprintfA` en `0x578170` y `0x5794a1`) y **`__thiscall` de MSVC** (puntero `this` en `ecx`, ej. `sub_57cda6(uint32_t ecx)`, `sub_53a87e(uint32_t ecx)`, `sub_5794a1(uint32_t ecx)`).
- En funciones limpias (`0x57cbc0`, `0x57ce40`, `0x57cda6`, `0x468320`, `0x56446b`, `0x5794a1`, `0x53a87e`), los argumentos empujados a la pila se absorben íntegramente dentro de las llamadas (`RegisterClassA(&local_2c)`, `PeekMessageA(&local_20, 0, 0x100, 0x108, 1)`, `mciSendCommandA(0, 0x803, 0x2200, v3)`).

**Limitaciones concretas**:
- **Thunks de DLLs menos comunes (`WING32.dll`)**: en `PG_original.EXE`, las 5 funciones de `WING32.dll` se llaman mediante thunks `jmp dword ptr [iat]` (`0x552f4e..0x552f66`). `zword` identifica el nombre (`WinGCreateDC`, `WinGCreateBitmap`, `WinGBitBlt`, `WinGSetDIBColorTable`, `WinGRecommendDIBFormat`), pero al carecer de prototipo integrado y ver un salto de cola (`tail`), informa `the callee 0x552f54's returns are not understood (tail)` y **pierde el efecto de pila**, contaminando todas las llamadas posteriores (`0x54893b`, `0x548eba`, `0x54ced0`, `0x56d607`).
- **Llamadas virtuales C++ (`call dword ptr [eax+off]`)**: muy frecuentes en el framework HCL (`0x5838d6`, `0x584310`, `0x54893b`, `0x56d607`). Al no conocer si el método virtual limpia argumentos (`ret N` de `__thiscall`), `zword` marca la llamada como opaca (`an indirect call with no evidence of who removes its arguments`) y degrada el seguimiento de `esp`/`ebp` a partir de ese punto.

### 2.2. Variables locales y reconstrucción de estructuras

**Fortalezas**:
- **Propagación automática de tipos Win32 desde prototipos**: sin necesidad de PDB ni anotaciones manuales, `zword` infirió y declaró localmente `OSVERSIONINFOA local_a8` (con acceso simbólico a `local_a8.dwOSVersionInfoSize` y `local_a8.dwPlatformId` en `0x57cbc0`), `MSG local_24` / `local_20` (en `0x57cda6` y `0x468320`) y `WNDCLASSA local_2c` / `local_38` (en `0x57ce40`, `0x5782a5`, `0x578d48`).
- **Síntesis automática de estructuras de pila desconocidas**: cuando una dirección de pila se pasa a APIs sin tipo completo en su catálogo, `zword` agrupa los accesos contiguos en estructuras sintéticas limpias:
  - En `0x56446b`, sintetizó `struct s_56446b_1` con los desplazamientos exactos de `WAVEFORMATEX` (`field_0=1`, `field_2=1`, `field_4=0x2b11`, `field_8=0x2b11`, `field_c=1`, `field_e=8`, `field_10=0`).
  - En `0x5794a1`, sintetizó `struct s_5794a1_1` (`MCI_ANIM_OPEN_PARMS`, 32 B) y `struct s_5794a1_2` (`MCI_ANIM_WINDOW_PARMS`, 16 B).

**Debilidades**:
- **Colapso a aritmética cruda tras contaminación de pila**: tan pronto como aparece un solo efecto opaco (un funclet SEH, un `idiv`, un `rep stosd` o una llamada virtual), todas las variables locales restantes pasan a expresarse como `*(uint32_t*)(unknown_ebp_548ed6 - 0x40c)`, perdiendo el nombrado `local_X` y la propagación de argumentos.
- **Arrays globales de estructuras (stride no potencia de 2)**: `zword` conserva fielmente la optimización de MSVC para el stride de 56 bytes (`((i << 3) - i) * 8 + 0x5aca70` en `0x49013b` y `0x478f58`) y de 14 bytes (`((i << 3) - i) * 2` en `0x5303df`), lo cual permite reconstruir el layout exacto de `EquipmentRecord` (`0x38` B), aunque no lo colapsa automáticamente en `g_equipment[i].campo`.

### 2.3. Tablas de salto (`switch`)

**Limitación sistemática verificada en 4 funciones**: `zword` v0.2.4 **no resuelve las tablas de salto de MSVC 2.x en i386** (ni simples ni de doble indirección), emitiendo `__jump_indirect(...)` y truncando el grafo de flujo de control (CFG) en esos puntos:

1. **`HCL_MainWndProc` (`0x584310`) — Tabla doble (byte → dword)**:
   ```c
   // Pseudocódigo emitido por zword en 0x584310:
   if (*(uint32_t*)(esp - 0x1ac) <= 0xf) {
       __jump_indirect(*(uint32_t*)((uint32_t)*(uint8_t*)(*(uint32_t*)(esp - 0x1ac) + 0x58613b) * 4 + 0x586117));
   }
   ```
   Como consecuencia, los 8 manejadores reales de `WM_CREATE` (`0x584379`), `WM_DESTROY` (`0x584668`), `WM_MOVE` (`0x585194`), `WM_SIZE` (`0x584f04`), `WM_ACTIVATE` (`0x584821`), `WM_SETFOCUS` (`0x584763`), `WM_PAINT` (`0x5845cc`) y `WM_CLOSE` (`0x584671`) quedaron fuera del CFG inferido de `0x584310`.
2. **`PG_DumpEquipmentDB` (`0x478f58`) — Dos tablas simples**: `0x479128` (18 clases de unidad `0..0x11`) y `0x479222` (4 tipos de objetivo `0..3`).
3. **`PG_LoadScenarioStats` (`0x5303df`) — Tabla simple**: `0x5305ac` (4 niveles de dificultad `0..3`).
4. **`PG_ExecuteCombat` (`0x527417`) — Tabla simple**: `0x52775c` (4 modos de enfrentamiento `0..3`).
5. **`WING32!WinGCreateDC` (`0x200011f0`) — Despacho por tabla global**: `__jump_indirect(*(uint32_t*)(g_20003074 * 4 + 0x2000502c))`.

### 2.4. Fallos, bugs y artefactos específicos observados en `zword` v0.2.4

#### A. Bug en el parser PE con secciones `.bss` de MSVC 2.23 (`WING32.DLL`)
En `WING32.DLL`, la cabecera de sección `.bss` (`characteristics = 0xd0000080`, `IMAGE_SCN_CNT_UNINITIALIZED_DATA`) contiene `raw_offset = 0` y `raw_size = 2560`. El cargador de PE de `zword` valida solapamientos de archivo usando `raw_size` sin ignorar secciones con `raw_offset == 0`, por lo que `pe-exports` y `pe-imports` fallan con:
```json
{"status":"malformed","diagnostic":"overlapping PE file mappings"}
```
**Impacto en cascada**: aunque `decompile --assume-entry` sigue funcionando sobre las direcciones de `.text`, `zword` no carga los nombres ni prototipos de los 25 imports de `WING32.DLL` (`GDI32`/`KERNEL32`/`USER32`), degradando todas las llamadas a APIs Win32 dentro de `WING32.DLL` a `sub_200021xx(/* unknown arguments */)` con pérdida de pila.

#### B. Instrucciones x86-32 no modeladas en el lifter IR (`__opaque`)
Verificado byte a byte con `zword instructions-at`:

| Instrucción x86-32 | Bytes | Dirección verificada | Mensaje emitido por `zword` |
| :--- | :--- | :--- | :--- |
| `idiv ecx` / `idiv ebx` | `f7 f9` / `f7 fb` | `0x529a97`, `0x529f02`, `0x527b7e`, `0x527cce`, `0x527dc2`, `0x52827d` | `__opaque("instruction or operand form is not modeled for 32-bit x86", memory)` |
| `stosd` | `ab` | `0x20001346` (`WING32.DLL`) | `__opaque("instruction or operand form is not modeled for 32-bit x86", memory)` |
| `rep stosd` | `f3 ab` | `0x20001476` (`WING32.DLL`), `0x545239` (`PG_original.EXE`) | `__opaque("atomic or repeat prefix semantics are not modeled", memory)` |

Especialmente relevante en lógica de juegos: `idiv` (división entera con signo) aparece constantemente en fórmulas de combate (`(2 * delta - 8) / 5 + 4` en `0x529a97`), porcentajes y geometría hexagonal, y cada aparición tienta `ebp`/`esp` para el resto del bloque.

#### C. *Funclets* de desenrollado SEH C++ y helpers del CRT MSVC 2.x
MSVC 2.x implementa la destrucción de objetos locales C++ mediante *funclets* al final de cada función que reciben el marco de pila implícitamente en `ebp` (por ejemplo, `0x4904db`, `0x4905ef`, `0x530663`, `0x5863df`, `0x548b80`). Además, `__chkstk` (`0x58f50c`, reserva de pilas > 4 KiB en `0x4d7066` y `0x5303df`) y `memset` (`0x58f2ac` en `0x49013b`) reciben argumentos en `eax`.
`zword` rechaza ambos patrones como fuera de convención estándar:
- `the callee 0x4904db reads ebp at entry, outside the 32-bit conventions`
- `the callee 0x58f50c reads eax at entry, outside the 32-bit conventions`

Dado que casi todas las funciones C++ no triviales de `PG_original.EXE` instalan un marco SEH (`fs:[0]`), este patrón es la **principal causa de degradación de `status=complete` a `status=partial`** en el binario.

#### D. Límites de funciones no divididos (*speculative / next_start*)
El índice estático de `PG_original.EXE` descubrió **8.259 funciones**, dejando **545.522 bytes** de `.text` sin explorar directamente. Varias funciones reales invocadas indirectamente o precedidas por pequeños *funclets* SEH/getters quedaron absorbidas dentro del rango `extent: "next_start"` de la función anterior:

| Dirección atribuida por `find-string`/`callers` | Contenido real en esa dirección | Prólogo real (`55 8b ec`) encontrado |
| :--- | :--- | :--- |
| `0x467d66` (rango hasta `0x46850c`) | Wrapper de 17 insns | **`0x468320`** (`HCL_FlushInputMessages`, `PeekMessageA`) |
| `0x490129` (rango hasta `0x4904db`) | Getter de 3 líneas (`return 1`) | **`0x49013b`** (`PG_LoadEquipmentDB`, `panzequp.eqp`) |
| `0x4904db` (rango hasta `0x4905ef`) | Funclet SEH de `0x49013b` | **`0x490500`** (`PG_LoadMapNames`, `mapnames.str`) |
| `0x54ce80` (rango hasta `0x54d4xx`) | Deleting destructor de 5 líneas | **`0x54ced0`** (`WinG_InitDibSurface`, `WinGCreateDC`) |
| `0x53a85a` (rango hasta `0x53aa..`) | Setter de 1 byte (`ecx[0x31f]=arg`) | **`0x53a87e`** (`PG_MidiPlayTrack`, `mciSendCommandA`) |

**Solución práctica verificada**: cuando `decompile <función>` devuelve un stub minúsculo pero `find-string`/`callers` reporta `sites` más adelante, localizar el prólogo `55 8b ec` inmediatamente anterior al `site` y ejecutar `zword decompile <binary_id> 0x... --assume-entry` recupera la función real completa de forma inmediata.

#### E. Seguimiento transparente de la tabla ILT de enlace incremental (`0x401000+`)
Un punto muy positivo de `zword`: `PG_original.EXE` fue enlazado con tabla incremental de saltos (`0x401a5f: jmp near 0x54520e`, `0x401b5e: jmp near 0x4d7066`). Al pedir `decompile 0x401a5f`, `zword` sigue automáticamente el thunk y decompila el cuerpo real en `0x54520e` sin exigir un paso manual extra.

---

## 3. Conclusión sobre legibilidad y aptitud de `zword` en juegos Win32 de 1996

- **Veredicto general**: `zword` v0.2.4 es **muy eficaz** para ingeniería inversa estática rápida sobre juegos Win32 `i386` de mediados de los años 90. En menos de unos segundos por consulta permite trazar el arranque completo (`WinMainCRTStartup` → `WinMain` → `WndProc`), localizar todos los subsistemas reales mediante `callers` + `find-string`, recuperar estructuras Win32 (`OSVERSIONINFOA`, `WNDCLASSA`, `MSG`, `WAVEFORMATEX`) y reconstruir algoritmos complejos como la tabla de combate 1d20 de Panzer General (`0x5299d2`) o el formato binario de `PANZEQUP.EQP` (`0x49013b` + `0x478f58`).
- **Principales áreas de mejora detectadas para MSVC 2.x / i386**:
  1. Ignorar secciones `IMAGE_SCN_CNT_UNINITIALIZED_DATA` con `PointerToRawData == 0` en el validador de solapamientos PE (`WING32.DLL`).
  2. Modelar `idiv`, `stosd` y `rep stosd`/`rep movsd` en el lifter `i386` para evitar la contaminación masiva de `unknown_esp_*`/`unknown_ebp_*`.
  3. Reconocer *funclets* SEH de MSVC (`ebp`-relativos) y `__chkstk` (`eax`-relativo) como preservadores del marco de pila, más prototipos estándar de `WING32.dll`.
  4. Resolver tablas de salto MSVC 2.x simples y de doble indirección (`byte` → `dword`) en sentencias `switch`.
