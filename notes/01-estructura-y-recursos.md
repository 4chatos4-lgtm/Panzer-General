# Triage estructural y recursos de `PG_original.EXE` (Panzer General, 1996)

Análisis estructural estático realizado con `zword` sobre el ejecutable original **`PG_original.EXE`** (`binary_id: 96db78216109671980eed3d683c732b48fbfb38154269e29adb9df24f1a4582b`), centrado exclusivamente en la arquitectura del juego, sus recursos, su interfaz Win32/WinG y sus subsistemas principales.

---

## 1. Arquitectura binaria y metadatos PE

Datos observados mediante `inspect_artifact(include_headers=true)` y `function_coverage`:

- **Formato / Arquitectura**: PE32 (`0x014c`, `i386`, 32-bit), subsistema Windows GUI (`3.10`), `image_base: 0x400000`, `entry: 0x591016` (`WinMainCRTStartup`).
- **Compilación**: MSVC 2.x (linker `2.55`), timestamp COFF `829116083` (10 de abril de 1996), registro de depuración CodeView `NB10` apuntando a `C:\pmac\Source\pwin.pdb` (junto con entradas `misc` y `fpo`; no hay PDB presente).
- **Lenguaje y framework interno**: C++ compilado con MSVC (`__thiscall` sobre `ecx`, excepciones SEH y RTTI/tipo `.?AVhException@@`). El prefijo `pmac` de la ruta PDB, los códigos de comando de 4 caracteres embebidos en el menú (`#file`, `#new `, `#undo`, `#endt`, etc.) y las clases con prefijo `h` (`hPalette`, `hNativeOffScreenCanvas`, `hNativePane`, `hFont`, `hWinSound`, `hWinMovie`) evidencian una capa de portabilidad multiplataforma Mac/Windows sobre la que corre el motor del juego.
- **Tabla de thunks incrementales (ILT)**: la sección `.text` comienza en `0x401000` con una tabla de saltos `jmp rel32` de 5 bytes (`e9 ...`), típica del enlazado incremental de MSVC. Además, hay bloques contiguos de thunks de importación (`jmp dword ptr [iat]`, `ff 25 ...`), por ejemplo en `0x552f4e`–`0x552f6b` (`WING32.dll`; `0x552f6c` ya es relleno `0xcc`) y `0x59aa2a`–`0x59ac58`.
- **Cobertura del índice de funciones (`list_functions` / `function_coverage`)**:
  - **8.259 funciones** descubiertas (solo **8 nombradas** por thunks de importación: las 5 funciones de `WING32.dll`, `RtlUnwind`, `GetOpenFileNameA` y `GetSaveFileNameA`).
  - `1.678.424` bytes ejecutables en `.text`, con `545.522` bytes no alcanzados por flujo de control directo (`unreached_executable_bytes`: relleno, datos en línea o código alcanzado solo por tablas virtuales / llamadas indirectas).

### Mapa de secciones PE

| Sección | VA inicio | Tamaño memoria | Tamaño archivo | Offset archivo | Permisos | Contenido principal |
| :--- | :--- | ---: | ---: | ---: | :--- | :--- |
| `.text` | `0x401000` | 1.678.424 B | 1.678.424 B | `0x400` | R-X | Tabla ILT (`0x401000`), lógica del juego, framework `h*`, CRT y thunks IAT |
| `.bss` | `0x59b000` | 181.692 B | 0 B | `0x0` | RW- | Variables globales no inicializadas (buffers de estado del motor) |
| `.rdata` | `0x5c8000` | 128.321 B | 128.321 B | `0x19a200` | R-- | Datos de solo lectura, textos históricos de escenarios/campañas |
| `.data` | `0x5e8000` | 68.584 B | 68.584 B | `0x1b9800` | RW- | Cadenas del motor, rutas de archivos, textos de interfaz, globales |
| `.idata` | `0x5f9000` | 4.618 B | 4.618 B | `0x1ca400` | RW- | Tabla de importaciones (6 DLLs, 179 funciones) |
| `.rsrc` | `0x5fb000` | 154.968 B | 154.968 B | `0x1cb800` | R-- | Recursos Win32 (menú, 1.178 cadenas, iconos y cursores) |
| `.reloc` | `0x621000` | 93.230 B | 93.230 B | `0x1f1600` | R-- | Reubicaciones base |

---

## 2. Inventario de importaciones, exportaciones y recursos PE

### A. Importaciones y exportaciones (`read_pe_imports`, `read_pe_delay_imports`, `read_pe_exports`)

- **Exportaciones**: 0 (`records: []`).
- **Delay-load imports**: 0 (`records: []`).
- **Importaciones ordinarias**: **179 funciones en 6 DLLs**:

| DLL | Total | Funciones clave y rol en el motor |
| :--- | ---: | :--- |
| `USER32.dll` | 67 | Ciclo de ventana y entrada: `RegisterClassA`, `CreateWindowExA`, `DefWindowProcA`, `GetMessageA`, `PeekMessageA`, `TranslateMessage`, `DispatchMessageA`, `BeginPaint`, `EndPaint`, `SetTimer`, `KillTimer`, `GetAsyncKeyState`, `GetKeyState`, `GetCursorPos`, `SetCapture`, `LoadMenuA`, `LoadStringA`, `LoadCursorA`, `LoadIconA`, `DrawTextA`, `MessageBoxA`, gestión completa de menús (`EnableMenuItem`, `CheckMenuItem`, `ModifyMenuA`, `AppendMenuA`). |
| `KERNEL32.dll` | 62 | E/S, configuración, memoria y CRT: `CreateFileA`, `ReadFile`, `WriteFile`, `SetFilePointer`, `OpenFile`, `_lread`, `_hread`, `_llseek`, `_lclose`, `GetPrivateProfileStringA` (lectura de `PG.INI`), `GlobalAlloc`/`GlobalLock`/`GlobalReAlloc`/`GlobalMemoryStatus`, `VirtualAlloc`, `FindResourceA`/`LoadResource`/`LockResource`, `GetVersionExA`, `OutputDebugStringA`, `Sleep`. |
| `GDI32.dll` | 29 | Paleta de 256 colores, fuentes y dibujo 2D: `CreatePalette`, `SelectPalette`, `RealizePalette`, `GetSystemPaletteEntries`, `GetSystemPaletteUse`, `GetPaletteEntries`, `BitBlt`, `PatBlt`, `CreateCompatibleDC`, `CreateCompatibleBitmap`, `GetDIBits`, `CreateFontA`, `GetTextExtentPointA`, `GetTextMetricsA`, `MoveToEx`, `LineTo`, `Rectangle`, `GdiFlush`. |
| `WINMM.dll` | 14 | Multimedia (audio PCM, MIDI, vídeo MCI y reloj): `mciSendCommandA`, `mciSendStringA`, `mciGetErrorStringA`, `waveOutOpen`, `waveOutPrepareHeader`, `waveOutWrite`, `waveOutUnprepareHeader`, `waveOutReset`, `waveOutClose`, `waveOutGetVolume`, `waveOutSetVolume`, `waveOutGetDevCapsA`, `waveOutGetNumDevs`, `timeGetTime`. |
| `WING32.dll` | 5 | Motor de *offscreen DIB* acelerado de Microsoft WinG (8 bits paletizado): `WinGRecommendDIBFormat`, `WinGCreateDC`, `WinGCreateBitmap`, `WinGSetDIBColorTable`, `WinGBitBlt`. |
| `comdlg32.dll` | 2 | Diálogos estándar de archivo para guardar/cargar partidas: `GetOpenFileNameA`, `GetSaveFileNameA`. |

### B. Recursos PE (`read_pe_resources`, `decode: true`)

Total de **86 entradas** en `.rsrc` (idioma `1033`, `en-US`):

| Tipo de recurso | Cantidad | Detalle relevante |
| :--- | ---: | :--- |
| `RT_MENU` | 1 | **`MAINMENU`** (53 ítems en 4 menús desplegables): **`&File#file`** (*New/Open/Save/Save Game As, Create/Review/Active Dossiers, About, Org Table, Exit*), **`&Edit#edit`** (*Cut/Copy/Paste/Delete, Undo Move, Settings*), **`&Game#game`** (*End Turn, Finish AI Now, Pause/Resume, Preferences, Autoscroll, Slow Combat Messages*) y **`&Window#wind`** (*Reconnaissance, Information, Strategy Map, Forces Review, Casualties, Deploy Units, Purchase Units, History, Intelligence, Show/Hide/Tile Command Panels, Maximize Game Windows*). |
| `RT_STRING` | 76 bloques | **1.178 cadenas** en total: bloque `63` (ID `1004`: filtro de diálogo `All Files|*.*|Scenarios|*.scn|Maps|*.set|`) y bloques `313`–`387` (IDs `5000`–`6176`, encabezados por `Narrator Strings` con los textos históricos de briefings de campaña/escenarios para los frentes occidental, africano y oriental). |
| `RT_GROUP_CURSOR` / `RT_CURSOR` | 3 / 3 | Cursores personalizados: **`PURCHASE`**, **`TARGCUR.CUR`** (mira/objetivo táctico) y **`WATCH.CUR`** (reloj de espera), 308 B cada uno. |
| `RT_GROUP_ICON` / `RT_ICON` | 1 / 2 | Icono principal **`AACEICON`** con dos tamaños de 4 bpp: `32x32` (744 B) y `16x16` (296 B). |

> No existen recursos `RT_DIALOG` ni `RT_BITMAP` en `.rsrc`: la interfaz gráfica del juego se dibuja directamente sobre ventanas personalizadas cargando archivos `.bmp`/`.dat` externos desde disco.

---

## 3. Cadenas clave del motor y archivos de datos

`search_strings` indexa **8.340 cadenas** en `PG_original.EXE`. Las búsquedas combinadas con `find_string` y `search_strings` revelan la organización completa de datos y subsistemas:

- **Configuración y directorios de recursos** (`.data`, referenciados en `0x4d95e9` y `0x4db065`):
  - `.\PG.INI` (`0x5f46a8`), `c:\ace.ini` (`0x5f0400`)
  - Subdirectorios: `Data` (`0x5f44e8`), `Data2` (`0x5f44c4`), `Scenario` (`0x5efcdc`), `Music` (`0x5f44cc`), `Voice` (`0x5f44e0`), `Movies` (`0x5f44d8`)
- **Archivos de datos y formatos del juego**:
  - **Equipamiento y combate**: `panzequp.eqp` (`0x5f1530` → **`0x49013b`**; en el índice inicial sin `define_function`, su cuerpo quedaba absorbido bajo el stub `0x490129`), `CombatA.dat` (`0x5f53e4` → `0x514d4b`).
  - **Gráficos, arte y tablas**: `Art.dat` (`0x5f44b8` → `0x4db065`), `TileArt.dat` (`0x5f44a8`), `splash.dat` (`0x5e8ecc`), `frames.dat` (`0x5f28cc`), `Arrow.tdb` (`0x5e94a0`), `Flag.tdb` (`0x5e94ac`), `Scenario.tdb` (`0x5e94b8`), `PntInfo.tdb` (`0x5e94c8`), paleta `a-mapal.bmp` (`0x5f0798` → `0x47b900`) y **215 referencias `.bmp`** para botones, paneles y controles de interfaz (`axisup.bmp`, `alliedup.bmp`, `okup.bmp`, `aRecOn.bmp`, etc.).
  - **Escenarios y partidas guardadas**: `GAME038.SCN` (`0x5f47ec` → `0x4db065`), filtro `*.scn`/`*.set` (`0x5fd35c`), guardado automático de emergencia `Panic.sav` (`0x5f45bc`) y partidas `.SAV` (`SavedGameFile` en `0x5f5dac`, extensión `.SAV` en `0x5f5dc8`).
  - **Audio y vídeo**: `Sounds.dat` (`0x5f44f0` → `0x4db065`), `Track%d.mid` (`0x5f5d34` → `0x53aac0`), `01BD.wav` (`0x5eb738` → `0x46391a`), `.wav` (`0x5f6b6c` → `0x57847d`), ` -- MCI_OPEN\n` / ` -- MCI_PLAY\n` (`0x5f6c44`/`0x5f6c34` → `0x5792a5`), `Error Playing Movie (%d)` (`0x5f32cc` → `0x4c307d`).
- **Trazas de clases C++ del framework (`::` y `hWin*`)**:
  - `hPalette::ClearSystemPalette()` (`0x5f6108` → **`0x54520e`**, vía ILT `0x401a5f`; en el índice inicial de `zword` quedaba absorbida bajo el bucle de copia previo en `0x54519f`) y `hPalette::NativeCreate()` (`0x5f6148` → `0x545486`).
  - `hNativeOffScreenCanvas::PrepareOffscreenDib()` (`0x5f6198` → `0x548eba`).
  - `hNativePane::OpenDC()` (`0x5f6d14` → `0x583cb7`).
  - `hFont::NativeCreate()`, `GetFontHeight()`, `GetStringHeight()`, `GetStringWidth()` (`0x5f651c`–`0x5f65c0` → `0x5694f8`, `0x5697db`, `0x56987c`, `0x569927`).
  - `hWinSound` (`0x5f6b58` → `0x5782a5`) y `hWinMovie` (`0x5f6c28` → `0x578d48`).
- **Lógica táctica, campaña y mapa**:
  - Memoria de mapa: `\nNo Memory For groupData8\n` / `groupData16` (`0x5f1588`/`0x5f1564` → `0x49078a`), `\nNo Memory For dataMapArray[%d]\n` (`0x5f160c` → `0x490cec`).
  - Equipamiento: `Equipment (%d):  %10s, ` y `prestigeValue: %4d  prestigeMultiple: %4d  shape:  %4d  animShape: %4d\n` (`0x5f065c`/`0x5f0458` → `0x478f58`).
  - Combate, clima, victoria y campaña: `attacks the %s.\r` (`0x497c16`), `Defensive Artillery` (`0x4973af`, `0x52a1c3`), `TODAY'S WEATHER` / `TOMORROW'S WEATHER` (`0x4aa9ed`), `Weather: %s` (`0x45f0f0`), `MAJOR VICTORY`/`MINOR VICTORY`/`ALLIED VICTORY` (`0x4169db`, `0x51a469`), decisiones de prestigio en campaña (`0x41284f`), compra/despliegue de unidades (`0x505832`, `0x46d290`) y comandos de barra táctica (`0x4ad5df`, `0x51e4ba`).

---

## 4. Mapa de 15 funciones candidatas de alto valor

Todas las direcciones virtuales han sido verificadas contra `PG_original.EXE` mediante `callers`, `callees`, `find_string`, `function_at` y/o `decompile`:

| # | Dirección VA | Subsistema | Rol identificado | Evidencia principal en `zword` |
| :-: | :--- | :--- | :--- | :--- |
| 1 | **`0x591016`** | Arranque CRT | `WinMainCRTStartup` (PE entry) | Punto de entrada PE; prepara argumentos de línea de comandos, llama a `GetStartupInfoA`, `GetModuleHandleA` y transfiere control a **`0x57cbc0`**. |
| 2 | **`0x57cbc0`** | Arranque Win32 | **`WinMain`** | Único destino de entrada de usuario desde `0x591016`; firma de 4 parámetros (`hInstance`, `hPrevInstance`, `lpCmdLine`, `nCmdShow`), comprueba `OSVERSIONINFOA` (`GetVersionExA`). |
| 3 | **`0x57ce40`** | Ventana Win32 | Registro de clase de ventana | Rellena `WNDCLASSA` local y llama a `RegisterClassA`. |
| 4 | **`0x57cda6`** | Bucle principal | Bucle / despacho de mensajes Win32 | Llama a `GetMessageA`, `TranslateMessage`, `DispatchMessageA` y gestiona atajo `WM_KEYDOWN` (`0x100`) / `VK_RETURN` (`0x0d`). |
| 5 | **`0x584310`** | Ventana Win32 | **`WndProc`** principal | Firma de 4 argumentos (`hwnd`, `uMsg`, `wParam`, `lParam`), 54 callees distintos en `callees` (147 sitios de llamada; 62 llamadas con argumentos inferidos en `decompile`), único llamador real de `BeginPaint` junto con `DefWindowProcA`. |
| 6 | **`0x548eba`** | Gráficos WinG | `hNativeOffScreenCanvas::PrepareOffscreenDib()` | Referencia literal del método (`0x5f6198`), llama a `WinGRecommendDIBFormat` y configura `BITMAPINFOHEADER` a 8 bpp (256 colores). |
| 7 | **`0x54893b`** | Gráficos WinG | Creación de superficie *offscreen* WinG | Llama a `WinGCreateDC` y `WinGCreateBitmap` (junto con **`0x54ced0`** que coordina `WinGRecommendDIBFormat`, `WinGCreateDC`, `WinGCreateBitmap` y `WinGSetDIBColorTable`; en el índice inicial `0x54ced0` quedaba absorbida por `next_start` tras el *deleting destructor* `0x54ce80`). |
| 8 | **`0x54a1dc`** | Gráficos WinG | Blitting principal a pantalla | Llama a `WinGBitBlt` y `BitBlt` (rutinas hermanas de volcado: `0x54ae80` y `0x56d607`). |
| 9 | **`0x545486`** | Paleta 256 colores | `hPalette::NativeCreate()` | Referencia literal (`0x5f6148`) + `CreatePalette`; complementa a **`0x54520e`** (`hPalette::ClearSystemPalette()`, vía ILT `0x401a5f`, `CreatePalette` + `RealizePalette`; absorbida inicialmente tras el bucle de copia en `0x54519f`). |
| 10 | **`0x4d95e9`** | Configuración / FS | Inicialización de rutas y `PG.INI` | Llama a `GetPrivateProfileStringA` con `.\PG.INI` y referencia las carpetas `Data`, `Data2`, `Scenario`, `Music`, `Voice`, `Movies` (complementada por **`0x4db065`** que verifica `Art.dat`, `Sounds.dat`, `GAME038.SCN`). |
| 11 | **`0x49013b`** | Datos de unidades | Cargador de `panzequp.eqp` | Única referencia a `panzequp.eqp` (`0x5f1530`, prólogo SEH en `0x49013b`; ojo: `0x490129`–`0x49013a` es solo un stub previo de 18 B que devuelve `1` y absorbía el cuerpo antes de `define_function(0x49013b)`). Relacionada con **`0x478f58`** (volcado de atributos `prestigeValue`, `shape`, `animShape`, `ARTILLERY`). |
| 12 | **`0x49078a`** | Mapa / Escenario | Reserva de estructuras del mapa | Referencia `No Memory For groupData8` y `groupData16` (`0x5f1588`/`0x5f1564`), y llama a **`0x490cec`** (`No Memory For dataMapArray[%d]`). |
| 13 | **`0x497c16`** | Combate / Lógica | Ejecución / registro de ataque entre unidades | Método `__thiscall` con la cadena `attacks the %s.\r` (vecina a **`0x4973af`** `Defensive Artillery` y **`0x514d4b`** carga de `CombatA.dat`). |
| 14 | **`0x4169db`** | Reglas / Campaña | Evaluación de condición de victoria | Referencia `ALLIED VICTORY`, `MAJOR VICTORY`, `MINOR VICTORY`, `VICTORY` (enlazada con **`0x51a469`** informe final/prestigio y **`0x41284f`** ramificación de campaña por prestigio). |
| 15 | **`0x53aac0`** | Audio / Vídeo | Reproductor de música MIDI (`Track%d.mid`) | Formatea `Track%d.mid` y coordina el controlador MCI (**`0x53a87e`** con `mciSendCommandA`; absorbida inicialmente tras el *setter* de 1 byte en `0x53a85a`). Subsistemas hermanos: **`0x54efb5`** (audio PCM `waveOutOpen`/`waveOutWrite`), **`0x5782a5`** (`hWinSound`, `mciSendStringA` para `.wav`) y **`0x578d48`** / **`0x4c307d`** (`hWinMovie`, `MCI_OPEN`/`MCI_PLAY`). |

### Funciones adicionales útiles para profundizar

- **`0x4ad5df`**: despacho de tooltips/comandos del panel táctico (clima, suministros, música, unidades aéreas/superficie, compra).
- **`0x4aa9ed`** / **`0x45f0f0`**: pronóstico y estado del clima (`TODAY'S WEATHER`, `TOMORROW'S WEATHER`, `Weather: %s`).
- **`0x587b88`** / **`0x5880f8`**: diálogos nativos de abrir/guardar partida (`GetOpenFileNameA` / `GetSaveFileNameA`, `.SAV`).
- **`0x583cb7`**: `hNativePane::OpenDC()` (gestión de contextos GDI en paneles del juego).

> **Advertencia para decompilación (`@decompiler`)**: evitar tratar **`0x59aa2a`** como función de usuario (son thunks `jmp dword ptr [iat]` contiguos que `zword` agrupa bajo `RtlUnwind`), y tener en cuenta que las direcciones entre **`0x401000`–`0x404xxx`** son entradas de 5 bytes de la tabla ILT (`jmp rel32`) que redirigen a la función real más adelante en `.text`. Igualmente, **`0x552db0`** tiene un pequeño prólogo seguido de un bloque de thunks de importación que `zword` absorbe en su rango inferido.
