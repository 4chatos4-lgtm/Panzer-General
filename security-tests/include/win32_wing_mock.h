/**
 * @file win32_wing_mock.h
 * @brief Tipos Win32/WinG portables y API de *mocks* deterministas y sanitizador de memoria/handles.
 *
 * @details Proporciona definiciones compatibles con Win32/WinG (1994–1996) para compilar y
 * verificar estática y dinámicamente los archivos C de `decompiled/` en Linux x86-64 sin
 * depender de cabeceras Windows ni `libc6-dev`. Las implementaciones residen en `mem_guard_rt.c`
 * y `ubsan_rt.c`.
 */
#ifndef WIN32_WING_MOCK_H
#define WIN32_WING_MOCK_H

#include "mini_libc.h"

typedef uint8_t   BYTE;
typedef uint16_t  WORD;
typedef uint32_t  DWORD;
typedef int32_t   LONG;
typedef int32_t   INT;
typedef uint32_t  UINT;
typedef int32_t   BOOL;
typedef uint16_t  ATOM;
typedef uint32_t  COLORREF;
typedef uintptr_t WPARAM;
typedef intptr_t  LPARAM;
typedef intptr_t  LRESULT;

typedef void       *LPVOID;
typedef const void *LPCVOID;
typedef char       *LPSTR;
typedef const char *LPCSTR;
typedef BYTE       *LPBYTE;
typedef DWORD      *LPDWORD;

typedef void *HANDLE;
typedef void *HINSTANCE;
typedef void *HMODULE;
typedef void *HWND;
typedef void *HDC;
typedef void *HBITMAP;
typedef void *HGDIOBJ;
typedef void *HPALETTE;
typedef void *HFONT;
typedef void *HICON;
typedef void *HCURSOR;
typedef void *HBRUSH;
typedef void *HMENU;
typedef void *HGLOBAL;

#define TRUE  1
#define FALSE 0
#define INVALID_HANDLE_VALUE ((HANDLE)(intptr_t)-1)
#define HFILE_ERROR          (-1)
#define MAX_PATH             260

/* Calling convention compatibility macros for Linux x86-64 compilation */
#define WINAPI
#define APIENTRY
#define CALLBACK
#define PASCAL
#define __stdcall
#define __cdecl
#define __thiscall
#define __fastcall

/* WinG / GDI Bitmap structures */
#define BI_RGB       0U
#define BI_RLE8      1U
#define BI_BITFIELDS 3U
#define DIB_RGB_COLORS 0U
#define DIB_PAL_COLORS 1U
#define SRCCOPY      0x00CC0020U

typedef struct tagRGBQUAD {
    BYTE rgbBlue;
    BYTE rgbGreen;
    BYTE rgbRed;
    BYTE rgbReserved;
} RGBQUAD;

typedef struct tagBITMAPINFOHEADER {
    DWORD biSize;
    LONG  biWidth;
    LONG  biHeight;
    WORD  biPlanes;
    WORD  biBitCount;
    DWORD biCompression;
    DWORD biSizeImage;
    LONG  biXPelsPerMeter;
    LONG  biYPelsPerMeter;
    DWORD biClrUsed;
    DWORD biClrImportant;
} BITMAPINFOHEADER;

typedef struct tagBITMAPINFO {
    BITMAPINFOHEADER bmiHeader;
    RGBQUAD          bmiColors[1];
} BITMAPINFO;

typedef struct tagPALETTEENTRY {
    BYTE peRed;
    BYTE peGreen;
    BYTE peBlue;
    BYTE peFlags;
} PALETTEENTRY;

typedef struct tagLOGPALETTE {
    WORD         palVersion;
    WORD         palNumEntries;
    PALETTEENTRY palPalEntry[1];
} LOGPALETTE;

typedef struct tagRECT {
    LONG left;
    LONG top;
    LONG right;
    LONG bottom;
} RECT;

typedef struct tagPOINT {
    LONG x;
    LONG y;
} POINT;

typedef struct tagPAINTSTRUCT {
    HDC  hdc;
    BOOL fErase;
    RECT rcPaint;
    BOOL fRestore;
    BOOL fIncUpdate;
    BYTE rgbReserved[32];
} PAINTSTRUCT;

typedef struct tagMSG {
    HWND   hwnd;
    UINT   message;
    WPARAM wParam;
    LPARAM lParam;
    DWORD  time;
    POINT  pt;
} MSG;

typedef struct tagOSVERSIONINFOA {
    DWORD dwOSVersionInfoSize;
    DWORD dwMajorVersion;
    DWORD dwMinorVersion;
    DWORD dwBuildNumber;
    DWORD dwPlatformId;
    char  szCSDVersion[128];
} OSVERSIONINFOA;

/** @brief Categoría de recurso rastreado por `mem_guard_rt.c`. */
typedef enum {
    RES_HEAP_ALLOC = 1,
    RES_WING_DC    = 2,
    RES_WING_BMP   = 3,
    RES_GDI_DC     = 4,
    RES_GDI_PAL    = 5,
    RES_FILE       = 6
} ResKind;

/** @brief Resumen acumulado de eventos UBSan, fallos de memoria y fugas de recursos. */
typedef struct {
    int total_ub_events;
    int total_fault_events;
    int total_double_frees;
    int total_invalid_frees;
    int total_invalid_handles;
    int leaked_allocs;
    int leaked_handles;
} SanitizerReport;

/** @brief Reinicia el estado global del sanitizador (asignaciones, handles, fallos y UBSan). */
void   san_reset(void);
/**
 * @brief Obtiene una instantánea de los contadores actuales del sanitizador.
 * @param out Puntero a la estructura `SanitizerReport` destino.
 */
void   san_get_report(SanitizerReport *out);
/**
 * @brief Imprime por salida estándar el resumen de eventos y fugas de una suite.
 * @param suite_name Nombre descriptivo de la suite ejecutada.
 */
void   san_print_summary(const char *suite_name);

/**
 * @brief Reserva un bloque alineado contra una página de guarda final `PROT_NONE` (estilo *Electric Fence*).
 * @param size Tamaño solicitado en bytes.
 * @param tag Etiqueta identificativa para diagnóstico de fugas.
 * @return Puntero al bloque protegido o `NULL` si falla `mmap` o se llena la tabla.
 */
void  *guard_alloc(size_t size, const char *tag);
/**
 * @brief Libera un bloque de `guard_alloc` marcando sus páginas `PROT_NONE` para atrapar *use-after-free*.
 * @param ptr Puntero devuelto previamente por `guard_alloc` (o `NULL`).
 */
void   guard_free(void *ptr);
/**
 * @brief Consulta el tamaño útil registrado de un bloque activo de `guard_alloc`.
 * @param ptr Puntero a consultar.
 * @return Tamaño en bytes o `0` si el puntero no corresponde a un bloque activo.
 */
size_t guard_alloc_size(void *ptr);

/** @brief Firma de función de prueba ejecutable bajo captura de señales hardware. */
typedef void (*TestFn)(void *ctx);
/**
 * @brief Ejecuta @p fn bajo captura de `SIGSEGV`, `SIGBUS`, `SIGFPE` y `SIGILL`.
 * @param fn Callback de prueba a invocar.
 * @param ctx Contexto opaco reenviado a @p fn.
 * @param case_name Nombre del caso para el registro de fallos.
 * @return `0` si finaliza sin fallo hardware, o el número de señal capturada.
 */
int    san_run_protected(TestFn fn, void *ctx, const char *case_name);

/**
 * @brief Devuelve el número total de traps UBSan capturados desde el último reinicio.
 * @return Conteo acumulado de eventos UBSan.
 */
int    ubsan_get_count(void);
/** @brief Reinicia a cero el contador global de eventos UBSan. */
void   ubsan_reset_count(void);

/**
 * @brief Simula `WinGRecommendDIBFormat` rellenando un encabezado *top-down* 8 bpp `BI_RGB`.
 * @param pFormat Estructura `BITMAPINFO` destino.
 * @return `TRUE` si @p pFormat es válido; `FALSE` si es `NULL`.
 */
BOOL     mock_WinGRecommendDIBFormat(BITMAPINFO *pFormat);
/**
 * @brief Simula `WinGCreateDC` registrando un handle rastreado `RES_WING_DC`.
 * @return Handle `HDC` simulado o `NULL`.
 */
HDC      mock_WinGCreateDC(void);
/**
 * @brief Simula `WinGCreateBitmap` validando dimensiones y reservando píxeles con `guard_alloc`.
 * @param hdc Handle `HDC` WinG válido.
 * @param pHeader Cabecera `BITMAPINFO` de configuración (8 bpp, 1 plano).
 * @param ppBits Salida opcional del puntero a píxeles.
 * @return Handle `HBITMAP` rastreado o `NULL` ante parámetros inválidos.
 */
HBITMAP  mock_WinGCreateBitmap(HDC hdc, const BITMAPINFO *pHeader, void **ppBits);
/**
 * @brief Simula `WinGSetDIBColorTable` acotando índices al rango `[0..255]`.
 * @param hdc Handle `HDC` WinG.
 * @param StartIndex Índice inicial.
 * @param NumberOfEntries Número de entradas a copiar.
 * @param pColors Tabla origen `RGBQUAD`.
 * @return Número de entradas copiadas.
 */
UINT     mock_WinGSetDIBColorTable(HDC hdc, UINT StartIndex, UINT NumberOfEntries, const RGBQUAD *pColors);
/**
 * @brief Simula `WinGGetDIBColorTable` leyendo entradas acotadas del DC WinG.
 * @param hdc Handle `HDC` WinG.
 * @param StartIndex Índice inicial.
 * @param NumberOfEntries Número de entradas a leer.
 * @param pColors Búfer destino `RGBQUAD`.
 * @return Número de entradas copiadas.
 */
UINT     mock_WinGGetDIBColorTable(HDC hdc, UINT StartIndex, UINT NumberOfEntries, RGBQUAD *pColors);
/**
 * @brief Simula `WinGBitBlt` validando handles y dimensiones no negativas.
 * @param hdcDest DC destino.
 * @param nXOriginDest X destino.
 * @param nYOriginDest Y destino.
 * @param nWidthDest Ancho destino.
 * @param nHeightDest Alto destino.
 * @param hdcSrc DC origen.
 * @param nXOriginSrc X origen.
 * @param nYOriginSrc Y origen.
 * @return `TRUE` si los parámetros son válidos; `FALSE` en caso contrario.
 */
BOOL     mock_WinGBitBlt(HDC hdcDest, int nXOriginDest, int nYOriginDest, int nWidthDest, int nHeightDest,
                         HDC hdcSrc, int nXOriginSrc, int nYOriginSrc);
/**
 * @brief Simula `WinGStretchBlt` validando handles y dimensiones positivas.
 * @param hdcDest DC destino.
 * @param nXOriginDest X destino.
 * @param nYOriginDest Y destino.
 * @param nWidthDest Ancho destino.
 * @param nHeightDest Alto destino.
 * @param hdcSrc DC origen.
 * @param nXOriginSrc X origen.
 * @param nYOriginSrc Y origen.
 * @param nWidthSrc Ancho origen.
 * @param nHeightSrc Alto origen.
 * @return `TRUE` si los parámetros son válidos; `FALSE` en caso contrario.
 */
BOOL     mock_WinGStretchBlt(HDC hdcDest, int nXOriginDest, int nYOriginDest, int nWidthDest, int nHeightDest,
                             HDC hdcSrc, int nXOriginSrc, int nYOriginSrc, int nWidthSrc, int nHeightSrc);
/**
 * @brief Simula `DeleteDC` marcando el handle como cerrado en la tabla de rastreo.
 * @param hdc Handle `HDC` a liberar.
 * @return `TRUE` si el handle era válido y estaba activo; `FALSE` en caso contrario.
 */
BOOL     mock_DeleteDC(HDC hdc);
/**
 * @brief Simula `DeleteObject` liberando el búfer de píxeles asociado (si existe) y cerrando el handle.
 * @param hobj Handle GDI/WinG a destruir.
 * @return `TRUE` si el handle era válido; `FALSE` en caso contrario.
 */
BOOL     mock_DeleteObject(HGDIOBJ hobj);
/**
 * @brief Simula `SelectObject` asociando @p hobj al DC @p hdc.
 * @param hdc Handle `HDC` válido.
 * @param hobj Objeto GDI a seleccionar.
 * @return Objeto previamente seleccionado o `NULL`.
 */
HGDIOBJ  mock_SelectObject(HDC hdc, HGDIOBJ hobj);
/**
 * @brief Simula `CreatePalette` validando versión `0x0300` y registrando un handle `RES_GDI_PAL`.
 * @param plpal Puntero a `LOGPALETTE`.
 * @return Handle `HPALETTE` rastreado o `NULL`.
 */
HPALETTE mock_CreatePalette(const LOGPALETTE *plpal);
/**
 * @brief Simula `GlobalAlloc` mediante `guard_alloc` (con soporte de `GMEM_ZEROINIT`).
 * @param uFlags Banderas Win32 (`0x0040` = `GMEM_ZEROINIT`).
 * @param dwBytes Tamaño a reservar en bytes.
 * @return Handle `HGLOBAL` protegido o `NULL`.
 */
HGLOBAL  mock_GlobalAlloc(UINT uFlags, size_t dwBytes);
/**
 * @brief Simula `GlobalLock` devolviendo el puntero directo al bloque.
 * @param hMem Handle `HGLOBAL`.
 * @return Puntero al bloque de memoria.
 */
LPVOID   mock_GlobalLock(HGLOBAL hMem);
/**
 * @brief Simula `GlobalUnlock` comprobando que @p hMem no sea `NULL`.
 * @param hMem Handle `HGLOBAL`.
 * @return `TRUE` si @p hMem es distinto de `NULL`.
 */
BOOL     mock_GlobalUnlock(HGLOBAL hMem);
/**
 * @brief Simula `GlobalFree` invocando `guard_free`.
 * @param hMem Handle `HGLOBAL` a liberar.
 * @return Siempre `NULL`.
 */
HGLOBAL  mock_GlobalFree(HGLOBAL hMem);

#endif /* WIN32_WING_MOCK_H */
