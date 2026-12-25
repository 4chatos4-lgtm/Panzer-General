#include "mini_libc.h"
#ifndef INT_MIN
#define INT_MIN  INT32_MIN
#define INT_MAX  INT32_MAX
#define UINT_MAX UINT32_MAX
#define SHRT_MIN INT16_MIN
#define SHRT_MAX INT16_MAX
#define USHRT_MAX UINT16_MAX
#define UCHAR_MAX UINT8_MAX
#endif
