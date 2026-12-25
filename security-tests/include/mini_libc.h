#ifndef MINI_LIBC_H
#define MINI_LIBC_H

/* Freestanding x86_64-linux-gnu minimal libc & stdint declarations for GCC 15 cc1
 * (used when libc6-dev headers are absent, linking dynamically against libc.so.6).
 */

typedef signed char        int8_t;
typedef unsigned char      uint8_t;
typedef short              int16_t;
typedef unsigned short     uint16_t;
typedef int                int32_t;
typedef unsigned int       uint32_t;
typedef long               int64_t;
typedef unsigned long      uint64_t;
typedef long               intptr_t;
typedef unsigned long      uintptr_t;
typedef unsigned long      size_t;
typedef long               ssize_t;
typedef long               ptrdiff_t;

#if !defined(__cplusplus) && (!defined(__STDC_VERSION__) || __STDC_VERSION__ < 202311L)
typedef _Bool bool;
#define true  1
#define false 0
#endif

#ifndef NULL
#define NULL ((void *)0)
#endif

#define INT8_MIN   (-128)
#define INT8_MAX   127
#define UINT8_MAX  255U
#define INT16_MIN  (-32768)
#define INT16_MAX  32767
#define UINT16_MAX 65535U
#define INT32_MIN  (-2147483647 - 1)
#define INT32_MAX  2147483647
#define UINT32_MAX 4294967295U
#define INT64_MIN  (-9223372036854775807L - 1L)
#define INT64_MAX  9223372036854775807L
#define UINT64_MAX 18446744073709551615UL

#define offsetof(type, member) __builtin_offsetof(type, member)

typedef __builtin_va_list va_list;
#define va_start(ap, last) __builtin_va_start(ap, last)
#define va_end(ap)         __builtin_va_end(ap)
#define va_arg(ap, type)   __builtin_va_arg(ap, type)

/* Memory / string functions from libc.so.6 */
extern void  *memcpy(void *dst, const void *src, size_t n);
extern void  *memmove(void *dst, const void *src, size_t n);
extern void  *memset(void *s, int c, size_t n);
extern int    memcmp(const void *s1, const void *s2, size_t n);
extern size_t strlen(const char *s);
extern int    strcmp(const char *s1, const char *s2);
extern int    strncmp(const char *s1, const char *s2, size_t n);
extern int    strcasecmp(const char *s1, const char *s2);
extern char  *strcpy(char *dst, const char *src);
extern char  *strncpy(char *dst, const char *src, size_t n);
extern char  *strcat(char *dst, const char *src);
extern char  *strchr(const char *s, int c);
extern char  *strrchr(const char *s, int c);
extern char  *strstr(const char *haystack, const char *needle);

/* Allocation from libc.so.6 */
extern void *malloc(size_t size);
extern void *calloc(size_t nmemb, size_t size);
extern void *realloc(void *ptr, size_t size);
extern void  free(void *ptr);

/* Formatting / stdio from libc.so.6 */
typedef struct _IO_FILE FILE;
extern FILE *stdout;
extern FILE *stderr;
extern int printf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
extern int fprintf(FILE *stream, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
extern int snprintf(char *str, size_t size, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
extern int vsnprintf(char *str, size_t size, const char *fmt, va_list ap);
extern int sprintf(char *str, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
extern int fflush(FILE *stream);

/* mmap / mprotect for electric-fence guard pages (Linux x86-64 constants) */
#define PROT_NONE   0x0
#define PROT_READ   0x1
#define PROT_WRITE  0x2
#define MAP_PRIVATE   0x02
#define MAP_ANONYMOUS 0x20
#define MAP_FAILED    ((void *)-1)

extern void *mmap(void *addr, size_t length, int prot, int flags, int fd, int64_t offset);
extern int   munmap(void *addr, size_t length);
extern int   mprotect(void *addr, size_t len, int prot);

/* Signals & sigsetjmp for catching hardware faults in defensive tests */
#define SIGILL   4
#define SIGABRT  6
#define SIGBUS   7
#define SIGFPE   8
#define SIGSEGV 11
#define SA_NODEFER 0x40000000

typedef struct {
    uint64_t val[16];
} sigset_t;

struct sigaction {
    void (*sa_handler)(int);
    uint64_t sa_flags;
    void (*sa_restorer)(void);
    sigset_t sa_mask;
};

/* glibc x86-64 sigjmp_buf is 200 bytes (25 uint64_t) */
typedef uint64_t sigjmp_buf[25];
extern int  __sigsetjmp(sigjmp_buf env, int savemask);
extern void siglongjmp(sigjmp_buf env, int val) __attribute__((noreturn));
extern int  sigaction(int signum, const struct sigaction *act, struct sigaction *oldact);
extern int  sigemptyset(sigset_t *set);

#define sigsetjmp(env, savemask) __sigsetjmp((env), (savemask))

#endif /* MINI_LIBC_H */
