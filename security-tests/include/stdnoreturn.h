#ifndef STDNORETURN_H
#define STDNORETURN_H
#if !defined(__STDC_VERSION__) || __STDC_VERSION__ < 202311L
#define noreturn _Noreturn
#endif
#endif
