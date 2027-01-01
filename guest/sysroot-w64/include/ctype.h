#ifndef PARRU_W64_CTYPE_H
#define PARRU_W64_CTYPE_H

#ifdef __cplusplus
extern "C" {
#endif

int isalpha(int c);
int isdigit(int c);
int isalnum(int c);
int isspace(int c);
int isblank(int c);
int isxdigit(int c);
int islower(int c);
int isupper(int c);
int isprint(int c);
int isgraph(int c);
int ispunct(int c);
int iscntrl(int c);
int isascii(int c);
int tolower(int c);
int toupper(int c);

/* C-locale bitmask table consumed by freestanding LLVM 24 libc++ locale_base_api.h. */
#define __ISSPACE  0x0001
#define __ISPRINT  0x0002
#define __ISCNTRL  0x0004
#define __ISUPPER  0x0008
#define __ISLOWER  0x0010
#define __ISALPHA  0x0020
#define __ISDIGIT  0x0040
#define __ISPUNCT  0x0080
#define __ISXDIGIT 0x0100
#define __ISBLANK  0x0200
extern const unsigned short __ctypec[256];

#ifdef __cplusplus
}
#endif

#endif
