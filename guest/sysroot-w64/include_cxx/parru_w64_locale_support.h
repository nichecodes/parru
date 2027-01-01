// Freestanding Parru Wasm64 locale base API backend for LLVM 24 libc++.
// Zero glibc, zero wasi-libc, zero POSIX threads.
#ifndef _LIBCPP___LOCALE_DIR_SUPPORT_PARRU_W64_H
#define _LIBCPP___LOCALE_DIR_SUPPORT_PARRU_W64_H

#include <__config>
#include <__cstddef/size_t.h>
#include <__std_mbstate_t.h>
#include <clocale>
#include <cstdio>
#include <cstdlib>
#include <ctype.h>
#include <langinfo.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#if _LIBCPP_HAS_WIDE_CHARACTERS
#  include <cwchar>
#  include <wctype.h>
#endif

#if !defined(_LIBCPP_HAS_NO_PRAGMA_SYSTEM_HEADER)
#  pragma GCC system_header
#endif

_LIBCPP_BEGIN_NAMESPACE_STD
namespace __locale {

struct __locale_guard {
  explicit __locale_guard(locale_t __loc) : __old_loc_(::uselocale(__loc)) {}
  ~__locale_guard() {
    if (__old_loc_)
      ::uselocale(__old_loc_);
  }
  locale_t __old_loc_;
  __locale_guard(__locale_guard const&) = delete;
  __locale_guard& operator=(__locale_guard const&) = delete;
};

#define _LIBCPP_COLLATE_MASK  LC_COLLATE_MASK
#define _LIBCPP_CTYPE_MASK    LC_CTYPE_MASK
#define _LIBCPP_MONETARY_MASK LC_MONETARY_MASK
#define _LIBCPP_NUMERIC_MASK  LC_NUMERIC_MASK
#define _LIBCPP_TIME_MASK     LC_TIME_MASK
#define _LIBCPP_MESSAGES_MASK LC_MESSAGES_MASK
#define _LIBCPP_ALL_MASK      LC_ALL_MASK
#define _LIBCPP_LC_ALL        LC_ALL

using __locale_t _LIBCPP_NODEBUG = ::locale_t;

inline __locale_t __get_c_locale();

#if defined(_LIBCPP_BUILDING_LIBRARY)
using __lconv_t _LIBCPP_NODEBUG = std::lconv;

inline __locale_t __newlocale(int __category_mask, const char* __locale, __locale_t __base) {
  return ::newlocale(__category_mask, __locale, __base);
}

inline void __freelocale(__locale_t __loc) { ::freelocale(__loc); }

inline char* __setlocale(int __category, char const* __locale) { return ::setlocale(__category, __locale); }

inline __lconv_t* __localeconv(__locale_t&) { return std::localeconv(); }

inline const char* __get_locale_encoding(__locale_t) { return "UTF-8"; }
#endif // _LIBCPP_BUILDING_LIBRARY

struct __ctype_base {
  using mask = unsigned short;
  using __regex_mask _LIBCPP_NODEBUG = uint16_t;
  static const mask space  = __ISSPACE;
  static const mask print  = __ISPRINT;
  static const mask cntrl  = __ISCNTRL;
  static const mask upper  = __ISUPPER;
  static const mask lower  = __ISLOWER;
  static const mask alpha  = __ISALPHA;
  static const mask digit  = __ISDIGIT;
  static const mask punct  = __ISPUNCT;
  static const mask xdigit = __ISXDIGIT;
  static const mask blank  = __ISBLANK;
  static const mask __regex_word = 0x8000;
};

#ifdef _LIBCPP_BUILDING_LIBRARY
inline const __ctype_base::mask* __classic_table() noexcept {
  return ::__ctypec;
}
#endif

template <class _FloatT>
_FloatT __str_to_float_c_locale(const char* __nptr, char** __endptr);

template <>
inline float __str_to_float_c_locale<float>(const char* __nptr, char** __endptr) {
  return std::strtof(__nptr, __endptr);
}

template <>
inline double __str_to_float_c_locale<double>(const char* __nptr, char** __endptr) {
  return std::strtod(__nptr, __endptr);
}

template <>
inline long double __str_to_float_c_locale<long double>(const char* __nptr, char** __endptr) {
  return std::strtold(__nptr, __endptr);
}

#if defined(_LIBCPP_BUILDING_LIBRARY)
inline int __toupper(int __c, __locale_t) { return ::toupper(__c); }
inline int __tolower(int __c, __locale_t) { return ::tolower(__c); }
inline int __strcoll(const char* __s1, const char* __s2, __locale_t) { return ::strcmp(__s1, __s2); }
inline size_t __strxfrm(char* __dest, const char* __src, size_t __n, __locale_t) {
  size_t __len = ::strlen(__src);
  if (__dest && __n > 0) {
    size_t __cp = __len < (__n - 1) ? __len : (__n - 1);
    ::memcpy(__dest, __src, __cp);
    __dest[__cp] = '\0';
  }
  return __len;
}

#  if _LIBCPP_HAS_WIDE_CHARACTERS
inline int __iswctype(wint_t __c, wctype_t __type, __locale_t) { return ::iswctype(__c, __type); }
inline int __iswspace(wint_t __c, __locale_t) { return ::iswspace(__c); }
inline int __iswprint(wint_t __c, __locale_t) { return ::iswprint(__c); }
inline int __iswcntrl(wint_t __c, __locale_t) { return ::iswcntrl(__c); }
inline int __iswupper(wint_t __c, __locale_t) { return ::iswupper(__c); }
inline int __iswlower(wint_t __c, __locale_t) { return ::iswlower(__c); }
inline int __iswalpha(wint_t __c, __locale_t) { return ::iswalpha(__c); }
inline int __iswblank(wint_t __c, __locale_t) { return ::iswblank(__c); }
inline int __iswdigit(wint_t __c, __locale_t) { return ::iswdigit(__c); }
inline int __iswpunct(wint_t __c, __locale_t) { return ::iswpunct(__c); }
inline int __iswxdigit(wint_t __c, __locale_t) { return ::iswxdigit(__c); }
inline wint_t __towupper(wint_t __c, __locale_t) { return ::towupper(__c); }
inline wint_t __towlower(wint_t __c, __locale_t) { return ::towlower(__c); }
inline int __wcscoll(const wchar_t* __s1, const wchar_t* __s2, __locale_t) { return ::wcscoll(__s1, __s2); }
inline size_t __wcsxfrm(wchar_t* __dest, const wchar_t* __src, size_t __n, __locale_t) {
  return ::wcsxfrm(__dest, __src, __n);
}
#  endif

inline _LIBCPP_ATTRIBUTE_FORMAT(__strftime__, 3, 0) size_t
    __strftime(char* __s, size_t __max, const char* __format, const struct tm* __tm, __locale_t) {
  return ::strftime(__s, __max, __format, __tm);
}

inline decltype(MB_CUR_MAX) __mb_len_max(__locale_t) { return MB_CUR_MAX; }

#  if _LIBCPP_HAS_WIDE_CHARACTERS
inline wint_t __btowc(int __c, __locale_t) { return std::btowc(__c); }
inline int __wctob(wint_t __c, __locale_t) { return std::wctob(__c); }
inline size_t __wcsnrtombs(
    char* __dest, const wchar_t** __src, size_t __nwc, size_t __len, mbstate_t* __ps, __locale_t) {
  return ::wcsnrtombs(__dest, __src, __nwc, __len, __ps);
}
inline size_t __wcrtomb(char* __s, wchar_t __wc, mbstate_t* __ps, __locale_t) {
  return std::wcrtomb(__s, __wc, __ps);
}
inline size_t __mbsnrtowcs(
    wchar_t* __dest, const char** __src, size_t __nms, size_t __len, mbstate_t* __ps, __locale_t) {
  return ::mbsnrtowcs(__dest, __src, __nms, __len, __ps);
}
inline size_t __mbrtowc(wchar_t* __pwc, const char* __s, size_t __n, mbstate_t* __ps, __locale_t) {
  return std::mbrtowc(__pwc, __s, __n, __ps);
}
inline int __mbtowc(wchar_t* __pwc, const char* __pmb, size_t __max, __locale_t) {
  return std::mbtowc(__pwc, __pmb, __max);
}
inline size_t __mbrlen(const char* __s, size_t __n, mbstate_t* __ps, __locale_t) {
  return std::mbrlen(__s, __n, __ps);
}
inline size_t __mbsrtowcs(wchar_t* __dest, const char** __src, size_t __len, mbstate_t* __ps, __locale_t) {
  return std::mbsrtowcs(__dest, __src, __len, __ps);
}
#  endif
#endif // _LIBCPP_BUILDING_LIBRARY

inline _LIBCPP_ATTRIBUTE_FORMAT(__printf__, 4, 5) int __snprintf(
    char* __s, size_t __n, __locale_t, const char* __format, ...) {
  va_list __va;
  va_start(__va, __format);
  int __res = std::vsnprintf(__s, __n, __format, __va);
  va_end(__va);
  return __res;
}

inline _LIBCPP_ATTRIBUTE_FORMAT(__printf__, 3, 4) int __asprintf(
    char** __s, __locale_t, const char* __format, ...) {
  va_list __va;
  va_start(__va, __format);
  int __res = ::vasprintf(__s, __format, __va);
  va_end(__va);
  return __res;
}

} // namespace __locale
_LIBCPP_END_NAMESPACE_STD

#include <__locale_dir/support/default/get_c_locale.h>

#endif // _LIBCPP___LOCALE_DIR_SUPPORT_PARRU_W64_H
