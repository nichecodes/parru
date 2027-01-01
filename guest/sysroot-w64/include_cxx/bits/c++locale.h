/* Minimal freestanding C-locale bits/c++locale.h for wasm64 libstdc++-13. */
#ifndef _GLIBCXX_LOCALE_ADAPTOR
#define _GLIBCXX_LOCALE_ADAPTOR 1

#include <clocale>

#define _GLIBCXX_NUM_CATEGORIES 6

namespace std _GLIBCXX_VISIBILITY(default) {
_GLIBCXX_BEGIN_NAMESPACE_VERSION
typedef int *__c_locale;

template<typename _Tv>
int __convert_from_v(const __c_locale &, char *__out, const int __size,
                     const char *__fmt, ...) {
    __builtin_va_list __args;
    __builtin_va_start(__args, __fmt);
    int __ret = __builtin_vsnprintf(__out, static_cast<size_t>(__size), __fmt, __args);
    __builtin_va_end(__args);
    return __ret;
}
_GLIBCXX_END_NAMESPACE_VERSION
}
#endif
