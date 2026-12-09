#pragma once

#if defined(__clang__) || defined(__GNUC__)
    #define NO_INLINE __attribute__((noinline))
#elif defined(_MSC_VER)
    #define NO_INLINE __declspec(noinline)
#else
    #define NO_INLINE
#endif
