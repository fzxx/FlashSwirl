// 必须最先包含：__STDC_WANT_LIB_EXT1__ 要在 <string.h> 之前定义，标准库才会声明 memset_s
#pragma once

#if !defined(_WIN32) && !defined(__STDC_WANT_LIB_EXT1__)
    #define __STDC_WANT_LIB_EXT1__ 1
#endif

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <atomic>

#ifdef _WIN32
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #include <windows.h>
#endif

namespace FlashSwirl {
namespace Detail {

// 防编译器优化掉
inline void secureZero(void* buf, size_t len) {
    if (buf == nullptr || len == 0) return;
#if defined(_WIN32)
    SecureZeroMemory(buf, len);
#elif defined(__STDC_LIB_EXT1__) && (__STDC_WANT_LIB_EXT1__ == 1)
    memset_s(buf, len, 0, len);
#elif defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))
    explicit_bzero(buf, len);
#elif defined(__APPLE__) && defined(__MACH__)
    memset_s(buf, len, 0, len);
#elif defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
    explicit_bzero(buf, len);
#else
    volatile uint8_t* p = static_cast<volatile uint8_t*>(buf);
    while (len--) *p++ = 0;
    std::atomic_thread_fence(std::memory_order_seq_cst);
#endif
}

} // namespace Detail
} // namespace FlashSwirl
