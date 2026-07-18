#include "FlashSwirl.h"
#include <cstdint>

#ifdef _MSC_VER
#include <intrin.h>
#endif

#if defined(__GNUC__) && !defined(_MSC_VER) && (defined(__x86_64__) || defined(__i386__))
#include <cpuid.h>
#endif

#if defined(__SSE2__) || (defined(_MSC_VER) && (defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)))
#define FLASHSWIRL_SSE2 1
#include <emmintrin.h>
#if defined(__SSSE3__)
#include <tmmintrin.h>
#endif
#endif

#if defined(__XOP__)
#if defined(__GNUC__)
#include <x86intrin.h>
#endif
#include <ammintrin.h>
#endif

#if defined(__AVX2__) || (defined(_MSC_VER) && defined(__AVX2__))
#define FLASHSWIRL_AVX2 1
#include <immintrin.h>
#endif

// ARM NEON：aarch64 必选 ASIMD，32 位 ARM 需编译器开启 NEON
#if defined(__ARM_NEON) || defined(__aarch64__) || defined(_M_ARM64)
#define FLASHSWIRL_NEON 1
#include <arm_neon.h>
#endif

namespace {

int detectSIMDLevel() {
    int level = 0;
#if FLASHSWIRL_NEON
    level = 1;
#endif
#if FLASHSWIRL_SSE2
#if defined(_M_X64) || defined(__x86_64__)
    level = 1;
#else
    int cpuInfo[4];
#if defined(_MSC_VER)
    __cpuid(cpuInfo, 1);
#else
    unsigned int regs[4];
    __get_cpuid(1, &regs[0], &regs[1], &regs[2], &regs[3]);
    cpuInfo[0] = (int)regs[0]; cpuInfo[1] = (int)regs[1];
    cpuInfo[2] = (int)regs[2]; cpuInfo[3] = (int)regs[3];
#endif
    if (cpuInfo[3] & (1 << 26)) {
        if (cpuInfo[2] & (1 << 27)) {
            unsigned long long xcr0 = _xgetbv(0);
            if ((xcr0 & 0x2) != 0)
                level = 1;
        } else {
            level = 1;
        }
    }
#endif
#endif
#if FLASHSWIRL_AVX2
    if (level >= 1) {
        int cpuInfo[4];
#if defined(_MSC_VER)
        __cpuid(cpuInfo, 1);
#else
        unsigned int regs[4];
        __get_cpuid(1, &regs[0], &regs[1], &regs[2], &regs[3]);
        cpuInfo[0] = (int)regs[0]; cpuInfo[1] = (int)regs[1];
        cpuInfo[2] = (int)regs[2]; cpuInfo[3] = (int)regs[3];
#endif
        if ((cpuInfo[2] & (1 << 27)) != 0) {
            unsigned long long xcr0 = _xgetbv(0);
            if ((xcr0 & 0x6) == 0x6) {
#if defined(_MSC_VER)
                __cpuid(cpuInfo, 0);
#else
                __get_cpuid(0, &regs[0], &regs[1], &regs[2], &regs[3]);
                cpuInfo[0] = (int)regs[0]; cpuInfo[1] = (int)regs[1];
                cpuInfo[2] = (int)regs[2]; cpuInfo[3] = (int)regs[3];
#endif
                if (cpuInfo[0] >= 7) {
#if defined(_MSC_VER)
                    __cpuidex(cpuInfo, 7, 0);
#else
                    __get_cpuid_count(7, 0, &regs[0], &regs[1], &regs[2], &regs[3]);
                    cpuInfo[0] = (int)regs[0]; cpuInfo[1] = (int)regs[1];
                    cpuInfo[2] = (int)regs[2]; cpuInfo[3] = (int)regs[3];
#endif
                    if (cpuInfo[1] & (1 << 5))
                        level = 2;
                }
            }
        }
    }
#endif
    return level;
}

static const int g_simdLevel = detectSIMDLevel();

}

int FlashSwirl_GetSIMDLevel() {
    return g_simdLevel;
}

#if FLASHSWIRL_SSE2

namespace {

template <unsigned int R>
inline __m128i RotateLeft_SSE2(__m128i val) {
#if defined(__XOP__)
    return _mm_roti_epi32(val, R);
#else
    return _mm_or_si128(_mm_slli_epi32(val, R), _mm_srli_epi32(val, 32 - R));
#endif
}

template <>
inline __m128i RotateLeft_SSE2<8>(__m128i val) {
#if defined(__XOP__)
    return _mm_roti_epi32(val, 8);
#elif defined(__SSSE3__) || (defined(_MSC_VER) && defined(__AVX2__))
    const __m128i mask = _mm_set_epi8(14,13,12,15, 10,9,8,11, 6,5,4,7, 2,1,0,3);
    return _mm_shuffle_epi8(val, mask);
#else
    return _mm_or_si128(_mm_slli_epi32(val, 8), _mm_srli_epi32(val, 24));
#endif
}

template <>
inline __m128i RotateLeft_SSE2<16>(__m128i val) {
#if defined(__XOP__)
    return _mm_roti_epi32(val, 16);
#elif defined(__SSSE3__) || (defined(_MSC_VER) && defined(__AVX2__))
    const __m128i mask = _mm_set_epi8(13,12,15,14, 9,8,11,10, 5,4,7,6, 1,0,3,2);
    return _mm_shuffle_epi8(val, mask);
#else
    return _mm_or_si128(_mm_slli_epi32(val, 16), _mm_srli_epi32(val, 16));
#endif
}

#define FS_SSE2_QR(a, b, c, d) do { \
    a = _mm_add_epi32(a, b); \
    d = _mm_xor_si128(d, a); \
    d = RotateLeft_SSE2<16>(d); \
    c = _mm_add_epi32(c, d); \
    b = _mm_xor_si128(b, c); \
    b = RotateLeft_SSE2<12>(b); \
    a = _mm_add_epi32(a, b); \
    d = _mm_xor_si128(d, a); \
    d = RotateLeft_SSE2<8>(d); \
    c = _mm_add_epi32(c, d); \
    b = _mm_xor_si128(b, c); \
    b = RotateLeft_SSE2<7>(b); \
} while(0)

#define FS_SSE2_SWIRL_ROUND(r0, r1, r2, r3, r4, r5, r6, r7) do { \
    FS_SSE2_QR(r0, r1, r2, r3); \
    FS_SSE2_QR(r4, r5, r6, r7); \
    FS_SSE2_QR(r0, r5, r2, r7); \
    FS_SSE2_QR(r1, r4, r3, r6); \
} while(0)

#define FS_SSE2_SWIRL_DOUBLE_ROUND(r0, r1, r2, r3, r4, r5, r6, r7) do { \
    FS_SSE2_SWIRL_ROUND(r0, r1, r2, r3, r4, r5, r6, r7); \
    FS_SSE2_SWIRL_ROUND(r0, r1, r2, r3, r4, r5, r6, r7); \
} while(0)

inline void Transpose4x4_SSE2(__m128i r0, __m128i r1, __m128i r2, __m128i r3,
                               __m128i& o0, __m128i& o1, __m128i& o2, __m128i& o3) {
    __m128i t0 = _mm_unpacklo_epi32(r0, r1);
    __m128i t1 = _mm_unpackhi_epi32(r0, r1);
    __m128i t2 = _mm_unpacklo_epi32(r2, r3);
    __m128i t3 = _mm_unpackhi_epi32(r2, r3);
    o0 = _mm_unpacklo_epi64(t0, t2);
    o1 = _mm_unpackhi_epi64(t0, t2);
    o2 = _mm_unpacklo_epi64(t1, t3);
    o3 = _mm_unpackhi_epi64(t1, t3);
}

}

void FlashSwirl_Keystream4_SSE2(const uint32_t baseNonce[8], uint64_t counter, int normalizedRounds,
                                 uint8_t* dst, const uint8_t* src) {
    _mm_prefetch(reinterpret_cast<const char*>(src), _MM_HINT_T0);
    _mm_prefetch(reinterpret_cast<const char*>(src) + 64, _MM_HINT_T0);
    _mm_prefetch(reinterpret_cast<const char*>(src) + 128, _MM_HINT_T0);
    _mm_prefetch(reinterpret_cast<const char*>(dst), _MM_HINT_T0);
    _mm_prefetch(reinterpret_cast<const char*>(dst) + 64, _MM_HINT_T0);
    _mm_prefetch(reinterpret_cast<const char*>(dst) + 128, _MM_HINT_T0);

    __m128i r0 = _mm_set1_epi32(baseNonce[0]);
    __m128i r1 = _mm_set1_epi32(baseNonce[1]);
    __m128i r2 = _mm_set1_epi32(baseNonce[2]);
    __m128i r3 = _mm_set1_epi32(baseNonce[3]);
    __m128i r4 = _mm_set1_epi32(baseNonce[4]);
    __m128i r5 = _mm_set1_epi32(baseNonce[5]);
    __m128i r6 = _mm_set_epi32(
        baseNonce[6] ^ uint32_t((counter + 3) >> 32),
        baseNonce[6] ^ uint32_t((counter + 2) >> 32),
        baseNonce[6] ^ uint32_t((counter + 1) >> 32),
        baseNonce[6] ^ uint32_t((counter + 0) >> 32)
    );
    __m128i r7 = _mm_set_epi32(
        baseNonce[7] ^ uint32_t(counter + 3),
        baseNonce[7] ^ uint32_t(counter + 2),
        baseNonce[7] ^ uint32_t(counter + 1),
        baseNonce[7] ^ uint32_t(counter + 0)
    );

    __m128i o0 = r0, o1 = r1, o2 = r2, o3 = r3;
    __m128i o4 = r4, o5 = r5, o6 = r6, o7 = r7;

    int rounds = normalizedRounds;
    while (rounds >= 2) {
        FS_SSE2_SWIRL_DOUBLE_ROUND(r0, r1, r2, r3, r4, r5, r6, r7);
        rounds -= 2;
    }
    if (rounds > 0) {
        FS_SSE2_SWIRL_ROUND(r0, r1, r2, r3, r4, r5, r6, r7);
    }

    r0 = _mm_add_epi32(r0, o0);
    r1 = _mm_add_epi32(r1, o1);
    r2 = _mm_add_epi32(r2, o2);
    r3 = _mm_add_epi32(r3, o3);
    r4 = _mm_add_epi32(r4, o4);
    r5 = _mm_add_epi32(r5, o5);
    r6 = _mm_add_epi32(r6, o6);
    r7 = _mm_add_epi32(r7, o7);

    __m128i out0_lo, out1_lo, out2_lo, out3_lo;
    Transpose4x4_SSE2(r0, r1, r2, r3, out0_lo, out1_lo, out2_lo, out3_lo);

    __m128i out0_hi, out1_hi, out2_hi, out3_hi;
    Transpose4x4_SSE2(r4, r5, r6, r7, out0_hi, out1_hi, out2_hi, out3_hi);

    __m128i d;
    const __m128i* s = reinterpret_cast<const __m128i*>(src);
    __m128i* o = reinterpret_cast<__m128i*>(dst);

    d = _mm_loadu_si128(s + 0);
    _mm_storeu_si128(o + 0, _mm_xor_si128(d, out0_lo));
    d = _mm_loadu_si128(s + 1);
    _mm_storeu_si128(o + 1, _mm_xor_si128(d, out0_hi));

    d = _mm_loadu_si128(s + 2);
    _mm_storeu_si128(o + 2, _mm_xor_si128(d, out1_lo));
    d = _mm_loadu_si128(s + 3);
    _mm_storeu_si128(o + 3, _mm_xor_si128(d, out1_hi));

    d = _mm_loadu_si128(s + 4);
    _mm_storeu_si128(o + 4, _mm_xor_si128(d, out2_lo));
    d = _mm_loadu_si128(s + 5);
    _mm_storeu_si128(o + 5, _mm_xor_si128(d, out2_hi));

    d = _mm_loadu_si128(s + 6);
    _mm_storeu_si128(o + 6, _mm_xor_si128(d, out3_lo));
    d = _mm_loadu_si128(s + 7);
    _mm_storeu_si128(o + 7, _mm_xor_si128(d, out3_hi));
}

#endif // FLASHSWIRL_SSE2

#if FLASHSWIRL_AVX2

namespace {

template <unsigned int R>
inline __m256i RotateLeft_AVX2(__m256i val) {
    return _mm256_or_si256(_mm256_slli_epi32(val, R), _mm256_srli_epi32(val, 32 - R));
}

template <>
inline __m256i RotateLeft_AVX2<8>(__m256i val) {
    const __m256i mask = _mm256_set_epi8(
        14,13,12,15, 10,9,8,11, 6,5,4,7, 2,1,0,3,
        14,13,12,15, 10,9,8,11, 6,5,4,7, 2,1,0,3);
    return _mm256_shuffle_epi8(val, mask);
}

template <>
inline __m256i RotateLeft_AVX2<16>(__m256i val) {
    const __m256i mask = _mm256_set_epi8(
        13,12,15,14, 9,8,11,10, 5,4,7,6, 1,0,3,2,
        13,12,15,14, 9,8,11,10, 5,4,7,6, 1,0,3,2);
    return _mm256_shuffle_epi8(val, mask);
}

#define FS_AVX2_QR(a, b, c, d) do { \
    a = _mm256_add_epi32(a, b); \
    d = _mm256_xor_si256(d, a); \
    d = RotateLeft_AVX2<16>(d); \
    c = _mm256_add_epi32(c, d); \
    b = _mm256_xor_si256(b, c); \
    b = RotateLeft_AVX2<12>(b); \
    a = _mm256_add_epi32(a, b); \
    d = _mm256_xor_si256(d, a); \
    d = RotateLeft_AVX2<8>(d); \
    c = _mm256_add_epi32(c, d); \
    b = _mm256_xor_si256(b, c); \
    b = RotateLeft_AVX2<7>(b); \
} while(0)

#define FS_AVX2_SWIRL_ROUND(r0, r1, r2, r3, r4, r5, r6, r7) do { \
    FS_AVX2_QR(r0, r1, r2, r3); \
    FS_AVX2_QR(r4, r5, r6, r7); \
    FS_AVX2_QR(r0, r5, r2, r7); \
    FS_AVX2_QR(r1, r4, r3, r6); \
} while(0)

#define FS_AVX2_SWIRL_DOUBLE_ROUND(r0, r1, r2, r3, r4, r5, r6, r7) do { \
    FS_AVX2_SWIRL_ROUND(r0, r1, r2, r3, r4, r5, r6, r7); \
    FS_AVX2_SWIRL_ROUND(r0, r1, r2, r3, r4, r5, r6, r7); \
} while(0)

}

void FlashSwirl_Keystream8_AVX2(const uint32_t baseNonce[8], uint64_t counter, int normalizedRounds,
                                 uint8_t* dst, const uint8_t* src) {
    _mm_prefetch(reinterpret_cast<const char*>(src), _MM_HINT_T0);
    _mm_prefetch(reinterpret_cast<const char*>(src) + 64, _MM_HINT_T0);
    _mm_prefetch(reinterpret_cast<const char*>(src) + 128, _MM_HINT_T0);
    _mm_prefetch(reinterpret_cast<const char*>(src) + 192, _MM_HINT_T0);
    _mm_prefetch(reinterpret_cast<const char*>(src) + 256, _MM_HINT_T0);
    _mm_prefetch(reinterpret_cast<const char*>(dst), _MM_HINT_T0);
    _mm_prefetch(reinterpret_cast<const char*>(dst) + 64, _MM_HINT_T0);
    _mm_prefetch(reinterpret_cast<const char*>(dst) + 128, _MM_HINT_T0);
    _mm_prefetch(reinterpret_cast<const char*>(dst) + 192, _MM_HINT_T0);
    _mm_prefetch(reinterpret_cast<const char*>(dst) + 256, _MM_HINT_T0);

    __m256i r0 = _mm256_set1_epi32(baseNonce[0]);
    __m256i r1 = _mm256_set1_epi32(baseNonce[1]);
    __m256i r2 = _mm256_set1_epi32(baseNonce[2]);
    __m256i r3 = _mm256_set1_epi32(baseNonce[3]);
    __m256i r4 = _mm256_set1_epi32(baseNonce[4]);
    __m256i r5 = _mm256_set1_epi32(baseNonce[5]);
    __m256i r6 = _mm256_set_epi32(
        baseNonce[6] ^ uint32_t((counter + 7) >> 32),
        baseNonce[6] ^ uint32_t((counter + 6) >> 32),
        baseNonce[6] ^ uint32_t((counter + 5) >> 32),
        baseNonce[6] ^ uint32_t((counter + 4) >> 32),
        baseNonce[6] ^ uint32_t((counter + 3) >> 32),
        baseNonce[6] ^ uint32_t((counter + 2) >> 32),
        baseNonce[6] ^ uint32_t((counter + 1) >> 32),
        baseNonce[6] ^ uint32_t((counter + 0) >> 32)
    );
    __m256i r7 = _mm256_set_epi32(
        baseNonce[7] ^ uint32_t(counter + 7),
        baseNonce[7] ^ uint32_t(counter + 6),
        baseNonce[7] ^ uint32_t(counter + 5),
        baseNonce[7] ^ uint32_t(counter + 4),
        baseNonce[7] ^ uint32_t(counter + 3),
        baseNonce[7] ^ uint32_t(counter + 2),
        baseNonce[7] ^ uint32_t(counter + 1),
        baseNonce[7] ^ uint32_t(counter + 0)
    );

    __m256i o0 = r0, o1 = r1, o2 = r2, o3 = r3;
    __m256i o4 = r4, o5 = r5, o6 = r6, o7 = r7;

    int rounds = normalizedRounds;
    while (rounds >= 2) {
        FS_AVX2_SWIRL_DOUBLE_ROUND(r0, r1, r2, r3, r4, r5, r6, r7);
        rounds -= 2;
    }
    if (rounds > 0) {
        FS_AVX2_SWIRL_ROUND(r0, r1, r2, r3, r4, r5, r6, r7);
    }

    r0 = _mm256_add_epi32(r0, o0);
    r1 = _mm256_add_epi32(r1, o1);
    r2 = _mm256_add_epi32(r2, o2);
    r3 = _mm256_add_epi32(r3, o3);
    r4 = _mm256_add_epi32(r4, o4);
    r5 = _mm256_add_epi32(r5, o5);
    r6 = _mm256_add_epi32(r6, o6);
    r7 = _mm256_add_epi32(r7, o7);

    __m256i t0 = _mm256_unpacklo_epi32(r0, r1);
    __m256i t1 = _mm256_unpackhi_epi32(r0, r1);
    __m256i t2 = _mm256_unpacklo_epi32(r2, r3);
    __m256i t3 = _mm256_unpackhi_epi32(r2, r3);

    __m256i u0 = _mm256_unpacklo_epi64(t0, t2);
    __m256i u1 = _mm256_unpackhi_epi64(t0, t2);
    __m256i u2 = _mm256_unpacklo_epi64(t1, t3);
    __m256i u3 = _mm256_unpackhi_epi64(t1, t3);

    t0 = _mm256_unpacklo_epi32(r4, r5);
    t1 = _mm256_unpackhi_epi32(r4, r5);
    t2 = _mm256_unpacklo_epi32(r6, r7);
    t3 = _mm256_unpackhi_epi32(r6, r7);

    __m256i v0 = _mm256_unpacklo_epi64(t0, t2);
    __m256i v1 = _mm256_unpackhi_epi64(t0, t2);
    __m256i v2 = _mm256_unpacklo_epi64(t1, t3);
    __m256i v3 = _mm256_unpackhi_epi64(t1, t3);

    __m256i ks0 = _mm256_permute2x128_si256(u0, v0, 0x20);
    __m256i ks4 = _mm256_permute2x128_si256(u0, v0, 0x31);
    __m256i ks1 = _mm256_permute2x128_si256(u1, v1, 0x20);
    __m256i ks5 = _mm256_permute2x128_si256(u1, v1, 0x31);
    __m256i ks2 = _mm256_permute2x128_si256(u2, v2, 0x20);
    __m256i ks6 = _mm256_permute2x128_si256(u2, v2, 0x31);
    __m256i ks3 = _mm256_permute2x128_si256(u3, v3, 0x20);
    __m256i ks7 = _mm256_permute2x128_si256(u3, v3, 0x31);

    const __m256i* s = reinterpret_cast<const __m256i*>(src);
    __m256i* o = reinterpret_cast<__m256i*>(dst);

    __m256i d;
    d = _mm256_loadu_si256(s + 0);
    _mm256_storeu_si256(o + 0, _mm256_xor_si256(d, ks0));
    d = _mm256_loadu_si256(s + 1);
    _mm256_storeu_si256(o + 1, _mm256_xor_si256(d, ks1));
    d = _mm256_loadu_si256(s + 2);
    _mm256_storeu_si256(o + 2, _mm256_xor_si256(d, ks2));
    d = _mm256_loadu_si256(s + 3);
    _mm256_storeu_si256(o + 3, _mm256_xor_si256(d, ks3));
    d = _mm256_loadu_si256(s + 4);
    _mm256_storeu_si256(o + 4, _mm256_xor_si256(d, ks4));
    d = _mm256_loadu_si256(s + 5);
    _mm256_storeu_si256(o + 5, _mm256_xor_si256(d, ks5));
    d = _mm256_loadu_si256(s + 6);
    _mm256_storeu_si256(o + 6, _mm256_xor_si256(d, ks6));
    d = _mm256_loadu_si256(s + 7);
    _mm256_storeu_si256(o + 7, _mm256_xor_si256(d, ks7));

    _mm256_zeroupper();
}

#endif // FLASHSWIRL_AVX2

#if !FLASHSWIRL_SSE2
void FlashSwirl_Keystream4_SSE2(const uint32_t baseNonce[8], uint64_t counter, int normalizedRounds,
                                 uint8_t* dst, const uint8_t* src) {
    (void)baseNonce; (void)counter; (void)normalizedRounds; (void)dst; (void)src;
}
#endif

#if !FLASHSWIRL_AVX2
void FlashSwirl_Keystream8_AVX2(const uint32_t baseNonce[8], uint64_t counter, int normalizedRounds,
                                 uint8_t* dst, const uint8_t* src) {
    (void)baseNonce; (void)counter; (void)normalizedRounds; (void)dst; (void)src;
}
#endif

#if FLASHSWIRL_NEON

namespace {

// NEON 4x4 转置：状态字序 → 块序
inline void Transpose4x4_NEON(uint32x4_t r0, uint32x4_t r1, uint32x4_t r2, uint32x4_t r3,
                               uint32x4_t& o0, uint32x4_t& o1, uint32x4_t& o2, uint32x4_t& o3) {
    uint32x4_t t0 = vzip1q_u32(r0, r1);
    uint32x4_t t1 = vzip2q_u32(r0, r1);
    uint32x4_t t2 = vzip1q_u32(r2, r3);
    uint32x4_t t3 = vzip2q_u32(r2, r3);
    o0 = vcombine_u32(vget_low_u32(t0), vget_low_u32(t2));
    o1 = vcombine_u32(vget_high_u32(t0), vget_high_u32(t2));
    o2 = vcombine_u32(vget_low_u32(t1), vget_low_u32(t3));
    o3 = vcombine_u32(vget_high_u32(t1), vget_high_u32(t3));
}

template <unsigned R>
inline uint32x4_t RotateLeft_NEON(uint32x4_t val) {
    return vorrq_u32(vshlq_n_u32(val, R), vshrq_n_u32(val, 32 - R));
}

#define FS_NEON_QR(a, b, c, d) do { \
    a = vaddq_u32(a, b); \
    d = veorq_u32(d, a); \
    d = RotateLeft_NEON<16>(d); \
    c = vaddq_u32(c, d); \
    b = veorq_u32(b, c); \
    b = RotateLeft_NEON<12>(b); \
    a = vaddq_u32(a, b); \
    d = veorq_u32(d, a); \
    d = RotateLeft_NEON<8>(d); \
    c = vaddq_u32(c, d); \
    b = veorq_u32(b, c); \
    b = RotateLeft_NEON<7>(b); \
} while(0)

#define FS_NEON_SWIRL_ROUND(r0, r1, r2, r3, r4, r5, r6, r7) do { \
    FS_NEON_QR(r0, r1, r2, r3); \
    FS_NEON_QR(r4, r5, r6, r7); \
    FS_NEON_QR(r0, r5, r2, r7); \
    FS_NEON_QR(r1, r4, r3, r6); \
} while(0)

}

void FlashSwirl_Keystream4_NEON(const uint32_t baseNonce[8], uint64_t counter, int normalizedRounds,
                                 uint8_t* dst, const uint8_t* src) {
    uint32x4_t r0 = vdupq_n_u32(baseNonce[0]);
    uint32x4_t r1 = vdupq_n_u32(baseNonce[1]);
    uint32x4_t r2 = vdupq_n_u32(baseNonce[2]);
    uint32x4_t r3 = vdupq_n_u32(baseNonce[3]);
    uint32x4_t r4 = vdupq_n_u32(baseNonce[4]);
    uint32x4_t r5 = vdupq_n_u32(baseNonce[5]);

    // 计数器 lane（lane k = 块 k）
    uint32_t ctrLo[4] = {
        uint32_t(counter + 0), uint32_t(counter + 1),
        uint32_t(counter + 2), uint32_t(counter + 3)
    };
    uint32_t ctrHi[4] = {
        uint32_t((counter + 0) >> 32), uint32_t((counter + 1) >> 32),
        uint32_t((counter + 2) >> 32), uint32_t((counter + 3) >> 32)
    };
    uint32x4_t r6 = veorq_u32(vdupq_n_u32(baseNonce[6]), vld1q_u32(ctrHi));
    uint32x4_t r7 = veorq_u32(vdupq_n_u32(baseNonce[7]), vld1q_u32(ctrLo));

    uint32x4_t o0 = r0, o1 = r1, o2 = r2, o3 = r3;
    uint32x4_t o4 = r4, o5 = r5, o6 = r6, o7 = r7;

    int rounds = normalizedRounds;
    while (rounds >= 2) {
        FS_NEON_SWIRL_ROUND(r0, r1, r2, r3, r4, r5, r6, r7);
        FS_NEON_SWIRL_ROUND(r0, r1, r2, r3, r4, r5, r6, r7);
        rounds -= 2;
    }
    if (rounds > 0) {
        FS_NEON_SWIRL_ROUND(r0, r1, r2, r3, r4, r5, r6, r7);
    }

    r0 = vaddq_u32(r0, o0);
    r1 = vaddq_u32(r1, o1);
    r2 = vaddq_u32(r2, o2);
    r3 = vaddq_u32(r3, o3);
    r4 = vaddq_u32(r4, o4);
    r5 = vaddq_u32(r5, o5);
    r6 = vaddq_u32(r6, o6);
    r7 = vaddq_u32(r7, o7);

    uint32x4_t out0Lo, out1Lo, out2Lo, out3Lo;
    Transpose4x4_NEON(r0, r1, r2, r3, out0Lo, out1Lo, out2Lo, out3Lo);
    uint32x4_t out0Hi, out1Hi, out2Hi, out3Hi;
    Transpose4x4_NEON(r4, r5, r6, r7, out0Hi, out1Hi, out2Hi, out3Hi);

    const uint32_t* s = reinterpret_cast<const uint32_t*>(src);
    uint32_t* o = reinterpret_cast<uint32_t*>(dst);

    vst1q_u32(o + 0,  veorq_u32(vld1q_u32(s + 0),  out0Lo));
    vst1q_u32(o + 4,  veorq_u32(vld1q_u32(s + 4),  out0Hi));
    vst1q_u32(o + 8,  veorq_u32(vld1q_u32(s + 8),  out1Lo));
    vst1q_u32(o + 12, veorq_u32(vld1q_u32(s + 12), out1Hi));
    vst1q_u32(o + 16, veorq_u32(vld1q_u32(s + 16), out2Lo));
    vst1q_u32(o + 20, veorq_u32(vld1q_u32(s + 20), out2Hi));
    vst1q_u32(o + 24, veorq_u32(vld1q_u32(s + 24), out3Lo));
    vst1q_u32(o + 28, veorq_u32(vld1q_u32(s + 28), out3Hi));
}

#else

void FlashSwirl_Keystream4_NEON(const uint32_t baseNonce[8], uint64_t counter, int normalizedRounds,
                                 uint8_t* dst, const uint8_t* src) {
    (void)baseNonce; (void)counter; (void)normalizedRounds; (void)dst; (void)src;
}

#endif // FLASHSWIRL_NEON
