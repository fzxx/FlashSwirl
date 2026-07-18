#include "FlashSwirlZero.h"  // 必须最先包含
#include "FlashSwirlRandom.h"
#include <cstring>
#include <cstdint>
#include <cstdio>
#include <algorithm>
#include <memory>
#include <chrono>
#include <thread>
#include <mutex>
#include <functional>
#include <atomic>
#include <new>

#if defined(_WIN32)
    #include <intrin.h>
#elif defined(__x86_64__) || defined(__i386__) && !defined(_MSC_VER)
    #include <cpuid.h>
#endif


#ifdef _WIN32
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #include <windows.h>
    #include <bcrypt.h>
    #pragma comment(lib, "bcrypt.lib")
#else
    #include <unistd.h>
    #include <fcntl.h>
    #include <errno.h>
    #include <string.h>
    #include <sys/syscall.h>
    #include <sys/time.h>
#endif

namespace FlashSwirl {
namespace Random {

static constexpr size_t POOL_SIZE = 512;
// 每生成 100 MB 触发重播种
static constexpr uint64_t RESEED_INTERVAL = 100 * 1024 * 1024;

// 搅拌模式：1 = 流加密搅拌
static constexpr int STIR_WITH_STREAM_CIPHER = 1;

// 健康测试（仅在 -random-bench 命令中执行，不在生产路径运行）

struct HealthTestResult {
    bool katPassed;
    bool continuousRepeatPassed;
    char katDetail[256];
    char continuousDetail[256];
};

static bool runStartupKAT();
static HealthTestResult runHealthTest();

// 可拷贝的 DRBG 状态（不含锁），用于线程本地实例
struct DrbgState {
    uint8_t pool[POOL_SIZE];
    uint8_t key[FlashSwirl::KEY_SIZE];
    uint8_t nonce[FlashSwirl::NONCE_SIZE];
    uint64_t counter;
    uint64_t generatedSinceReseed;
    uint64_t outputSincePoolUpdate;
    uint64_t continuousEntropy;
};

struct MasterCtx {
    DrbgState state;
    std::mutex mtx;
    std::atomic<bool> initialized{false};
};

static MasterCtx g_master;

static thread_local DrbgState g_tlState;
static thread_local bool g_tlValid = false;
#ifndef _WIN32
static thread_local uint32_t g_tlInitPid = 0;
#endif

using FlashSwirl::Detail::secureZero;

#if defined(__x86_64__) || defined(_M_X64)
    #define HW_RNG_64
#elif defined(__i386__) || defined(_M_IX86)
    #define HW_RNG_32
#endif

#if defined(HW_RNG_64) || defined(HW_RNG_32)
    #define HAS_X86_HW_RNG
#endif

#ifdef HAS_X86_HW_RNG
static bool cpuHasFeature(uint32_t leaf, uint32_t subleaf, uint32_t regIdx, uint32_t bit) {
    uint32_t regs[4] = {0};
#if defined(_MSC_VER)
    __cpuidex(reinterpret_cast<int*>(regs), static_cast<int>(leaf), static_cast<int>(subleaf));
#else
    __cpuid_count(leaf, subleaf, regs[0], regs[1], regs[2], regs[3]);
#endif
    return ((regs[regIdx] >> bit) & 1U) != 0;
}

static bool cpuHasRdrand() {
    // CPUID leaf 1, ECX bit 30
    return cpuHasFeature(1, 0, 2, 30);
}

static bool cpuHasRdseed() {
    // CPUID leaf 7 subleaf 0, EBX bit 18
    return cpuHasFeature(7, 0, 1, 18);
}

#ifdef HW_RNG_32
static bool readRdrand32(uint32_t* out) {
    for (int attempt = 0; attempt < 10; attempt++) {
#if defined(_MSC_VER)
        if (_rdrand32_step(out)) return true;
#else
        unsigned char ok;
        __asm__ __volatile__ (
            "rdrand %0; setc %1"
            : "=r"(*out), "=qm"(ok)
            :
            : "cc"
        );
        if (ok) return true;
#endif
    }
    return false;
}

static bool readRdseed32(uint32_t* out) {
    for (int attempt = 0; attempt < 10; attempt++) {
#if defined(_MSC_VER)
        if (_rdseed32_step(out)) return true;
#else
        unsigned char ok;
        __asm__ __volatile__ (
            "rdseed %0; setc %1"
            : "=r"(*out), "=qm"(ok)
            :
            : "cc"
        );
        if (ok) return true;
#endif
    }
    return false;
}
#endif // HW_RNG_32

#ifdef HW_RNG_64
static bool readRdrand64(uint64_t* out) {
    for (int attempt = 0; attempt < 10; attempt++) {
#if defined(_MSC_VER)
        if (_rdrand64_step(out)) return true;
#else
        unsigned char ok;
        __asm__ __volatile__ (
            "rdrand %0; setc %1"
            : "=r"(*out), "=qm"(ok)
            :
            : "cc"
        );
        if (ok) return true;
#endif
    }
    return false;
}

static bool readRdseed64(uint64_t* out) {
    for (int attempt = 0; attempt < 10; attempt++) {
#if defined(_MSC_VER)
        if (_rdseed64_step(out)) return true;
#else
        unsigned char ok;
        __asm__ __volatile__ (
            "rdseed %0; setc %1"
            : "=r"(*out), "=qm"(ok)
            :
            : "cc"
        );
        if (ok) return true;
#endif
    }
    return false;
}
#endif // HW_RNG_64

static uint64_t readHardwareRand64() {
#ifdef HW_RNG_64
    uint64_t val = 0;
    if (cpuHasRdseed() && readRdseed64(&val)) return val;
    if (cpuHasRdrand() && readRdrand64(&val)) return val;
#else
    uint32_t lo = 0, hi = 0;
    if (cpuHasRdseed() && readRdseed32(&lo) && readRdseed32(&hi)) {
        return (static_cast<uint64_t>(hi) << 32) | lo;
    }
    if (cpuHasRdrand() && readRdrand32(&lo) && readRdrand32(&hi)) {
        return (static_cast<uint64_t>(hi) << 32) | lo;
    }
#endif
    return 0;
}
#endif // HAS_X86_HW_RNG

static bool osRandomBytes(uint8_t* out, size_t len) {
    if (out == nullptr || len == 0) return false;

#ifdef _WIN32
    size_t done = 0;
    while (done < len) {
        ULONG chunk = (ULONG)std::min<size_t>(len - done, 0xFFFFFFFFUL);
        NTSTATUS status = BCryptGenRandom(nullptr, out + done, chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (!BCRYPT_SUCCESS(status)) {
            return false;
        }
        done += chunk;
    }
    return true;
#else
    size_t done = 0;
    while (done < len) {
        ssize_t r = syscall(SYS_getrandom, out + done, len - done, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        done += (size_t)r;
    }
    if (done == len) return true;

    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    while (done < len) {
        ssize_t r = read(fd, out + done, len - done);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        if (r == 0) {
            close(fd);
            return false;
        }
        done += (size_t)r;
    }
    close(fd);
    return true;
#endif
}

static inline uint64_t readHardwareTick() {
#if defined(_WIN32)
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    return (uint64_t)t.QuadPart;
#elif defined(__x86_64__) || defined(__i386__)
    uint32_t lo, hi;
    __asm__ __volatile__ ("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
#else
    struct timeval tv;
    gettimeofday(&tv, nullptr);
    return (uint64_t)tv.tv_sec * 1000000ULL + (uint64_t)tv.tv_usec;
#endif
}

static uint64_t collectJitter() {
    uint64_t delta = 0;
    for (int i = 0; i < 50; i++) {
        uint64_t t0 = readHardwareTick();
        volatile int x = 0;
        for (volatile int j = 0; j < 20; j++) x ^= j * i;
        uint64_t t1 = readHardwareTick();
        delta ^= (t1 - t0) ^ ((t1 - t0) << 17) ^ ((t1 - t0) >> 13);
    }
    return delta;
}

static void stirPoolWithHash(DrbgState& state) {
    uint8_t temp[FlashSwirl::BLOCK_SIZE];
    FlashSwirl_Source chunkSrc;
    chunkSrc.read = nullptr;
    chunkSrc.ctx = nullptr;
    for (size_t offset = 0; offset < POOL_SIZE; offset += FlashSwirl::BLOCK_SIZE) {
        chunkSrc.data = state.pool + offset;
        chunkSrc.len = FlashSwirl::BLOCK_SIZE;
        chunkSrc.totalLen = FlashSwirl::BLOCK_SIZE;
        if (FlashSwirl_Hash(&chunkSrc, 20, temp) == FLASHSWIRL_OK) {
            for (size_t j = 0; j < FlashSwirl::BLOCK_SIZE && offset + j < POOL_SIZE; j++) {
                state.pool[offset + j] = static_cast<uint8_t>(
                    (static_cast<unsigned int>(state.pool[offset + j]) +
                     static_cast<unsigned int>(temp[j])) & 0xFF);
            }
        }
    }
    secureZero(temp, sizeof(temp));
}

static void stirPoolWithStream(DrbgState& state) {
    FlashSwirl_Source poolSrc;
    poolSrc.data = state.pool;
    poolSrc.len = POOL_SIZE;
    poolSrc.read = nullptr;
    poolSrc.ctx = nullptr;
    poolSrc.totalLen = POOL_SIZE;
    FlashSwirl_Sink poolSink;
    poolSink.data = state.pool;
    poolSink.cap = POOL_SIZE;
    poolSink.write = nullptr;
    poolSink.ctx = nullptr;
    FlashSwirl_Crypt(state.key, (int)FlashSwirl::KEY_SIZE,
                     state.nonce, (int)FlashSwirl::NONCE_SIZE,
                     &poolSrc, &poolSink, 20);
}

static void stirPool(DrbgState& state, const uint8_t* entropy, size_t len) {
    if (entropy != nullptr && len > 0) {
        size_t mixLen = std::min(len, POOL_SIZE);
        for (size_t i = 0; i < mixLen; i++) {
            // 模 256 加法混入（比 XOR 更抗相关攻击，参考 VeraCrypt 设计）
            state.pool[i] = static_cast<uint8_t>(
                (static_cast<unsigned int>(state.pool[i]) +
                 static_cast<unsigned int>(entropy[i])) & 0xFF);
        }
    }

    uint64_t gen = state.generatedSinceReseed;
    uint64_t cnt = state.counter;
    for (int i = 0; i < 8; i++) {
        state.pool[i] ^= static_cast<uint8_t>(gen >> (i * 8));
        state.pool[i + 8] ^= static_cast<uint8_t>(cnt >> (i * 8));
    }

    if (STIR_WITH_STREAM_CIPHER) {
        stirPoolWithStream(state);
        stirPoolWithHash(state);  // 流加密可逆，Hash 搅拌保证单向
    } else {
        stirPoolWithHash(state);
    }
}

static void deriveKeyNonceFromPool(DrbgState& state) {
    constexpr size_t DERIVED_SIZE = FlashSwirl::KEY_SIZE + FlashSwirl::NONCE_SIZE;
    uint8_t derived[DERIVED_SIZE] = {0};
    uint8_t salt[FlashSwirl::BLOCK_SIZE] = {0};

    if (POOL_SIZE >= FlashSwirl::BLOCK_SIZE * 2) {
        std::memcpy(salt, state.pool + POOL_SIZE - FlashSwirl::BLOCK_SIZE, FlashSwirl::BLOCK_SIZE);
    }

    uint8_t info[] = {'F', 'S', '-', 'r', 'n', 'g'};
    FlashSwirl_Source ikmSrc;
    ikmSrc.data = state.pool;
    ikmSrc.len = POOL_SIZE;
    ikmSrc.read = nullptr;
    ikmSrc.ctx = nullptr;
    ikmSrc.totalLen = POOL_SIZE;
    FlashSwirl_Source saltSrc;
    saltSrc.data = salt;
    saltSrc.len = sizeof(salt);
    saltSrc.read = nullptr;
    saltSrc.ctx = nullptr;
    saltSrc.totalLen = sizeof(salt);
    FlashSwirl_Source infoSrc;
    infoSrc.data = info;
    infoSrc.len = sizeof(info);
    infoSrc.read = nullptr;
    infoSrc.ctx = nullptr;
    infoSrc.totalLen = sizeof(info);
    FlashSwirl_Sink derivedSink;
    derivedSink.data = derived;
    derivedSink.cap = DERIVED_SIZE;
    derivedSink.write = nullptr;
    derivedSink.ctx = nullptr;
    bool ok = (FlashSwirl_HKDF(&ikmSrc, &saltSrc, &infoSrc,
                               &derivedSink, DERIVED_SIZE, 20) == FLASHSWIRL_OK);

    if (ok) {
        std::memcpy(state.key, derived, FlashSwirl::KEY_SIZE);
        std::memcpy(state.nonce, derived + FlashSwirl::KEY_SIZE, FlashSwirl::NONCE_SIZE);
    } else {
        // HKDF 失败时回退到 Hash 派生
        uint8_t digest1[FlashSwirl::BLOCK_SIZE] = {0};
        uint8_t digest2[FlashSwirl::BLOCK_SIZE] = {0};
        FlashSwirl_Source poolHashSrc;
        poolHashSrc.data = state.pool;
        poolHashSrc.len = FlashSwirl::BLOCK_SIZE;
        poolHashSrc.read = nullptr;
        poolHashSrc.ctx = nullptr;
        poolHashSrc.totalLen = FlashSwirl::BLOCK_SIZE;
        if (FlashSwirl_Hash(&poolHashSrc, 20, digest1) == FLASHSWIRL_OK) {
            FlashSwirl_Source digestSrc;
            digestSrc.data = digest1;
            digestSrc.len = FlashSwirl::BLOCK_SIZE;
            digestSrc.read = nullptr;
            digestSrc.ctx = nullptr;
            digestSrc.totalLen = FlashSwirl::BLOCK_SIZE;
            FlashSwirl_Hash(&digestSrc, 20, digest2);
        }
        std::memcpy(state.key, digest1, FlashSwirl::KEY_SIZE);
        std::memcpy(state.nonce, digest2, FlashSwirl::NONCE_SIZE);
        secureZero(digest1, sizeof(digest1));
        secureZero(digest2, sizeof(digest2));
    }

    secureZero(derived, sizeof(derived));
    secureZero(salt, sizeof(salt));
}

// 硬件 RNG 输出条件化（NIST SP 800-90B 要求）：原始值 + 时间戳做 Hash 取前 8 字节
static uint64_t conditionedHwRand64() {
    uint64_t raw = 0;
#ifdef HAS_X86_HW_RNG
    raw = readHardwareRand64();
#endif
    if (raw == 0) return readHardwareTick();

    uint8_t input[16];
    std::memcpy(input, &raw, 8);
    uint64_t t = readHardwareTick();
    std::memcpy(input + 8, &t, 8);

    uint8_t digest[FlashSwirl::BLOCK_SIZE];
    FlashSwirl_Source condSrc;
    condSrc.data = input;
    condSrc.len = 16;
    condSrc.read = nullptr;
    condSrc.ctx = nullptr;
    condSrc.totalLen = 16;
    if (FlashSwirl_Hash(&condSrc, 20, digest) == FLASHSWIRL_OK) {
        uint64_t result;
        std::memcpy(&result, digest, 8);
        secureZero(digest, sizeof(digest));
        return result;
    }
    // Hash 失败时回退到 XOR 条件化
    secureZero(digest, sizeof(digest));
    return raw ^ (raw >> 32) ^ t;
}

static void collectLibraryEntropy(uint8_t* buf, size_t len) {
    if (buf == nullptr || len == 0) return;

    std::memset(buf, 0, len);
    size_t pos = 0;

    auto writeSample = [&](uint64_t sample) -> bool {
        if (pos + sizeof(sample) > len) return false;
        std::memcpy(buf + pos, &sample, sizeof(sample));
        pos += sizeof(sample);
        return true;
    };

    uint64_t loopRound = 0;


    {
        const size_t largeMemSize = 1024 * 1024;
        uint8_t* largeMem = new (std::nothrow) uint8_t[largeMemSize]();
        uint64_t jitter = 0;
        if (largeMem) {
            for (size_t i = 0; i < largeMemSize; i += 4096 + (i % 256)) {
                uint64_t t0 = readHardwareTick();
                volatile uint8_t val = largeMem[i % largeMemSize];
                (void)val;
                uint64_t t1 = readHardwareTick();
                jitter ^= (t1 - t0) ^ ((t1 - t0) << 19) ^ ((t1 - t0) >> 7);
            }
            jitter ^= readHardwareTick();
            secureZero(largeMem, largeMemSize);
            delete[] largeMem;
        } else {
            jitter = readHardwareTick();
        }
        writeSample(jitter);
    }

    {
        const size_t cacheSize = 256 * 1024;  // L2 缓存大小
        uint8_t* cacheMem = new (std::nothrow) uint8_t[cacheSize]();
        uint64_t cacheJitter = 0;
        if (cacheMem) {
            for (size_t i = 0; i < cacheSize; i += 64) {  // 64 字节缓存行
                uint64_t t0 = readHardwareTick();
                volatile uint8_t val = cacheMem[i];
                (void)val;
                uint64_t t1 = readHardwareTick();
                cacheJitter ^= (t1 - t0) ^ ((t1 - t0) << 17) ^ ((t1 - t0) >> 7);
            }
            cacheJitter ^= readHardwareTick();
            delete[] cacheMem;
        } else {
            cacheJitter = readHardwareTick();
        }
        writeSample(cacheJitter);
    }

    {
        auto worker = [](uint64_t* out) {
            uint64_t x = readHardwareTick();
            for (int j = 0; j < 50; j++) {
                x ^= x << 7;
                x ^= x >> 13;
                x ^= x << 17;
                x ^= x >> 11;
            }
            *out = x ^ readHardwareTick();
        };
        uint64_t result = 0;
        uint64_t t0 = readHardwareTick();
        std::thread t(worker, &result);
        t.join();
        uint64_t t1 = readHardwareTick();
        uint64_t schedJitter = (t1 - t0) ^ result ^ ((t1 - t0) << 21) ^ ((t1 - t0) >> 9) ^ readHardwareTick();
        writeSample(schedJitter);
    }

    {
        uint64_t hwRand = conditionedHwRand64();
        writeSample(hwRand);
    }

    while (pos < len) {
        loopRound++;

        {
            auto now = std::chrono::high_resolution_clock::now();
            uint64_t t = (uint64_t)now.time_since_epoch().count() ^ readHardwareTick() ^ (loopRound << 32);
            if (!writeSample(t)) break;
        }

        {
            uint64_t jitter = collectJitter() ^ readHardwareTick() ^ loopRound;
            if (!writeSample(jitter)) break;
        }

        {
            uint64_t t0 = readHardwareTick();
#ifdef _WIN32
            volatile DWORD tmp = GetCurrentThreadId();
            tmp ^= (DWORD)(uintptr_t)GetModuleHandleA(nullptr);
#else
            volatile uint64_t tmp = (uint64_t)getpid();
            tmp ^= (uint64_t)readHardwareTick();
#endif
            uint64_t t1 = readHardwareTick();
            uint64_t osJitter = (t1 - t0) ^ ((t1 - t0) << 23) ^ ((t1 - t0) >> 11) ^ readHardwareTick() ^ loopRound;
            if (!writeSample(osJitter)) break;
        }

        {
            uint64_t t0 = readHardwareTick();
            void* p = new (std::nothrow) uint8_t[1024 + (size_t)(loopRound % 256)];
            if (p) {
                volatile uint8_t* vp = static_cast<volatile uint8_t*>(p);
                vp[0] = static_cast<uint8_t>(t0);
                delete[] static_cast<uint8_t*>(p);
            }
            uint64_t t1 = readHardwareTick();
            uint64_t heapJitter = (t1 - t0) ^ ((t1 - t0) << 13) ^ ((t1 - t0) >> 23) ^ readHardwareTick() ^ loopRound;
            if (!writeSample(heapJitter)) break;
        }

        {
            uint64_t hwRand = conditionedHwRand64();
            hwRand ^= loopRound;
            if (!writeSample(hwRand)) break;
        }
    }
}

static bool isForkedChild() {
#ifndef _WIN32
    return g_tlValid && (uint32_t)getpid() != g_tlInitPid;
#else
    return false;
#endif
}

static constexpr size_t SYS_ENTROPY_SIZE = 32;

// 重播种主上下文（调用者必须已持有 g_master.mtx）
static void reseedMasterLocked() {
    uint8_t sysEntropy[SYS_ENTROPY_SIZE];
    bool sysOK = osRandomBytes(sysEntropy, sizeof(sysEntropy));

    uint8_t libEntropy[POOL_SIZE];
    collectLibraryEntropy(libEntropy, sizeof(libEntropy));

    if (!g_master.initialized.load(std::memory_order_acquire)) {
        std::memset(g_master.state.pool, 0, POOL_SIZE);
    }

    uint64_t cont = g_master.state.continuousEntropy;
    for (int i = 0; i < 8; i++) {
        g_master.state.pool[i] ^= static_cast<uint8_t>(cont >> (i * 8));
    }

    if (sysOK) {
        stirPool(g_master.state, sysEntropy, sizeof(sysEntropy));
    }

    {
        size_t offset = 0;
        while (offset < sizeof(libEntropy)) {
            size_t chunk = (std::min)(sizeof(libEntropy) - offset, (size_t)128);
            stirPool(g_master.state, libEntropy + offset, chunk);
            offset += chunk;
        }
    }

    deriveKeyNonceFromPool(g_master.state);

    secureZero(sysEntropy, sizeof(sysEntropy));
    secureZero(libEntropy, sizeof(libEntropy));

    g_master.state.counter = 0;
    g_master.state.generatedSinceReseed = 0;
    g_master.state.outputSincePoolUpdate = 0;
    g_master.state.continuousEntropy = 0;
    g_master.initialized.store(true, std::memory_order_release);
}

// 从主上下文派生线程本地状态（调用者未持有锁，函数内部加锁）
static void deriveThreadState() {
    std::lock_guard<std::mutex> lock(g_master.mtx);
    if (!g_master.initialized.load(std::memory_order_acquire)) {
        reseedMasterLocked();
    }
    g_tlState = g_master.state;

    auto tid = std::this_thread::get_id();
    std::hash<std::thread::id> hasher;
    uint64_t tidHash = hasher(tid);
    uint64_t timeHash = readHardwareTick();
    for (int i = 0; i < 8; i++) {
        g_tlState.pool[i] ^= static_cast<uint8_t>(tidHash >> (i * 8));
        g_tlState.pool[i + 8] ^= static_cast<uint8_t>(timeHash >> (i * 8));
    }
    deriveKeyNonceFromPool(g_tlState);

    g_tlState.continuousEntropy = 0;
    g_tlState.generatedSinceReseed = 0;
    g_tlState.outputSincePoolUpdate = 0;

    g_tlValid = true;
#ifndef _WIN32
    g_tlInitPid = (uint32_t)getpid();
#endif
}

static void internalGenerateBytes(DrbgState& state, uint8_t* out, int len) {
    // counter 融入 per-call nonce，确保每次调用使用唯一 IV
    uint8_t callNonce[FlashSwirl::NONCE_SIZE];
    std::memcpy(callNonce, state.nonce, FlashSwirl::NONCE_SIZE);
    for (int i = 0; i < 8 && i < FlashSwirl::NONCE_SIZE; i++) {
        callNonce[i] ^= static_cast<uint8_t>(state.counter >> (i * 8));
    }

    std::memset(out, 0, len);

    FlashSwirl_Source zeroSrc;
    zeroSrc.data = out;
    zeroSrc.len = (uint64_t)len;
    zeroSrc.read = nullptr;
    zeroSrc.ctx = nullptr;
    zeroSrc.totalLen = (uint64_t)len;
    FlashSwirl_Sink outSink;
    outSink.data = out;
    outSink.cap = (uint64_t)len;
    outSink.write = nullptr;
    outSink.ctx = nullptr;
    FlashSwirl_Crypt(state.key, (int)FlashSwirl::KEY_SIZE,
                     callNonce, (int)FlashSwirl::NONCE_SIZE,
                     &zeroSrc, &outSink, 20);

    state.counter++;
    secureZero(callNonce, sizeof(callNonce));

    state.generatedSinceReseed += (uint64_t)len;

    uint64_t feed = 0;
    for (int i = 0; i < len; i += 8) {
        uint64_t chunk = 0;
        int chunkLen = (len - i < 8) ? (len - i) : 8;
        std::memcpy(&chunk, out + i, chunkLen);
        feed ^= chunk;
    }
    state.continuousEntropy ^= feed ^ readHardwareTick();

    state.outputSincePoolUpdate += (uint64_t)len;
    if (state.outputSincePoolUpdate >= 65536) {
        state.outputSincePoolUpdate = 0;
        for (int i = 0; i < 8; i++) {
            state.pool[i] ^= static_cast<uint8_t>(feed >> (i * 8));
        }
        stirPoolWithStream(state);
        stirPoolWithHash(state);  // 流加密可逆，Hash 搅拌保证单向
        deriveKeyNonceFromPool(state);
        state.counter = 0;
    }

}


static bool runStartupKAT() {
    DrbgState testState;
    std::memset(&testState, 0, sizeof(testState));

    for (size_t i = 0; i < POOL_SIZE; i++) {
        testState.pool[i] = static_cast<uint8_t>(i);
    }

    uint8_t savedPool[POOL_SIZE];
    std::memcpy(savedPool, testState.pool, POOL_SIZE);
    stirPoolWithHash(testState);

    bool poolChanged = (std::memcmp(savedPool, testState.pool, POOL_SIZE) != 0);
    if (!poolChanged) return false;

    deriveKeyNonceFromPool(testState);

    uint8_t output1[64] = {0};
    uint8_t output2[64] = {0};
    internalGenerateBytes(testState, output1, 64);
    internalGenerateBytes(testState, output2, 64);

    bool outputsDiffer = (std::memcmp(output1, output2, 64) != 0);
    if (!outputsDiffer) return false;

    bool output1NonZero = false;
    for (int i = 0; i < 64; i++) {
        if (output1[i] != 0) { output1NonZero = true; break; }
    }
    if (!output1NonZero) return false;

    secureZero(savedPool, sizeof(savedPool));
    secureZero(output1, sizeof(output1));
    secureZero(output2, sizeof(output2));
    secureZero(&testState, sizeof(testState));
    return true;
}

static HealthTestResult runHealthTest() {
    HealthTestResult result;
    std::memset(&result, 0, sizeof(result));

    result.katPassed = runStartupKAT();
    if (result.katPassed) {
        std::strncpy(result.katDetail, "KAT 测试通过：Hash 搅拌正常、流加密输出非零且非重复",
                     sizeof(result.katDetail) - 1);
        result.katDetail[sizeof(result.katDetail) - 1] = 0;
    } else {
        std::strncpy(result.katDetail, "KAT 测试失败：Hash 搅拌或流加密功能异常",
                     sizeof(result.katDetail) - 1);
        result.katDetail[sizeof(result.katDetail) - 1] = 0;
    }

    constexpr int NUM_TEST_OUTPUTS = 10;
    constexpr int OUTPUT_SIZE = 64;
    uint8_t prevOutput[OUTPUT_SIZE];
    uint8_t curOutput[OUTPUT_SIZE];
    std::memset(prevOutput, 0, OUTPUT_SIZE);
    std::memset(curOutput, 0, OUTPUT_SIZE);

    bool anyRepeat = false;
    int repeatCount = 0;

    internalGenerateBytes(g_tlState, prevOutput, OUTPUT_SIZE);

    for (int i = 1; i < NUM_TEST_OUTPUTS; i++) {
        internalGenerateBytes(g_tlState, curOutput, OUTPUT_SIZE);
        if (std::memcmp(prevOutput, curOutput, OUTPUT_SIZE) == 0) {
            anyRepeat = true;
            repeatCount++;
        }
        std::memcpy(prevOutput, curOutput, OUTPUT_SIZE);
    }

    result.continuousRepeatPassed = !anyRepeat;
    if (result.continuousRepeatPassed) {
        std::strncpy(result.continuousDetail,
                     "连续输出重复检测通过：10 次连续输出无完全重复",
                     sizeof(result.continuousDetail) - 1);
        result.continuousDetail[sizeof(result.continuousDetail) - 1] = 0;
    } else {
        std::snprintf(result.continuousDetail, sizeof(result.continuousDetail),
                      "连续输出重复检测失败：10 次连续输出中发现 %d 次完全重复", repeatCount);
    }

    secureZero(prevOutput, sizeof(prevOutput));
    secureZero(curOutput, sizeof(curOutput));
    return result;
}

} // namespace Random
} // namespace FlashSwirl

// 生成任意长度密码学安全随机字节（库内部接口，公开 API 为 FlashSwirl_RandomBytes）
int FlashSwirl_RandomBytesInternal(uint8_t* out, int len) {
    if (len <= 0 || out == nullptr) return 0;

    using namespace FlashSwirl::Random;

    if (!g_tlValid) {
        deriveThreadState();
    }

    if (isForkedChild()) {
        g_tlValid = false;
        deriveThreadState();
    }

    if (g_tlState.generatedSinceReseed + (uint64_t)len >= RESEED_INTERVAL) {
        {
            std::lock_guard<std::mutex> lock(g_master.mtx);
            reseedMasterLocked();
        }
        g_tlValid = false;
        deriveThreadState();
    }

    internalGenerateBytes(g_tlState, out, len);

    const int CHUNK = 4096;
    uint8_t sysBuf[CHUNK];
    int remaining = len;
    int offset = 0;
    while (remaining > 0) {
        int chunk = (remaining > CHUNK) ? CHUNK : remaining;
        if (osRandomBytes(sysBuf, (size_t)chunk)) {
            for (int i = 0; i < chunk; i++) {
                out[offset + i] ^= sysBuf[i];
            }
        }
        offset += chunk;
        remaining -= chunk;
    }
    secureZero(sysBuf, sizeof(sysBuf));

    return 0;
}

FLASHSWIRL_API void FlashSwirl_RunHealthTestInternal(int* katPassed, int* continuousPassed,
                                                     char* detailBuf, int detailBufSize) {
    using namespace FlashSwirl::Random;

    if (!g_tlValid) {
        deriveThreadState();
    }

    HealthTestResult result = runHealthTest();

    if (katPassed) *katPassed = result.katPassed ? 1 : 0;
    if (continuousPassed) *continuousPassed = result.continuousRepeatPassed ? 1 : 0;

    if (detailBuf && detailBufSize > 0) {
        int pos = 0;
        int written = std::snprintf(detailBuf + pos, (size_t)detailBufSize, "%s\n%s",
                                    result.katDetail, result.continuousDetail);
        pos = (written < 0) ? detailBufSize : written;
        if (pos > detailBufSize - 1) pos = detailBufSize - 1;
        detailBuf[pos] = 0;
    }
}
