#include "FlashSwirlZero.h"  // 必须最先包含
#include "FlashSwirl.h"
#include "FlashSwirlRandom.h"
#include <cstring>
#include <cstdlib>
#include <vector>
#include <deque>
#include <memory>
#include <cstdint>
#include <climits>

#ifdef _WIN32
#include <windows.h>
#endif

static inline uint32_t readUint32LE(const uint8_t* p);
static inline void keyToState(const uint8_t* key, uint32_t state[8]);
void compressHead(uint32_t state[], const uint8_t block[], int rounds);
void compressARX(uint32_t state[], const uint8_t block[], int rounds);
static void compressDirectHead(uint32_t state[], const uint8_t block[], int rounds);
static void compressDirectARX(uint32_t state[], const uint8_t block[], int rounds);
static void generateKeystreamBlock(const uint32_t baseNonce[8], uint64_t counter, int rounds,
                                    uint8_t keystream[FlashSwirl::BLOCK_SIZE]);

extern int FlashSwirl_GetSIMDLevel();
#if defined(__ARM_NEON) || defined(__aarch64__) || defined(_M_ARM64)
extern void FlashSwirl_Keystream4_NEON(const uint32_t baseNonce[8], uint64_t counter, int normalizedRounds,
                                        uint8_t* dst, const uint8_t* src);
#else
extern void FlashSwirl_Keystream4_SSE2(const uint32_t baseNonce[8], uint64_t counter, int normalizedRounds,
                                        uint8_t* dst, const uint8_t* src);
extern void FlashSwirl_Keystream8_AVX2(const uint32_t baseNonce[8], uint64_t counter, int normalizedRounds,
                                        uint8_t* dst, const uint8_t* src);
#endif

static constexpr size_t PARALLEL_THRESHOLD = 64 << 10; // 64KB以上启用并行处理

// 初始状态
static const uint8_t FIXED_INITIAL_STATE[FlashSwirl::KEY_SIZE] = {
    0x46, 0x6c, 0x61, 0x73, 0x68, 0x53, 0x77, 0x69,
    0x72, 0x6c, 0xe9, 0x97, 0xaa, 0xe6, 0x97, 0x8b,
    0x20, 0x46, 0x65, 0x6e, 0x67, 0x5a, 0x68, 0x69,
    0x58, 0x69, 0x61, 0x58, 0x69, 0x61, 0x6e, 0x67,
};

// 缓存的固定初始状态
static uint32_t cachedFixedState[8];

namespace {
    struct FixedStateInitializer {
        FixedStateInitializer() {
            keyToState(FIXED_INITIAL_STATE, cachedFixedState);
        }
    };
    static FixedStateInitializer init;
}

using FlashSwirl::Detail::secureZero;

extern "C" FLASHSWIRL_API void FlashSwirl_Zeroize(void* p, uint64_t n) {
    if (p == nullptr || n == 0) return;
    secureZero(p, (size_t)n);
}

static bool constantTimeCompare(const uint8_t* a, const uint8_t* b, size_t len) {
    if (len == 0) return false;
    uint8_t result = 0;
    for (size_t i = 0; i < len; i++) {
        result |= a[i] ^ b[i];
    }
    return result == 0;
}

static bool ValidateKey(const uint8_t* key, int len) {
    return key != nullptr && len == FlashSwirl::KEY_SIZE;
}

static bool ValidateNonce(const uint8_t* nonce, int len) {
    return nonce != nullptr && len == FlashSwirl::NONCE_SIZE;
}

static bool ValidateKeyAndNonce(const uint8_t* key, int keyLen, const uint8_t* nonce, int nonceLen) {
    return ValidateKey(key, keyLen) && ValidateNonce(nonce, nonceLen);
}

struct SourceReader {
    const FlashSwirl_Source* src;
    uint64_t memPos;
    bool     ioError;

    const uint8_t* next(uint8_t* buf, int cap, int* len) {
        const FlashSwirl_Source* s = src;
        if (s->data) {
            uint64_t remain = s->len - memPos;
            if (remain == 0) { *len = 0; return nullptr; }
            int n = remain > (uint64_t)cap ? cap : (int)remain;
            if (n > INT_MAX) n = INT_MAX;
            memPos += (uint64_t)n;
            *len = n;
            return s->data + (memPos - (uint64_t)n);
        }
        if (!s->read) { *len = 0; return nullptr; }
        int n = s->read(s->ctx, buf, cap);
        if (n < 0 || n > cap) { ioError = true; *len = 0; return nullptr; }
        if (n == 0) { *len = 0; return nullptr; }
        *len = n;
        return buf;
    }
};

struct SinkWriter {
    FlashSwirl_Sink* sink;
    uint64_t pos;
    bool ioError;

    bool write(const uint8_t* p, size_t n) {
        if (n == 0) return true;
        FlashSwirl_Sink* s = sink;
        if (s->data) {
            if (pos + (uint64_t)n > s->cap) return false;
            memcpy(s->data + pos, p, n);
            pos += (uint64_t)n;
            return true;
        }
        if (!s->write) return false;
        size_t off = 0;
        while (off < n) {
            size_t chunk = n - off;
            if (chunk > (size_t)INT_MAX) chunk = INT_MAX;
            int r = s->write(s->ctx, p + off, (int)chunk);
            if (r <= 0 || (size_t)r > chunk) { ioError = true; return false; }
            off += (size_t)r;
        }
        pos += (uint64_t)n;
        return true;
    }
};

static inline FlashSwirl_Status sinkFailStatus(const SinkWriter& w) {
    return w.ioError ? FLASHSWIRL_E_IO : FLASHSWIRL_E_BUFFER;
}

static bool sourceLength(const FlashSwirl_Source* src, uint64_t* len) {
    if (!src || (!src->data && !src->read)) { *len = 0; return true; }
    if (src->data) { *len = src->len; return true; }
    if (src->totalLen == FLASHSWIRL_LEN_UNKNOWN) return false;
    *len = src->totalLen;
    return true;
}

static bool sourceMemory(const FlashSwirl_Source* src, const uint8_t** data, uint64_t* len) {
    if (!src || (!src->data && !src->read)) { *data = nullptr; *len = 0; return true; }
    if (!src->data) return false;
    *data = src->data;
    *len = src->len;
    return true;
}

static inline uint32_t readUint32LE(const uint8_t* p) {
    uint32_t v;
    memcpy(&v, p, sizeof(uint32_t));
    return v;
}

static inline void writeUint32LE(uint8_t* p, uint32_t v) {
    memcpy(p, &v, sizeof(uint32_t));
}

static inline void writeUint64LE(uint8_t* p, uint64_t v) {
    memcpy(p, &v, sizeof(uint64_t));
}

static inline uint64_t readUint64LE(const uint8_t* p) {
    uint64_t v;
    memcpy(&v, p, sizeof(uint64_t));
    return v;
}

static inline void xorBytes(uint8_t* dst, const uint8_t* src, int n) {
    if (n == 0) return;

    int i = 0;
    for (; i + 64 <= n; i += 64) {
        for (int w = 0; w < 8; w++) {
            uint64_t v = readUint64LE(&dst[i + w * 8]) ^ readUint64LE(&src[i + w * 8]);
            writeUint64LE(&dst[i + w * 8], v);
        }
    }
    for (; i + 8 <= n; i += 8) {
        uint64_t v = readUint64LE(&dst[i]) ^ readUint64LE(&src[i]);
        writeUint64LE(&dst[i], v);
    }
    for (; i < n; i++) {
        dst[i] ^= src[i];
    }
}

// src 与 dst 可为同一缓冲区原地XOR，不可部分重叠
static inline void xorBlock32(uint8_t* dst, const uint8_t* src, int offset,
                               uint32_t s0, uint32_t s1, uint32_t s2, uint32_t s3,
                               uint32_t s4, uint32_t s5, uint32_t s6, uint32_t s7) {
    uint32_t state[8] = {s0, s1, s2, s3, s4, s5, s6, s7};
    for (int w = 0; w < 4; w++) {
        uint64_t k;
        memcpy(&k, &state[w * 2], sizeof(uint64_t));
        uint64_t v = readUint64LE(&src[offset + w * 8]) ^ k;
        writeUint64LE(&dst[offset + w * 8], v);
    }
}

#include <thread>
#include <mutex>
#include <condition_variable>
#include <functional>
static int getOptimalWorkerCount(int dataSize) {
    int cpuCount = (int)std::thread::hardware_concurrency();
    if (cpuCount <= 1) return 1;

    int blocks = dataSize / FlashSwirl::BLOCK_SIZE;
    if (blocks < cpuCount * 256) {
        int maxWorkers = blocks / 256;
        if (maxWorkers < 1) maxWorkers = 1;
        return maxWorkers;
    }
    if (cpuCount > 8) return 8;
    return cpuCount;
}

namespace {

class WorkerPool {
public:
    static WorkerPool& get() {
        static WorkerPool pool;
        return pool;
    }

    void run(int tasks, const std::function<void(int)>& job) {
        if (tasks <= 0) return;
        std::lock_guard<std::mutex> batchLock(batchMutex_);
        if (threads_.size() <= 1) {
            for (int i = 0; i < tasks; i++) job(i);
            return;
        }
        {
            std::lock_guard<std::mutex> lk(mutex_);
            job_ = &job;
            tasks_ = tasks;
            next_ = 0;
            remaining_ = tasks;
            ++generation_;
        }
        cv_.notify_all();
        std::unique_lock<std::mutex> lk(mutex_);
        doneCv_.wait(lk, [this] { return remaining_ == 0; });
    }

private:
    WorkerPool() {
        unsigned hw = std::thread::hardware_concurrency();
        int n = hw == 0 ? 4 : (int)hw;
        if (n > 8) n = 8;
        for (int i = 0; i < n; i++) {
            threads_.emplace_back([this] { workerLoop(); });
        }
    }

    ~WorkerPool() {
        {
            std::lock_guard<std::mutex> lk(mutex_);
            stop_ = true;
            ++generation_;
        }
        cv_.notify_all();
        for (auto& t : threads_) t.join();
    }

    WorkerPool(const WorkerPool&) = delete;
    WorkerPool& operator=(const WorkerPool&) = delete;

    void workerLoop() {
        uint64_t seen = 0;
        for (;;) {
            {
                std::unique_lock<std::mutex> lk(mutex_);
                cv_.wait(lk, [this, seen] { return stop_ || generation_ != seen; });
                if (stop_) return;
                seen = generation_;
            }
            for (;;) {
                const std::function<void(int)>* job;
                int index;
                {
                    std::lock_guard<std::mutex> lk(mutex_);
                    if (next_ >= tasks_) break;
                    index = next_++;
                    job = job_;
                }
                (*job)(index);
                {
                    std::lock_guard<std::mutex> lk(mutex_);
                    if (--remaining_ == 0) doneCv_.notify_all();
                }
            }
        }
    }

    std::vector<std::thread> threads_;
    std::mutex batchMutex_;
    std::mutex mutex_;
    std::condition_variable cv_;
    std::condition_variable doneCv_;
    const std::function<void(int)>* job_ = nullptr;
    int tasks_ = 0;
    int next_ = 0;
    int remaining_ = 0;
    uint64_t generation_ = 0;
    bool stop_ = false;
};

}

static inline void quarterRoundScalar(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) {
    a += b;
    d ^= a;
    d = (d << 16) | (d >> 16);
    c += d;
    b ^= c;
    b = (b << 12) | (b >> 20);
    a += b;
    d ^= a;
    d = (d << 8) | (d >> 24);
    c += d;
    b ^= c;
    b = (b << 7) | (b >> 25);
}

static inline void quarterRoundInline(uint32_t a, uint32_t b, uint32_t c, uint32_t d,
                                       uint32_t& oa, uint32_t& ob, uint32_t& oc, uint32_t& od) {
    quarterRoundScalar(a, b, c, d);
    oa = a; ob = b; oc = c; od = d;
}

static inline void swirlRoundInline(uint32_t s0, uint32_t s1, uint32_t s2, uint32_t s3,
                                     uint32_t s4, uint32_t s5, uint32_t s6, uint32_t s7,
                                     uint32_t& o0, uint32_t& o1, uint32_t& o2, uint32_t& o3,
                                     uint32_t& o4, uint32_t& o5, uint32_t& o6, uint32_t& o7) {
    quarterRoundInline(s0, s1, s2, s3, s0, s1, s2, s3);
    quarterRoundInline(s4, s5, s6, s7, s4, s5, s6, s7);

    quarterRoundInline(s0, s5, s2, s7, s0, s5, s2, s7);
    quarterRoundInline(s1, s4, s3, s6, s1, s4, s3, s6);

    o0 = s0; o1 = s1; o2 = s2; o3 = s3;
    o4 = s4; o5 = s5; o6 = s6; o7 = s7;
}

static inline int normalizeRounds(int rounds) {
    if (rounds == 8 || rounds == 20) {
        return rounds / 2;
    }
    return 10;
}

static inline void applySwirlRounds(uint32_t state[8], int rounds) {
    rounds = normalizeRounds(rounds);
    uint32_t s0 = state[0], s1 = state[1], s2 = state[2], s3 = state[3];
    uint32_t s4 = state[4], s5 = state[5], s6 = state[6], s7 = state[7];
    while (rounds >= 4) {
        swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
        swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
        swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
        swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
        rounds -= 4;
    }
    while (rounds > 0) {
        swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
        rounds--;
    }
    state[0] = s0; state[1] = s1; state[2] = s2; state[3] = s3;
    state[4] = s4; state[5] = s5; state[6] = s6; state[7] = s7;
}

static inline void keyToState(const uint8_t* key, uint32_t state[8]) {
    for (int i = 0; i < 8; i++) {
        state[i] = readUint32LE(key + i * 4);
    }
}

static inline void stateToBytes(const uint32_t state[8], uint8_t* buffer) {
    for (int i = 0; i < 8; i++) {
        writeUint32LE(buffer + i * 4, state[i]);
    }
}

static int makeBaseNonce(const uint8_t* key, const uint8_t* nonce, uint32_t baseNonce[8]) {
    if (!ValidateKey(key, FlashSwirl::KEY_SIZE) || !ValidateNonce(nonce, FlashSwirl::NONCE_SIZE)) {
        return -1;
    }

    uint32_t keyState[8];
    keyToState(key, keyState);

    for (int i = 0; i < 8; i++) {
        baseNonce[i] = keyState[i] ^ cachedFixedState[i];
    }

    for (int i = 0; i < FlashSwirl::NONCE_SIZE / 4; i++) {
        baseNonce[i] += readUint32LE(nonce + i * 4);
    }

    applySwirlRounds(baseNonce, 20);

    for (int i = 0; i < 8; i++) {
        baseNonce[i] += keyState[i];
    }

    secureZero(keyState, sizeof(keyState));
    return 0;
}

static void generateKeystreamBlock(const uint32_t baseNonce[8], uint64_t counter, int rounds,
                                    uint8_t keystream[FlashSwirl::BLOCK_SIZE]) {
    uint32_t state[8];
    memcpy(state, baseNonce, sizeof(uint32_t) * 8);
    state[6] ^= uint32_t(counter >> 32);
    state[7] ^= uint32_t(counter);

    uint32_t original[8];
    memcpy(original, state, sizeof(uint32_t) * 8);

    applySwirlRounds(state, rounds);

    for (int i = 0; i < 8; i++) {
        state[i] += original[i];
    }

    stateToBytes(state, keystream);
}

static uint64_t processKeystreamBlocksBatch(const uint32_t baseNonce[8], uint64_t counter, int normalizedRounds,
                                             uint8_t* dst, const uint8_t* src, int dataLen) {
    int numBlocks = dataLen / FlashSwirl::BLOCK_SIZE;
    if (numBlocks == 0) return counter;

    int i = 0;
    int simdLevel = FlashSwirl_GetSIMDLevel();

    if (simdLevel >= 2) {
        for (; i + 7 < numBlocks; i += 8) {
            FlashSwirl_Keystream8_AVX2(baseNonce, counter + uint64_t(i), normalizedRounds,
                                        dst + i * FlashSwirl::BLOCK_SIZE,
                                        src + i * FlashSwirl::BLOCK_SIZE);
        }
    }

    if (simdLevel >= 1) {
#if defined(__ARM_NEON) || defined(__aarch64__) || defined(_M_ARM64)
        for (; i + 3 < numBlocks; i += 4) {
            FlashSwirl_Keystream4_NEON(baseNonce, counter + uint64_t(i), normalizedRounds,
                                        dst + i * FlashSwirl::BLOCK_SIZE,
                                        src + i * FlashSwirl::BLOCK_SIZE);
        }
#else
        for (; i + 3 < numBlocks; i += 4) {
            FlashSwirl_Keystream4_SSE2(baseNonce, counter + uint64_t(i), normalizedRounds,
                                        dst + i * FlashSwirl::BLOCK_SIZE,
                                        src + i * FlashSwirl::BLOCK_SIZE);
        }
#endif
    }

    for (; i < numBlocks; i++) {
        uint32_t s0 = baseNonce[0];
        uint32_t s1 = baseNonce[1];
        uint32_t s2 = baseNonce[2];
        uint32_t s3 = baseNonce[3];
        uint32_t s4 = baseNonce[4];
        uint32_t s5 = baseNonce[5];
        uint32_t s6 = baseNonce[6] ^ uint32_t((counter + uint64_t(i)) >> 32);
        uint32_t s7 = baseNonce[7] ^ uint32_t(counter + uint64_t(i));

        uint32_t o0 = s0, o1 = s1, o2 = s2, o3 = s3;
        uint32_t o4 = s4, o5 = s5, o6 = s6, o7 = s7;

        int r = normalizedRounds;
        while (r >= 4) {
            swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
            swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
            swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
            swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
            r -= 4;
        }
        while (r > 0) {
            swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
            r--;
        }

        s0 += o0; s1 += o1; s2 += o2; s3 += o3;
        s4 += o4; s5 += o5; s6 += o6; s7 += o7;

        xorBlock32(dst, src, i * FlashSwirl::BLOCK_SIZE, s0, s1, s2, s3, s4, s5, s6, s7);
    }

    return counter + uint64_t(numBlocks);
}

static uint64_t processKeystreamBlocksParallel(const uint32_t baseNonce[8], uint64_t counter, int rounds,
                                                uint8_t* dst, const uint8_t* src, int dataLen) {
    int numBlocks = dataLen / FlashSwirl::BLOCK_SIZE;
    if (numBlocks == 0) return counter;

    int workers = getOptimalWorkerCount(dataLen);
    if (workers <= 1) {
        return processKeystreamBlocksBatch(baseNonce, counter, normalizeRounds(rounds), dst, src, dataLen);
    }

    int normalizedRounds = normalizeRounds(rounds);
    int blocksPerWorker = (numBlocks + workers - 1) / workers;
    int tasks = (numBlocks + blocksPerWorker - 1) / blocksPerWorker;

    WorkerPool::get().run(tasks, [=](int w) {
        int startBlock = w * blocksPerWorker;
        int endBlock = startBlock + blocksPerWorker;
        if (endBlock > numBlocks) endBlock = numBlocks;
        int chunkSize = (endBlock - startBlock) * FlashSwirl::BLOCK_SIZE;
        processKeystreamBlocksBatch(baseNonce, counter + uint64_t(startBlock), normalizedRounds,
                                    dst + startBlock * FlashSwirl::BLOCK_SIZE,
                                    src + startBlock * FlashSwirl::BLOCK_SIZE,
                                    chunkSize);
    });

    return counter + uint64_t(numBlocks);
}

struct HashState {
    uint32_t state[8];
    uint8_t pending[2 * FlashSwirl::BLOCK_SIZE];
    int pendingLen;
    uint64_t total;
    int rounds;
    bool isFirstBlock;
};

static HashState newHashStateWithRounds(int normalizedRounds) {
    HashState h;
    h.pendingLen = 0;
    h.total = 0;
    h.rounds = normalizedRounds;
    h.isFirstBlock = true;

    memcpy(h.state, cachedFixedState, sizeof(h.state));

    memset(h.pending, 0, sizeof(h.pending));
    return h;
}

static void hashStateWrite(HashState* h, const uint8_t* data, int len);

// AEAD 认证输入按 RFC 8439 帧格式编码：AD‖补零‖密文‖补零‖le64(AD长度)‖le64(密文长度)
static void aeadMacWriteAd(HashState* inner, const uint8_t* ad, uint64_t adLen) {
    if (adLen > 0 && ad != nullptr) {
        hashStateWrite(inner, ad, (int)adLen);
        int pad = (int)(adLen % FlashSwirl::BLOCK_SIZE);
        if (pad > 0) {
            uint8_t zeros[FlashSwirl::BLOCK_SIZE] = {0};
            hashStateWrite(inner, zeros, (int)FlashSwirl::BLOCK_SIZE - pad);
        }
    }
}

static void aeadMacFinish(HashState* inner, uint64_t adLen, uint64_t ctLen) {
    int ctMod = (int)(ctLen % FlashSwirl::BLOCK_SIZE);
    if (ctMod > 0) {
        uint8_t zeros[FlashSwirl::BLOCK_SIZE] = {0};
        hashStateWrite(inner, zeros, (int)FlashSwirl::BLOCK_SIZE - ctMod);
    }
    uint8_t lens[16];
    writeUint64LE(lens, adLen);
    writeUint64LE(lens + 8, ctLen);
    hashStateWrite(inner, lens, sizeof(lens));
}

static inline void compressHashBlock(HashState* h, const uint8_t* block) {
    if (h->isFirstBlock) {
        compressDirectHead(h->state, block, h->rounds);
        h->isFirstBlock = false;
    } else {
        compressDirectARX(h->state, block, h->rounds);
    }
}

static void hashStateWrite(HashState* h, const uint8_t* data, int len) {
    h->total += uint64_t(len);

    if (h->pendingLen > 0) {
        int need = FlashSwirl::BLOCK_SIZE - h->pendingLen;
        if (len >= need) {
            memcpy(h->pending + h->pendingLen, data, need);
            compressHashBlock(h, h->pending);
            h->pendingLen = 0;
            data += need;
            len -= need;
        } else {
            memcpy(h->pending + h->pendingLen, data, len);
            h->pendingLen += len;
            return;
        }
    }

    if (len >= FlashSwirl::BLOCK_SIZE && h->isFirstBlock) {
        compressHashBlock(h, data);
        data += FlashSwirl::BLOCK_SIZE;
        len -= FlashSwirl::BLOCK_SIZE;
    }

    while (len >= FlashSwirl::BLOCK_SIZE) {
        compressDirectARX(h->state, data, h->rounds);
        data += FlashSwirl::BLOCK_SIZE;
        len -= FlashSwirl::BLOCK_SIZE;
    }

    if (len > 0) {
        memcpy(h->pending, data, len);
        h->pendingLen = len;
    }
}

static void hashStateWriteBatch(HashState* h, const uint8_t* data, int len) {
    h->total += uint64_t(len);

    if (h->pendingLen > 0) {
        int need = FlashSwirl::BLOCK_SIZE - h->pendingLen;
        if (len >= need) {
            memcpy(h->pending + h->pendingLen, data, need);
            compressHashBlock(h, h->pending);
            h->pendingLen = 0;
            data += need;
            len -= need;
        } else {
            memcpy(h->pending + h->pendingLen, data, len);
            h->pendingLen += len;
            return;
        }
    }

    int numBlocks = len / FlashSwirl::BLOCK_SIZE;
    int consumedBytes = 0;
    if (numBlocks > 0 && h->isFirstBlock) {
        compressHashBlock(h, data);
        numBlocks--;
        consumedBytes += FlashSwirl::BLOCK_SIZE;
    }

    for (int i = 0; i < numBlocks; i++) {
        compressDirectARX(h->state, data + consumedBytes + i * FlashSwirl::BLOCK_SIZE, h->rounds);
    }

    int remaining = (numBlocks + (consumedBytes > 0 ? 1 : 0)) * FlashSwirl::BLOCK_SIZE;
    remaining = len - remaining;
    if (remaining > 0) {
        memcpy(h->pending, data + consumedBytes + numBlocks * FlashSwirl::BLOCK_SIZE, remaining);
        h->pendingLen = remaining;
    }
}

static void hashStateSum(HashState* h, uint8_t out[FlashSwirl::BLOCK_SIZE]) {
    uint32_t state[8];
    memcpy(state, h->state, sizeof(state));

    uint8_t pending[2 * FlashSwirl::BLOCK_SIZE];
    memcpy(pending, h->pending, h->pendingLen);
    int pendingLen = h->pendingLen;
    uint64_t total = h->total;

    pending[pendingLen] = 0x80;
    pendingLen++;

    int pad = (FlashSwirl::BLOCK_SIZE - (pendingLen + 8) % FlashSwirl::BLOCK_SIZE) % FlashSwirl::BLOCK_SIZE;
    for (int i = 0; i < pad; i++) {
        pending[pendingLen] = 0;
        pendingLen++;
    }

    writeUint64LE(pending + pendingLen, total * 8);
    pendingLen += 8;

    for (int i = 0; i < pendingLen; i += FlashSwirl::BLOCK_SIZE) {
        compressDirectHead(state, pending + i, h->rounds);
    }

    {
        int finalRounds = h->rounds;
        uint32_t preFinal[8];
        memcpy(preFinal, state, sizeof(preFinal));
        uint32_t s0 = state[0], s1 = state[1], s2 = state[2], s3 = state[3];
        uint32_t s4 = state[4], s5 = state[5], s6 = state[6], s7 = state[7];
        while (finalRounds >= 4) {
            swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
            swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
            swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
            swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
            finalRounds -= 4;
        }
        while (finalRounds > 0) {
            swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
            finalRounds--;
        }
        state[0] = s0; state[1] = s1; state[2] = s2; state[3] = s3;
        state[4] = s4; state[5] = s5; state[6] = s6; state[7] = s7;
        for (int i = 0; i < 8; i++) {
            state[i] += preFinal[i];
        }
        stateToBytes(state, out);
    }
}

class AeadMacPipeline {
public:
    AeadMacPipeline(const HashState& initial, bool useThread)
        : inlineState_(initial), workerState_(initial) {
        if (useThread) {
            worker_ = std::thread([this] { workerLoop(); });
        }
    }

    ~AeadMacPipeline() {
        stopWorker();
    }

    void submit(const uint8_t* data, size_t len) {
        if (len == 0) return;
        if (!worker_.joinable()) {
            hashStateWriteBatch(&inlineState_, data, (int)len);
            return;
        }
        std::vector<uint8_t> buf;
        {
            std::unique_lock<std::mutex> lk(mutex_);
            doneCv_.wait(lk, [this] { return pending_ < kMaxPending; });
            if (!freeBufs_.empty()) {
                buf = std::move(freeBufs_.back());
                freeBufs_.pop_back();
            }
        }
        buf.assign(data, data + len);
        {
            std::lock_guard<std::mutex> lk(mutex_);
            queue_.push_back(std::move(buf));
            pending_++;
        }
        jobCv_.notify_one();
    }

    HashState finish() {
        if (!worker_.joinable()) return inlineState_;
        {
            std::unique_lock<std::mutex> lk(mutex_);
            doneCv_.wait(lk, [this] { return pending_ == 0; });
            stop_ = true;
            jobCv_.notify_all();
        }
        worker_.join();
        return workerState_;
    }

private:
    static const int kMaxPending = 2;

    void stopWorker() {
        if (!worker_.joinable()) return;
        {
            std::lock_guard<std::mutex> lk(mutex_);
            stop_ = true;
            jobCv_.notify_all();
        }
        worker_.join();
    }

    void workerLoop() {
        for (;;) {
            std::vector<uint8_t> buf;
            {
                std::unique_lock<std::mutex> lk(mutex_);
                jobCv_.wait(lk, [this] { return stop_ || !queue_.empty(); });
                if (queue_.empty()) {
                    if (stop_) return;
                    continue;
                }
                buf = std::move(queue_.front());
                queue_.pop_front();
            }
            hashStateWriteBatch(&workerState_, buf.data(), (int)buf.size());
            {
                std::lock_guard<std::mutex> lk(mutex_);
                pending_--;
                freeBufs_.push_back(std::move(buf));
                doneCv_.notify_all();
            }
        }
    }

    HashState inlineState_;
    HashState workerState_;
    std::thread worker_;
    std::mutex mutex_;
    std::condition_variable jobCv_;
    std::condition_variable doneCv_;
    std::deque<std::vector<uint8_t>> queue_;
    std::vector<std::vector<uint8_t>> freeBufs_;
    int pending_ = 0;
    bool stop_ = false;
};

static inline uint32_t hashMsgRotate(uint32_t m) {
    return (m << 17) | (m >> 15);
}

static inline uint32_t hashChainInj(uint32_t o, int i) {
    int r = (i * 3 + 2) & 31;
    uint32_t ro = (o << r) | (o >> ((32 - r) & 31));
    return o + ro;
}

// 压缩块两段注入的固定常量：打破轮间对称、区分两条压缩路径
static const uint32_t blockConstGF[8] = {
    0x6A09E667u, 0xF3BCC908u, 0xBB67AE85u, 0x84CAA73Bu,
    0x3C6EF372u, 0xFE94F82Bu, 0xA54FF53Au, 0x5F1D36F1u,
};
static const uint32_t blockConstARX[8] = {
    0x243F6A88u, 0x85A308D3u, 0x13198A2Eu, 0x03707344u,
    0xA4093822u, 0x299F31D0u, 0x082EFA98u, 0xEC4E6C89u,
};

void compressHead(uint32_t state[], const uint8_t block[], int rounds) {
    compressDirectHead(state, block, normalizeRounds(rounds));
}

void compressARX(uint32_t state[], const uint8_t block[], int rounds) {
    compressDirectARX(state, block, normalizeRounds(rounds));
}

static void compressDirectHead(uint32_t state[], const uint8_t block[], int rounds) {
    uint32_t m0 = readUint32LE(block);
    uint32_t m1 = readUint32LE(block + 4);
    uint32_t m2 = readUint32LE(block + 8);
    uint32_t m3 = readUint32LE(block + 12);
    uint32_t m4 = readUint32LE(block + 16);
    uint32_t m5 = readUint32LE(block + 20);
    uint32_t m6 = readUint32LE(block + 24);
    uint32_t m7 = readUint32LE(block + 28);

    uint32_t o0 = state[0], o1 = state[1], o2 = state[2], o3 = state[3];
    uint32_t o4 = state[4], o5 = state[5], o6 = state[6], o7 = state[7];

    uint32_t s0 = o0 + blockConstGF[0];
    uint32_t s1 = o1 + blockConstGF[1];
    uint32_t s2 = o2 + blockConstGF[2];
    uint32_t s3 = o3 + blockConstGF[3];
    uint32_t s4 = o4 + blockConstGF[4];
    uint32_t s5 = o5 + blockConstGF[5];
    uint32_t s6 = o6 + blockConstGF[6];
    uint32_t s7 = o7 + blockConstGF[7];

    swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
    s0 += hashChainInj(o0, 0) + blockConstARX[0];
    s1 += hashChainInj(o1, 1) + blockConstARX[1];
    s2 += hashChainInj(o2, 2) + blockConstARX[2];
    s3 += hashChainInj(o3, 3) + blockConstARX[3];
    s4 += hashChainInj(o4, 4) + blockConstARX[4];
    s5 += hashChainInj(o5, 5) + blockConstARX[5];
    s6 += hashChainInj(o6, 6) + blockConstARX[6];
    s7 += hashChainInj(o7, 7) + blockConstARX[7];

    int r = rounds - 1;
    if (r < 1) r = 1;
    while (r >= 4) {
        swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
        swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
        swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
        swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
        r -= 4;
    }
    while (r > 0) {
        swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
        r--;
    }

    state[0] = (s0 + m0) ^ o0;
    state[1] = (s1 + m1) ^ o1;
    state[2] = (s2 + m2) ^ o2;
    state[3] = (s3 + m3) ^ o3;
    state[4] = (s4 + m4) ^ o4;
    state[5] = (s5 + m5) ^ o5;
    state[6] = (s6 + m6) ^ o6;
    state[7] = (s7 + m7) ^ o7;
}

static void compressDirectARX(uint32_t state[], const uint8_t block[], int rounds) {
    uint32_t m0 = readUint32LE(block);
    uint32_t m1 = readUint32LE(block + 4);
    uint32_t m2 = readUint32LE(block + 8);
    uint32_t m3 = readUint32LE(block + 12);
    uint32_t m4 = readUint32LE(block + 16);
    uint32_t m5 = readUint32LE(block + 20);
    uint32_t m6 = readUint32LE(block + 24);
    uint32_t m7 = readUint32LE(block + 28);

    uint32_t o0 = state[0], o1 = state[1], o2 = state[2], o3 = state[3];
    uint32_t o4 = state[4], o5 = state[5], o6 = state[6], o7 = state[7];

    uint32_t s0 = o0 + hashMsgRotate(m0) + blockConstARX[0];
    uint32_t s1 = o1 + hashMsgRotate(m1) + blockConstARX[1];
    uint32_t s2 = o2 + hashMsgRotate(m2) + blockConstARX[2];
    uint32_t s3 = o3 + hashMsgRotate(m3) + blockConstARX[3];
    uint32_t s4 = o4 + hashMsgRotate(m4) + blockConstARX[4];
    uint32_t s5 = o5 + hashMsgRotate(m5) + blockConstARX[5];
    uint32_t s6 = o6 + hashMsgRotate(m6) + blockConstARX[6];
    uint32_t s7 = o7 + hashMsgRotate(m7) + blockConstARX[7];

    swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
    s0 += hashChainInj(o0, 0) + blockConstGF[0];
    s1 += hashChainInj(o1, 1) + blockConstGF[1];
    s2 += hashChainInj(o2, 2) + blockConstGF[2];
    s3 += hashChainInj(o3, 3) + blockConstGF[3];
    s4 += hashChainInj(o4, 4) + blockConstGF[4];
    s5 += hashChainInj(o5, 5) + blockConstGF[5];
    s6 += hashChainInj(o6, 6) + blockConstGF[6];
    s7 += hashChainInj(o7, 7) + blockConstGF[7];

    int r = rounds - 1;
    if (r < 1) r = 1;
    while (r >= 4) {
        swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
        swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
        swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
        swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
        r -= 4;
    }
    while (r > 0) {
        swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
        r--;
    }

    state[0] = (s0 + m0) ^ o0;
    state[1] = (s1 + m1) ^ o1;
    state[2] = (s2 + m2) ^ o2;
    state[3] = (s3 + m3) ^ o3;
    state[4] = (s4 + m4) ^ o4;
    state[5] = (s5 + m5) ^ o5;
    state[6] = (s6 + m6) ^ o6;
    state[7] = (s7 + m7) ^ o7;
}

static int hashWithState(const uint32_t initialState[8],
                          const uint8_t* data, size_t dataLen,
                          int rounds, uint8_t out[FlashSwirl::BLOCK_SIZE]) {
    uint32_t state[8];
    memcpy(state, initialState, sizeof(uint32_t) * 8);

    uint8_t pending[2 * FlashSwirl::BLOCK_SIZE];
    int pendingLen = 0;
    bool isFirstBlock = true;

    const uint8_t* src = data;
    size_t remaining = dataLen;

    if (remaining >= (size_t)FlashSwirl::BLOCK_SIZE && isFirstBlock) {
        compressHead(state, src, rounds);
        src += FlashSwirl::BLOCK_SIZE;
        remaining -= FlashSwirl::BLOCK_SIZE;
        isFirstBlock = false;
    }

    while (remaining >= (size_t)FlashSwirl::BLOCK_SIZE) {
        compressARX(state, src, rounds);
        src += FlashSwirl::BLOCK_SIZE;
        remaining -= (size_t)FlashSwirl::BLOCK_SIZE;
    }

    if (remaining > 0) {
        memcpy(pending, src, remaining);
        pendingLen = (int)remaining;
    }

    uint64_t totalBits = dataLen * 8;
    pending[pendingLen] = 0x80;
    pendingLen++;
    int pad = (FlashSwirl::BLOCK_SIZE - (pendingLen + 8) % FlashSwirl::BLOCK_SIZE) % FlashSwirl::BLOCK_SIZE;
    for (int i = 0; i < pad; i++) {
        pending[pendingLen] = 0;
        pendingLen++;
    }
    writeUint64LE(pending + pendingLen, totalBits);
    pendingLen += 8;

    for (int i = 0; i < pendingLen; i += FlashSwirl::BLOCK_SIZE) {
        compressHead(state, pending + i, rounds);
    }

    {
        int finalRounds = normalizeRounds(rounds);
        uint32_t preFinal[8];
        memcpy(preFinal, state, sizeof(preFinal));
        uint32_t s0 = state[0], s1 = state[1], s2 = state[2], s3 = state[3];
        uint32_t s4 = state[4], s5 = state[5], s6 = state[6], s7 = state[7];
        while (finalRounds >= 4) {
            swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
            swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
            swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
            swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
            finalRounds -= 4;
        }
        while (finalRounds > 0) {
            swirlRoundInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
            finalRounds--;
        }
        state[0] = s0; state[1] = s1; state[2] = s2; state[3] = s3;
        state[4] = s4; state[5] = s5; state[6] = s6; state[7] = s7;
        for (int i = 0; i < 8; i++) {
            state[i] += preFinal[i];
        }
        stateToBytes(state, out);
    }
    return 0;
}

static std::vector<uint8_t> pkcs7Pad(const uint8_t* data, size_t len, size_t blockSize) {
    size_t padLen = blockSize - (len % blockSize);
    std::vector<uint8_t> padded(len + padLen);
    if (len > 0) memcpy(padded.data(), data, len);
    for (size_t i = len; i < padded.size(); i++) {
        padded[i] = (uint8_t)padLen;
    }
    return padded;
}

// 常数时间实现，防时序泄露
static int pkcs7Unpad(const uint8_t* data, size_t len, size_t blockSize, size_t* outLen) {
    if (len == 0 || len % blockSize != 0) return -1;
    size_t padLen = data[len - 1];
    int bad = (padLen == 0) | (padLen > blockSize);
    // 无效 padLen 时起始位置固定为 0，避免下标下溢
    size_t padStart = (padLen <= len) ? (len - padLen) : 0;
    int diff = 0;
    for (size_t i = len - blockSize; i < len; i++) {
        int inPadRange = (i >= padStart);
        diff |= (inPadRange & (int)(data[i] ^ (uint8_t)padLen));
    }
    if ((bad | diff) != 0) return -1;
    *outLen = len - padLen;
    return 0;
}

static int hmacOneshot(const uint8_t* key, int keyLen, const uint8_t* data, size_t dataLen,
                       int rounds, uint8_t out[FlashSwirl::BLOCK_SIZE]);

static void prepareHmacPads(const uint8_t* key, int keyLen, int rounds,
                            uint8_t ipad[FlashSwirl::BLOCK_SIZE],
                            uint8_t opad[FlashSwirl::BLOCK_SIZE]) {
    const uint8_t* useKey = key;
    int useKeyLen = keyLen;
    uint8_t hashedKeyBuf[FlashSwirl::BLOCK_SIZE] = {0};

    if (keyLen > FlashSwirl::BLOCK_SIZE) {
        if (hashWithState(cachedFixedState, key, (size_t)keyLen, rounds, hashedKeyBuf) != 0) {
            memset(hashedKeyBuf, 0, sizeof(hashedKeyBuf));
        }
        useKey = hashedKeyBuf;
        useKeyLen = FlashSwirl::BLOCK_SIZE;
    }

    for (int i = 0; i < FlashSwirl::BLOCK_SIZE; i++) {
        uint8_t k = (i < useKeyLen) ? useKey[i] : 0;
        ipad[i] = k ^ 0x36;
        opad[i] = k ^ 0x5C;
    }
}

static int hmacWithPads(const uint8_t keyIpad[FlashSwirl::BLOCK_SIZE],
                        const uint8_t keyOpad[FlashSwirl::BLOCK_SIZE],
                        const uint8_t* data, size_t dataLen, int normalizedRounds,
                        uint8_t out[FlashSwirl::BLOCK_SIZE]) {
    if (out == nullptr) return -1;

    HashState inner = newHashStateWithRounds(normalizedRounds);
    hashStateWrite(&inner, keyIpad, FlashSwirl::BLOCK_SIZE);

    if (dataLen > 0 && data != nullptr) {
        int fullBlocks = (int)(dataLen / FlashSwirl::BLOCK_SIZE);
        int tailLen = (int)(dataLen - (size_t)fullBlocks * FlashSwirl::BLOCK_SIZE);
        if (fullBlocks > 0) {
            hashStateWriteBatch(&inner, data, fullBlocks * FlashSwirl::BLOCK_SIZE);
        }
        if (tailLen > 0) {
            hashStateWrite(&inner, data + fullBlocks * FlashSwirl::BLOCK_SIZE, tailLen);
        }
    }

    uint8_t innerHash[FlashSwirl::BLOCK_SIZE];
    hashStateSum(&inner, innerHash);

    HashState outer = newHashStateWithRounds(normalizedRounds);
    hashStateWrite(&outer, keyOpad, FlashSwirl::BLOCK_SIZE);
    hashStateWrite(&outer, innerHash, FlashSwirl::BLOCK_SIZE);
    hashStateSum(&outer, out);

    secureZero(innerHash, sizeof(innerHash));
    return 0;
}

static int hmacOneshot(const uint8_t* key, int keyLen, const uint8_t* data, size_t dataLen,
                       int rounds, uint8_t out[FlashSwirl::BLOCK_SIZE]) {
    if (out == nullptr) return -1;
    uint8_t keyIpad[FlashSwirl::BLOCK_SIZE];
    uint8_t keyOpad[FlashSwirl::BLOCK_SIZE];
    prepareHmacPads(key, keyLen, rounds, keyIpad, keyOpad);

    int ret = hmacWithPads(keyIpad, keyOpad, data, dataLen, normalizeRounds(rounds), out);

    secureZero(keyIpad, sizeof(keyIpad));
    secureZero(keyOpad, sizeof(keyOpad));
    return ret;
}

static int hmacFromSource(const uint8_t* key, int keyLen, const FlashSwirl_Source* msg,
                          int rounds, uint8_t out[FlashSwirl::BLOCK_SIZE]) {
    if (out == nullptr) return -1;
    uint8_t keyIpad[FlashSwirl::BLOCK_SIZE];
    uint8_t keyOpad[FlashSwirl::BLOCK_SIZE];
    prepareHmacPads(key, keyLen, rounds, keyIpad, keyOpad);

    int normalizedRounds = normalizeRounds(rounds);

    HashState inner = newHashStateWithRounds(normalizedRounds);
    hashStateWrite(&inner, keyIpad, FlashSwirl::BLOCK_SIZE);

    int status = 0;
    if (msg && (msg->data || msg->read)) {
        if (msg->data) {
            uint64_t remain = msg->len;
            const uint8_t* p = msg->data;
            while (remain > 0 && status == 0) {
                int chunk = remain > (uint64_t)INT_MAX ? INT_MAX : (int)remain;
                hashStateWriteBatch(&inner, p, chunk);
                p += chunk;
                remain -= (uint64_t)chunk;
            }
        } else {
            std::vector<uint8_t> buffer(FLASHSWIRL_STREAM_BLOCK);
            SourceReader r{msg, 0, false};
            while (true) {
                int n = 0;
                const uint8_t* seg = r.next(buffer.data(), (int)buffer.size(), &n);
                if (r.ioError) { status = -1; break; }
                if (seg == nullptr) break;
                hashStateWriteBatch(&inner, seg, n);
            }
        }
    }

    if (status != 0) {
        secureZero(keyIpad, sizeof(keyIpad));
        secureZero(keyOpad, sizeof(keyOpad));
        return -1;
    }

    uint8_t innerHash[FlashSwirl::BLOCK_SIZE];
    hashStateSum(&inner, innerHash);

    HashState outer = newHashStateWithRounds(normalizedRounds);
    hashStateWrite(&outer, keyOpad, FlashSwirl::BLOCK_SIZE);
    hashStateWrite(&outer, innerHash, FlashSwirl::BLOCK_SIZE);
    hashStateSum(&outer, out);

    secureZero(keyIpad, sizeof(keyIpad));
    secureZero(keyOpad, sizeof(keyOpad));
    secureZero(innerHash, sizeof(innerHash));
    return 0;
}

static int hkdfInternal(const uint8_t* masterKey, int masterKeyLen,
                        const uint8_t* salt, int saltLen,
                        const uint8_t* info, int infoLen,
                        uint8_t* out, int length, int rounds) {
    if (length <= 0 || length > 255 * (int)FlashSwirl::BLOCK_SIZE) return -1;
    if (masterKeyLen < 0 || saltLen < 0 || infoLen < 0) return -1;
    if (out == nullptr ||
        (masterKey == nullptr && masterKeyLen > 0) ||
        (salt == nullptr && saltLen > 0) ||
        (info == nullptr && infoLen > 0)) return -1;
    if (infoLen > INT_MAX - (int)FlashSwirl::BLOCK_SIZE - 1) return -1;

    uint8_t saltBuf[FlashSwirl::BLOCK_SIZE] = {0};
    const uint8_t* useSalt = salt;
    int useSaltLen = saltLen;

    if (saltLen == 0) {
        memset(saltBuf, 0, FlashSwirl::BLOCK_SIZE);
        useSalt = saltBuf;
        useSaltLen = FlashSwirl::BLOCK_SIZE;
    } else if (saltLen != (int)FlashSwirl::BLOCK_SIZE) {
        if (hashWithState(cachedFixedState, salt, (size_t)saltLen, rounds, saltBuf) != 0) return -1;
        useSalt = saltBuf;
        useSaltLen = FlashSwirl::BLOCK_SIZE;
    }

    uint8_t prk[FlashSwirl::BLOCK_SIZE] = {0};
    if (hmacOneshot(useSalt, useSaltLen, masterKey, (size_t)masterKeyLen, rounds, prk) != 0) {
        secureZero(prk, sizeof(prk));
        return -1;
    }

    int numBlocks = (length + FlashSwirl::BLOCK_SIZE - 1) / FlashSwirl::BLOCK_SIZE;
    int pos = 0;
    uint8_t prevBlock[FlashSwirl::BLOCK_SIZE] = {0};
    uint8_t currentBlock[FlashSwirl::BLOCK_SIZE] = {0};
    std::vector<uint8_t> blockInputBuf((size_t)FlashSwirl::BLOCK_SIZE + (infoLen > 0 ? (size_t)infoLen : 0) + 1);

    for (int i = 1; i <= numBlocks; i++) {
        int blockInputLen = (i == 1) ? infoLen + 1 : FlashSwirl::BLOCK_SIZE + infoLen + 1;
        int offset = 0;

        if (i != 1) {
            memcpy(blockInputBuf.data(), prevBlock, FlashSwirl::BLOCK_SIZE);
            offset += FlashSwirl::BLOCK_SIZE;
        }
        if (infoLen > 0) {
            memcpy(blockInputBuf.data() + offset, info, infoLen);
            offset += infoLen;
        }
        blockInputBuf[offset] = (uint8_t)i;

        if (hmacOneshot(prk, FlashSwirl::BLOCK_SIZE, blockInputBuf.data(), (size_t)blockInputLen, rounds, currentBlock) != 0) {
            secureZero(prk, sizeof(prk));
            return -1;
        }

        int copyLen = FlashSwirl::BLOCK_SIZE;
        if (pos + copyLen > length) copyLen = length - pos;
        memcpy(out + pos, currentBlock, copyLen);
        pos += copyLen;

        memcpy(prevBlock, currentBlock, FlashSwirl::BLOCK_SIZE);
    }

    secureZero(prk, FlashSwirl::BLOCK_SIZE);
    return 0;
}

static int pbkdf2Internal(const uint8_t* password, int passwordLen,
                          const uint8_t* salt, int saltLen,
                          int iterations, uint8_t* out, int keyLength, int rounds) {
    if (iterations <= 0) return -1;
    if (keyLength <= 0) return -1;
    if (saltLen < 0) return -1;
    if (passwordLen < 0) return -1;
    if (out == nullptr ||
        (password == nullptr && passwordLen > 0) ||
        (salt == nullptr && saltLen > 0)) return -1;
    if (saltLen > INT_MAX - 4) return -1;

    int numBlocks = (int)(((int64_t)keyLength + (int64_t)FlashSwirl::BLOCK_SIZE - 1) / (int64_t)FlashSwirl::BLOCK_SIZE);
    int pos = 0;

    uint8_t u[FlashSwirl::BLOCK_SIZE] = {0};
    uint8_t f[FlashSwirl::BLOCK_SIZE] = {0};
    uint8_t keyIpad[FlashSwirl::BLOCK_SIZE];
    uint8_t keyOpad[FlashSwirl::BLOCK_SIZE];
    prepareHmacPads(password, passwordLen, rounds, keyIpad, keyOpad);
    int normalizedRounds = normalizeRounds(rounds);
    std::vector<uint8_t> blockInputBuf((size_t)saltLen + 4);

    for (int i = 1; i <= numBlocks; i++) {
        int blockInputLen = saltLen + 4;
        if (saltLen > 0) memcpy(blockInputBuf.data(), salt, saltLen);
        writeUint32LE(blockInputBuf.data() + saltLen, (uint32_t)i);

        if (hmacWithPads(keyIpad, keyOpad, blockInputBuf.data(), (size_t)blockInputLen,
                         normalizedRounds, u) != 0) {
            secureZero(u, sizeof(u));
            secureZero(f, sizeof(f));
            secureZero(keyIpad, sizeof(keyIpad));
            secureZero(keyOpad, sizeof(keyOpad));
            return -1;
        }

        memcpy(f, u, FlashSwirl::BLOCK_SIZE);

        for (int j = 1; j < iterations; j++) {
            if (hmacWithPads(keyIpad, keyOpad, u, FlashSwirl::BLOCK_SIZE,
                             normalizedRounds, u) != 0) {
                secureZero(u, sizeof(u));
                secureZero(f, sizeof(f));
                secureZero(keyIpad, sizeof(keyIpad));
                secureZero(keyOpad, sizeof(keyOpad));
                return -1;
            }
            for (int k = 0; k < FlashSwirl::BLOCK_SIZE; k++) {
                f[k] ^= u[k];
            }
        }

        int copyLen = FlashSwirl::BLOCK_SIZE;
        if (pos + copyLen > keyLength) copyLen = keyLength - pos;
        memcpy(out + pos, f, copyLen);
        pos += copyLen;
    }

    secureZero(u, sizeof(u));
    secureZero(f, sizeof(f));
    secureZero(keyIpad, sizeof(keyIpad));
    secureZero(keyOpad, sizeof(keyOpad));

    return 0;
}

static int ctrProcessBuffer(const uint8_t* key, const uint8_t* nonce, int rounds,
                            uint8_t* data, int dataLen) {
    uint32_t baseNonce[8];
    if (makeBaseNonce(key, nonce, baseNonce) != 0) return -1;

    uint64_t counter = 0;
    int normalizedRounds = normalizeRounds(rounds);

    int fullBlocks = dataLen / FlashSwirl::BLOCK_SIZE;
    if (fullBlocks > 0) {
        int blockBytes = fullBlocks * FlashSwirl::BLOCK_SIZE;
        if (blockBytes >= (int)PARALLEL_THRESHOLD) {
            counter = processKeystreamBlocksParallel(baseNonce, counter, rounds, data, data, blockBytes);
        } else {
            counter = processKeystreamBlocksBatch(baseNonce, counter, normalizedRounds, data, data, blockBytes);
        }
    }

    int remaining = dataLen - fullBlocks * FlashSwirl::BLOCK_SIZE;
    if (remaining > 0) {
        uint8_t keystream[FlashSwirl::BLOCK_SIZE];
        generateKeystreamBlock(baseNonce, counter, rounds, keystream);
        xorBytes(data + fullBlocks * FlashSwirl::BLOCK_SIZE, keystream, remaining);
    }

    secureZero(baseNonce, sizeof(baseNonce));
    return 0;
}

// pending 跨读取边界累积，保证块内密钥流偏移与一次性路径一致
static int ctrProcessSource(const uint8_t* key, const uint8_t* nonce, int rounds,
                            const FlashSwirl_Source* in, FlashSwirl_Sink* out) {
    uint32_t baseNonce[8];
    if (makeBaseNonce(key, nonce, baseNonce) != 0) return FLASHSWIRL_E_PARAM;

    SourceReader r{in, 0, false};
    SinkWriter w{out, 0, false};
    std::vector<uint8_t> buffer(FLASHSWIRL_STREAM_BLOCK);
    std::vector<uint8_t> pending;
    FlashSwirl_Status status = FLASHSWIRL_OK;
    uint64_t counter = 0;
    int normalizedRounds = normalizeRounds(rounds);

    while (true) {
        int n = 0;
        const uint8_t* seg = r.next(buffer.data(), (int)buffer.size(), &n);
        if (r.ioError) { status = FLASHSWIRL_E_IO; break; }
        if (seg == nullptr) break;

        const uint8_t* srcData = seg;
        size_t srcLen = (size_t)n;
        if (!pending.empty()) {
            size_t base = pending.size();
            pending.resize(base + (size_t)n);
            memcpy(pending.data() + base, seg, (size_t)n);
            srcData = pending.data();
            srcLen = pending.size();
        }

        size_t processLen = srcLen - (srcLen % FlashSwirl::BLOCK_SIZE);
        if (processLen > 0) {
            uint8_t* work = w.sink->data
                ? (w.pos + (uint64_t)processLen <= w.sink->cap ? w.sink->data + w.pos : nullptr)
                : (pending.empty() ? buffer.data() : pending.data());
            if (work == nullptr) { status = FLASHSWIRL_E_BUFFER; break; }
            if (work != srcData) memcpy(work, srcData, processLen);

            int blockBytes = (int)processLen;
            if (blockBytes >= (int)PARALLEL_THRESHOLD) {
                counter = processKeystreamBlocksParallel(baseNonce, counter, rounds, work, work, blockBytes);
            } else {
                counter = processKeystreamBlocksBatch(baseNonce, counter, normalizedRounds, work, work, blockBytes);
            }

            if (w.sink->data) {
                w.pos += (uint64_t)processLen;
            } else if (!w.write(work, processLen)) {
                status = sinkFailStatus(w);
                break;
            }
        }

        if (pending.empty()) {
            pending.assign(seg + processLen, seg + n);
        } else {
            size_t rest = srcLen - processLen;
            if (rest > 0) memmove(pending.data(), pending.data() + processLen, rest);
            pending.resize(rest);
        }
    }

    if (status == FLASHSWIRL_OK && !pending.empty()) {
        size_t len = pending.size();
        uint8_t* work = w.sink->data
            ? (w.pos + (uint64_t)len <= w.sink->cap ? w.sink->data + w.pos : nullptr)
            : pending.data();
        if (work == nullptr) {
            status = FLASHSWIRL_E_BUFFER;
        } else {
            if (work != pending.data()) memcpy(work, pending.data(), len);
            uint8_t keystream[FlashSwirl::BLOCK_SIZE];
            generateKeystreamBlock(baseNonce, counter, rounds, keystream);
            xorBytes(work, keystream, (int)len);
            if (w.sink->data) {
                w.pos += (uint64_t)len;
            } else if (!w.write(work, len)) {
                status = sinkFailStatus(w);
            }
        }
    }

    secureZero(baseNonce, sizeof(baseNonce));
    return status;
}

static inline void quarterRoundInverse(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) {
    b = (b >> 7) | (b << 25);
    b ^= c;
    c = (c - d) & 0xFFFFFFFF;
    d = (d >> 8) | (d << 24);
    d ^= a;
    a = (a - b) & 0xFFFFFFFF;
    b = (b >> 12) | (b << 20);
    b ^= c;
    c = (c - d) & 0xFFFFFFFF;
    d = (d >> 16) | (d << 16);
    d ^= a;
    a = (a - b) & 0xFFFFFFFF;
}

static inline void swirlRoundInverseInline(uint32_t s0, uint32_t s1, uint32_t s2, uint32_t s3,
                                            uint32_t s4, uint32_t s5, uint32_t s6, uint32_t s7,
                                            uint32_t& o0, uint32_t& o1, uint32_t& o2, uint32_t& o3,
                                            uint32_t& o4, uint32_t& o5, uint32_t& o6, uint32_t& o7) {
    quarterRoundInverse(s1, s4, s3, s6);
    quarterRoundInverse(s0, s5, s2, s7);
    quarterRoundInverse(s4, s5, s6, s7);
    quarterRoundInverse(s0, s1, s2, s3);
    o0 = s0; o1 = s1; o2 = s2; o3 = s3;
    o4 = s4; o5 = s5; o6 = s6; o7 = s7;
}

static inline void applySwirlRoundsInverse(uint32_t state[8], int rounds) {
    rounds = normalizeRounds(rounds);
    uint32_t s0 = state[0], s1 = state[1], s2 = state[2], s3 = state[3];
    uint32_t s4 = state[4], s5 = state[5], s6 = state[6], s7 = state[7];
    while (rounds >= 4) {
        swirlRoundInverseInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
        swirlRoundInverseInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
        swirlRoundInverseInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
        swirlRoundInverseInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
        rounds -= 4;
    }
    while (rounds > 0) {
        swirlRoundInverseInline(s0, s1, s2, s3, s4, s5, s6, s7, s0, s1, s2, s3, s4, s5, s6, s7);
        rounds--;
    }
    state[0] = s0; state[1] = s1; state[2] = s2; state[3] = s3;
    state[4] = s4; state[5] = s5; state[6] = s6; state[7] = s7;
}

static int deriveBlockKeys(const uint8_t* masterKey, int rounds,
                            uint8_t k1[FlashSwirl::BLOCK_SIZE],
                            uint8_t k2[FlashSwirl::BLOCK_SIZE]) {
    if (!ValidateKey(masterKey, FlashSwirl::KEY_SIZE)) return -1;
    int normalizedRounds = normalizeRounds(rounds);

    uint8_t k1Info[] = {'b', 'l', 'o', 'c', 'k', '-', 'k', '1'};
    if (hkdfInternal(masterKey, FlashSwirl::KEY_SIZE, nullptr, 0,
                     k1Info, 8, k1, FlashSwirl::BLOCK_SIZE, normalizedRounds) != 0) {
        return -1;
    }

    uint8_t k2Info[] = {'b', 'l', 'o', 'c', 'k', '-', 'k', '2'};
    if (hkdfInternal(masterKey, FlashSwirl::KEY_SIZE, nullptr, 0,
                     k2Info, 8, k2, FlashSwirl::BLOCK_SIZE, normalizedRounds) != 0) {
        secureZero(k1, FlashSwirl::BLOCK_SIZE);
        return -1;
    }

    return 0;
}

static inline void blockEncryptWithKeysState(const uint8_t* plaintext,
                                              const uint32_t k1State[8], const uint32_t k2State[8],
                                              int rounds, uint8_t* ciphertext) {
    uint32_t state[8];
    keyToState(plaintext, state);

    for (int i = 0; i < 8; i++) {
        state[i] ^= k1State[i];
    }

    applySwirlRounds(state, rounds);

    for (int i = 0; i < 8; i++) {
        state[i] ^= k2State[i];
    }

    stateToBytes(state, ciphertext);
}

static inline void blockDecryptWithKeysState(const uint8_t* ciphertext,
                                              const uint32_t k1State[8], const uint32_t k2State[8],
                                              int rounds, uint8_t* plaintext) {
    uint32_t state[8];
    keyToState(ciphertext, state);

    for (int i = 0; i < 8; i++) {
        state[i] ^= k2State[i];
    }

    applySwirlRoundsInverse(state, rounds);

    for (int i = 0; i < 8; i++) {
        state[i] ^= k1State[i];
    }

    stateToBytes(state, plaintext);
}

static void blockEncryptWithKeys(const uint8_t* plaintext, const uint8_t* k1, const uint8_t* k2, int rounds, uint8_t* ciphertext) {
    uint32_t k1State[8];
    keyToState(k1, k1State);
    uint32_t k2State[8];
    keyToState(k2, k2State);
    blockEncryptWithKeysState(plaintext, k1State, k2State, rounds, ciphertext);
}

static void blockDecryptWithKeys(const uint8_t* ciphertext, const uint8_t* k1, const uint8_t* k2, int rounds, uint8_t* plaintext) {
    uint32_t k1State[8];
    keyToState(k1, k1State);
    uint32_t k2State[8];
    keyToState(k2, k2State);
    blockDecryptWithKeysState(ciphertext, k1State, k2State, rounds, plaintext);
}

static void xtsTransformBlocks(const uint8_t* in, uint8_t* out,
                                const std::vector<uint8_t>& tweaks,
                                const uint8_t k1[FlashSwirl::BLOCK_SIZE],
                                const uint8_t k2[FlashSwirl::BLOCK_SIZE],
                                int rounds, bool decrypt,
                                int startBlock, int endBlock) {
    uint32_t k1State[8];
    keyToState(k1, k1State);
    uint32_t k2State[8];
    keyToState(k2, k2State);

    for (int i = startBlock; i < endBlock; i++) {
        int offset = i * FlashSwirl::BLOCK_SIZE;
        const uint8_t* tw = tweaks.data() + i * FlashSwirl::BLOCK_SIZE;
        uint8_t block[FlashSwirl::BLOCK_SIZE];
        memcpy(block, in + offset, FlashSwirl::BLOCK_SIZE);

        for (int j = 0; j < FlashSwirl::BLOCK_SIZE; j++) {
            block[j] ^= tw[j];
        }

        uint8_t transformed[FlashSwirl::BLOCK_SIZE];
        if (decrypt) {
            blockDecryptWithKeysState(block, k1State, k2State, rounds, transformed);
        } else {
            blockEncryptWithKeysState(block, k1State, k2State, rounds, transformed);
        }

        for (int j = 0; j < FlashSwirl::BLOCK_SIZE; j++) {
            out[offset + j] = transformed[j] ^ tw[j];
        }
    }
}

static void cbcDecryptBlocks(const std::vector<uint8_t>& ciphertext, std::vector<uint8_t>& plaintext,
                              const uint8_t k1[FlashSwirl::BLOCK_SIZE],
                              const uint8_t k2[FlashSwirl::BLOCK_SIZE],
                              int rounds, int startBlock, int endBlock) {
    uint32_t k1State[8];
    keyToState(k1, k1State);
    uint32_t k2State[8];
    keyToState(k2, k2State);

    for (int i = startBlock; i < endBlock; i++) {
        int offset = i * FlashSwirl::BLOCK_SIZE;
        blockDecryptWithKeysState(ciphertext.data() + offset, k1State, k2State, rounds,
                                   plaintext.data() + offset);
    }
}

// 约化多项式: x^256 + x^10 + x^5 + x^2 + 1 (字节级 0x2504)
static void gf256Mul(uint8_t tweak[FlashSwirl::BLOCK_SIZE]) {
    uint8_t carry = 0;
    for (int i = 0; i < FlashSwirl::BLOCK_SIZE; i++) {
        uint8_t newCarry = tweak[i] >> 7;
        tweak[i] = (tweak[i] << 1) | carry;
        carry = newCarry;
    }
    if (carry) {
        tweak[0] ^= 0x25;
        tweak[1] ^= 0x04;
    }
}

static void generateXTSTweakWithKeys(uint64_t sectorNum, const uint8_t* k1, const uint8_t* k2,
                                      int rounds, uint8_t tweak[FlashSwirl::BLOCK_SIZE]) {
    memset(tweak, 0, FlashSwirl::BLOCK_SIZE);
    writeUint64LE(tweak, sectorNum);

    blockEncryptWithKeys(tweak, k1, k2, rounds, tweak);
}

static void precomputeTweaks(const uint8_t initialTweak[FlashSwirl::BLOCK_SIZE], int numBlocks,
                              std::vector<uint8_t>& tweaks) {
    tweaks.resize(numBlocks * FlashSwirl::BLOCK_SIZE);
    if (numBlocks > 0) {
        memcpy(tweaks.data(), initialTweak, FlashSwirl::BLOCK_SIZE);
        for (int i = 1; i < numBlocks; i++) {
            memcpy(tweaks.data() + i * FlashSwirl::BLOCK_SIZE,
                   tweaks.data() + (i - 1) * FlashSwirl::BLOCK_SIZE, FlashSwirl::BLOCK_SIZE);
            gf256Mul(tweaks.data() + i * FlashSwirl::BLOCK_SIZE);
        }
    }
}

static int deriveKeys(const uint8_t* masterKey, const uint8_t* nonce, int rounds,
                       uint8_t encryptionKey[FlashSwirl::BLOCK_SIZE],
                       uint8_t authKey[FlashSwirl::BLOCK_SIZE]) {
    if (!ValidateKey(masterKey, FlashSwirl::KEY_SIZE)) return -1;
    int normalizedRounds = normalizeRounds(rounds);

    uint8_t aeadKeyInfo[] = {'a', 'e', 'a', 'd', '-', 'k', 'e', 'y'};
    if (hkdfInternal(masterKey, FlashSwirl::KEY_SIZE, nonce, FlashSwirl::NONCE_SIZE,
                     aeadKeyInfo, 8, encryptionKey, FlashSwirl::BLOCK_SIZE, normalizedRounds) != 0) {
        return -1;
    }

    uint8_t tagKeyInfo[] = {'t', 'a', 'g', '-', 'k', 'e', 'y'};
    if (hkdfInternal(masterKey, FlashSwirl::KEY_SIZE, nonce, FlashSwirl::NONCE_SIZE,
                     tagKeyInfo, 7, authKey, FlashSwirl::BLOCK_SIZE, normalizedRounds) != 0) {
        secureZero(encryptionKey, FlashSwirl::BLOCK_SIZE);
        return -1;
    }

    return 0;
}

// 64字节SIV主密钥：前半作 MAC 密钥 K_mac，后半作加密密钥 K_enc
static int splitSIVKey(const uint8_t* key, int keyLen,
                       uint8_t macKey[FlashSwirl::KEY_SIZE],
                       uint8_t encKey[FlashSwirl::KEY_SIZE]) {
    if (key == nullptr || keyLen != FlashSwirl::SIV_KEY_SIZE) return -1;
    memcpy(macKey, key, FlashSwirl::KEY_SIZE);
    memcpy(encKey, key + FlashSwirl::KEY_SIZE, FlashSwirl::KEY_SIZE);
    return 0;
}

// SIV MAC 输入编码：[len(AD) LE64] || AD || 明文（长度前缀避免边界歧义）
static int computeSIVV(const uint8_t* macKey, const FlashSwirl_Source* ad,
                       const FlashSwirl_Source* plaintext,
                       int rounds, uint8_t v[FlashSwirl::NONCE_SIZE]) {
    std::vector<uint8_t> adBuf;
    std::vector<uint8_t> ptBuf;
    const uint8_t* adData = nullptr;
    uint64_t adLen = 0;
    const uint8_t* ptData = nullptr;
    uint64_t ptLen = 0;

    if (ad && (ad->data || ad->read)) {
        if (ad->data) {
            adData = ad->data;
            adLen = ad->len;
        } else {
            SourceReader r{ad, 0, false};
            while (true) {
                int n = 0;
                uint8_t tmp[65536];
                const uint8_t* seg = r.next(tmp, (int)sizeof(tmp), &n);
                if (r.ioError) return -1;
                if (seg == nullptr) break;
                adBuf.insert(adBuf.end(), seg, seg + n);
            }
            adData = adBuf.data();
            adLen = adBuf.size();
        }
    }
    if (adLen > (uint64_t)INT_MAX) return -1;

    if (plaintext && (plaintext->data || plaintext->read)) {
        if (plaintext->data) {
            ptData = plaintext->data;
            ptLen = plaintext->len;
        } else {
            SourceReader r{plaintext, 0, false};
            while (true) {
                int n = 0;
                uint8_t tmp[65536];
                const uint8_t* seg = r.next(tmp, (int)sizeof(tmp), &n);
                if (r.ioError) return -1;
                if (seg == nullptr) break;
                ptBuf.insert(ptBuf.end(), seg, seg + n);
            }
            ptData = ptBuf.data();
            ptLen = ptBuf.size();
        }
    }
    if (ptLen > (uint64_t)INT_MAX) return -1;

    std::vector<uint8_t> macInput(8 + (size_t)adLen + (size_t)ptLen);
    writeUint64LE(macInput.data(), adLen);
    if (adLen > 0) memcpy(macInput.data() + 8, adData, (size_t)adLen);
    if (ptLen > 0) memcpy(macInput.data() + 8 + adLen, ptData, (size_t)ptLen);

    uint8_t fullMac[FlashSwirl::BLOCK_SIZE];
    int ret = hmacOneshot(macKey, FlashSwirl::KEY_SIZE, macInput.data(), macInput.size(), rounds, fullMac);
    secureZero(macInput.data(), macInput.size());
    if (ret != 0) return -1;
    memcpy(v, fullMac, FlashSwirl::NONCE_SIZE);
    secureZero(fullMac, FlashSwirl::BLOCK_SIZE);
    return 0;
}

extern "C" {

FLASHSWIRL_API FlashSwirl_Status FlashSwirl_Hash(const FlashSwirl_Source* in, int rounds,
                                                 uint8_t out[FlashSwirl::HASH_SIZE]) {
    if (out == nullptr) return FLASHSWIRL_E_PARAM;

    const uint8_t* data = nullptr;
    uint64_t len = 0;
    if (!sourceMemory(in, &data, &len)) {
        std::vector<uint8_t> buf;
        SourceReader r{in, 0, false};
        while (true) {
            int n = 0;
            uint8_t tmp[65536];
            const uint8_t* seg = r.next(tmp, (int)sizeof(tmp), &n);
            if (r.ioError) return FLASHSWIRL_E_IO;
            if (seg == nullptr) break;
            buf.insert(buf.end(), seg, seg + n);
        }
        data = buf.data();
        len = buf.size();
    }
    if (len > (uint64_t)INT_MAX) return FLASHSWIRL_E_UNSUPPORTED;
    return hashWithState(cachedFixedState, data, (size_t)len, rounds, out) == 0
               ? FLASHSWIRL_OK : FLASHSWIRL_E_PARAM;
}

FLASHSWIRL_API FlashSwirl_Status FlashSwirl_MAC(const uint8_t* key, int keyLen,
                                                const FlashSwirl_Source* msg,
                                                FlashSwirl_Sink* out, uint64_t outLen,
                                                int rounds) {
    if (key == nullptr || keyLen <= 0 || out == nullptr) return FLASHSWIRL_E_PARAM;
    if (outLen == 0) return FLASHSWIRL_OK;
    if (outLen > FlashSwirl::BLOCK_SIZE) return FLASHSWIRL_E_UNSUPPORTED;

    uint8_t mac[FlashSwirl::BLOCK_SIZE];
    if (hmacFromSource(key, keyLen, msg, rounds, mac) != 0) return FLASHSWIRL_E_IO;


    SinkWriter w{out, 0, false};
    if (!w.write(mac, (size_t)outLen)) {
        secureZero(mac, sizeof(mac));
        return sinkFailStatus(w);
    }
    secureZero(mac, sizeof(mac));
    return FLASHSWIRL_OK;
}

FLASHSWIRL_API FlashSwirl_Status FlashSwirl_MACVerify(const uint8_t* key, int keyLen,
                                                      const FlashSwirl_Source* msg,
                                                      const uint8_t* tag, uint64_t tagLen,
                                                      int rounds) {
    if (key == nullptr || keyLen <= 0 || tag == nullptr || tagLen == 0) return FLASHSWIRL_E_PARAM;
    if (tagLen > FlashSwirl::BLOCK_SIZE) return FLASHSWIRL_E_UNSUPPORTED;

    uint8_t expected[FlashSwirl::BLOCK_SIZE];
    if (hmacFromSource(key, keyLen, msg, rounds, expected) != 0) return FLASHSWIRL_E_IO;
    bool ok = constantTimeCompare(expected, tag, (size_t)tagLen);
    secureZero(expected, sizeof(expected));
    return ok ? FLASHSWIRL_OK : FLASHSWIRL_E_AUTH;
}

FLASHSWIRL_API FlashSwirl_Status FlashSwirl_HMAC(const uint8_t* key, int keyLen,
                                                 const FlashSwirl_Source* msg,
                                                 uint8_t out[FlashSwirl::MAC_SIZE],
                                                 int rounds) {
    if (out == nullptr) return FLASHSWIRL_E_PARAM;
    return hmacFromSource(key, keyLen, msg, rounds, out) == 0
               ? FLASHSWIRL_OK : FLASHSWIRL_E_IO;
}

FLASHSWIRL_API FlashSwirl_Status FlashSwirl_HKDF(const FlashSwirl_Source* ikm,
                                                 const FlashSwirl_Source* salt,
                                                 const FlashSwirl_Source* info,
                                                 FlashSwirl_Sink* out, uint64_t outLen,
                                                 int rounds) {
    if (out == nullptr) return FLASHSWIRL_E_PARAM;
    if (outLen == 0) return FLASHSWIRL_OK;
    if (outLen > 255ull * FlashSwirl::BLOCK_SIZE) return FLASHSWIRL_E_UNSUPPORTED;

    const uint8_t* ikmData; const uint8_t* saltData; const uint8_t* infoData;
    uint64_t ikmLen, saltLen, infoLen;
    if (!sourceMemory(ikm, &ikmData, &ikmLen) ||
        !sourceMemory(salt, &saltData, &saltLen) ||
        !sourceMemory(info, &infoData, &infoLen)) {
        return FLASHSWIRL_E_UNSUPPORTED;
    }
    if (ikmLen > (uint64_t)INT_MAX || saltLen > (uint64_t)INT_MAX || infoLen > (uint64_t)INT_MAX) {
        return FLASHSWIRL_E_UNSUPPORTED;
    }

    uint8_t* dst;
    std::vector<uint8_t> tmp;
    if (out->data && out->cap >= outLen) {
        dst = out->data + 0;
        SinkWriter w{out, 0, false};
        w.pos = outLen; // 直接占位，后续手动写入
        int ret = hkdfInternal(ikmData, (int)ikmLen, saltData, (int)saltLen,
                               infoData, (int)infoLen, dst, (int)outLen, rounds);
        return ret == 0 ? FLASHSWIRL_OK : FLASHSWIRL_E_PARAM;
    }
    tmp.resize((size_t)outLen);
    dst = tmp.data();
    int ret = hkdfInternal(ikmData, (int)ikmLen, saltData, (int)saltLen,
                           infoData, (int)infoLen, dst, (int)outLen, rounds);
    if (ret != 0) return FLASHSWIRL_E_PARAM;

    SinkWriter w{out, 0, false};
    if (!w.write(dst, (size_t)outLen)) {
        secureZero(dst, (size_t)outLen);
        return sinkFailStatus(w);
    }
    secureZero(dst, (size_t)outLen);
    return FLASHSWIRL_OK;
}

FLASHSWIRL_API FlashSwirl_Status FlashSwirl_PBKDF2(const uint8_t* password, int passwordLen,
                                                   const uint8_t* salt, int saltLen,
                                                   int iterations,
                                                   FlashSwirl_Sink* out, uint64_t outLen,
                                                   int rounds) {
    if (out == nullptr) return FLASHSWIRL_E_PARAM;
    if (outLen == 0) return FLASHSWIRL_OK;
    if (outLen > (uint64_t)INT_MAX) return FLASHSWIRL_E_UNSUPPORTED;

    uint8_t* dst;
    std::vector<uint8_t> tmp;
    if (out->data && out->cap >= outLen) {
        dst = out->data;
    } else {
        tmp.resize((size_t)outLen);
        dst = tmp.data();
    }
    int ret = pbkdf2Internal(password, passwordLen, salt, saltLen, iterations, dst, (int)outLen, rounds);
    if (ret != 0) return FLASHSWIRL_E_PARAM;

    if (out->data && dst == out->data) {
        return FLASHSWIRL_OK;
    }
    SinkWriter w{out, 0, false};
    if (!w.write(dst, (size_t)outLen)) {
        secureZero(dst, (size_t)outLen);
        return sinkFailStatus(w);
    }
    secureZero(dst, (size_t)outLen);
    return FLASHSWIRL_OK;
}

FLASHSWIRL_API FlashSwirl_Status FlashSwirl_Crypt(const uint8_t* key, int keyLen,
                                                  const uint8_t* nonce, int nonceLen,
                                                  const FlashSwirl_Source* in,
                                                  FlashSwirl_Sink* out, int rounds) {
    if (!ValidateKeyAndNonce(key, keyLen, nonce, nonceLen) || out == nullptr) return FLASHSWIRL_E_PARAM;

    if (in && in->data && out->data) {
        if (out->cap < in->len) return FLASHSWIRL_E_BUFFER;
        if (in->len == 0) return FLASHSWIRL_OK;
        if (in->len > (uint64_t)INT_MAX) return FLASHSWIRL_E_UNSUPPORTED;
        if (out->data != in->data) memcpy(out->data, in->data, (size_t)in->len);
        return ctrProcessBuffer(key, nonce, rounds, out->data, (int)in->len) == 0
                   ? FLASHSWIRL_OK : FLASHSWIRL_E_PARAM;
    }

    return (FlashSwirl_Status)ctrProcessSource(key, nonce, rounds, in, out);
}

FLASHSWIRL_API FlashSwirl_Status FlashSwirl_AEAD_Encrypt(const uint8_t* key, int keyLen,
                                                         const uint8_t* nonce, int nonceLen,
                                                         const FlashSwirl_Source* ad,
                                                         const FlashSwirl_Source* in,
                                                         FlashSwirl_Sink* out,
                                                         uint8_t tag[FlashSwirl::TAG_SIZE],
                                                         int rounds) {
    if (!ValidateKeyAndNonce(key, keyLen, nonce, nonceLen) || out == nullptr || tag == nullptr) {
        return FLASHSWIRL_E_PARAM;
    }

    uint8_t encryptionKey[FlashSwirl::BLOCK_SIZE];
    uint8_t authKey[FlashSwirl::BLOCK_SIZE];
    if (deriveKeys(key, nonce, rounds, encryptionKey, authKey) != 0) return FLASHSWIRL_E_PARAM;

    uint8_t ipad[FlashSwirl::BLOCK_SIZE];
    uint8_t opad[FlashSwirl::BLOCK_SIZE];
    prepareHmacPads(authKey, FlashSwirl::BLOCK_SIZE, rounds, ipad, opad);
    secureZero(authKey, FlashSwirl::BLOCK_SIZE);

    int normalizedRounds = normalizeRounds(rounds);
    int hashRounds = normalizedRounds;

    FlashSwirl_Status status = FLASHSWIRL_OK;

    uint64_t adLen = 0;
    const uint8_t* adData = nullptr;
    std::vector<uint8_t> adBuf;
    if (ad && (ad->data || ad->read)) {
        if (!sourceLength(ad, &adLen)) {
            secureZero(encryptionKey, FlashSwirl::BLOCK_SIZE);
            secureZero(ipad, sizeof(ipad));
            secureZero(opad, sizeof(opad));
            return FLASHSWIRL_E_UNSUPPORTED;
        }
        if (ad->data) {
            adData = ad->data;
        } else {
            SourceReader r{ad, 0, false};
            while (true) {
                int n = 0;
                uint8_t tmp[65536];
                const uint8_t* seg = r.next(tmp, (int)sizeof(tmp), &n);
                if (r.ioError) {
                    secureZero(encryptionKey, FlashSwirl::BLOCK_SIZE);
                    secureZero(ipad, sizeof(ipad));
                    secureZero(opad, sizeof(opad));
                    return FLASHSWIRL_E_IO;
                }
                if (seg == nullptr) break;
                adBuf.insert(adBuf.end(), seg, seg + n);
            }
            adData = adBuf.data();
            adLen = adBuf.size();
        }
        if (adLen > (uint64_t)INT_MAX) {
            secureZero(encryptionKey, FlashSwirl::BLOCK_SIZE);
            secureZero(ipad, sizeof(ipad));
            secureZero(opad, sizeof(opad));
            return FLASHSWIRL_E_UNSUPPORTED;
        }
    }

    HashState inner = newHashStateWithRounds(hashRounds);
    hashStateWrite(&inner, ipad, FlashSwirl::BLOCK_SIZE);
    secureZero(ipad, sizeof(ipad));
    aeadMacWriteAd(&inner, adData, adLen);

    uint64_t plainLen = 0;
    bool knownLarge = sourceLength(in, &plainLen) && plainLen >= (1ull << 20);
    std::unique_ptr<AeadMacPipeline> mac;

    uint32_t encBaseNonce[8];
    if (makeBaseNonce(encryptionKey, nonce, encBaseNonce) != 0) {
        secureZero(encryptionKey, FlashSwirl::BLOCK_SIZE);
        return FLASHSWIRL_E_PARAM;
    }

    SinkWriter w{out, 0, false};
    SourceReader r{in, 0, false};
    std::vector<uint8_t> buffer(FLASHSWIRL_STREAM_BLOCK);
    std::vector<uint8_t> pending;
    uint64_t counter = 0;
    uint64_t ctTotal = 0;

    while (status == FLASHSWIRL_OK) {
        int n = 0;
        const uint8_t* seg = r.next(buffer.data(), (int)buffer.size(), &n);
        if (r.ioError) { status = FLASHSWIRL_E_IO; break; }
        if (seg == nullptr) break;

        const uint8_t* srcData = seg;
        size_t srcLen = (size_t)n;
        if (!pending.empty()) {
            size_t base = pending.size();
            pending.resize(base + (size_t)n);
            memcpy(pending.data() + base, seg, (size_t)n);
            srcData = pending.data();
            srcLen = pending.size();
        }

        size_t processLen = srcLen - (srcLen % FlashSwirl::BLOCK_SIZE);
        if (processLen > 0) {
            uint8_t* work = w.sink->data
                ? (w.pos + (uint64_t)processLen <= w.sink->cap ? w.sink->data + w.pos : nullptr)
                : (pending.empty() ? buffer.data() : pending.data());
            if (work == nullptr) { status = FLASHSWIRL_E_BUFFER; break; }
            if (work != srcData) memcpy(work, srcData, processLen);

            int blockBytes = (int)processLen;
            if (blockBytes >= (int)PARALLEL_THRESHOLD) {
                counter = processKeystreamBlocksParallel(encBaseNonce, counter, rounds, work, work, blockBytes);
            } else {
                counter = processKeystreamBlocksBatch(encBaseNonce, counter, normalizedRounds, work, work, blockBytes);
            }

            if (!mac && (knownLarge || n >= (1 << 20))) {
                mac.reset(new AeadMacPipeline(inner, true));
            }
            if (mac) {
                mac->submit(work, processLen);
            } else {
                hashStateWriteBatch(&inner, work, blockBytes);
            }
            ctTotal += (uint64_t)processLen;

            if (w.sink->data) {
                w.pos += (uint64_t)processLen;
            } else if (!w.write(work, processLen)) {
                status = sinkFailStatus(w);
            }
        }

        if (pending.empty()) {
            pending.assign(seg + processLen, seg + n);
        } else {
            size_t rest = srcLen - processLen;
            if (rest > 0) memmove(pending.data(), pending.data() + processLen, rest);
            pending.resize(rest);
        }
    }

    if (status == FLASHSWIRL_OK && !pending.empty()) {
        size_t len = pending.size();
        uint8_t* work = w.sink->data
            ? (w.pos + (uint64_t)len <= w.sink->cap ? w.sink->data + w.pos : nullptr)
            : pending.data();
        if (work == nullptr) {
            status = FLASHSWIRL_E_BUFFER;
        } else {
            if (work != pending.data()) memcpy(work, pending.data(), len);
            uint8_t keystream[FlashSwirl::BLOCK_SIZE];
            generateKeystreamBlock(encBaseNonce, counter, rounds, keystream);
            xorBytes(work, keystream, (int)len);

            if (mac) {
                mac->submit(work, len);
            } else {
                hashStateWrite(&inner, work, (int)len);
            }
            ctTotal += (uint64_t)len;

            if (w.sink->data) {
                w.pos += (uint64_t)len;
            } else if (!w.write(work, len)) {
                status = sinkFailStatus(w);
            }
        }
    }

    if (status == FLASHSWIRL_OK) {
        HashState finalInner = mac ? mac->finish() : inner;
        aeadMacFinish(&finalInner, adLen, ctTotal);
        uint8_t innerHash[FlashSwirl::BLOCK_SIZE];
        hashStateSum(&finalInner, innerHash);

        HashState outer = newHashStateWithRounds(hashRounds);
        hashStateWrite(&outer, opad, FlashSwirl::BLOCK_SIZE);
        hashStateWrite(&outer, innerHash, FlashSwirl::BLOCK_SIZE);

        uint8_t tagBuf[FlashSwirl::BLOCK_SIZE];
        hashStateSum(&outer, tagBuf);
        memcpy(tag, tagBuf, FlashSwirl::TAG_SIZE);
        secureZero(tagBuf, sizeof(tagBuf));
    }

    secureZero(encryptionKey, FlashSwirl::BLOCK_SIZE);
    secureZero(encBaseNonce, sizeof(encBaseNonce));
    secureZero(opad, sizeof(opad));
    return status;
}

FLASHSWIRL_API FlashSwirl_Status FlashSwirl_AEAD_Decrypt(const uint8_t* key, int keyLen,
                                                         const uint8_t* nonce, int nonceLen,
                                                         const FlashSwirl_Source* ad,
                                                         const FlashSwirl_Source* in,
                                                         FlashSwirl_Sink* out,
                                                         const uint8_t tag[FlashSwirl::TAG_SIZE],
                                                         int rounds) {
    if (!ValidateKeyAndNonce(key, keyLen, nonce, nonceLen) || out == nullptr || tag == nullptr) {
        return FLASHSWIRL_E_PARAM;
    }

    uint64_t inLen = 0;
    if (!sourceLength(in, &inLen)) return FLASHSWIRL_E_UNSUPPORTED;

    uint8_t encryptionKey[FlashSwirl::BLOCK_SIZE];
    uint8_t authKey[FlashSwirl::BLOCK_SIZE];
    if (deriveKeys(key, nonce, rounds, encryptionKey, authKey) != 0) return FLASHSWIRL_E_PARAM;

    uint8_t ipad[FlashSwirl::BLOCK_SIZE];
    uint8_t opad[FlashSwirl::BLOCK_SIZE];
    prepareHmacPads(authKey, FlashSwirl::BLOCK_SIZE, rounds, ipad, opad);
    secureZero(authKey, FlashSwirl::BLOCK_SIZE);

    int normalizedRounds = normalizeRounds(rounds);
    int hashRounds = normalizedRounds;

    uint64_t adLen = 0;
    const uint8_t* adData = nullptr;
    std::vector<uint8_t> adBuf;
    if (ad && (ad->data || ad->read)) {
        if (!sourceLength(ad, &adLen)) {
            secureZero(encryptionKey, FlashSwirl::BLOCK_SIZE);
            secureZero(ipad, sizeof(ipad));
            secureZero(opad, sizeof(opad));
            return FLASHSWIRL_E_UNSUPPORTED;
        }
        if (ad->data) {
            adData = ad->data;
        } else {
            SourceReader r{ad, 0, false};
            while (true) {
                int n = 0;
                uint8_t tmp[65536];
                const uint8_t* seg = r.next(tmp, (int)sizeof(tmp), &n);
                if (r.ioError) {
                    secureZero(encryptionKey, FlashSwirl::BLOCK_SIZE);
                    secureZero(ipad, sizeof(ipad));
                    secureZero(opad, sizeof(opad));
                    return FLASHSWIRL_E_IO;
                }
                if (seg == nullptr) break;
                adBuf.insert(adBuf.end(), seg, seg + n);
            }
            adData = adBuf.data();
            adLen = adBuf.size();
        }
        if (adLen > (uint64_t)INT_MAX) {
            secureZero(encryptionKey, FlashSwirl::BLOCK_SIZE);
            secureZero(ipad, sizeof(ipad));
            secureZero(opad, sizeof(opad));
            return FLASHSWIRL_E_UNSUPPORTED;
        }
    }

    HashState inner = newHashStateWithRounds(hashRounds);
    hashStateWrite(&inner, ipad, FlashSwirl::BLOCK_SIZE);
    secureZero(ipad, sizeof(ipad));
    aeadMacWriteAd(&inner, adData, adLen);

    AeadMacPipeline mac(inner, inLen >= (1ull << 20));

    uint32_t encBaseNonce[8];
    if (makeBaseNonce(encryptionKey, nonce, encBaseNonce) != 0) {
        secureZero(encryptionKey, FlashSwirl::BLOCK_SIZE);
        return FLASHSWIRL_E_PARAM;
    }

    SourceReader r{in, 0, false};
    SinkWriter w{out, 0, false};
    std::vector<uint8_t> buffer(FLASHSWIRL_STREAM_BLOCK);
    std::vector<uint8_t> tail;
    std::vector<uint8_t> tagBuf(FlashSwirl::BLOCK_SIZE);
    uint64_t counter = 0;
    uint64_t ctTotal = 0;
    FlashSwirl_Status status = FLASHSWIRL_OK;

    while (status == FLASHSWIRL_OK) {
        int n = 0;
        const uint8_t* seg = r.next(buffer.data(), (int)buffer.size(), &n);
        if (r.ioError) { status = FLASHSWIRL_E_IO; break; }
        if (seg == nullptr) break;

        size_t base = tail.size();
        tail.resize(base + (size_t)n);
        memcpy(tail.data() + base, seg, (size_t)n);

        size_t processLen = tail.size() - (tail.size() % FlashSwirl::BLOCK_SIZE);
        if (processLen == 0) continue;

        mac.submit(tail.data(), processLen);
        ctTotal += (uint64_t)processLen;

        uint8_t* work = w.sink->data
            ? (w.pos + (uint64_t)processLen <= w.sink->cap ? w.sink->data + w.pos : nullptr)
            : buffer.data();
        if (work == nullptr) { status = FLASHSWIRL_E_BUFFER; break; }
        if (work != tail.data()) memcpy(work, tail.data(), processLen);

        int fullBlocks = (int)(processLen / FlashSwirl::BLOCK_SIZE);
        if (fullBlocks > 0) {
            int blockBytes = fullBlocks * FlashSwirl::BLOCK_SIZE;
            if ((int)processLen >= (int)PARALLEL_THRESHOLD) {
                counter = processKeystreamBlocksParallel(encBaseNonce, counter, rounds, work, work, blockBytes);
            } else {
                counter = processKeystreamBlocksBatch(encBaseNonce, counter, normalizedRounds, work, work, blockBytes);
            }
        }

        if (w.sink->data) {
            w.pos += (uint64_t)processLen;
        } else if (!w.write(work, processLen)) {
            status = sinkFailStatus(w);
            break;
        }

        size_t rest = tail.size() - processLen;
        memmove(tail.data(), tail.data() + processLen, rest);
        tail.resize(rest);
    }

    if (status == FLASHSWIRL_OK && r.ioError) status = FLASHSWIRL_E_IO;

    if (status == FLASHSWIRL_OK) {
        size_t partialLen = tail.size();

        HashState finalInner = mac.finish();
        if (partialLen > 0) {
            hashStateWriteBatch(&finalInner, tail.data(), (int)partialLen);
            ctTotal += (uint64_t)partialLen;
        }
        aeadMacFinish(&finalInner, adLen, ctTotal);
        uint8_t innerHash[FlashSwirl::BLOCK_SIZE];
        hashStateSum(&finalInner, innerHash);

        HashState outer = newHashStateWithRounds(hashRounds);
        hashStateWrite(&outer, opad, FlashSwirl::BLOCK_SIZE);
        hashStateWrite(&outer, innerHash, FlashSwirl::BLOCK_SIZE);

        uint8_t computedTag[FlashSwirl::BLOCK_SIZE];
        hashStateSum(&outer, computedTag);
        bool ok = constantTimeCompare(computedTag, tag, FlashSwirl::TAG_SIZE);
        secureZero(computedTag, sizeof(computedTag));

        if (!ok) {
            if (w.sink->data && w.pos > 0) {
                secureZero(w.sink->data, (size_t)w.pos);
            }
            status = FLASHSWIRL_E_AUTH;
        } else if (partialLen > 0) {
            uint8_t* work = w.sink->data
                ? (w.pos + (uint64_t)partialLen <= w.sink->cap ? w.sink->data + w.pos : nullptr)
                : tagBuf.data();
            if (work == nullptr) {
                status = FLASHSWIRL_E_BUFFER;
            } else {
                if (work != tail.data()) memcpy(work, tail.data(), partialLen);
                uint8_t keystream[FlashSwirl::BLOCK_SIZE];
                generateKeystreamBlock(encBaseNonce, counter, rounds, keystream);
                xorBytes(work, keystream, (int)partialLen);
                if (w.sink->data) {
                    w.pos += (uint64_t)partialLen;
                } else if (!w.write(work, partialLen)) {
                    status = sinkFailStatus(w);
                }
            }
        }
    }

    secureZero(encryptionKey, FlashSwirl::BLOCK_SIZE);
    secureZero(encBaseNonce, sizeof(encBaseNonce));
    secureZero(opad, sizeof(opad));
    return status;
}

FLASHSWIRL_API FlashSwirl_Status FlashSwirl_SIV_Encrypt(const uint8_t* key, int keyLen,
                                                        const FlashSwirl_Source* ad,
                                                        const FlashSwirl_Source* in,
                                                        FlashSwirl_Sink* out,
                                                        int rounds) {
    if (key == nullptr || keyLen != FlashSwirl::SIV_KEY_SIZE || out == nullptr) {
        return FLASHSWIRL_E_PARAM;
    }

    uint8_t macKey[FlashSwirl::KEY_SIZE];
    uint8_t encKey[FlashSwirl::KEY_SIZE];
    if (splitSIVKey(key, keyLen, macKey, encKey) != 0) return FLASHSWIRL_E_PARAM;

    uint8_t v[FlashSwirl::NONCE_SIZE];

    if (computeSIVV(macKey, ad, in, rounds, v) != 0) {
        secureZero(macKey, sizeof(macKey));
        secureZero(encKey, sizeof(encKey));
        return FLASHSWIRL_E_IO;
    }

    SinkWriter w{out, 0, false};
    if (!w.write(v, FlashSwirl::NONCE_SIZE)) {
        secureZero(macKey, sizeof(macKey));
        secureZero(encKey, sizeof(encKey));
        return sinkFailStatus(w);
    }

    FlashSwirl_Status status;
    if (out->data) {
        FlashSwirl_Sink bodySink = *out;
        bodySink.data = out->data + FlashSwirl::NONCE_SIZE;
        bodySink.cap = (out->cap > FlashSwirl::NONCE_SIZE) ? out->cap - FlashSwirl::NONCE_SIZE : 0;
        status = FlashSwirl_Crypt(encKey, FlashSwirl::KEY_SIZE, v, FlashSwirl::NONCE_SIZE,
                                  in, &bodySink, rounds);
    } else {
        status = FlashSwirl_Crypt(encKey, FlashSwirl::KEY_SIZE, v, FlashSwirl::NONCE_SIZE,
                                  in, out, rounds);
    }

    secureZero(macKey, sizeof(macKey));
    secureZero(encKey, sizeof(encKey));
    secureZero(v, sizeof(v));
    return status;
}

FLASHSWIRL_API FlashSwirl_Status FlashSwirl_SIV_Decrypt(const uint8_t* key, int keyLen,
                                                        const FlashSwirl_Source* ad,
                                                        const FlashSwirl_Source* in,
                                                        FlashSwirl_Sink* out,
                                                        int rounds) {
    if (key == nullptr || keyLen != FlashSwirl::SIV_KEY_SIZE || out == nullptr) {
        return FLASHSWIRL_E_PARAM;
    }

    uint64_t inLen = 0;
    if (!sourceLength(in, &inLen)) return FLASHSWIRL_E_UNSUPPORTED;
    if (inLen < FlashSwirl::NONCE_SIZE) return FLASHSWIRL_E_PARAM;
    uint64_t ctLen = inLen - FlashSwirl::NONCE_SIZE;

    uint8_t macKey[FlashSwirl::KEY_SIZE];
    uint8_t encKey[FlashSwirl::KEY_SIZE];
    if (splitSIVKey(key, keyLen, macKey, encKey) != 0) return FLASHSWIRL_E_PARAM;

    FlashSwirl_Status status = FLASHSWIRL_OK;

    uint8_t v[FlashSwirl::NONCE_SIZE];
    {
        uint8_t head[FlashSwirl::NONCE_SIZE];
        memset(head, 0, sizeof(head));
        SourceReader r{in, 0, false};
        int got = 0;
        while (got < (int)FlashSwirl::NONCE_SIZE) {
            int n = 0;
            const uint8_t* seg = r.next(head + got, (int)FlashSwirl::NONCE_SIZE - got, &n);
            if (r.ioError || seg == nullptr) {
                secureZero(macKey, sizeof(macKey));
                secureZero(encKey, sizeof(encKey));
                return FLASHSWIRL_E_IO;
            }
            if (seg != head + got) {
                memcpy(head + got, seg, (size_t)n);
            }
            got += n;
        }
        memcpy(v, head, FlashSwirl::NONCE_SIZE);
    }

    std::vector<uint8_t> ct;
    const uint8_t* ctData = nullptr;
    if (in->data) {
        ctData = in->data + FlashSwirl::NONCE_SIZE;
    } else {
        SourceReader r{in, 0, false};
        while (true) {
            int n = 0;
            uint8_t tmp[65536];
            const uint8_t* seg = r.next(tmp, (int)sizeof(tmp), &n);
            if (r.ioError) {
                secureZero(macKey, sizeof(macKey));
                secureZero(encKey, sizeof(encKey));
                return FLASHSWIRL_E_IO;
            }
            if (seg == nullptr) break;
            ct.insert(ct.end(), seg, seg + n);
        }
        if (ct.size() >= (size_t)FlashSwirl::NONCE_SIZE) {
            ct.erase(ct.begin(), ct.begin() + FlashSwirl::NONCE_SIZE);
        }
        ctData = ct.data();
        ctLen = ct.size();
    }

    FlashSwirl_Source ctSource;
    ctSource.data = ctData;
    ctSource.len = ctLen;
    ctSource.read = nullptr;
    ctSource.ctx = nullptr;
    ctSource.totalLen = ctLen;

    status = FlashSwirl_Crypt(encKey, FlashSwirl::KEY_SIZE, v, FlashSwirl::NONCE_SIZE,
                              &ctSource, out, rounds);

    if (status == FLASHSWIRL_OK) {
        FlashSwirl_Source ptSource;
        ptSource.data = out->data;
        ptSource.len = 0;
        ptSource.read = nullptr;
        ptSource.ctx = nullptr;
        ptSource.totalLen = 0;

        uint8_t vPrime[FlashSwirl::NONCE_SIZE];
        if (out->data || ctLen == 0) {
            ptSource.data = out->data;
            ptSource.len = ctLen;
            if (computeSIVV(macKey, ad, &ptSource, rounds, vPrime) != 0) {
                status = FLASHSWIRL_E_IO;
            }
        } else {
            // 流目标无法回收明文做第二遍验证，流式 SIV 解密必须使用内存目标
            status = FLASHSWIRL_E_UNSUPPORTED;
        }

        if (status == FLASHSWIRL_OK) {
            if (!constantTimeCompare(v, vPrime, FlashSwirl::NONCE_SIZE)) {
                if (out->data && ctLen > 0) {
                    secureZero(out->data, (size_t)ctLen);
                }
                status = FLASHSWIRL_E_AUTH;
            }
            secureZero(vPrime, sizeof(vPrime));
        }
    }

    secureZero(macKey, sizeof(macKey));
    secureZero(encKey, sizeof(encKey));
    secureZero(v, sizeof(v));
    if (!ct.empty()) secureZero(ct.data(), ct.size());
    return status;
}

FLASHSWIRL_API FlashSwirl_Status FlashSwirl_CBC_Encrypt(const uint8_t* key, int keyLen,
                                                        const uint8_t* iv, int ivLen,
                                                        const FlashSwirl_Source* in,
                                                        FlashSwirl_Sink* out, int rounds) {
    if (ivLen != FlashSwirl::BLOCK_SIZE || iv == nullptr) return FLASHSWIRL_E_PARAM;
    if (!ValidateKey(key, keyLen) || out == nullptr) return FLASHSWIRL_E_PARAM;

    std::vector<uint8_t> accumulated;
    if (in && (in->data || in->read)) {
        if (in->data) {
            accumulated.assign(in->data, in->data + in->len);
        } else {
            SourceReader r{in, 0, false};
            while (true) {
                int n = 0;
                uint8_t tmp[65536];
                const uint8_t* seg = r.next(tmp, (int)sizeof(tmp), &n);
                if (r.ioError) return FLASHSWIRL_E_IO;
                if (seg == nullptr) break;
                accumulated.insert(accumulated.end(), seg, seg + n);
            }
        }
    }

    std::vector<uint8_t> padded = pkcs7Pad(accumulated.data(), accumulated.size(), FlashSwirl::BLOCK_SIZE);
    secureZero(accumulated.data(), accumulated.size());

    uint8_t k1[FlashSwirl::BLOCK_SIZE];
    uint8_t k2[FlashSwirl::BLOCK_SIZE];
    if (deriveBlockKeys(key, rounds, k1, k2) != 0) {
        secureZero(padded.data(), padded.size());
        return FLASHSWIRL_E_PARAM;
    }

    uint32_t k1State[8];
    keyToState(k1, k1State);
    uint32_t k2State[8];
    keyToState(k2, k2State);
    secureZero(k1, FlashSwirl::BLOCK_SIZE);
    secureZero(k2, FlashSwirl::BLOCK_SIZE);

    SinkWriter w{out, 0, false};
    uint8_t prevBlock[FlashSwirl::BLOCK_SIZE];
    memcpy(prevBlock, iv, FlashSwirl::BLOCK_SIZE);

    for (size_t i = 0; i < padded.size(); i += FlashSwirl::BLOCK_SIZE) {
        uint8_t block[FlashSwirl::BLOCK_SIZE];
        memcpy(block, &padded[i], FlashSwirl::BLOCK_SIZE);

        for (int j = 0; j < FlashSwirl::BLOCK_SIZE; j++) {
            block[j] ^= prevBlock[j];
        }

        uint8_t encrypted[FlashSwirl::BLOCK_SIZE];
        blockEncryptWithKeysState(block, k1State, k2State, rounds, encrypted);

        if (!w.write(encrypted, FlashSwirl::BLOCK_SIZE)) {
            secureZero(padded.data(), padded.size());
            return sinkFailStatus(w);
        }
        memcpy(prevBlock, encrypted, FlashSwirl::BLOCK_SIZE);
    }

    secureZero(padded.data(), padded.size());
    return FLASHSWIRL_OK;
}

FLASHSWIRL_API FlashSwirl_Status FlashSwirl_CBC_Decrypt(const uint8_t* key, int keyLen,
                                                        const uint8_t* iv, int ivLen,
                                                        const FlashSwirl_Source* in,
                                                        FlashSwirl_Sink* out, int rounds) {
    if (ivLen != FlashSwirl::BLOCK_SIZE || iv == nullptr) return FLASHSWIRL_E_PARAM;
    if (!ValidateKey(key, keyLen) || out == nullptr) return FLASHSWIRL_E_PARAM;

    std::vector<uint8_t> accumulated;
    if (in && (in->data || in->read)) {
        if (in->data) {
            accumulated.assign(in->data, in->data + in->len);
        } else {
            SourceReader r{in, 0, false};
            while (true) {
                int n = 0;
                uint8_t tmp[65536];
                const uint8_t* seg = r.next(tmp, (int)sizeof(tmp), &n);
                if (r.ioError) return FLASHSWIRL_E_IO;
                if (seg == nullptr) break;
                accumulated.insert(accumulated.end(), seg, seg + n);
            }
        }
    }

    if (accumulated.size() % FlashSwirl::BLOCK_SIZE != 0) return FLASHSWIRL_E_PARAM;
    if (accumulated.empty()) return FLASHSWIRL_E_PARAM;

    int numBlocks = (int)(accumulated.size() / FlashSwirl::BLOCK_SIZE);
    std::vector<uint8_t> decrypted(accumulated.size());

    uint8_t k1[FlashSwirl::BLOCK_SIZE];
    uint8_t k2[FlashSwirl::BLOCK_SIZE];
    if (deriveBlockKeys(key, rounds, k1, k2) != 0) return FLASHSWIRL_E_PARAM;

    int workers = getOptimalWorkerCount((int)accumulated.size());
    if (workers > 1 && numBlocks >= workers * 4) {
        int blocksPerWorker = (numBlocks + workers - 1) / workers;
        std::vector<std::thread> threads;
        threads.reserve(workers);

        for (int wIdx = 0; wIdx < workers; wIdx++) {
            int startBlock = wIdx * blocksPerWorker;
            int endBlock = startBlock + blocksPerWorker;
            if (endBlock > numBlocks) endBlock = numBlocks;
            if (startBlock >= numBlocks) continue;

            threads.emplace_back([=, &accumulated, &decrypted]() {
                cbcDecryptBlocks(accumulated, decrypted, k1, k2, rounds, startBlock, endBlock);
            });
        }

        for (auto& t : threads) {
            t.join();
        }
    } else {
        cbcDecryptBlocks(accumulated, decrypted, k1, k2, rounds, 0, numBlocks);
    }
    secureZero(k1, FlashSwirl::BLOCK_SIZE);
    secureZero(k2, FlashSwirl::BLOCK_SIZE);

    const uint8_t* prevBlock = iv;
    for (int i = 0; i < numBlocks; i++) {
        int offset = i * FlashSwirl::BLOCK_SIZE;
        for (int j = 0; j < FlashSwirl::BLOCK_SIZE; j++) {
            decrypted[offset + j] ^= prevBlock[j];
        }
        prevBlock = accumulated.data() + offset;
    }

    size_t unpaddedLen;
    if (pkcs7Unpad(decrypted.data(), decrypted.size(), FlashSwirl::BLOCK_SIZE, &unpaddedLen) != 0) {
        secureZero(decrypted.data(), decrypted.size());
        return FLASHSWIRL_E_PARAM;
    }

    SinkWriter w{out, 0, false};
    if (!w.write(decrypted.data(), unpaddedLen)) {
        secureZero(decrypted.data(), decrypted.size());
        return sinkFailStatus(w);
    }

    secureZero(decrypted.data(), decrypted.size());
    return FLASHSWIRL_OK;
}

static int validateXTSParams(const uint8_t* key1, int key1Len,
                             const uint8_t* key2, int key2Len,
                             int dataLen) {
    if (!ValidateKey(key1, key1Len)) return -1;
    if (!ValidateKey(key2, key2Len)) return -1;
    if (dataLen < FlashSwirl::BLOCK_SIZE) return -1;
    return 0;
}

static int xtsTransform(const uint8_t* key1, const uint8_t* key2,
                        uint64_t sectorNum,
                        const uint8_t* in, uint8_t* out, int dataLen,
                        bool decrypt, int rounds) {
    uint8_t k1[FlashSwirl::BLOCK_SIZE];
    uint8_t k2[FlashSwirl::BLOCK_SIZE];
    if (deriveBlockKeys(key1, rounds, k1, k2) != 0) return -1;

    uint8_t key2K1[FlashSwirl::BLOCK_SIZE];
    uint8_t key2K2[FlashSwirl::BLOCK_SIZE];
    if (deriveBlockKeys(key2, rounds, key2K1, key2K2) != 0) {
        secureZero(k1, FlashSwirl::BLOCK_SIZE);
        secureZero(k2, FlashSwirl::BLOCK_SIZE);
        return -1;
    }

    uint8_t tweak[FlashSwirl::BLOCK_SIZE];
    generateXTSTweakWithKeys(sectorNum, key2K1, key2K2, rounds, tweak);

    secureZero(key2K1, FlashSwirl::BLOCK_SIZE);
    secureZero(key2K2, FlashSwirl::BLOCK_SIZE);

    int numFullBlocks = dataLen / FlashSwirl::BLOCK_SIZE;
    int remaining = dataLen % FlashSwirl::BLOCK_SIZE;
    int ret = 0;

    if (remaining == 0) {
        std::vector<uint8_t> tweaks;
        precomputeTweaks(tweak, numFullBlocks, tweaks);

        int workers = getOptimalWorkerCount(dataLen);
        if (workers > 1 && numFullBlocks >= workers * 4) {
            int blocksPerWorker = (numFullBlocks + workers - 1) / workers;
            std::vector<std::thread> threads;
            threads.reserve(workers);

            for (int wIdx = 0; wIdx < workers; wIdx++) {
                int startBlock = wIdx * blocksPerWorker;
                int endBlock = startBlock + blocksPerWorker;
                if (endBlock > numFullBlocks) endBlock = numFullBlocks;
                if (startBlock >= numFullBlocks) continue;

                threads.emplace_back([=, &tweaks]() {
                    xtsTransformBlocks(in, out, tweaks, k1, k2, rounds, decrypt, startBlock, endBlock);
                });
            }

            for (auto& t : threads) {
                t.join();
            }
        } else {
            xtsTransformBlocks(in, out, tweaks, k1, k2, rounds, decrypt, 0, numFullBlocks);
        }
    } else {
        if (numFullBlocks < 1) {
            secureZero(k1, FlashSwirl::BLOCK_SIZE);
            secureZero(k2, FlashSwirl::BLOCK_SIZE);
            return -1;
        }

        int parallelBlocks = numFullBlocks - 1;
        std::vector<uint8_t> tweaks;
        precomputeTweaks(tweak, parallelBlocks, tweaks);

        int workers = getOptimalWorkerCount(parallelBlocks * FlashSwirl::BLOCK_SIZE);
        if (workers > 1 && parallelBlocks >= workers * 4) {
            int blocksPerWorker = (parallelBlocks + workers - 1) / workers;
            std::vector<std::thread> threads;
            threads.reserve(workers);

            for (int wIdx = 0; wIdx < workers; wIdx++) {
                int startBlock = wIdx * blocksPerWorker;
                int endBlock = startBlock + blocksPerWorker;
                if (endBlock > parallelBlocks) endBlock = parallelBlocks;
                if (startBlock >= parallelBlocks) continue;

                threads.emplace_back([=, &tweaks]() {
                    xtsTransformBlocks(in, out, tweaks, k1, k2, rounds, decrypt, startBlock, endBlock);
                });
            }

            for (auto& t : threads) {
                t.join();
            }
        } else {
            xtsTransformBlocks(in, out, tweaks, k1, k2, rounds, decrypt, 0, parallelBlocks);
        }

        int prevOffset = (numFullBlocks - 1) * FlashSwirl::BLOCK_SIZE;
        int remOffset = numFullBlocks * FlashSwirl::BLOCK_SIZE;

        uint8_t prevTweak[FlashSwirl::BLOCK_SIZE];
        memcpy(prevTweak, tweak, FlashSwirl::BLOCK_SIZE);
        for (int i = 0; i < parallelBlocks; i++) {
            gf256Mul(prevTweak);
        }
        uint8_t lastTweak[FlashSwirl::BLOCK_SIZE];
        memcpy(lastTweak, prevTweak, FlashSwirl::BLOCK_SIZE);
        gf256Mul(lastTweak);

        if (!decrypt) {
            uint8_t prevBlock[FlashSwirl::BLOCK_SIZE];
            memcpy(prevBlock, in + prevOffset, FlashSwirl::BLOCK_SIZE);

            for (int j = 0; j < FlashSwirl::BLOCK_SIZE; j++) {
                prevBlock[j] ^= prevTweak[j];
            }

            uint8_t encryptedPrev[FlashSwirl::BLOCK_SIZE];
            blockEncryptWithKeys(prevBlock, k1, k2, rounds, encryptedPrev);

            for (int j = 0; j < FlashSwirl::BLOCK_SIZE; j++) {
                encryptedPrev[j] ^= prevTweak[j];
            }

            uint8_t lastBlock[FlashSwirl::BLOCK_SIZE];
            memcpy(lastBlock, in + remOffset, remaining);
            memcpy(lastBlock + remaining, encryptedPrev + remaining, FlashSwirl::BLOCK_SIZE - remaining);

            for (int j = 0; j < FlashSwirl::BLOCK_SIZE; j++) {
                lastBlock[j] ^= lastTweak[j];
            }

            uint8_t encryptedLast[FlashSwirl::BLOCK_SIZE];
            blockEncryptWithKeys(lastBlock, k1, k2, rounds, encryptedLast);

            for (int j = 0; j < FlashSwirl::BLOCK_SIZE; j++) {
                encryptedLast[j] ^= lastTweak[j];
            }

            memcpy(out + prevOffset, encryptedLast, FlashSwirl::BLOCK_SIZE);
            memcpy(out + remOffset, encryptedPrev, remaining);
        } else {
            uint8_t lastBlock[FlashSwirl::BLOCK_SIZE];
            memcpy(lastBlock, in + prevOffset, FlashSwirl::BLOCK_SIZE);

            for (int j = 0; j < FlashSwirl::BLOCK_SIZE; j++) {
                lastBlock[j] ^= lastTweak[j];
            }

            uint8_t decryptedLast[FlashSwirl::BLOCK_SIZE];
            blockDecryptWithKeys(lastBlock, k1, k2, rounds, decryptedLast);

            for (int j = 0; j < FlashSwirl::BLOCK_SIZE; j++) {
                decryptedLast[j] ^= lastTweak[j];
            }

            uint8_t prevBlock[FlashSwirl::BLOCK_SIZE];
            memcpy(prevBlock, in + remOffset, remaining);
            memcpy(prevBlock + remaining, decryptedLast + remaining, FlashSwirl::BLOCK_SIZE - remaining);

            for (int j = 0; j < FlashSwirl::BLOCK_SIZE; j++) {
                prevBlock[j] ^= prevTweak[j];
            }

            uint8_t decryptedPrev[FlashSwirl::BLOCK_SIZE];
            blockDecryptWithKeys(prevBlock, k1, k2, rounds, decryptedPrev);

            for (int j = 0; j < FlashSwirl::BLOCK_SIZE; j++) {
                decryptedPrev[j] ^= prevTweak[j];
            }

            memcpy(out + prevOffset, decryptedPrev, FlashSwirl::BLOCK_SIZE);
            memcpy(out + remOffset, decryptedLast, remaining);
        }
    }

    secureZero(k1, FlashSwirl::BLOCK_SIZE);
    secureZero(k2, FlashSwirl::BLOCK_SIZE);
    return ret;
}

FLASHSWIRL_API FlashSwirl_Status FlashSwirl_XTS_Encrypt(const uint8_t* key1, int key1Len,
                                                        const uint8_t* key2, int key2Len,
                                                        uint64_t sectorNum,
                                                        const uint8_t* plaintext, int plaintextLen,
                                                        uint8_t* ciphertext, int rounds) {
    if (plaintext == nullptr || ciphertext == nullptr) return FLASHSWIRL_E_PARAM;
    if (validateXTSParams(key1, key1Len, key2, key2Len, plaintextLen) != 0) return FLASHSWIRL_E_PARAM;
    return xtsTransform(key1, key2, sectorNum, plaintext, ciphertext, plaintextLen, false, rounds) == 0
               ? FLASHSWIRL_OK : FLASHSWIRL_E_PARAM;
}

FLASHSWIRL_API FlashSwirl_Status FlashSwirl_XTS_Decrypt(const uint8_t* key1, int key1Len,
                                                        const uint8_t* key2, int key2Len,
                                                        uint64_t sectorNum,
                                                        const uint8_t* ciphertext, int ciphertextLen,
                                                        uint8_t* plaintext, int rounds) {
    if (ciphertext == nullptr || plaintext == nullptr) return FLASHSWIRL_E_PARAM;
    if (validateXTSParams(key1, key1Len, key2, key2Len, ciphertextLen) != 0) return FLASHSWIRL_E_PARAM;
    return xtsTransform(key1, key2, sectorNum, ciphertext, plaintext, ciphertextLen, true, rounds) == 0
               ? FLASHSWIRL_OK : FLASHSWIRL_E_PARAM;
}

FLASHSWIRL_API FlashSwirl_Status FlashSwirl_RandomBytes(FlashSwirl_Sink* out, uint64_t n) {
    if (out == nullptr) return FLASHSWIRL_E_PARAM;
    if (n == 0) return FLASHSWIRL_OK;

    SinkWriter w{out, 0, false};
    uint8_t buf[4096];
    while (n > 0) {
        int chunk = n > sizeof(buf) ? (int)sizeof(buf) : (int)n;
        if (FlashSwirl_RandomBytesInternal(buf, chunk) != 0) {
            secureZero(buf, sizeof(buf));
            return FLASHSWIRL_E_IO;
        }
        if (!w.write(buf, (size_t)chunk)) {
            secureZero(buf, sizeof(buf));
            return sinkFailStatus(w);
        }
        n -= (uint64_t)chunk;
    }
    secureZero(buf, sizeof(buf));
    return FLASHSWIRL_OK;
}

FLASHSWIRL_API FlashSwirl_Status FlashSwirl_RandomNonce(uint8_t out[FlashSwirl::NONCE_SIZE]) {
    if (out == nullptr) return FLASHSWIRL_E_PARAM;
    return FlashSwirl_RandomBytesInternal(out, (int)FlashSwirl::NONCE_SIZE) == 0
               ? FLASHSWIRL_OK : FLASHSWIRL_E_IO;
}

FLASHSWIRL_API FlashSwirl_Status FlashSwirl_HealthTest(FlashSwirl_HealthTestResult* result) {
    if (result == nullptr) return FLASHSWIRL_E_PARAM;
    memset(result, 0, sizeof(*result));

    int katPassed = 0;
    int continuousPassed = 0;
    char detail[512];
    FlashSwirl_RunHealthTestInternal(&katPassed, &continuousPassed, detail, (int)sizeof(detail));

    result->katPassed = katPassed;
    result->continuousRepeatPassed = continuousPassed;
    const char* sep = strchr(detail, '\n');
    if (sep != nullptr) {
        size_t firstLen = (size_t)(sep - detail);
        if (firstLen >= sizeof(result->katDetail)) firstLen = sizeof(result->katDetail) - 1;
        memcpy(result->katDetail, detail, firstLen);
        result->katDetail[firstLen] = 0;
        strncpy(result->continuousDetail, sep + 1, sizeof(result->continuousDetail) - 1);
        result->continuousDetail[sizeof(result->continuousDetail) - 1] = 0;
    } else {
        strncpy(result->katDetail, detail, sizeof(result->katDetail) - 1);
        result->katDetail[sizeof(result->katDetail) - 1] = 0;
    }

    return (katPassed && continuousPassed) ? FLASHSWIRL_OK : FLASHSWIRL_E_STATE;
}

} // extern "C"
