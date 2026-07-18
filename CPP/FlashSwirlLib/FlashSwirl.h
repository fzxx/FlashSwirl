#pragma once

#include <cstdint>
#include <cstddef>


#if defined(_WIN32) || defined(_WIN64)
    #ifdef FLASHSWIRLLIB_EXPORTS
        #define FLASHSWIRL_API __declspec(dllexport)
    #else
        #define FLASHSWIRL_API __declspec(dllimport)
    #endif
#else
    #define FLASHSWIRL_API __attribute__((visibility("default")))
#endif

// 算法常量
namespace FlashSwirl {
    constexpr size_t BLOCK_SIZE   = 32;   // 块/摘要大小（字节）
    constexpr size_t KEY_SIZE     = 32;   // 密钥长度（字节）
    constexpr size_t SIV_KEY_SIZE = 64;   // SIV主密钥长度（字节），切分为两个KEY_SIZE子密钥
    constexpr size_t NONCE_SIZE   = 24;   // Nonce长度（字节）
    constexpr size_t TAG_SIZE     = 16;   // AEAD认证标签长度（字节）
    constexpr size_t HASH_SIZE    = 32;   // Hash输出长度（字节）
    constexpr size_t MAC_SIZE     = 32;   // MAC默认输出长度（字节）
}

// Source.totalLen 的"长度未知"取值
constexpr uint64_t FLASHSWIRL_LEN_UNKNOWN = UINT64_MAX;
// 一次性路径阈值：内存源与内存目标且长度不超过该值时不分块
constexpr uint64_t FLASHSWIRL_INLINE_LIMIT = 1024ull * 1024ull;
// 流式路径单次读写块大小
constexpr uint64_t FLASHSWIRL_STREAM_BLOCK = 4ull * 1024ull * 1024ull;

// 统一返回值
typedef enum FlashSwirl_Status {
    FLASHSWIRL_OK             =  0, // 成功
    FLASHSWIRL_E_PARAM        = -1, // 参数错误
    FLASHSWIRL_E_IO           = -2, // 读写回调返回错误
    FLASHSWIRL_E_AUTH         = -3, // 认证标签/V 校验失败
    FLASHSWIRL_E_STATE        = -4, // 状态错误
    FLASHSWIRL_E_NOMEM        = -5, // 内存分配失败
    FLASHSWIRL_E_UNSUPPORTED  = -6, // 参数超出算法可表示范围
    FLASHSWIRL_E_BUFFER       = -7  // 输出容量不足
} FlashSwirl_Status;

// 读取回调：返回实际读取字节数，0表示结束，-1表示错误
typedef int (*FlashSwirl_ReadCallback)(void* ctx, uint8_t* buf, int len);
// 写入回调：返回实际写入字节数，-1表示错误
typedef int (*FlashSwirl_WriteCallback)(void* ctx, const uint8_t* buf, int len);

// 输入描述：data 非空时为内存源，否则 read 非空时为流源
typedef struct FlashSwirl_Source {
    const uint8_t*          data;
    uint64_t                len;
    FlashSwirl_ReadCallback read;
    void*                   ctx;
    uint64_t                totalLen; // 可选总长，FLASHSWIRL_LEN_UNKNOWN表示未知
} FlashSwirl_Source;

// 输出描述：data 非空时为内存目标，否则 write 非空时为流目标
typedef struct FlashSwirl_Sink {
    uint8_t*                 data;
    uint64_t                 cap;
    FlashSwirl_WriteCallback write;
    void*                    ctx;
} FlashSwirl_Sink;

#ifdef __cplusplus
extern "C" {
#endif

// ==================== Hash ====================
// rounds: 轮数(8/20)
FLASHSWIRL_API FlashSwirl_Status FlashSwirl_Hash(const FlashSwirl_Source* in, int rounds,
                                                 uint8_t out[FlashSwirl::HASH_SIZE]);

// ==================== MAC ====================
// 输出长度由 outLen 指定
FLASHSWIRL_API FlashSwirl_Status FlashSwirl_MAC(const uint8_t* key, int keyLen,
                                                const FlashSwirl_Source* msg,
                                                FlashSwirl_Sink* out, uint64_t outLen,
                                                int rounds);

// MAC 常数时间验证
FLASHSWIRL_API FlashSwirl_Status FlashSwirl_MACVerify(const uint8_t* key, int keyLen,
                                                      const FlashSwirl_Source* msg,
                                                      const uint8_t* tag, uint64_t tagLen,
                                                      int rounds);

// ==================== HMAC ====================
FLASHSWIRL_API FlashSwirl_Status FlashSwirl_HMAC(const uint8_t* key, int keyLen,
                                                 const FlashSwirl_Source* msg,
                                                 uint8_t out[FlashSwirl::MAC_SIZE],
                                                 int rounds);

// ==================== HKDF ====================
// out 输出 outLen 字节（1-8160）
FLASHSWIRL_API FlashSwirl_Status FlashSwirl_HKDF(const FlashSwirl_Source* ikm,
                                                 const FlashSwirl_Source* salt,
                                                 const FlashSwirl_Source* info,
                                                 FlashSwirl_Sink* out, uint64_t outLen,
                                                 int rounds);

// ==================== PBKDF2 ====================
// iterations: 迭代次数, outLen: 输出长度
FLASHSWIRL_API FlashSwirl_Status FlashSwirl_PBKDF2(const uint8_t* password, int passwordLen,
                                                   const uint8_t* salt, int saltLen,
                                                   int iterations,
                                                   FlashSwirl_Sink* out, uint64_t outLen,
                                                   int rounds);

// ==================== 流加密/解密 ====================
FLASHSWIRL_API FlashSwirl_Status FlashSwirl_Crypt(const uint8_t* key, int keyLen,
                                                  const uint8_t* nonce, int nonceLen,
                                                  const FlashSwirl_Source* in,
                                                  FlashSwirl_Sink* out, int rounds);

// ==================== AEAD 认证加密 ====================
// 密文写入 out，TAG_SIZE 字节标签写入 tag（与密文分离）
FLASHSWIRL_API FlashSwirl_Status FlashSwirl_AEAD_Encrypt(const uint8_t* key, int keyLen,
                                                         const uint8_t* nonce, int nonceLen,
                                                         const FlashSwirl_Source* ad,
                                                         const FlashSwirl_Source* in,
                                                         FlashSwirl_Sink* out,
                                                         uint8_t tag[FlashSwirl::TAG_SIZE],
                                                         int rounds);

// AEAD 认证解密：in 为纯密文，tag 为独立标签
FLASHSWIRL_API FlashSwirl_Status FlashSwirl_AEAD_Decrypt(const uint8_t* key, int keyLen,
                                                         const uint8_t* nonce, int nonceLen,
                                                         const FlashSwirl_Source* ad,
                                                         const FlashSwirl_Source* in,
                                                         FlashSwirl_Sink* out,
                                                         const uint8_t tag[FlashSwirl::TAG_SIZE],
                                                         int rounds);

// ==================== SIV ====================
// 输出格式：V(NONCE_SIZE) || CTR密文
FLASHSWIRL_API FlashSwirl_Status FlashSwirl_SIV_Encrypt(const uint8_t* key, int keyLen,
                                                        const FlashSwirl_Source* ad,
                                                        const FlashSwirl_Source* in,
                                                        FlashSwirl_Sink* out,
                                                        int rounds);

// SIV 解密：in 为 V || 密文，V 不匹配返回 FLASHSWIRL_E_AUTH
FLASHSWIRL_API FlashSwirl_Status FlashSwirl_SIV_Decrypt(const uint8_t* key, int keyLen,
                                                        const FlashSwirl_Source* ad,
                                                        const FlashSwirl_Source* in,
                                                        FlashSwirl_Sink* out,
                                                        int rounds);

// ==================== CBC ====================
// iv 为 BLOCK_SIZE 字节初始化向量
FLASHSWIRL_API FlashSwirl_Status FlashSwirl_CBC_Encrypt(const uint8_t* key, int keyLen,
                                                        const uint8_t* iv, int ivLen,
                                                        const FlashSwirl_Source* in,
                                                        FlashSwirl_Sink* out, int rounds);

FLASHSWIRL_API FlashSwirl_Status FlashSwirl_CBC_Decrypt(const uint8_t* key, int keyLen,
                                                        const uint8_t* iv, int ivLen,
                                                        const FlashSwirl_Source* in,
                                                        FlashSwirl_Sink* out, int rounds);

// ==================== XTS ====================
// key1: 数据加密密钥, key2: tweak密钥
FLASHSWIRL_API FlashSwirl_Status FlashSwirl_XTS_Encrypt(const uint8_t* key1, int key1Len,
                                                        const uint8_t* key2, int key2Len,
                                                        uint64_t sectorNum,
                                                        const uint8_t* plaintext, int plaintextLen,
                                                        uint8_t* ciphertext, int rounds);

FLASHSWIRL_API FlashSwirl_Status FlashSwirl_XTS_Decrypt(const uint8_t* key1, int key1Len,
                                                        const uint8_t* key2, int key2Len,
                                                        uint64_t sectorNum,
                                                        const uint8_t* ciphertext, int ciphertextLen,
                                                        uint8_t* plaintext, int rounds);

// ==================== 随机数 ====================
// 生成任意长度密码学安全随机字节到 sink
FLASHSWIRL_API FlashSwirl_Status FlashSwirl_RandomBytes(FlashSwirl_Sink* out, uint64_t n);

// 生成标准长度（NONCE_SIZE字节）随机 Nonce
FLASHSWIRL_API FlashSwirl_Status FlashSwirl_RandomNonce(uint8_t out[FlashSwirl::NONCE_SIZE]);

// ==================== 健康检测 ====================
typedef struct FlashSwirl_HealthTestResult {
    int  katPassed;              // KAT 测试是否通过（1/0）
    int  continuousRepeatPassed; // 连续输出重复检测是否通过（1/0）
    char katDetail[256];         // KAT 测试详细信息
    char continuousDetail[256];  // 连续输出重复检测详细信息
} FlashSwirl_HealthTestResult;

FLASHSWIRL_API FlashSwirl_Status FlashSwirl_HealthTest(FlashSwirl_HealthTestResult* result);

// ==================== 安全清零 ====================
FLASHSWIRL_API void FlashSwirl_Zeroize(void* p, uint64_t n);

#ifdef __cplusplus
} // extern "C"
#endif
