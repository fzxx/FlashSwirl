#pragma once

#include "FlashSwirl.h"

extern "C" {

// 密码学安全随机数（内部接口）

// 生成任意长度密码学安全随机字节（返回0成功）
FLASHSWIRL_API int FlashSwirl_RandomBytesInternal(uint8_t* out, int len);

// NIST SP 800-90A 健康检测（KAT + 连续输出重复检测）
FLASHSWIRL_API void FlashSwirl_RunHealthTestInternal(int* katPassed, int* continuousPassed,
                                                     char* detailBuf, int detailBufSize);

} // extern "C"
