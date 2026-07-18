# FlashSwirl 闪旋算法规范

**版本**: 1.2
**作者**: 风之暇想  
**日期**: 2026-07-18

---

## 1. 概述

FlashSwirl（闪旋）是一种基于ARX（Add-Rotate-XOR）结构的对称加密算法，灵感来源于ChaCha20，但采用了不同的状态混合策略。

### 1.1 设计目标

- **高性能**: 批量处理、并行计算、内存池优化
- **高安全性**: 256位密钥，支持8轮和20轮运算
- **多功能**: 支持流加密、AEAD认证加密、SIV认证加密、哈希、HMAC、密钥派生、分组密码（CBC/XTS模式）、随机数健康检测
- **跨平台**: C++、Go、Rust、JavaScript四种语言实现

### 1.2 算法特点

| 特性 | 描述 |
|------|------|
| 结构 | ARX (Add-Rotate-XOR) |
| 状态大小 | 256位 (8×32位字) |
| 块大小 | 256位 (32字节) |
| 密钥长度 | 256位 (32字节) |
| Nonce长度 | 192位 (24字节) |
| AEAD标签 | 128位 (16字节) |
| 支持轮数 | 8轮(快速) / 20轮(标准) |
| 字节序 | 小端序 (Little-Endian) |

---

## 2. 算法参数

### 2.1 常量定义

```c
#define BLOCK_SIZE         32       // 算法块大小，单位为字节
#define KEY_SIZE           32       // 密钥长度，单位为字节
#define SIV_KEY_SIZE       64       // SIV主密钥长度，单位为字节
#define NONCE_SIZE         24       // 随机数长度，单位为字节
#define TAG_SIZE           16       // AEAD 认证标签长度，单位为字节
#define HASH_SIZE          32       // 哈希输出长度，单位为字节
#define MAC_SIZE           32       // MAC 默认输出长度，单位为字节
#define INLINE_LIMIT       (1<<20)  // 一次性路径阈值（1MB），内存源+内存目标且不超过该值不分块
#define STREAM_BLOCK       (4<<20)  // 流式路径单次读写块大小（4MB）
```

### 2.2 固定初始状态

算法使用一个固定的32字节初始状态（常量），用于初始化哈希和密钥派生：

```
固定初始状态 (十六进制):
46 6c 61 73 68 53 77 69 72 6c e9 97 aa e6 97 8b
20 46 65 6e 67 5a 68 69 58 69 61 58 69 61 6e 67

明文：
FlashSwirl闪旋 FengZhiXiaXiang
```

固定初始状态直接作为密钥调度的置换起点：基础状态先与密钥异或，再模加注入 Nonce，经 10 个 Swirl Round 单遍置换后加入密钥白化。该固定状态同时用于哈希初始化，不派生根密钥调度轮常量。

### 2.3 轮数规范

用户指定的轮数为"名义轮数"，内部实际执行的轮数经过规范化处理（减半）：

| 模式 | 名义轮数 | 实际执行轮数 | 用途 |
|------|----------|-------------|------|
| FlashSwirl-8 | 8轮 | 4轮 | 高性能场景，速度优先 |
| FlashSwirl-20 | 20轮 | 10轮 | 标准安全级别，推荐默认使用 |

规范化规则：若名义轮数为8或20，则实际执行轮数为其一半；其他值默认为10轮。

```c
int normalizeRounds(int rounds) {
    if (rounds == 8 || rounds == 20) {
        return rounds / 2;
    }
    return 10;
}
```

---

## 3. 数据结构

### 3.1 状态表示

算法内部状态由8个32位无符号整数组成：

```
状态: [s0, s1, s2, s3, s4, s5, s6, s7]
      每个 si 是 32位无符号整数 (uint32)
```

状态内存布局（小端序）：
```
字节偏移:  0  1  2  3   4  5  6  7   8  9 10 11  12 13 14 15
          +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
          |     s0      |     s1      |     s2      |     s3      |
          +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+

字节偏移: 16 17 18 19  20 21 22 23  24 25 26 27  28 29 30 31
          +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
          |     s4      |     s5      |     s6      |     s7      |
          +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
```

### 3.2 密钥格式

密钥为32字节数组：
```
K = [k0, k1, k2, ..., k31]
```

### 3.3 Nonce格式

Nonce为24字节数组：
```
N = [n0, n1, n2, ..., n23]
```

**重要**: Nonce必须使用密码学安全的随机数生成器生成，且每个密钥只能使用一次。

---

## 4. 核心运算

### 4.1 Quarter Round（四分之一轮）

Quarter Round是算法的基本运算单元，操作4个32位字：

```
输入: (a, b, c, d)
输出: (a', b', c', d')

a = a + b
d = (d XOR a) <<< 16
c = c + d
b = (b XOR c) <<< 12
a = a + b
d = (d XOR a) <<< 8
c = c + d
b = (b XOR c) <<< 7

返回: (a, b, c, d)
```

其中:
- `+` 表示模 2^32 加法
- `XOR` 表示按位异或
- `<<< n` 表示循环左移n位

### 4.2 Swirl Round（闪旋轮）

Swirl Round是算法的完整轮函数，由4个Quarter Round组成：

```
输入: 状态 [s0, s1, s2, s3, s4, s5, s6, s7]
输出: 新状态

// 第一组 Quarter Round
(s0, s1, s2, s3) = QuarterRound(s0, s1, s2, s3)
(s4, s5, s6, s7) = QuarterRound(s4, s5, s6, s7)

// 对角线 Quarter Round（混合两组）
(s0, s5, s2, s7) = QuarterRound(s0, s5, s2, s7)
(s1, s4, s3, s6) = QuarterRound(s1, s4, s3, s6)

返回: [s0, s1, s2, s3, s4, s5, s6, s7]
```

### 4.3 密钥到状态转换

将32字节密钥转换为8个32位字的状态：

```
输入: 密钥 K[0..31]
输出: 状态 [s0, s1, s2, s3, s4, s5, s6, s7]

s0 = K[0..3]   (小端序读取)
s1 = K[4..7]
s2 = K[8..11]
s3 = K[12..15]
s4 = K[16..19]
s5 = K[20..23]
s6 = K[24..27]
s7 = K[28..31]
```

小端序读取示例：
```
如果 K[0..3] = [0x01, 0x02, 0x03, 0x04]
则 s0 = 0x04030201
```

### 4.4 状态到字节转换

将8个32位字状态转换为32字节数组：

```
输入: 状态 [s0, s1, s2, s3, s4, s5, s6, s7]
输出: 字节数组 B[0..31]

B[0..3]   = s0 (小端序写入)
B[4..7]   = s1
B[8..11]  = s2
B[12..15] = s3
B[16..19] = s4
B[20..23] = s5
B[24..27] = s6
B[28..31] = s7
```

---

## 5. 流加密/解密

### 5.1 基础Nonce生成

基础Nonce生成把固定初始状态与密钥异或作为置换起点，Nonce 以模 2^32 加法注入前 6 个状态字，经 10 个 Swirl Round 单遍置换，末端把密钥状态加到输出上：

```
输入: 密钥 K[0..31], Nonce N[0..23]
输出: 基础状态 baseNonce[8]

// 1. 密钥转状态（小端序）
K_state = keyToState(K)
C = keyToState(FIXED_INITIAL_STATE)

// 2. 固定初始状态与密钥异或，作为置换起点
for i = 0 to 7:
    baseNonce[i] = K_state[i] XOR C[i]

// 3. Nonce 模加注入（24 字节 = 6 个 uint32，小端序）
for i = 0 to 5:
    baseNonce[i] = baseNonce[i] + N_i (mod 2^32)

// 4. 单遍置换：10 个 Swirl Round
for r = 0 to 9:
    baseNonce = swirlRound(baseNonce)

// 5. 末端密钥白化：密钥状态加到输出
for i = 0 to 7:
    baseNonce[i] = baseNonce[i] + K_state[i] (mod 2^32)

返回 baseNonce
```

单遍 10 个 Swirl Round 逐轮可逆，异或固定初始状态、Nonce 模加和末端密钥加法对状态均可逆，因此固定密钥时 Nonce 模加对 `baseNonce` 是双射；固定 Nonce 时密钥经整条派生路径完全扩散。固定初始状态取 32 字节 `FIXED_INITIAL_STATE` 的小端状态字。末端白化使基础状态即使泄露也无法通过公开置换直接逆推密钥。

### 5.2 密钥流块生成

```
输入: 基础状态 baseNonce[8], 计数器 counter (uint64), 轮数 rounds
输出: 32字节密钥流块 keystream[32]

// 复制基础状态
state = baseNonce

// 混合计数器（XOR方式）
state[6] = state[6] XOR (counter >> 32)
state[7] = state[7] XOR (counter & 0xFFFFFFFF)

// 保存原始状态
original = state

// 执行轮运算（使用规范化后的轮数）
normalizedRounds = normalizeRounds(rounds)
for i = 1 to normalizedRounds:
    state = SwirlRound(state)

// 添加原始状态（ChaCha-like finalization）
for i = 0 to 7:
    state[i] = state[i] + original[i] (mod 2^32)

// 转换为字节
keystream = stateToBytes(state)
返回 keystream
```

### 5.3 流加密过程

```
输入: 密钥 K, Nonce N, 明文 P, 轮数 rounds
输出: 密文 C

baseNonce = makeBaseNonce(K, N)
counter = 0

for each 32-byte block of P:
    keystream = generateKeystreamBlock(baseNonce, counter, rounds)
    C[block] = P[block] XOR keystream
    counter = counter + 1

// 处理剩余字节（不足32字节）
remaining = length(P) mod 32
if remaining > 0:
    keystream = generateKeystreamBlock(baseNonce, counter, rounds)
    C[final] = P[final] XOR keystream[0..remaining-1]

返回 C
```

### 5.4 流解密过程

流解密与加密过程完全相同（XOR运算的自反性）：

```
Decrypt(K, N, C, rounds) = Encrypt(K, N, C, rounds)
```

---

## 6. AEAD认证加密

### 6.1 密钥派生

AEAD使用HKDF从主密钥派生加密密钥和认证密钥。Nonce作为HKDF的salt，将派生子密钥与特定Nonce绑定：

```
输入: 主密钥 masterKey[32], Nonce N[24], 轮数 rounds
输出: 加密密钥 encKey[32], 认证密钥 authKey[32]

normalizedRounds = normalizeRounds(rounds)

encKey  = HKDF(masterKey, N, "aead-key", 32, normalizedRounds)
authKey = HKDF(masterKey, N, "tag-key", 32, normalizedRounds)
```

**注意**: 使用Nonce作为salt确保不同Nonce派生出不同的子密钥，增强安全性。

### 6.2 HMAC密钥准备

```
输入: 认证密钥 authKey
输出: ipad[32], opad[32]

if length(authKey) > 32:
    authKey = Hash(authKey, rounds)

for i = 0 to 31:
    if i < length(authKey):
        ipad[i] = authKey[i] XOR 0x36
        opad[i] = authKey[i] XOR 0x5C
    else:
        ipad[i] = 0x36
        opad[i] = 0x5C
```

### 6.3 AEAD加密

```
输入: 密钥 K, Nonce N, 明文 P, 附加数据 AD, 轮数 rounds
输出: 密文 C || 认证标签 Tag

// 派生密钥
encKey, authKey = deriveKeys(K, N, rounds)

// 准备HMAC pads
ipad, opad = prepareHmacPads(authKey, rounds)

// 计算HMAC轮数（与哈希本体相同的规范化轮数）
normalizedRounds = normalizeRounds(rounds)
hashRounds = normalizedRounds

// 生成基础Nonce
baseNonce = makeBaseNonce(encKey, N)

// 认证输入帧（RFC 8439 风格，块边界取 32 字节）：
// macData = AD ‖ 补零到32字节边界 ‖ 密文 ‖ 补零到32字节边界 ‖ le64(AD长度) ‖ le64(密文长度)
// 末尾两段定宽长度把 AD 与密文的边界绑进 MAC；AD 为空时跳过 AD 段及其补零。
// le64(x) 表示 64 位小端序编码。

// 初始化HMAC内部状态（使用hashRounds而非完整轮数），先写入ipad块，再写入认证帧的AD段
innerState = HashInit(hashRounds)
innerState.update(ipad)
innerState.update(AD)
innerState.update(pad32(AD长度))

// 流加密并计算HMAC
counter = 0
for each block of P:
    keystream = generateKeystreamBlock(baseNonce, counter, rounds)
    ciphertextBlock = plaintextBlock XOR keystream
    innerState.update(ciphertextBlock)
    output(ciphertextBlock)
    counter = counter + 1

// 认证帧收尾：密文补零 + 两段长度字段
innerState.update(pad32(密文长度))
innerState.update(le64(AD长度))
innerState.update(le64(密文长度))

// 计算认证标签
innerHash = innerState.finalize()
outerState = HashInit(hashRounds)
outerState.update(opad)
outerState.update(innerHash)
Tag = outerState.finalize()[0..15]

output(Tag)
```

### 6.4 AEAD解密

```
输入: 密钥 K, Nonce N, 密文 C || Tag, 附加数据 AD, 轮数 rounds
输出: 明文 P 或 验证失败

// 派生密钥
encKey, authKey = deriveKeys(K, N, rounds)

// 准备HMAC pads
ipad, opad = prepareHmacPads(authKey, rounds)

// 计算HMAC轮数（与哈希本体相同的规范化轮数）
normalizedRounds = normalizeRounds(rounds)
hashRounds = normalizedRounds

// 分离密文和标签
ciphertext = C[0..length-16]
receivedTag = C[length-16..length]

// 计算期望的认证标签（认证帧与加密侧一致）
innerState = HashInit(hashRounds)
innerState.update(ipad)
innerState.update(AD)
innerState.update(pad32(AD长度))
innerState.update(ciphertext)
innerState.update(pad32(密文长度))
innerState.update(le64(AD长度))
innerState.update(le64(密文长度))
innerHash = innerState.finalize()
outerState = HashInit(hashRounds)
outerState.update(opad)
outerState.update(innerHash)
expectedTag = outerState.finalize()[0..15]

// 常数时间比较标签
if not constantTimeCompare(receivedTag, expectedTag):
    返回 验证失败

// 验证通过，解密密文
baseNonce = makeBaseNonce(encKey, N)
P = StreamDecrypt(baseNonce, ciphertext, rounds)
返回 P
```

---

## 7. 哈希函数

### 7.1 压缩函数

FlashSwirl 哈希使用 Merkle–Damgård 结构，压缩函数分两条路径：首块与全部填充块使用 head 压缩，中间块使用 ARX 压缩。两条路径都先把链值与首段块常量注入轮状态，首轮后按字索引注入链值的旋转版本，终态为 `(轮输出 + 消息块) XOR 原始链值`。head 压缩的消息块只在终态前馈加入；ARX 压缩在首段额外注入循环左移 17 位的消息字。两条路径使用同一组公开块常量并按相反顺序注入：head 首段 `C_GF`、次段 `C_ARX`，ARX 首段 `C_ARX`、次段 `C_GF`，用于区分两条路径并打破轮间自相似。

#### 7.1.1 head 压缩（首块与填充块）

用于消息的第一个数据块和全部填充块。两组块常量公开固定：

```
C_GF  = [0x6A09E667, 0xF3BCC908, 0xBB67AE85, 0x84CAA73B,
         0x3C6EF372, 0xFE94F82B, 0xA54FF53A, 0x5F1D36F1]   // SHA-512 初始值前 8 字
C_ARX = [0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344,
         0xA4093822, 0x299F31D0, 0x082EFA98, 0xEC4E6C89]   // Blowfish π 常数前 8 字
```

```
输入: 状态 state[8], 消息块 block[32], 轮数 rounds
输出: 新状态

// 将消息块转为uint32
m[0..7] = keyToState(block)

// 保存原始链值
original = state

// 首段：链值加 C_GF，消息块不进入轮状态
s[i] = original[i] + C_GF[i]  (mod 2^32)，i = 0..7

// 首轮
s = SwirlRound(s)

// 次段：注入链值旋转版本 + C_ARX
for i = 0 to 7:
    s[i] = s[i] + original[i] + rotl(original[i], (3i+2) mod 32) + C_ARX[i]  (mod 2^32)

// 后续轮：总轮数保持 normalizedRounds，至少再执行 1 轮
normalizedRounds = normalizeRounds(rounds)
r = max(1, normalizedRounds - 1)
for i = 1 to r:
    s = SwirlRound(s)

// 前馈终态：轮输出加消息块后异或原始链值
for i = 0 to 7:
    state[i] = (s[i] + m[i]) XOR original[i]  (mod 2^32)
```

head 压缩的消息块只在终态前馈加入；固定轮输出与链值时，`m ↦ (s + m) XOR o` 是双射。

#### 7.1.2 ARX模加压缩（中间块）

用于消息的中间块：

```
输入: 状态 state[8], 消息块 block[32], 轮数 rounds
输出: 新状态

// 将消息块转为uint32
m[0..7] = keyToState(block)

// 消息旋转：每个消息字循环左移17位（双射）
mr[0..7] = rotl(m[i], 17)

// 保存原始链值
original = state

// 首段：ARX模加注入 + C_ARX + 旋转消息字
s[i] = state[i] + mr[i] + C_ARX[i]  (mod 2^32)，i = 0..7

// 首轮
s = SwirlRound(s)

// 次段：注入链值旋转版本 + C_GF
for i = 0 to 7:
    s[i] = s[i] + original[i] + rotl(original[i], (3i+2) mod 32) + C_GF[i]  (mod 2^32)

// 后续轮：总轮数保持 normalizedRounds，至少再执行 1 轮
normalizedRounds = normalizeRounds(rounds)
r = max(1, normalizedRounds - 1)
for i = 1 to r:
    s = SwirlRound(s)

// 前馈终态：轮输出加消息块后异或原始链值（与 head 压缩相同）
for i = 0 to 7:
    state[i] = (s[i] + m[i]) XOR original[i]  (mod 2^32)
```

#### 7.1.3 破对称机制（两段块常量）

压缩函数在两段注入中分别加入公开块常量，并配合三个派生机制破对称：

```
首段常量:        C_first  = C_GF（head 块）/ C_ARX（ARX 块）
次段常量:        C_second = C_ARX（head 块）/ C_GF（ARX 块）
消息旋转:        msgRotate(m) = rotl(m, 17)（仅 ARX 首段）
链值旋转注入:    chainInj(o, i) = o + rotl(o, (3i+2) mod 32)
前馈:            feedforward(s, m, o) = (s + m) XOR o
```

各机制的性质：

1. **两段块常量**：head 块与 ARX 块的常量互换，使两条压缩路径的轮间变换不同，同时消除全零链值的不动点。常量不参与密钥，只用于破坏轮间自相似。
2. **消息旋转**：ARX 路径首段注入为 `o + rotl(m,17) + C`；`m ↦ rotl(m, 17)` 是 32 位字上的双射，固定链值时对 m 是单射。head 路径的消息块只在终态前馈加入，`m ↦ (s + m) XOR o` 在固定轮输出与链值时是双射。
3. **链值旋转注入**：次段注入值由链值及其字索引相关的旋转组成（字 i 旋转 (3i+2) 位），同一差分在所有字上无法走相同传播路径，破坏轮内对称结构。
4. **前馈**：终态为 `(s + m) XOR o`，对固定轮输出与消息，该式关于链值是双射，链值空间不会塌缩。

### 7.2 哈希计算

```
输入: 消息 M, 轮数 rounds
输出: 哈希值 H[32]

// 初始化状态
state = keyToState(FIXED_INITIAL_STATE)

// 填充和分块处理（Merkle-Damgård填充）
M = M || 0x80 || 0x00... || length(M)*8 (64位小端序)

// 分块压缩（首块用 head 压缩，中间块用 ARX 压缩）
isFirstBlock = true
for each 32-byte block of original message M:
    if isFirstBlock:
        compressHead(state, block, rounds)
        isFirstBlock = false
    else:
        compressARX(state, block, rounds)

// 填充块：剩余待处理数据（0x80 || 0x00... || 长度）按 32 字节切分，
// 每个块都使用 compressHead 压缩

// 最终处理：额外的 SwirlRound 轮运算 + 原始状态前馈
normalizedRounds = normalizeRounds(rounds)
finalState = state
for i = 1 to normalizedRounds:
    finalState = SwirlRound(finalState)
for i = 0 to 7:
    finalState[i] = finalState[i] + state[i]  (mod 2^32)

H = stateToBytes(finalState)
返回 H
```

---

## 8. HMAC

### 8.1 HMAC计算

基于RFC 2104，使用FlashSwirl哈希函数：

```
输入: 密钥 K, 消息 M, 轮数 rounds
输出: HMAC值

// 密钥处理
if length(K) > 32:
    K = Hash(K, rounds)

// 准备pads
ipad = K XOR 0x36 (重复到32字节)
opad = K XOR 0x5C (重复到32字节)

// 标准HMAC构造：pad块作为哈希的首个数据块参与块压缩
// HMAC(K, M) = Hash((K⊕opad) ‖ Hash((K⊕ipad) ‖ M))

// 内层哈希：ipad块之后接消息M
innerHash = Hash(ipad ‖ M, rounds)

// 外层哈希：opad块之后接内层哈希
outerHash = Hash(opad ‖ innerHash, rounds)

返回 outerHash
```

---

## 9. 密钥派生

### 9.1 HKDF (RFC 5869)

```
输入: 主密钥 masterKey, 盐 salt, 信息 info, 输出长度 length, 轮数 rounds
输出: 派生密钥

// 提取阶段
if salt为空:
    salt = 32个零字节
if length(salt) != 32:
    salt = Hash(salt, rounds)

PRK = HMAC(salt, masterKey, rounds)

// 扩展阶段
N = ceil(length / 32)
T = 空
for i = 1 to N:
    if i == 1:
        T_i = HMAC(PRK, info || 0x01, rounds)
    else:
        T_i = HMAC(PRK, T_{i-1} || info || i, rounds)
    T = T || T_i

返回 T[0..length-1]
```

### 9.2 PBKDF2 (RFC 2898)

```
输入: 密码 password, 盐 salt, 迭代次数 iterations, 密钥长度 keyLength, 轮数 rounds
输出: 派生密钥

N = ceil(keyLength / 32)

for i = 1 to N:
    U_1 = HMAC(password, salt || i (32位小端序), rounds)
    F = U_1
    for j = 2 to iterations:
        U_j = HMAC(password, U_{j-1}, rounds)
        F = F XOR U_j
    DK = DK || F

返回 DK[0..keyLength-1]
```

---

## 10. 分组密码

### 10.1 Even-Mansour结构

FlashSwirl分组密码采用Even-Mansour结构，使用两个子密钥K1和K2：

```
加密: C = P(SwirlRounds(M XOR K1)) XOR K2
解密: M = SwirlRoundsInverse(C XOR K2) XOR K1
```

其中P为SwirlRound轮函数，K1和K2通过HKDF从主密钥派生。

### 10.2 分组密钥派生

```
输入: 主密钥 masterKey[32], 轮数 rounds
输出: 子密钥 K1[32], K2[32]

normalizedRounds = normalizeRounds(rounds)

K1 = HKDF(masterKey, NULL, "block-k1", 32, normalizedRounds)
K2 = HKDF(masterKey, NULL, "block-k2", 32, normalizedRounds)
```

### 10.3 单块加密

```
输入: 明文块 plaintext[32], 子密钥 K1[32], K2[32], 轮数 rounds
输出: 密文块 ciphertext[32]

state = keyToState(plaintext)
k1State = keyToState(K1)

// XOR K1（前置白化）
for i = 0 to 7:
    state[i] = state[i] XOR k1State[i]

// 执行轮运算
applySwirlRounds(state, rounds)

// XOR K2（后置白化）
k2State = keyToState(K2)
for i = 0 to 7:
    state[i] = state[i] XOR k2State[i]

ciphertext = stateToBytes(state)
```

### 10.4 单块解密

```
输入: 密文块 ciphertext[32], 子密钥 K1[32], K2[32], 轮数 rounds
输出: 明文块 plaintext[32]

state = keyToState(ciphertext)
k2State = keyToState(K2)

// XOR K2（后置白化逆操作）
for i = 0 to 7:
    state[i] = state[i] XOR k2State[i]

// 执行逆轮运算
applySwirlRoundsInverse(state, rounds)

// XOR K1（前置白化逆操作）
k1State = keyToState(K1)
for i = 0 to 7:
    state[i] = state[i] XOR k1State[i]

plaintext = stateToBytes(state)
```

### 10.5 逆轮运算

逆SwirlRound按正轮运算的逆序执行逆QuarterRound：

```
swirlRoundInverse(state):
    // 对角线逆操作（顺序与正向相反）
    (s1, s4, s3, s6) = quarterRoundInverse(s1, s4, s3, s6)
    (s0, s5, s2, s7) = quarterRoundInverse(s0, s5, s2, s7)
    // 列逆操作
    (s4, s5, s6, s7) = quarterRoundInverse(s4, s5, s6, s7)
    (s0, s1, s2, s3) = quarterRoundInverse(s0, s1, s2, s3)
```

逆QuarterRound将每个操作取逆（加法→减法，旋转方向取反）：

```
quarterRoundInverse(a, b, c, d):
    b = (b >>> 7);  b ^= c;  c = c - d
    d = (d >>> 8);  d ^= a;  a = a - b
    b = (b >>> 12); b ^= c;  c = c - d
    d = (d >>> 16); d ^= a;  a = a - b
```

---

## 11. CBC模式

### 11.1 CBC加密

```
输入: 密钥 K, IV[32], 明文 P, 轮数 rounds
输出: 密文 C

K1, K2 = deriveBlockKeys(K, rounds)
P = PKCS7Pad(P, 32)  // 填充到32字节的整数倍
prevBlock = IV

for each 32-byte block of P:
    block = plaintextBlock XOR prevBlock
    ciphertextBlock = blockEncryptWithKeys(block, K1, K2, rounds)
    output(ciphertextBlock)
    prevBlock = ciphertextBlock
```

### 11.2 CBC解密

```
输入: 密钥 K, IV[32], 密文 C, 轮数 rounds
输出: 明文 P

K1, K2 = deriveBlockKeys(K, rounds)
prevBlock = IV

for each 32-byte block of C:
    decryptedBlock = blockDecryptWithKeys(ciphertextBlock, K1, K2, rounds)
    plaintextBlock = decryptedBlock XOR prevBlock
    output(plaintextBlock)
    prevBlock = ciphertextBlock

P = PKCS7Unpad(P, 32)  // 去除PKCS7填充
```

---

## 12. XTS模式

### 12.1 概述

XTS模式适用于磁盘加密，使用两个独立密钥：key1用于数据加密，key2用于tweak加密。

### 12.2 GF(2^256)乘法

XTS模式使用GF(2^256)域上的乘法（左移1位），约化多项式为 x^256 + x^10 + x^5 + x^2 + 1（对应字节级约化 0x2504）：

```
gf256Mul(tweak[32]):
    carry = 0
    for i = 0 to 31:
        newCarry = tweak[i] >> 7
        tweak[i] = (tweak[i] << 1) | carry
        carry = newCarry
    if carry != 0:
        tweak[0] ^= 0x25
        tweak[1] ^= 0x04
```

### 12.3 Tweak生成

```
输入: 扇区号 sectorNum (uint64), 密钥 key2
输出: 初始tweak[32]

tweak = 32字节全零
tweak[0..7] = sectorNum (64位小端序)
K1, K2 = deriveBlockKeys(key2, rounds)
tweak = blockEncryptWithKeys(tweak, K1, K2, rounds)
```

### 12.4 XTS加密

```
输入: key1, key2, 扇区号 sectorNum, 明文 P, 轮数 rounds
输出: 密文 C

tweak = generateXTSTweak(sectorNum, key2, rounds)
K1, K2 = deriveBlockKeys(key1, rounds)

numFullBlocks = length(P) / 32
remaining = length(P) % 32

if remaining == 0:
    // 无尾部部分块
    for i = 0 to numFullBlocks - 1:
        block = P[i*32..(i+1)*32] XOR tweak
        encrypted = blockEncryptWithKeys(block, K1, K2, rounds) XOR tweak
        C[i*32..(i+1)*32] = encrypted
        tweak = gf256Mul(tweak)
else:
    // 有尾部部分块（密文偷取）
    // 加密前 numFullBlocks-1 个完整块
    for i = 0 to numFullBlocks - 2:
        block = P[i*32..(i+1)*32] XOR tweak
        encrypted = blockEncryptWithKeys(block, K1, K2, rounds) XOR tweak
        C[i*32..(i+1)*32] = encrypted
        tweak = gf256Mul(tweak)

    // 处理最后一个完整块和部分块
    prevTweak = tweak;  tweak = gf256Mul(tweak);  lastTweak = tweak

    // 加密倒数第二个完整块
    prevBlock = P[(numFullBlocks-1)*32..numFullBlocks*32] XOR prevTweak
    encryptedPrev = blockEncryptWithKeys(prevBlock, K1, K2, rounds) XOR prevTweak

    // 构造最后一个块（部分明文 + encryptedPrev的剩余部分）
    lastBlock = P[numFullBlocks*32..end] || encryptedPrev[remaining..31]
    lastBlock = lastBlock XOR lastTweak
    encryptedLast = blockEncryptWithKeys(lastBlock, K1, K2, rounds) XOR lastTweak

    C[(numFullBlocks-1)*32..numFullBlocks*32] = encryptedLast
    C[numFullBlocks*32..end] = encryptedPrev[0..remaining-1]
```

---

## 13. 测试向量

完整的测试向量请参见: [test_vectors.json](JS/test_vectors.json)

---

## 14. 安全性分析

### 14.1 安全强度

| 参数 | 安全级别 |
|------|----------|
| 密钥长度 | 256位 (抵抗暴力破解) |
| Nonce长度 | 192位 (防止Nonce碰撞) |
| AEAD标签 | 128位 (认证强度) |
| 轮数 | 20轮 (标准) / 8轮 (快速) |

### 14.2 设计原理

1. **ARX结构**: 仅使用加法、旋转和XOR运算，抵抗线性攻击和差分攻击
2. **双Quarter Round设计**: 两个独立的Quarter Round组，通过对角线混合实现更好的扩散
3. **ChaCha-like Finalization**: 轮运算后添加原始状态，防止逆向推导
4. **密钥调度与 Nonce 模加注入**: 基础Nonce生成把固定初始状态与密钥异或作为置换起点，随后把 Nonce 以模 2^32 加法注入前 6 个状态字，经 10 个 Swirl Round 单遍置换，末端把密钥状态加到输出；密钥调度是可逆置换，非线性来自 SwirlRound 的模加
5. **混合压缩方案**: 哈希压缩函数对首块与全部填充块使用 head 压缩（链值加首段常量后进入轮运算，消息块只在终态前馈加入），对中间块使用 ARX 压缩（首段注入循环左移 17 位的消息字，终态前馈再加消息块）；两条路径分别注入公开块常量 C_GF/C_ARX 并在首段与次段之间互换，首轮后按字索引注入链值旋转 rotl(o,3i+2)，终态为 (轮输出 + 消息块) XOR 原始链值
6. **轮数规范化**: 用户指定的名义轮数内部减半执行，平衡安全性与性能
7. **AEAD HMAC轮数**: AEAD中的HMAC计算与哈希本体使用相同的归一化轮数

### 14.3 使用建议

1. **Nonce管理**: 每个密钥必须生成唯一的Nonce，推荐使用密码学安全的随机数生成器
2. **轮数选择**: 
   - 一般用途：使用20轮
   - 性能敏感场景：可使用8轮，但需评估安全风险
3. **密钥派生**: 从密码派生密钥时，使用PBKDF2并设置足够大的迭代次数（建议≥10000）

---

## 15. 参考实现

本项目提供四种语言的参考实现：

- **C++**: [CPP/FlashSwirlLib/](CPP/FlashSwirlLib/)
- **Go**: [GO/FlashSwirl/](GO/FlashSwirl/)
- **Rust**: [Rust/FlashSwirlLib/](Rust/FlashSwirlLib/)
- **JavaScript**: [JS/FlashSwirl.js](JS/FlashSwirl.js)

所有实现都遵循本规范，并通过了相同的测试向量验证。

---

*本规范遵循开源原则，欢迎社区审查和改进。*
