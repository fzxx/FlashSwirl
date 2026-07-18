![Version](https://img.shields.io/badge/作者-风之暇想-blue.svg)   ![Languages](https://img.shields.io/badge/Languages-C%2B%2B%20|%20Go%20|%20JavaScript%20|%20Rust-orange.svg)
![app.ico](app.ico)

**[FlashSwirl 闪旋](https://github.com/fzxx/FlashSwirl)，一款高性能的对称加密算法库，提供流加密、AEAD认证加密、分组密码、HASH、HMAC、HKDF、PBKDF2、密码学安全随机数。**

---

### 概述

由**风之暇想**研究的对称加密算法，基于ARX（Add-Rotate-XOR）结构设计，灵感来源于ChaCha20；加密库提供流加密、AEAD认证加密、分组密码（Even-Mansour结构，支持CBC/XTS模式）、HASH、HMAC、HKDF密钥派生、PBKDF2密钥派生、密码学安全随机数的密码学功能。

### ✨ 特性

- **多种加密模式**：支持流加密（CTR型，加解密同一函数）、AEAD认证加密、SIV合成向量认证加密、分组密码（CBC/XTS模式）
- **完整的密码学原语**：Hash、MAC、HMAC、HKDF、PBKDF2、密码学安全随机数、NIST SP 800-90A健康检测、安全清零
- **高性能设计**：批量处理、并行计算、内存池优化
- **跨平台支持**：提供C++、Go、Rust、JavaScript四种语言代码

### 📊 算法规范

[算法规范文档](SPECIFICATION.md)

---

## 📚 多语言库调用说明

### C++ 版本

**使用示例：**

```cpp
#include "FlashSwirl.h"
#include <iostream>
#include <vector>
#include <cstring>

// 辅助：构造内存输入源
static FlashSwirl_Source memSrc(const uint8_t* d, uint64_t n) {
    FlashSwirl_Source s = {};
    s.data = d; s.len = n;
    return s;
}
// 辅助：构造内存输出目标
static FlashSwirl_Sink memSink(uint8_t* d, uint64_t cap) {
    FlashSwirl_Sink s = {};
    s.data = d; s.cap = cap;
    return s;
}

int main() {
    // 准备密钥和Nonce（使用本项目密码学安全随机数）
    uint8_t key[32], nonce[FlashSwirl::NONCE_SIZE];
    FlashSwirl_Sink keySink = memSink(key, sizeof(key));
    FlashSwirl_RandomBytes(&keySink, sizeof(key));
    FlashSwirl_RandomNonce(nonce);

    // ===== 1. 流加密（CTR型，加解密同一函数 Crypt） =====
    uint8_t plaintext[] = "Secret message";
    uint8_t ciphertext[256];
    FlashSwirl_Source in = memSrc(plaintext, sizeof(plaintext) - 1);
    FlashSwirl_Sink out = memSink(ciphertext, sizeof(ciphertext));
    FlashSwirl_Crypt(key, 32, nonce, FlashSwirl::NONCE_SIZE, &in, &out, 20);

    uint8_t recovered[256];
    FlashSwirl_Source ctSrc = memSrc(ciphertext, sizeof(plaintext) - 1);
    FlashSwirl_Sink ptSink = memSink(recovered, sizeof(recovered));
    FlashSwirl_Crypt(key, 32, nonce, FlashSwirl::NONCE_SIZE, &ctSrc, &ptSink, 20);
    // recovered 现在恢复为明文

    // ===== 2. AEAD认证加密（tag与密文分离） =====
    uint8_t ad[] = "additional-data";
    uint8_t tag[FlashSwirl::TAG_SIZE];
    FlashSwirl_Source plainSrc = memSrc(plaintext, sizeof(plaintext) - 1);
    FlashSwirl_Source adSrc = memSrc(ad, sizeof(ad) - 1);
    FlashSwirl_Sink ctSink = memSink(ciphertext, sizeof(ciphertext));
    FlashSwirl_AEAD_Encrypt(key, 32, nonce, FlashSwirl::NONCE_SIZE,
                            &adSrc, &plainSrc, &ctSink, tag, 20);

    FlashSwirl_Source ctIn = memSrc(ciphertext, sizeof(plaintext) - 1);
    FlashSwirl_Sink decSink = memSink(recovered, sizeof(recovered));
    FlashSwirl_Status st = FlashSwirl_AEAD_Decrypt(key, 32, nonce, FlashSwirl::NONCE_SIZE,
                                                   &adSrc, &ctIn, &decSink, tag, 20);
    // st == FLASHSWIRL_OK 表示验证通过

    // ===== 3. HASH =====
    const char* message = "Hello, FlashSwirl!";
    uint8_t hash[FlashSwirl::HASH_SIZE];
    FlashSwirl_Source msgSrc = memSrc((const uint8_t*)message, strlen(message));
    FlashSwirl_Hash(&msgSrc, 20, hash);

    // ===== 4. MAC 消息认证码 / MACVerify 常数时间验证 =====
    uint8_t macKey[] = "secret-key";
    uint8_t mac[32];
    FlashSwirl_Source macMsg = memSrc((const uint8_t*)message, strlen(message));
    FlashSwirl_Sink macSink = memSink(mac, sizeof(mac));
    FlashSwirl_MAC(macKey, sizeof(macKey) - 1, &macMsg, &macSink, 32, 20);

    FlashSwirl_Source verifyMsg = memSrc((const uint8_t*)message, strlen(message));
    FlashSwirl_MACVerify(macKey, sizeof(macKey) - 1, &verifyMsg, mac, sizeof(mac), 20);

    // ===== 5. HMAC =====
    uint8_t hmacOut[FlashSwirl::MAC_SIZE];
    FlashSwirl_Source hmacMsg = memSrc((const uint8_t*)message, strlen(message));
    FlashSwirl_HMAC(macKey, sizeof(macKey) - 1, &hmacMsg, hmacOut, 20);

    // ===== 6. HKDF密钥派生 =====
    uint8_t salt[32] = { /* 盐值 */ };
    uint8_t info[] = "my-app";
    uint8_t derivedKey[32];
    FlashSwirl_Source ikm = memSrc(key, 32);
    FlashSwirl_Source saltSrc = memSrc(salt, sizeof(salt));
    FlashSwirl_Source infoSrc = memSrc(info, sizeof(info) - 1);
    FlashSwirl_Sink dkSink = memSink(derivedKey, sizeof(derivedKey));
    FlashSwirl_HKDF(&ikm, &saltSrc, &infoSrc, &dkSink, sizeof(derivedKey), 20);

    // ===== 7. PBKDF2密钥派生 =====
    const char* password = "user-password";
    uint8_t pbkdf2Salt[] = "random-salt";
    uint8_t keyFromPassword[32];
    FlashSwirl_Sink pwSink = memSink(keyFromPassword, sizeof(keyFromPassword));
    FlashSwirl_PBKDF2((const uint8_t*)password, strlen(password),
                      pbkdf2Salt, sizeof(pbkdf2Salt) - 1,
                      10000, &pwSink, sizeof(keyFromPassword), 20);

    // ===== 8. 密码学安全随机数 =====
    uint8_t randomBytes[64];
    FlashSwirl_Sink randSink = memSink(randomBytes, sizeof(randomBytes));
    FlashSwirl_RandomBytes(&randSink, sizeof(randomBytes));
    FlashSwirl_RandomNonce(nonce); // 24字节

    // ===== 9. CBC模式加密/解密（PKCS7填充） =====
    uint8_t iv[FlashSwirl::BLOCK_SIZE];
    FlashSwirl_Sink ivSink = memSink(iv, sizeof(iv));
    FlashSwirl_RandomBytes(&ivSink, sizeof(iv));
    uint8_t cbcPlaintext[] = "CBC mode message data";
    uint8_t cbcCiphertext[256];
    FlashSwirl_Source cbcIn = memSrc(cbcPlaintext, sizeof(cbcPlaintext) - 1);
    FlashSwirl_Sink cbcOut = memSink(cbcCiphertext, sizeof(cbcCiphertext));
    FlashSwirl_CBC_Encrypt(key, 32, iv, sizeof(iv), &cbcIn, &cbcOut, 20);
    int cbcOutLen = 32 * ((int)(sizeof(cbcPlaintext) - 1) / 32 + 1); // PKCS7填充后的密文长度

    uint8_t cbcDecrypted[256];
    FlashSwirl_Source cbcCt = memSrc(cbcCiphertext, cbcOutLen);
    FlashSwirl_Sink cbcPt = memSink(cbcDecrypted, sizeof(cbcDecrypted));
    FlashSwirl_CBC_Decrypt(key, 32, iv, sizeof(iv), &cbcCt, &cbcPt, 20);

    // ===== 10. XTS模式加密/解密（磁盘加密专用，固定一次性） =====
    uint8_t key1[32], key2[32];
    FlashSwirl_RandomNonce(nonce);
    FlashSwirl_Sink k1Sink = memSink(key1, sizeof(key1));
    FlashSwirl_RandomBytes(&k1Sink, sizeof(key1));
    FlashSwirl_Sink k2Sink = memSink(key2, sizeof(key2));
    FlashSwirl_RandomBytes(&k2Sink, sizeof(key2));
    uint8_t xtsData[512], xtsOut[512];
    memcpy(xtsData, "XTS mode sector data", 20);
    FlashSwirl_XTS_Encrypt(key1, 32, key2, 32, 0, xtsData, sizeof(xtsData), xtsOut, 20);
    FlashSwirl_XTS_Decrypt(key1, 32, key2, 32, 0, xtsOut, sizeof(xtsOut), xtsData, 20);

    // ===== 11. SIV合成向量认证加密（抗nonce误用，64字节主密钥，输出V||密文） =====
    uint8_t sivKey[FlashSwirl::SIV_KEY_SIZE];
    FlashSwirl_Sink sivKeySink = memSink(sivKey, sizeof(sivKey));
    FlashSwirl_RandomBytes(&sivKeySink, sizeof(sivKey));
    uint8_t sivCiphertext[256];
    FlashSwirl_Source sivPlain = memSrc(plaintext, sizeof(plaintext) - 1);
    FlashSwirl_Sink sivOut = memSink(sivCiphertext, sizeof(sivCiphertext));
    FlashSwirl_SIV_Encrypt(sivKey, FlashSwirl::SIV_KEY_SIZE, &adSrc, &sivPlain, &sivOut, 20);

    uint8_t sivRecovered[256];
    FlashSwirl_Source sivCt = memSrc(sivCiphertext, FlashSwirl::NONCE_SIZE + (sizeof(plaintext) - 1));
    FlashSwirl_Sink sivPt = memSink(sivRecovered, sizeof(sivRecovered));
    FlashSwirl_Status sivSt = FlashSwirl_SIV_Decrypt(sivKey, FlashSwirl::SIV_KEY_SIZE,
                                                     &adSrc, &sivCt, &sivPt, 20);
    // sivSt == FLASHSWIRL_OK 表示V验证通过

    return 0;
}
```

---

### Go 版本

[https://pkg.go.dev/github.com/fzxx/FlashSwirl/GO/FlashSwirl](https://pkg.go.dev/github.com/fzxx/FlashSwirl/GO/FlashSwirl)

**使用示例：**

```go
package main

import (
    "bytes"
    "fmt"

    "github.com/fzxx/FlashSwirl/GO/FlashSwirl"
)

func main() {
    // 准备密钥和Nonce（使用本项目密码学安全随机数）
    key, _ := FlashSwirl.RandomBytes(32)
    nonce, _ := FlashSwirl.RandomNonce()

    // ===== 1. 流加密（CTR型，加解密同一函数 Crypt） =====
    plaintext := []byte("Secret message")
    encrypted := make([]byte, len(plaintext))
    FlashSwirl.Crypt(key, nonce, &FlashSwirl.Source{Data: plaintext}, &FlashSwirl.Sink{Data: encrypted}, 20)

    decrypted := make([]byte, len(plaintext))
    FlashSwirl.Crypt(key, nonce, &FlashSwirl.Source{Data: encrypted}, &FlashSwirl.Sink{Data: decrypted}, 20)
    fmt.Printf("Decrypted: %s\n", decrypted)

    // ===== 2. AEAD认证加密（tag与密文分离） =====
    additionalData := []byte("context info")
    aeadCiphertext := make([]byte, len(plaintext))
    var tag [FlashSwirl.TAG_SIZE]byte
    FlashSwirl.AEADEncrypt(key, nonce,
        &FlashSwirl.Source{Data: additionalData},
        &FlashSwirl.Source{Data: plaintext},
        &FlashSwirl.Sink{Data: aeadCiphertext}, &tag, 20)

    aeadDecrypted := make([]byte, len(plaintext))
    st := FlashSwirl.AEADDecrypt(key, nonce,
        &FlashSwirl.Source{Data: additionalData},
        &FlashSwirl.Source{Data: aeadCiphertext},
        &FlashSwirl.Sink{Data: aeadDecrypted}, &tag, 20)
    fmt.Printf("AEAD status: %v, Decrypted: %s\n", st, aeadDecrypted)

    // ===== 3. HASH =====
    message := []byte("Hello, FlashSwirl!")
    var hash [FlashSwirl.HASH_SIZE]byte
    FlashSwirl.Hash(&FlashSwirl.Source{Data: message}, 20, &hash)
    fmt.Printf("Hash: %x\n", hash)

    // ===== 4. MAC 消息认证码 / MACVerify 常数时间验证 =====
    hmacKey := []byte("secret-key")
    macOut := make([]byte, FlashSwirl.MAC_SIZE)
    FlashSwirl.MAC(hmacKey, &FlashSwirl.Source{Data: message}, &FlashSwirl.Sink{Data: macOut}, FlashSwirl.MAC_SIZE, 20)
    fmt.Printf("MAC: %x\n", macOut)
    verifyStatus := FlashSwirl.MACVerify(hmacKey, &FlashSwirl.Source{Data: message}, macOut, 20)
    fmt.Printf("MAC verify: %v\n", verifyStatus == FlashSwirl.OK)

    // ===== 5. HMAC =====
    var hmacResult [FlashSwirl.MAC_SIZE]byte
    FlashSwirl.HMAC(hmacKey, &FlashSwirl.Source{Data: message}, &hmacResult, 20)
    fmt.Printf("HMAC: %x\n", hmacResult)

    // ===== 6. HKDF密钥派生 =====
    salt := []byte("random-salt")
    info := []byte("my-app")
    derivedKey := make([]byte, 32)
    FlashSwirl.HKDF(&FlashSwirl.Source{Data: key}, &FlashSwirl.Source{Data: salt},
        &FlashSwirl.Source{Data: info}, &FlashSwirl.Sink{Data: derivedKey}, 32, 20)
    fmt.Printf("Derived Key: %x\n", derivedKey)

    // ===== 7. PBKDF2密钥派生 =====
    password := []byte("user-password")
    keyFromPassword := make([]byte, 32)
    FlashSwirl.PBKDF2(password, salt, 10000, &FlashSwirl.Sink{Data: keyFromPassword}, 32, 20)
    fmt.Printf("Key from password: %x\n", keyFromPassword)

    // ===== 8. 密码学安全随机数 =====
    randomBytes, _ := FlashSwirl.RandomBytes(64)
    fmt.Printf("Random bytes: %x\n", randomBytes)

    randomNonce, _ := FlashSwirl.RandomNonce() // 24字节
    fmt.Printf("Random nonce: %x\n", randomNonce)

    // ===== 9. CBC模式加密/解密（PKCS7填充） =====
    iv, _ := FlashSwirl.RandomBytes(32) // 32字节初始化向量
    cbcPlaintext := []byte("CBC mode message data")
    cbcCiphertext := make([]byte, len(cbcPlaintext)+32) // 预留填充空间
    FlashSwirl.CBCEncrypt(key, iv, &FlashSwirl.Source{Data: cbcPlaintext}, &FlashSwirl.Sink{Data: cbcCiphertext}, 20)

    cbcDecrypted := make([]byte, len(cbcCiphertext))
    FlashSwirl.CBCDecrypt(key, iv, &FlashSwirl.Source{Data: cbcCiphertext}, &FlashSwirl.Sink{Data: cbcDecrypted}, 20)
    fmt.Printf("CBC Decrypted: %s\n", bytes.TrimRight(cbcDecrypted, "\x00"))

    // ===== 10. XTS模式加密/解密（磁盘加密专用，固定一次性） =====
    key1, _ := FlashSwirl.RandomBytes(32) // 数据加密密钥
    key2, _ := FlashSwirl.RandomBytes(32) // Tweak密钥
    xtsData := make([]byte, 512)          // 扇区数据
    copy(xtsData, "XTS mode sector data")
    FlashSwirl.XTSEncrypt(key1, key2, 0, xtsData, make([]byte, 512), 20)
    FlashSwirl.XTSDecrypt(key1, key2, 0, xtsData, make([]byte, 512), 20)

    // ===== 11. SIV合成向量认证加密（抗nonce误用，64字节主密钥，输出V||密文） =====
    sivKey, _ := FlashSwirl.RandomBytes(FlashSwirl.SIV_KEY_SIZE)
    sivCiphertext := make([]byte, FlashSwirl.NONCE_SIZE+len(plaintext))
    FlashSwirl.SIVEncrypt(sivKey, &FlashSwirl.Source{Data: additionalData},
        &FlashSwirl.Source{Data: plaintext}, &FlashSwirl.Sink{Data: sivCiphertext}, 20)
    sivDecrypted := make([]byte, len(plaintext))
    sivStatus := FlashSwirl.SIVDecrypt(sivKey, &FlashSwirl.Source{Data: additionalData},
        &FlashSwirl.Source{Data: sivCiphertext}, &FlashSwirl.Sink{Data: sivDecrypted}, 20)
    fmt.Printf("SIV status: %v, Decrypted: %s\n", sivStatus, sivDecrypted)
}
```

---

### JavaScript 版本

[https://flashswirl.js.org/](https://flashswirl.js.org/)

**CDN引用**


```
<script src="https://cdn.jsdelivr.net/gh/fzxx/FlashSwirl/JS/FlashSwirl.js"></script>
```

```
<script src="https://cdn.statically.io/gh/fzxx/FlashSwirl@main/JS/FlashSwirl.js"></script>
```

**使用示例：**

```javascript
// 浏览器环境
// <script src="FlashSwirl.js"></script>

// Node.js环境
// const FlashSwirl = require('./FlashSwirl.js');

// 说明：JS接口均为异步（返回Promise）；
// 输入用 {data: Uint8Array}（内存源）或 {read: async n => Uint8Array}（流源），
// 输出用 {data: Uint8Array, cap}（内存目标）或 {write: async chunk => {}}（流目标）；
// 也可直接传 Uint8Array 作为输入，等价于 {data}。

(async () => {
    // 准备密钥和Nonce（使用本项目密码学安全随机数）
    const key = await FlashSwirl.randomBytes(32);
    const nonce = await FlashSwirl.randomNonce();

    // ===== 1. 流加密（CTR型，加解密同一函数 crypt） =====
    const plaintext = new TextEncoder().encode("Secret message");
    const ciphertext = new Uint8Array(plaintext.length);
    await FlashSwirl.crypt(key, nonce, {data: plaintext}, {data: ciphertext, cap: ciphertext.length}, 20);

    const decrypted = new Uint8Array(plaintext.length);
    await FlashSwirl.crypt(key, nonce, {data: ciphertext}, {data: decrypted, cap: decrypted.length}, 20);
    console.log("Decrypted:", new TextDecoder().decode(decrypted));

    // ===== 2. AEAD认证加密（tag与密文分离） =====
    const additionalData = new TextEncoder().encode("context info");
    const aeadCiphertext = new Uint8Array(plaintext.length);
    const tag = await FlashSwirl.aeadEncrypt(key, nonce, {data: additionalData}, {data: plaintext},
                                             {data: aeadCiphertext, cap: aeadCiphertext.length}, 20);
    const aeadDecrypted = new Uint8Array(plaintext.length);
    await FlashSwirl.aeadDecrypt(key, nonce, {data: additionalData}, {data: aeadCiphertext},
                                 {data: aeadDecrypted, cap: aeadDecrypted.length}, tag, 20);
    console.log("AEAD Decrypted:", new TextDecoder().decode(aeadDecrypted));

    // ===== 3. HASH =====
    const message = new TextEncoder().encode("Hello, FlashSwirl!");
    const hash = await FlashSwirl.hash(message, 20);
    console.log("Hash:", Array.from(hash).map(b => b.toString(16).padStart(2, '0')).join(''));

    // ===== 4. MAC 消息认证码 / macVerify 常数时间验证 =====
    const macKey = new TextEncoder().encode("secret-key");
    const mac = new Uint8Array(FlashSwirl.MAC_SIZE);
    await FlashSwirl.mac(macKey, message, {data: mac, cap: mac.length}, FlashSwirl.MAC_SIZE, 20);
    console.log("MAC:", Array.from(mac).map(b => b.toString(16).padStart(2, '0')).join(''));
    try {
        await FlashSwirl.macVerify(macKey, message, mac, 20);
        console.log("MAC verify: 通过");
    } catch (e) {
        console.log("MAC verify: 失败");
    }

    // ===== 5. HMAC =====
    const hmacResult = await FlashSwirl.hmac(macKey, message, 20);
    console.log("HMAC:", Array.from(hmacResult).map(b => b.toString(16).padStart(2, '0')).join(''));

    // ===== 6. HKDF密钥派生 =====
    const salt = new TextEncoder().encode("random-salt");
    const info = new TextEncoder().encode("my-app");
    const derivedKey = new Uint8Array(32);
    await FlashSwirl.hkdf({data: key}, {data: salt}, {data: info},
                          {data: derivedKey, cap: derivedKey.length}, 32, 20);
    console.log("Derived Key:", Array.from(derivedKey).map(b => b.toString(16).padStart(2, '0')).join(''));

    // ===== 7. PBKDF2密钥派生 =====
    const password = new TextEncoder().encode("user-password");
    const keyFromPassword = new Uint8Array(32);
    await FlashSwirl.pbkdf2(password, salt, 10000, {data: keyFromPassword, cap: 32}, 32, 20);
    console.log("Key from password:", Array.from(keyFromPassword).map(b => b.toString(16).padStart(2, '0')).join(''));

    // ===== 8. 密码学安全随机数 =====
    const randomBytes = await FlashSwirl.randomBytes(64);
    console.log("Random bytes:", Array.from(randomBytes).map(b => b.toString(16).padStart(2, '0')).join(''));

    const randomNonce = await FlashSwirl.randomNonce(); // 24字节Nonce
    console.log("Random nonce:", Array.from(randomNonce).map(b => b.toString(16).padStart(2, '0')).join(''));

    // ===== 9. CBC模式加密/解密（PKCS7填充） =====
    const iv = await FlashSwirl.randomBytes(FlashSwirl.BLOCK_SIZE); // 32字节初始化向量
    const cbcPlaintext = new TextEncoder().encode("CBC mode message data");
    const cbcCiphertext = new Uint8Array(cbcPlaintext.length + FlashSwirl.BLOCK_SIZE); // 预留填充空间
    await FlashSwirl.cbcEncrypt(key, iv, {data: cbcPlaintext}, {data: cbcCiphertext, cap: cbcCiphertext.length}, 20);

    const cbcDecrypted = new Uint8Array(cbcCiphertext.length);
    await FlashSwirl.cbcDecrypt(key, iv, {data: cbcCiphertext}, {data: cbcDecrypted, cap: cbcDecrypted.length}, 20);
    console.log("CBC Decrypted:", new TextDecoder().decode(cbcDecrypted.subarray(0, cbcPlaintext.length)));

    // ===== 10. XTS模式加密/解密（磁盘加密专用，固定一次性） =====
    const key1 = await FlashSwirl.randomBytes(32); // 数据加密密钥
    const key2 = await FlashSwirl.randomBytes(32); // Tweak密钥
    const xtsData = new Uint8Array(512);           // 扇区数据
    xtsData.set(new TextEncoder().encode("XTS mode sector data"));
    await FlashSwirl.xtsEncrypt(key1, key2, 0, xtsData, 20);
    await FlashSwirl.xtsDecrypt(key1, key2, 0, xtsData, 20);

    // ===== 11. SIV合成向量认证加密（抗nonce误用，64字节主密钥，输出V||密文） =====
    const sivKey = await FlashSwirl.randomBytes(FlashSwirl.SIV_KEY_SIZE);
    const sivCiphertext = new Uint8Array(FlashSwirl.NONCE_SIZE + plaintext.length);
    await FlashSwirl.sivEncrypt(sivKey, {data: additionalData}, {data: plaintext},
                                {data: sivCiphertext, cap: sivCiphertext.length}, 20);
    const sivDecrypted = new Uint8Array(plaintext.length);
    await FlashSwirl.sivDecrypt(sivKey, {data: additionalData}, {data: sivCiphertext},
                                {data: sivDecrypted, cap: sivDecrypted.length}, 20);
    console.log("SIV Decrypted:", new TextDecoder().decode(sivDecrypted));
})();
```

### Rust 版本

**使用示例：**

```rust
// 依赖: flashswirl = { path = "FlashSwirlLib" }
use std::io::Cursor;
use flashswirl::*;

fn main() {
    // 准备密钥和Nonce（使用本项目密码学安全随机数）
    let mut key = [0u8; KEY_SIZE];
    flashswirl::random_bytes(&mut Sink::Memory(&mut key), KEY_SIZE as u64).ok();
    let mut nonce = [0u8; 24];
    flashswirl::random_nonce(&mut nonce).ok();

    let message = b"FlashSwirl message";

    // 1. 流加密/解密（CTR型，加解密同一函数 crypt）：Source 描述输入，Sink 描述输出
    let mut ct = vec![0u8; message.len()];
    flashswirl::crypt(&key, &nonce,
        &mut Source::Memory(&message[..]), &mut Sink::Memory(&mut ct), 20).ok();
    let mut pt = vec![0u8; message.len()];
    flashswirl::crypt(&key, &nonce,
        &mut Source::Memory(&ct), &mut Sink::Memory(&mut pt), 20).ok();

    // 2. AEAD 认证加密（tag 与密文分离，各16字节标签独立传入）
    let mut ad: [u8; 0] = [];
    let mut sealed = vec![0u8; message.len()];
    let mut tag = [0u8; 16];
    flashswirl::aead_encrypt(&key, &nonce,
        &mut Source::Memory(&ad), &mut Source::Memory(&message[..]),
        &mut Sink::Memory(&mut sealed), &mut tag, 20).ok();
    let mut pt2 = vec![0u8; message.len()];
    let st = flashswirl::aead_decrypt(&key, &nonce,
        &mut Source::Memory(&ad), &mut Source::Memory(&sealed),
        &mut Sink::Memory(&mut pt2), &tag, 20).ok();

    // 3. 哈希（Source::Memory/Reader/ReaderLen 均可，返回32字节）
    let mut digest = [0u8; 32];
    flashswirl::hash(&mut Source::Reader(&mut Cursor::new(&message[..])), 20, &mut digest).ok();

    // 4. MAC 消息认证码（输出长度可指定）/ mac_verify 常数时间验证
    let mac_key = b"secret-key";
    let mut mac_out = vec![0u8; 32];
    flashswirl::mac(mac_key, &mut Source::Memory(&message[..]),
        &mut Sink::Memory(&mut mac_out), 32, 20).ok();
    let verify = flashswirl::mac_verify(mac_key,
        &mut Source::Memory(&message[..]), &mac_out, 20).ok();

    // 5. HMAC（32字节输出）
    let mut hmac_out = [0u8; 32];
    flashswirl::hmac(mac_key, &mut Source::Memory(&message[..]), &mut hmac_out, 20).ok();

    // 6. HKDF 密钥派生（ikm/salt/info 均为 Source）
    let mut master = [0u8; KEY_SIZE];
    let mut salt: [u8; 0] = [];
    let info = b"info";
    let mut dk = vec![0u8; 32];
    flashswirl::hkdf(&mut Source::Memory(&master), &mut Source::Memory(&salt),
        &mut Source::Memory(&info[..]), &mut Sink::Memory(&mut dk), 32, 20).ok();

    // 7. PBKDF2 密钥派生
    let mut pdk = vec![0u8; 32];
    flashswirl::pbkdf2(b"password", b"salt", 10000, &mut Sink::Memory(&mut pdk), 32, 20).ok();

    // 8. 密码学安全随机数
    let mut random_out = [0u8; 64];
    flashswirl::random_bytes(&mut Sink::Memory(&mut random_out), 64).ok();
    let mut random_nonce = [0u8; 24]; // 24字节
    flashswirl::random_nonce(&mut random_nonce).ok();

    // 9. CBC 分组加密（PKCS#7填充）
    let iv = [0u8; BLOCK_SIZE];
    let mut cbc_ct = vec![0u8; message.len() + BLOCK_SIZE];
    flashswirl::cbc_encrypt(&key, &iv,
        &mut Source::Memory(&message[..]), &mut Sink::Memory(&mut cbc_ct), 20).ok();
    let mut cbc_pt = vec![0u8; cbc_ct.len()];
    flashswirl::cbc_decrypt(&key, &iv,
        &mut Source::Memory(&cbc_ct), &mut Sink::Memory(&mut cbc_pt), 20).ok();

    // 10. XTS 磁盘加密（定长扇区，固定一次性，数据与缓冲同长）
    let mut tweak_key = [0u8; KEY_SIZE];
    flashswirl::random_bytes(&mut Sink::Memory(&mut tweak_key), KEY_SIZE as u64).ok();
    let mut xts_data = vec![0u8; 512]; // 扇区数据
    flashswirl::xts_encrypt(&key, &tweak_key, 0, &mut xts_data, 20).ok();
    flashswirl::xts_decrypt(&key, &tweak_key, 0, &mut xts_data, 20).ok();

    // 11. SIV 合成向量认证加密（抗nonce误用，64字节主密钥，输出 V || 密文）
    let mut siv_key = [0u8; SIV_KEY_SIZE];
    flashswirl::random_bytes(&mut Sink::Memory(&mut siv_key), SIV_KEY_SIZE as u64).ok();
    let mut siv_ct = vec![0u8; 24 + message.len()];
    flashswirl::siv_encrypt(&siv_key, &mut Source::Memory(&ad),
        &mut Source::Memory(&message[..]), &mut Sink::Memory(&mut siv_ct), 20).ok();
    let mut siv_pt = vec![0u8; message.len()];
    let siv_ok = flashswirl::siv_decrypt(&siv_key, &mut Source::Memory(&ad),
        &mut Source::Memory(&siv_ct), &mut Sink::Memory(&mut siv_pt), 20).ok();
}
```

---

## 📖 更新日志

[更新日志](CHANGELOG.md)

## 📚许可证

[GNU General Public License 3.0](https://github.com/fzxx/FlashSwirl/blob/main/LICENSE)