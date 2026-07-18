//go:build arm64

// arm64 平台 NEON 批量密钥流入口：128 位 NEON 一次 4 块（架构必选特性，无需运行时检测）
package FlashSwirl

import "unsafe"

// NEON 为架构必选特性，无需运行时检测
const simdLevel = 1

// blocks 为 4 的整数倍，允许 dst == src
//go:noescape
func asmKeystream4NEON(baseNonce *[8]uint32, counter uint64, normalizedRounds int, dst, src unsafe.Pointer, blocks int)

// 返回已处理块数，不足一批的尾部由调用者走软件路径
func simdBlocks(baseNonce *[8]uint32, counter uint64, normalizedRounds int, dst, src []byte) int {
	numBlocks := len(src) / BLOCK_SIZE
	if numBlocks < 4 {
		return 0
	}
	full := numBlocks &^ 3
	asmKeystream4NEON(baseNonce, counter, normalizedRounds,
		unsafe.Pointer(&dst[0]), unsafe.Pointer(&src[0]), full)
	return full
}
