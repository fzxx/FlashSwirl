//go:build amd64

// amd64 平台硬件 SIMD 批量密钥流入口：SSE2 一次 4 块、AVX2 一次 8 块
package FlashSwirl

import "unsafe"

// 进程启动时 CPUID 检测一次：1=SSE2，2=AVX2
var simdLevel = detectSIMD()

//go:noescape
func detectSIMD() int

// blocks 为 4 的整数倍，允许 dst == src
//go:noescape
func asmKeystream4SSE2(baseNonce *[8]uint32, counter uint64, normalizedRounds int, dst, src unsafe.Pointer, blocks int)

// blocks 为 8 的整数倍，允许 dst == src
//go:noescape
func asmKeystream8AVX2(baseNonce *[8]uint32, counter uint64, normalizedRounds int, dst, src unsafe.Pointer, blocks int)

// 返回已处理块数，不足一批的尾部由调用者走软件路径
func simdBlocks(baseNonce *[8]uint32, counter uint64, normalizedRounds int, dst, src []byte) int {
	numBlocks := len(src) / BLOCK_SIZE
	if numBlocks == 0 {
		return 0
	}
	if simdLevel >= 2 && numBlocks >= 8 {
		full := numBlocks &^ 7
		asmKeystream8AVX2(baseNonce, counter, normalizedRounds,
			unsafe.Pointer(&dst[0]), unsafe.Pointer(&src[0]), full)
		return full
	}
	if simdLevel >= 1 && numBlocks >= 4 {
		full := numBlocks &^ 3
		asmKeystream4SSE2(baseNonce, counter, normalizedRounds,
			unsafe.Pointer(&dst[0]), unsafe.Pointer(&src[0]), full)
		return full
	}
	return 0
}
