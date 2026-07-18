//go:build !amd64 && !arm64

// amd64/arm64 以外的平台没有硬件 SIMD 实现，批量密钥流全部走软件路径
package FlashSwirl

// 恒返回 0，由调用者走软件路径
func simdBlocks(baseNonce *[8]uint32, counter uint64, normalizedRounds int, dst, src []byte) int {
	return 0
}
