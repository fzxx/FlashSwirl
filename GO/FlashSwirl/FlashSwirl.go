package FlashSwirl

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"runtime"
	"sync"
	"unsafe"
)

const (
	BLOCK_SIZE         = 32       // 算法块大小，单位为字节
	KEY_SIZE           = 32       // 密钥长度，单位为字节
	SIV_KEY_SIZE       = 64       // 512位，切分为两个KEY_SIZE子密钥
	NONCE_SIZE         = 24       // 随机数长度，单位为字节
	TAG_SIZE           = 16       // AEAD 认证标签长度，单位为字节
	BUFFER_SIZE        = 4 << 20  // 4MB缓冲区
	PARALLEL_THRESHOLD = 64 << 10 // 64KB以上启用并行处理
)

// 一次性路径长度上限
const InlineLimit = 1 << 20

// TotalLen 的“长度未知”取值
const LenUnknown = ^uint64(0)

// Source 输入描述：Data 非空为内存源，否则用 Read 流式读取
type Source struct {
	Data     []byte                        // 内存源数据
	Read     func(buf []byte) (int, error) // 流源读取回调
	TotalLen uint64                        // 流源总长度，LenUnknown 表示未知
}

// Sink 输出目标：Data 非空为内存目标，否则用 Write 流式写出
type Sink struct {
	Data  []byte                        // 内存目标缓冲区
	Write func(buf []byte) (int, error) // 流目标写入回调
}

// Status 统一返回值。
type Status int

const (
	OK             Status = 0  // 成功
	ErrParam       Status = -1 // 参数错误
	ErrIO          Status = -2 // 读写回调返回错误
	ErrAuth        Status = -3 // 认证标签/V 校验失败
	ErrState       Status = -4 // 状态错误
	ErrNoMem       Status = -5 // 内存分配失败
	ErrUnsupported Status = -6 // 参数超出算法可表示范围
	ErrBuffer      Status = -7 // 输出容量不足
)

func (s Status) Error() string {
	switch s {
	case OK:
		return "成功"
	case ErrParam:
		return "参数错误"
	case ErrIO:
		return "读写回调错误"
	case ErrAuth:
		return "认证失败"
	case ErrState:
		return "状态错误"
	case ErrNoMem:
		return "内存不足"
	case ErrUnsupported:
		return "参数超出算法可表示范围"
	case ErrBuffer:
		return "输出容量不足"
	}
	return "未知错误"
}

const maxInt = int(^uint(0) >> 1)

func lengthToInt(n uint64) (int, Status) {
	if n > uint64(maxInt) {
		return 0, ErrUnsupported
	}
	return int(n), OK
}

// 初始状态
var FIXED_INITIAL_STATE = [KEY_SIZE]byte{
	0x46, 0x6c, 0x61, 0x73, 0x68, 0x53, 0x77, 0x69,
	0x72, 0x6c, 0xe9, 0x97, 0xaa, 0xe6, 0x97, 0x8b,
	0x20, 0x46, 0x65, 0x6e, 0x67, 0x5a, 0x68, 0x69,
	0x58, 0x69, 0x61, 0x58, 0x69, 0x61, 0x6e, 0x67,
}

// 缓存的固定初始状态
var cachedFixedState [8]uint32

func init() {
	cachedFixedState = keyToState(FIXED_INITIAL_STATE[:])
}

// 内部错误哨兵
var (
	errTagMismatch = errors.New("AEAD标签验证失败")
	errPadding     = errors.New("填充无效")
	errIO          = errors.New("IO错误")
)

func toStatus(err error) Status {
	if err == nil {
		return OK
	}
	if errors.Is(err, errTagMismatch) || errors.Is(err, errPadding) {
		return ErrAuth
	}
	if errors.Is(err, errIO) {
		return ErrIO
	}
	return ErrState
}

// srcReader 把 Source 适配成 io.Reader
type srcReader struct {
	src *Source
	pos int
	err Status
}

// nil 源按空输入处理
func newSrcReader(src *Source) *srcReader {
	return &srcReader{src: src}
}

func (r *srcReader) Read(p []byte) (int, error) {
	s := r.src
	if s == nil || (s.Data == nil && s.Read == nil) {
		return 0, io.EOF
	}
	if s.Data != nil {
		remain := len(s.Data) - r.pos
		if remain <= 0 {
			return 0, io.EOF
		}
		n := len(p)
		if n > remain {
			n = remain
		}
		copy(p, s.Data[r.pos:r.pos+n])
		r.pos += n
		return n, nil
	}
	n, err := s.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		r.err = ErrIO
	}
	if n < 0 || n > len(p) {
		r.err = ErrIO
		return 0, io.EOF
	}
	return n, err
}

func (r *srcReader) status() Status { return r.err }

// sinkW 把 Sink 适配成 io.Writer
type sinkW struct {
	sink *Sink
	pos  int
	st   Status
}

func newSinkW(sink *Sink) *sinkW {
	return &sinkW{sink: sink}
}

func (w *sinkW) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s := w.sink
	if s == nil {
		w.st = ErrParam
		return 0, w.st
	}
	if s.Data != nil {
		if w.pos+len(p) > len(s.Data) {
			w.st = ErrBuffer
			return 0, w.st
		}
		copy(s.Data[w.pos:], p)
		w.pos += len(p)
		return len(p), nil
	}
	if s.Write == nil {
		w.st = ErrParam
		return 0, w.st
	}
	off := 0
	for off < len(p) {
		n, err := s.Write(p[off:])
		if err != nil || n <= 0 || n > len(p)-off {
			w.st = ErrIO
			return off, w.st
		}
		off += n
	}
	w.pos += len(p)
	return len(p), nil
}

func (w *sinkW) status() Status { return w.st }

// sourceAll 流源需 TotalLen 已知，未知返回 ErrUnsupported
func sourceAll(src *Source) ([]byte, Status) {
	if src == nil || (src.Data == nil && src.Read == nil) {
		return nil, OK
	}
	if src.Data != nil {
		return src.Data, OK
	}
	if src.TotalLen == LenUnknown {
		return nil, ErrUnsupported
	}
	r := newSrcReader(src)
	data, err := io.ReadAll(r)
	if st := r.status(); st != OK {
		return nil, st
	}
	if err != nil {
		return nil, ErrIO
	}
	return data, OK
}
func readUint32LE(ptr *byte) uint32 {
	b := (*[4]byte)(unsafe.Pointer(ptr))
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func writeUint32LE(ptr *byte, v uint32) {
	b := (*[4]byte)(unsafe.Pointer(ptr))
	b[0] = byte(v)
	b[1] = byte(v >> 8)
	b[2] = byte(v >> 16)
	b[3] = byte(v >> 24)
}

func xorBytes(dst, src []byte, n int) {
	if n == 0 {
		return
	}
	_ = src[n-1]
	_ = dst[n-1]

	dstPtr := unsafe.Pointer(&dst[0])
	srcPtr := unsafe.Pointer(&src[0])

	i := 0
	for ; i+64 <= n; i += 64 {
		pDst := (*[8]uint64)(unsafe.Pointer(uintptr(dstPtr) + uintptr(i)))
		pSrc := (*[8]uint64)(unsafe.Pointer(uintptr(srcPtr) + uintptr(i)))
		pDst[0] ^= pSrc[0]
		pDst[1] ^= pSrc[1]
		pDst[2] ^= pSrc[2]
		pDst[3] ^= pSrc[3]
		pDst[4] ^= pSrc[4]
		pDst[5] ^= pSrc[5]
		pDst[6] ^= pSrc[6]
		pDst[7] ^= pSrc[7]
	}
	for ; i+8 <= n; i += 8 {
		pDst := (*uint64)(unsafe.Pointer(uintptr(dstPtr) + uintptr(i)))
		pSrc := (*uint64)(unsafe.Pointer(uintptr(srcPtr) + uintptr(i)))
		*pDst ^= *pSrc
	}
	for ; i < n; i++ {
		dst[i] ^= src[i]
	}
}

// src 可与 dst 同切片原地异或
func xorBlock32(dst, src []byte, offset int, s0, s1, s2, s3, s4, s5, s6, s7 uint32) {
	_ = dst[offset+31]
	_ = src[offset+31]

	keystream := [8]uint32{s0, s1, s2, s3, s4, s5, s6, s7}
	k := (*[4]uint64)(unsafe.Pointer(&keystream[0]))

	sptr := unsafe.Pointer(&src[offset])
	s := (*[4]uint64)(sptr)

	dptr := unsafe.Pointer(&dst[offset])
	d := (*[4]uint64)(dptr)

	d[0] = s[0] ^ k[0]
	d[1] = s[1] ^ k[1]
	d[2] = s[2] ^ k[2]
	d[3] = s[3] ^ k[3]
}

func validateKey(key []byte) Status {
	if len(key) != KEY_SIZE {
		return ErrParam
	}
	return OK
}

func validateNonce(nonce []byte) Status {
	if len(nonce) != NONCE_SIZE {
		return ErrParam
	}
	return OK
}

func validateKeyAndNonce(key, nonce []byte) Status {
	if st := validateKey(key); st != OK {
		return st
	}
	return validateNonce(nonce)
}

// 安全清零，KeepAlive 确保清零不被优化掉
func clearBuffer[T any](buf []T) {
	clear(buf)
	runtime.KeepAlive(buf)
}

func constantTimeCompare(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	result := 0
	for i := 0; i < len(a); i++ {
		result |= int(a[i]) ^ int(b[i])
	}
	return result == 0
}
func quarterRound(a, b, c, d uint32) (uint32, uint32, uint32, uint32) {
	a += b
	d ^= a
	d = bits.RotateLeft32(d, 16)
	c += d
	b ^= c
	b = bits.RotateLeft32(b, 12)
	a += b
	d ^= a
	d = bits.RotateLeft32(d, 8)
	c += d
	b ^= c
	b = bits.RotateLeft32(b, 7)
	return a, b, c, d
}

func swirlRoundInPlace(s *[8]uint32) {
	s[0], s[1], s[2], s[3] = quarterRound(s[0], s[1], s[2], s[3])
	s[4], s[5], s[6], s[7] = quarterRound(s[4], s[5], s[6], s[7])
	s[0], s[5], s[2], s[7] = quarterRound(s[0], s[5], s[2], s[7])
	s[1], s[4], s[3], s[6] = quarterRound(s[1], s[4], s[3], s[6])
}

func normalizeRounds(rounds int) int {
	if rounds == 8 || rounds == 20 {
		return rounds / 2
	}
	return 10
}

func applySwirlRounds(state *[8]uint32, rounds int) {
	rounds = normalizeRounds(rounds)
	s0, s1, s2, s3 := state[0], state[1], state[2], state[3]
	s4, s5, s6, s7 := state[4], state[5], state[6], state[7]

	for ; rounds > 0; rounds-- {
		s0, s1, s2, s3 = quarterRound(s0, s1, s2, s3)
		s4, s5, s6, s7 = quarterRound(s4, s5, s6, s7)
		s0, s5, s2, s7 = quarterRound(s0, s5, s2, s7)
		s1, s4, s3, s6 = quarterRound(s1, s4, s3, s6)
	}

	state[0], state[1], state[2], state[3] = s0, s1, s2, s3
	state[4], state[5], state[6], state[7] = s4, s5, s6, s7
}

func keyToState(key []byte) [8]uint32 {
	var state [8]uint32
	if len(key) >= 32 {
		ptr := unsafe.Pointer(&key[0])
		state[0] = readUint32LE((*byte)(ptr))
		state[1] = readUint32LE((*byte)(unsafe.Pointer(uintptr(ptr) + 4)))
		state[2] = readUint32LE((*byte)(unsafe.Pointer(uintptr(ptr) + 8)))
		state[3] = readUint32LE((*byte)(unsafe.Pointer(uintptr(ptr) + 12)))
		state[4] = readUint32LE((*byte)(unsafe.Pointer(uintptr(ptr) + 16)))
		state[5] = readUint32LE((*byte)(unsafe.Pointer(uintptr(ptr) + 20)))
		state[6] = readUint32LE((*byte)(unsafe.Pointer(uintptr(ptr) + 24)))
		state[7] = readUint32LE((*byte)(unsafe.Pointer(uintptr(ptr) + 28)))
	} else {
		for i := 0; i < 8; i++ {
			offset := i * 4
			if offset+4 <= len(key) {
				state[i] = readUint32LE(&key[offset])
			} else {
				var tmp uint32
				for j := 0; j < 4; j++ {
					if offset+j < len(key) {
						tmp |= uint32(key[offset+j]) << (j * 8)
					}
				}
				state[i] = tmp
			}
		}
	}
	return state
}

func stateToBytesWithBuffer(state [8]uint32, buffer []byte) []byte {
	ptr := unsafe.Pointer(&buffer[0])
	writeUint32LE((*byte)(ptr), state[0])
	writeUint32LE((*byte)(unsafe.Pointer(uintptr(ptr)+4)), state[1])
	writeUint32LE((*byte)(unsafe.Pointer(uintptr(ptr)+8)), state[2])
	writeUint32LE((*byte)(unsafe.Pointer(uintptr(ptr)+12)), state[3])
	writeUint32LE((*byte)(unsafe.Pointer(uintptr(ptr)+16)), state[4])
	writeUint32LE((*byte)(unsafe.Pointer(uintptr(ptr)+20)), state[5])
	writeUint32LE((*byte)(unsafe.Pointer(uintptr(ptr)+24)), state[6])
	writeUint32LE((*byte)(unsafe.Pointer(uintptr(ptr)+28)), state[7])
	return buffer
}
func makeBaseNonce(key []byte, nonce []byte) ([8]uint32, Status) {
	if st := validateKeyAndNonce(key, nonce); st != OK {
		return [8]uint32{}, st
	}

	keyState := keyToState(key)
	var baseNonce [8]uint32

	for i := range baseNonce {
		baseNonce[i] = keyState[i] ^ cachedFixedState[i]
	}

	for i := 0; i < NONCE_SIZE/4; i++ {
		baseNonce[i] += uint32(nonce[4*i]) |
			uint32(nonce[4*i+1])<<8 |
			uint32(nonce[4*i+2])<<16 |
			uint32(nonce[4*i+3])<<24
	}

	applySwirlRounds(&baseNonce, 20)

	for i := range baseNonce {
		baseNonce[i] += keyState[i]
	}

	clearBuffer(keyState[:])
	return baseNonce, OK
}
func generateKeystreamBlock(baseNonce [8]uint32, counter uint64, rounds int) [BLOCK_SIZE]byte {
	state := baseNonce
	state[6] ^= uint32(counter >> 32)
	state[7] ^= uint32(counter)
	original := state
	applySwirlRounds(&state, rounds)
	for i := 0; i < 8; i++ {
		state[i] += original[i]
	}
	var keystream [BLOCK_SIZE]byte
	stateToBytesWithBuffer(state, keystream[:])
	return keystream
}

// dst 与 src 等长且为块整数倍
func processKeystreamBlocksBatch(baseNonce [8]uint32, counter uint64, normalizedRounds int, dst, src []byte) uint64 {
	numBlocks := len(src) / BLOCK_SIZE
	if numBlocks == 0 {
		return counter
	}
	if len(dst) < len(src) {
		panic("processKeystreamBlocksBatch: dst shorter than src")
	}
	_ = src[BLOCK_SIZE*numBlocks-1]
	_ = dst[BLOCK_SIZE*numBlocks-1]

	// 硬件SIMD优先，返回已处理块数，余量走软件路径
	i := simdBlocks(&baseNonce, counter, normalizedRounds, dst, src)
	for ; i+3 < numBlocks; i += 4 {
		s0_0, s1_0, s2_0, s3_0 := baseNonce[0], baseNonce[1], baseNonce[2], baseNonce[3]
		s4_0, s5_0, s6_0, s7_0 := baseNonce[4], baseNonce[5], baseNonce[6], baseNonce[7]
		s6_0 ^= uint32((counter + uint64(i)) >> 32)
		s7_0 ^= uint32(counter + uint64(i))
		o0_0, o1_0, o2_0, o3_0, o4_0, o5_0, o6_0, o7_0 := s0_0, s1_0, s2_0, s3_0, s4_0, s5_0, s6_0, s7_0

		s0_1, s1_1, s2_1, s3_1 := baseNonce[0], baseNonce[1], baseNonce[2], baseNonce[3]
		s4_1, s5_1, s6_1, s7_1 := baseNonce[4], baseNonce[5], baseNonce[6], baseNonce[7]
		s6_1 ^= uint32((counter + uint64(i+1)) >> 32)
		s7_1 ^= uint32(counter + uint64(i+1))
		o0_1, o1_1, o2_1, o3_1, o4_1, o5_1, o6_1, o7_1 := s0_1, s1_1, s2_1, s3_1, s4_1, s5_1, s6_1, s7_1

		s0_2, s1_2, s2_2, s3_2 := baseNonce[0], baseNonce[1], baseNonce[2], baseNonce[3]
		s4_2, s5_2, s6_2, s7_2 := baseNonce[4], baseNonce[5], baseNonce[6], baseNonce[7]
		s6_2 ^= uint32((counter + uint64(i+2)) >> 32)
		s7_2 ^= uint32(counter + uint64(i+2))
		o0_2, o1_2, o2_2, o3_2, o4_2, o5_2, o6_2, o7_2 := s0_2, s1_2, s2_2, s3_2, s4_2, s5_2, s6_2, s7_2

		s0_3, s1_3, s2_3, s3_3 := baseNonce[0], baseNonce[1], baseNonce[2], baseNonce[3]
		s4_3, s5_3, s6_3, s7_3 := baseNonce[4], baseNonce[5], baseNonce[6], baseNonce[7]
		s6_3 ^= uint32((counter + uint64(i+3)) >> 32)
		s7_3 ^= uint32(counter + uint64(i+3))
		o0_3, o1_3, o2_3, o3_3, o4_3, o5_3, o6_3, o7_3 := s0_3, s1_3, s2_3, s3_3, s4_3, s5_3, s6_3, s7_3

		var w0, w1, w2, w3 [8]uint32
		w0 = [8]uint32{s0_0, s1_0, s2_0, s3_0, s4_0, s5_0, s6_0, s7_0}
		w1 = [8]uint32{s0_1, s1_1, s2_1, s3_1, s4_1, s5_1, s6_1, s7_1}
		w2 = [8]uint32{s0_2, s1_2, s2_2, s3_2, s4_2, s5_2, s6_2, s7_2}
		w3 = [8]uint32{s0_3, s1_3, s2_3, s3_3, s4_3, s5_3, s6_3, s7_3}
		r := normalizedRounds
		for r >= 4 {
			swirlRoundInPlace(&w0)
			swirlRoundInPlace(&w1)
			swirlRoundInPlace(&w2)
			swirlRoundInPlace(&w3)
			swirlRoundInPlace(&w0)
			swirlRoundInPlace(&w1)
			swirlRoundInPlace(&w2)
			swirlRoundInPlace(&w3)
			swirlRoundInPlace(&w0)
			swirlRoundInPlace(&w1)
			swirlRoundInPlace(&w2)
			swirlRoundInPlace(&w3)
			swirlRoundInPlace(&w0)
			swirlRoundInPlace(&w1)
			swirlRoundInPlace(&w2)
			swirlRoundInPlace(&w3)
			r -= 4
		}
		for r > 0 {
			swirlRoundInPlace(&w0)
			swirlRoundInPlace(&w1)
			swirlRoundInPlace(&w2)
			swirlRoundInPlace(&w3)
			r--
		}
		s0_0, s1_0, s2_0, s3_0, s4_0, s5_0, s6_0, s7_0 = w0[0], w0[1], w0[2], w0[3], w0[4], w0[5], w0[6], w0[7]
		s0_1, s1_1, s2_1, s3_1, s4_1, s5_1, s6_1, s7_1 = w1[0], w1[1], w1[2], w1[3], w1[4], w1[5], w1[6], w1[7]
		s0_2, s1_2, s2_2, s3_2, s4_2, s5_2, s6_2, s7_2 = w2[0], w2[1], w2[2], w2[3], w2[4], w2[5], w2[6], w2[7]
		s0_3, s1_3, s2_3, s3_3, s4_3, s5_3, s6_3, s7_3 = w3[0], w3[1], w3[2], w3[3], w3[4], w3[5], w3[6], w3[7]

		xorBlock32(dst, src, (i+0)*BLOCK_SIZE, s0_0+o0_0, s1_0+o1_0, s2_0+o2_0, s3_0+o3_0, s4_0+o4_0, s5_0+o5_0, s6_0+o6_0, s7_0+o7_0)
		xorBlock32(dst, src, (i+1)*BLOCK_SIZE, s0_1+o0_1, s1_1+o1_1, s2_1+o2_1, s3_1+o3_1, s4_1+o4_1, s5_1+o5_1, s6_1+o6_1, s7_1+o7_1)
		xorBlock32(dst, src, (i+2)*BLOCK_SIZE, s0_2+o0_2, s1_2+o1_2, s2_2+o2_2, s3_2+o3_2, s4_2+o4_2, s5_2+o5_2, s6_2+o6_2, s7_2+o7_2)
		xorBlock32(dst, src, (i+3)*BLOCK_SIZE, s0_3+o0_3, s1_3+o1_3, s2_3+o2_3, s3_3+o3_3, s4_3+o4_3, s5_3+o5_3, s6_3+o6_3, s7_3+o7_3)
	}

	for ; i < numBlocks; i++ {
		s0 := baseNonce[0]
		s1 := baseNonce[1]
		s2 := baseNonce[2]
		s3 := baseNonce[3]
		s4 := baseNonce[4]
		s5 := baseNonce[5]
		s6 := baseNonce[6] ^ uint32((counter+uint64(i))>>32)
		s7 := baseNonce[7] ^ uint32(counter+uint64(i))
		o0, o1, o2, o3, o4, o5, o6, o7 := s0, s1, s2, s3, s4, s5, s6, s7

		w := [8]uint32{s0, s1, s2, s3, s4, s5, s6, s7}
		r := normalizedRounds
		for r >= 4 {
			swirlRoundInPlace(&w)
			swirlRoundInPlace(&w)
			swirlRoundInPlace(&w)
			swirlRoundInPlace(&w)
			r -= 4
		}
		for r > 0 {
			swirlRoundInPlace(&w)
			r--
		}
		s0, s1, s2, s3, s4, s5, s6, s7 = w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]

		xorBlock32(dst, src, i*BLOCK_SIZE, s0+o0, s1+o1, s2+o2, s3+o3, s4+o4, s5+o5, s6+o6, s7+o7)
	}

	return counter + uint64(numBlocks)
}

func getOptimalWorkerCount(dataSize int) int {
	cpuCount := runtime.NumCPU()
	if cpuCount <= 1 {
		return 1
	}
	blocks := dataSize / BLOCK_SIZE
	if blocks < cpuCount*256 {
		maxWorkers := blocks / 256
		if maxWorkers < 1 {
			maxWorkers = 1
		}
		return maxWorkers
	}
	if cpuCount > 8 {
		return 8
	}
	return cpuCount
}

// dst 与 src 等长且为块整数倍
func processKeystreamBlocksParallel(baseNonce [8]uint32, counter uint64, rounds int, dst, src []byte) uint64 {
	numBlocks := len(src) / BLOCK_SIZE
	if numBlocks == 0 {
		return counter
	}
	if len(dst) < len(src) {
		panic("processKeystreamBlocksParallel: dst shorter than src")
	}

	workers := getOptimalWorkerCount(len(src))
	if workers <= 1 {
		return processKeystreamBlocksBatch(baseNonce, counter, normalizeRounds(rounds), dst, src)
	}

	blocksPerWorker := (numBlocks + workers - 1) / workers
	normalizedRounds := normalizeRounds(rounds)
	_ = src[BLOCK_SIZE*numBlocks-1]
	_ = dst[BLOCK_SIZE*numBlocks-1]
	var wg sync.WaitGroup
	wg.Add(workers)

	for w := 0; w < workers; w++ {
		startBlock := w * blocksPerWorker
		endBlock := startBlock + blocksPerWorker
		if endBlock > numBlocks {
			endBlock = numBlocks
		}
		if startBlock >= numBlocks {
			wg.Done()
			continue
		}

		go func(startIdx, endIdx int, startCounter uint64) {
			defer wg.Done()
			startOff := startIdx * BLOCK_SIZE
			chunkSize := (endIdx - startIdx) * BLOCK_SIZE
			processKeystreamBlocksBatch(baseNonce, startCounter, normalizedRounds,
				dst[startOff:startOff+chunkSize], src[startOff:startOff+chunkSize])
		}(startBlock, endBlock, counter+uint64(startBlock))
	}

	wg.Wait()
	return counter + uint64(numBlocks)
}

func ctrStream(key []byte, rounds int, input io.Reader, output *sinkW, nonce []byte) Status {
	baseNonce, st := makeBaseNonce(key, nonce)
	if st != OK {
		return st
	}
	defer clearBuffer(baseNonce[:])

	buf := bufferPool.Get().([]byte)
	defer bufferPool.Put(buf)
	buffer := buf[:BUFFER_SIZE]

	counter := uint64(0)
	pendingLen := 0

	for {
		n, err := input.Read(buffer[pendingLen:])
		if err != nil && err != io.EOF {
			return ErrIO
		}
		if n == 0 {
			break
		}
		total := pendingLen + n
		data := buffer[:total]

		fullBlocks := total / BLOCK_SIZE
		if fullBlocks > 0 {
			blockSlice := data[:fullBlocks*BLOCK_SIZE]
			if total >= PARALLEL_THRESHOLD {
				counter = processKeystreamBlocksParallel(baseNonce, counter, rounds, blockSlice, blockSlice)
			} else {
				counter = processKeystreamBlocksBatch(baseNonce, counter, normalizeRounds(rounds), blockSlice, blockSlice)
			}
		}

		processed := fullBlocks * BLOCK_SIZE
		if _, err := output.Write(data[:processed]); err != nil {
			return output.status()
		}
		remaining := total - processed
		copy(buffer[:remaining], buffer[processed:total])
		pendingLen = remaining
		if err == io.EOF {
			break
		}
	}

	if pendingLen > 0 {
		keystream := generateKeystreamBlock(baseNonce, counter, rounds)
		xorBytes(buffer[:pendingLen], keystream[:], pendingLen)
		if _, err := output.Write(buffer[:pendingLen]); err != nil {
			return output.status()
		}
	}
	return OK
}

// 就地变换 data
func ctrProcess(key, nonce, data []byte, rounds int) Status {
	baseNonce, st := makeBaseNonce(key, nonce)
	if st != OK {
		return st
	}
	defer clearBuffer(baseNonce[:])

	counter := uint64(0)
	normalizedRounds := normalizeRounds(rounds)

	fullBlocks := len(data) / BLOCK_SIZE
	if fullBlocks > 0 {
		blockBytes := fullBlocks * BLOCK_SIZE
		blockSlice := data[:blockBytes]
		if blockBytes >= PARALLEL_THRESHOLD {
			counter = processKeystreamBlocksParallel(baseNonce, counter, rounds, blockSlice, blockSlice)
		} else {
			counter = processKeystreamBlocksBatch(baseNonce, counter, normalizedRounds, blockSlice, blockSlice)
		}
	}

	remaining := len(data) - fullBlocks*BLOCK_SIZE
	if remaining > 0 {
		keystream := generateKeystreamBlock(baseNonce, counter, rounds)
		xorBytes(data[fullBlocks*BLOCK_SIZE:], keystream[:], remaining)
	}

	return OK
}

// nonce 作为 HKDF 的 salt，绑定 nonce 与子密钥
func deriveKeys(masterKey []byte, nonce []byte, rounds int) (encryptionKey, authKey []byte, st Status) {
	if st := validateKey(masterKey); st != OK {
		return nil, nil, st
	}
	normalizedRounds := normalizeRounds(rounds)
	encryptionKey, st = hkdfBytes(masterKey, nonce, []byte("aead-key"), BLOCK_SIZE, normalizedRounds)
	if st != OK {
		return nil, nil, st
	}
	authKey, st = hkdfBytes(masterKey, nonce, []byte("tag-key"), BLOCK_SIZE, normalizedRounds)
	if st != OK {
		clearBuffer(encryptionKey)
		return nil, nil, st
	}
	return encryptionKey, authKey, OK
}

func prepareHmacPads(authKey []byte, rounds int) ([BLOCK_SIZE]byte, [BLOCK_SIZE]byte, Status) {
	var ipad, opad [BLOCK_SIZE]byte
	key := authKey
	if len(key) > BLOCK_SIZE {
		hashedKey := make([]byte, BLOCK_SIZE)
		r := bytes.NewReader(key)
		if st := hashWithState(cachedFixedState, r, rounds, hashedKey); st != OK {
			return ipad, opad, st
		}
		key = hashedKey
	}
	for i := 0; i < BLOCK_SIZE; i++ {
		if i < len(key) {
			ipad[i] = key[i] ^ 0x36
			opad[i] = key[i] ^ 0x5C
		} else {
			ipad[i] = 0x36
			opad[i] = 0x5C
		}
	}
	return ipad, opad, OK
}

type hashState struct {
	state        [8]uint32
	pending      [2 * BLOCK_SIZE]byte
	pendingLen   int
	total        uint64
	rounds       int
	isFirstBlock bool
}

// ipad/opad 由调用方作为首个数据块写入
func newHashStateWithRounds(normalizedRounds int) *hashState {
	return &hashState{
		state:        cachedFixedState,
		rounds:       normalizedRounds,
		isFirstBlock: true,
	}
}

func (h *hashState) compressBlock(block []byte) {
	if h.isFirstBlock {
		compressHead(&h.state, block, h.rounds)
		h.isFirstBlock = false
	} else {
		compressARX(&h.state, block, h.rounds)
	}
}

func (h *hashState) write(data []byte) {
	h.total += uint64(len(data))
	if h.pendingLen > 0 {
		need := BLOCK_SIZE - h.pendingLen
		if len(data) >= need {
			copy(h.pending[h.pendingLen:], data[:need])
			h.compressBlock(h.pending[:BLOCK_SIZE])
			h.pendingLen = 0
			data = data[need:]
		} else {
			copy(h.pending[h.pendingLen:], data)
			h.pendingLen += len(data)
			return
		}
	}
	for len(data) >= BLOCK_SIZE {
		h.compressBlock(data[:BLOCK_SIZE])
		data = data[BLOCK_SIZE:]
	}
	if len(data) > 0 {
		copy(h.pending[:], data)
		h.pendingLen = len(data)
	}
}

func (h *hashState) sum() []byte {
	state := h.state
	pending := h.pending
	pendingLen := h.pendingLen
	total := h.total

	pending[pendingLen] = 0x80
	pendingLen++
	pad := (BLOCK_SIZE - (pendingLen+8)%BLOCK_SIZE) % BLOCK_SIZE
	for i := 0; i < pad; i++ {
		pending[pendingLen] = 0
		pendingLen++
	}
	binary.LittleEndian.PutUint64(pending[pendingLen:], total*8)
	pendingLen += 8

	for i := 0; i < pendingLen; i += BLOCK_SIZE {
		compressHead(&state, pending[i:i+BLOCK_SIZE], h.rounds)
	}

	finalRounds := h.rounds
	preFinal := state
	// rounds 已归一化
	for r := 0; r < finalRounds; r++ {
		swirlRoundInPlace(&state)
	}
	for i := 0; i < 8; i++ {
		state[i] += preFinal[i]
	}

	var out [BLOCK_SIZE]byte
	stateToBytesWithBuffer(state, out[:])
	return out[:]
}

func aeadMacWriteAd(inner *hashState, ad []byte) {
	if len(ad) > 0 {
		inner.write(ad)
		if pad := BLOCK_SIZE - len(ad)%BLOCK_SIZE; pad != BLOCK_SIZE {
			inner.write(make([]byte, pad))
		}
	}
}

func aeadMacFinish(inner *hashState, adLen, ctLen uint64) {
	if mod := int(ctLen % BLOCK_SIZE); mod > 0 {
		inner.write(make([]byte, BLOCK_SIZE-mod))
	}
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[:8], adLen)
	binary.LittleEndian.PutUint64(lens[8:], ctLen)
	inner.write(lens[:])
}

func aeadEncryptInto(key []byte, nonce []byte, input io.Reader, output *sinkW, additionalData []byte, rounds int) ([TAG_SIZE]byte, Status) {
	var zeroTag [TAG_SIZE]byte
	if st := validateKeyAndNonce(key, nonce); st != OK {
		return zeroTag, st
	}

	encryptionKey, authKey, st := deriveKeys(key, nonce, rounds)
	if st != OK {
		return zeroTag, st
	}
	defer clearBuffer(encryptionKey)
	defer clearBuffer(authKey)

	ipad, opad, st := prepareHmacPads(authKey, rounds)
	if st != OK {
		return zeroTag, st
	}

	baseNonce, st := makeBaseNonce(encryptionKey, nonce)
	if st != OK {
		return zeroTag, st
	}
	defer clearBuffer(baseNonce[:])

	buf1 := bufferPool.Get().([]byte)
	defer bufferPool.Put(buf1)
	buf2 := bufferPool.Get().([]byte)
	defer bufferPool.Put(buf2)
	inBuf := bufferPool.Get().([]byte)
	defer bufferPool.Put(inBuf)

	counter := uint64(0)
	normalizedRounds := normalizeRounds(rounds)
	hashRounds := normalizedRounds

	// hashState 非线程安全，MAC 集中顺序执行
	type macJob struct {
		ct   []byte
		done chan struct{}
	}
	macCh := make(chan macJob, 2)
	tagCh := make(chan [TAG_SIZE]byte, 1)
	go func() {
		innerState := newHashStateWithRounds(hashRounds)
		innerState.write(ipad[:])
		aeadMacWriteAd(innerState, additionalData)
		ctTotal := uint64(0)
		for job := range macCh {
			ctTotal += uint64(len(job.ct))
			innerState.write(job.ct)
			close(job.done)
		}
		aeadMacFinish(innerState, uint64(len(additionalData)), ctTotal)
		innerHash := innerState.sum()
		outer := newHashStateWithRounds(hashRounds)
		outer.write(opad[:])
		outer.write(innerHash)
		sum := outer.sum()
		var tag [TAG_SIZE]byte
		copy(tag[:], sum[:TAG_SIZE])
		tagCh <- tag
	}()

	bufs := [2][]byte{buf1[:BUFFER_SIZE], buf2[:BUFFER_SIZE]}
	dones := [2]chan struct{}{make(chan struct{}), make(chan struct{})}
	close(dones[0])
	close(dones[1])

	pending := make([]byte, 0, BLOCK_SIZE-1)

	cur := 0
	for {
		<-dones[cur]

		n, readErr := input.Read(inBuf[:BUFFER_SIZE-len(pending)])
		if n > 0 {
			combinedLen := len(pending) + n
			copy(bufs[cur], pending)
			copy(bufs[cur][len(pending):], inBuf[:n])

			fullBlocks := combinedLen / BLOCK_SIZE
			processableLen := fullBlocks * BLOCK_SIZE
			if processableLen > 0 {
				blockSlice := bufs[cur][:processableLen]
				if processableLen >= PARALLEL_THRESHOLD {
					counter = processKeystreamBlocksParallel(baseNonce, counter, rounds, blockSlice, blockSlice)
				} else {
					counter = processKeystreamBlocksBatch(baseNonce, counter, normalizedRounds, blockSlice, blockSlice)
				}
			}

			pending = pending[:0]
			pending = append(pending, bufs[cur][processableLen:combinedLen]...)

			dones[cur] = make(chan struct{})

			macCh <- macJob{ct: bufs[cur][:processableLen], done: dones[cur]}

			if _, err := output.Write(bufs[cur][:processableLen]); err != nil {
				close(macCh)
				<-tagCh
				return zeroTag, output.status()
			}

			cur = 1 - cur
		}

		if readErr != nil {
			if readErr == io.EOF {
				break
			}
			close(macCh)
			<-tagCh
			return zeroTag, ErrIO
		}
	}

	if len(pending) > 0 {
		<-dones[cur]
		copy(bufs[cur], pending)
		keystream := generateKeystreamBlock(baseNonce, counter, rounds)
		xorBytes(bufs[cur][:len(pending)], keystream[:], len(pending))

		dones[cur] = make(chan struct{})
		macCh <- macJob{ct: bufs[cur][:len(pending)], done: dones[cur]}

		if _, err := output.Write(bufs[cur][:len(pending)]); err != nil {
			close(macCh)
			<-tagCh
			return zeroTag, output.status()
		}
	}

	close(macCh)
	tag := <-tagCh
	return tag, OK
}

// 内存路径验签先行
func aeadComputeTag(authKey, ipad, opad []byte, additionalData, ciphertext []byte, rounds int) [TAG_SIZE]byte {
	hashRounds := normalizeRounds(rounds)
	inner := newHashStateWithRounds(hashRounds)
	inner.write(ipad)
	aeadMacWriteAd(inner, additionalData)
	inner.write(ciphertext)
	aeadMacFinish(inner, uint64(len(additionalData)), uint64(len(ciphertext)))
	innerHash := inner.sum()
	outer := newHashStateWithRounds(hashRounds)
	outer.write(opad)
	outer.write(innerHash)
	sum := outer.sum()
	var tag [TAG_SIZE]byte
	copy(tag[:], sum[:TAG_SIZE])
	return tag
}

func aeadDecryptFrom(key []byte, nonce []byte, input io.Reader, output *sinkW, additionalData []byte, expectedTag [TAG_SIZE]byte, rounds int) Status {
	if st := validateKeyAndNonce(key, nonce); st != OK {
		return st
	}

	encryptionKey, authKey, st := deriveKeys(key, nonce, rounds)
	if st != OK {
		return st
	}
	defer clearBuffer(encryptionKey)
	defer clearBuffer(authKey)

	ipad, opad, st := prepareHmacPads(authKey, rounds)
	if st != OK {
		return st
	}

	baseNonce, st := makeBaseNonce(encryptionKey, nonce)
	if st != OK {
		return st
	}
	defer clearBuffer(baseNonce[:])

	normalizedRounds := normalizeRounds(rounds)
	hashRounds := normalizedRounds

	buf1 := bufferPool.Get().([]byte)
	defer bufferPool.Put(buf1)
	buf2 := bufferPool.Get().([]byte)
	defer bufferPool.Put(buf2)
	dec1 := decryptBufPool.Get().([]byte)
	defer decryptBufPool.Put(dec1)
	dec2 := decryptBufPool.Get().([]byte)
	defer decryptBufPool.Put(dec2)

	// hashState 非线程安全，MAC 集中顺序执行
	type macJob struct {
		ct   []byte
		done chan struct{}
	}
	macCh := make(chan macJob, 2)
	tagCh := make(chan [TAG_SIZE]byte, 1)
	go func() {
		inner := newHashStateWithRounds(hashRounds)
		inner.write(ipad[:])
		aeadMacWriteAd(inner, additionalData)
		ctTotal := uint64(0)
		for job := range macCh {
			ctTotal += uint64(len(job.ct))
			inner.write(job.ct)
			close(job.done)
		}
		aeadMacFinish(inner, uint64(len(additionalData)), ctTotal)
		innerHash := inner.sum()
		outer := newHashStateWithRounds(hashRounds)
		outer.write(opad[:])
		outer.write(innerHash)
		sum := outer.sum()
		var tag [TAG_SIZE]byte
		copy(tag[:], sum[:TAG_SIZE])
		tagCh <- tag
	}()

	type slot struct {
		readBuf []byte
		decBuf  []byte
		done    chan struct{}
	}
	slots := [2]slot{
		{readBuf: buf1[:BUFFER_SIZE], decBuf: dec1[:BUFFER_SIZE], done: make(chan struct{})},
		{readBuf: buf2[:BUFFER_SIZE], decBuf: dec2[:BUFFER_SIZE], done: make(chan struct{})},
	}
	close(slots[0].done)
	close(slots[1].done)

	pendingTail := pendingPool.Get().([]byte)[:0]
	defer pendingPool.Put(pendingTail)

	counter := uint64(0)
	cur := 0
	cleanup := func(st Status) Status {
		close(macCh)
		<-tagCh
		return st
	}

	for {
		<-slots[cur].done

		n, readErr := input.Read(slots[cur].readBuf)
		if readErr != nil && readErr != io.EOF {
			return cleanup(ErrIO)
		}
		if n == 0 {
			break
		}

		var processData []byte
		if len(pendingTail) > 0 {
			combinedLen := len(pendingTail) + n
			if cap(slots[cur].readBuf) >= combinedLen {
				combined := slots[cur].readBuf[:combinedLen]
				copy(combined[len(pendingTail):], slots[cur].readBuf[:n])
				copy(combined, pendingTail)
				processData = combined
			} else {
				combined := make([]byte, combinedLen)
				copy(combined, pendingTail)
				copy(combined[len(pendingTail):], slots[cur].readBuf[:n])
				processData = combined
			}
			pendingTail = pendingTail[:0]
		} else {
			processData = slots[cur].readBuf[:n]
		}

		if len(processData) < BLOCK_SIZE {
			pendingTail = append(pendingTail[:0], processData...)
			cur = 1 - cur
			continue
		}

		processableLen := len(processData) - len(processData)%BLOCK_SIZE

		slots[cur].done = make(chan struct{})
		macCh <- macJob{ct: processData[:processableLen], done: slots[cur].done}

		fullBlocks := processableLen / BLOCK_SIZE
		if fullBlocks > 0 {
			dst := slots[cur].decBuf[:fullBlocks*BLOCK_SIZE]
			src := processData[:fullBlocks*BLOCK_SIZE]
			if processableLen >= PARALLEL_THRESHOLD {
				counter = processKeystreamBlocksParallel(baseNonce, counter, rounds, dst, src)
			} else {
				counter = processKeystreamBlocksBatch(baseNonce, counter, normalizedRounds, dst, src)
			}
		}

		if _, err := output.Write(slots[cur].decBuf[:processableLen]); err != nil {
			return cleanup(output.status())
		}

		pendingTail = append(pendingTail[:0], processData[processableLen:]...)

		cur = 1 - cur
	}

	if len(pendingTail) > 0 {
		done := make(chan struct{})
		macCh <- macJob{ct: pendingTail, done: done}
		<-done

		keystream := generateKeystreamBlock(baseNonce, counter, rounds)
		xorBytes(pendingTail, keystream[:], len(pendingTail))
		if _, err := output.Write(pendingTail); err != nil {
			return cleanup(output.status())
		}
	}

	expected := expectedTag[:]
	close(macCh)
	computedTag := <-tagCh

	if !constantTimeCompare(computedTag[:], expected) {
		return ErrAuth
	}
	return OK
}

// 32位字上的双射
func hashMsgRotate(m uint32) uint32 {
	return bits.RotateLeft32(m, 17)
}

func hashChainInj(o uint32, i int) uint32 {
	return o + bits.RotateLeft32(o, (i*3+2)&31)
}

// 首块压缩首段用 C_GF、次段用 C_ARX，ARX 压缩反之
var (
	blockConstGF = [8]uint32{
		0x6A09E667, 0xF3BCC908, 0xBB67AE85, 0x84CAA73B,
		0x3C6EF372, 0xFE94F82B, 0xA54FF53A, 0x5F1D36F1,
	}
	blockConstARX = [8]uint32{
		0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344,
		0xA4093822, 0x299F31D0, 0x082EFA98, 0xEC4E6C89,
	}
)

// 用于首块与填充块
func compressHead(state *[8]uint32, block []byte, rounds int) {
	ptr := unsafe.Pointer(&block[0])
	m0 := readUint32LE((*byte)(ptr))
	m1 := readUint32LE((*byte)(unsafe.Pointer(uintptr(ptr) + 4)))
	m2 := readUint32LE((*byte)(unsafe.Pointer(uintptr(ptr) + 8)))
	m3 := readUint32LE((*byte)(unsafe.Pointer(uintptr(ptr) + 12)))
	m4 := readUint32LE((*byte)(unsafe.Pointer(uintptr(ptr) + 16)))
	m5 := readUint32LE((*byte)(unsafe.Pointer(uintptr(ptr) + 20)))
	m6 := readUint32LE((*byte)(unsafe.Pointer(uintptr(ptr) + 24)))
	m7 := readUint32LE((*byte)(unsafe.Pointer(uintptr(ptr) + 28)))

	o0, o1, o2, o3 := state[0], state[1], state[2], state[3]
	o4, o5, o6, o7 := state[4], state[5], state[6], state[7]

	s0 := o0 + blockConstGF[0]
	s1 := o1 + blockConstGF[1]
	s2 := o2 + blockConstGF[2]
	s3 := o3 + blockConstGF[3]
	s4 := o4 + blockConstGF[4]
	s5 := o5 + blockConstGF[5]
	s6 := o6 + blockConstGF[6]
	s7 := o7 + blockConstGF[7]

	s0, s1, s2, s3 = quarterRound(s0, s1, s2, s3)
	s4, s5, s6, s7 = quarterRound(s4, s5, s6, s7)
	s0, s5, s2, s7 = quarterRound(s0, s5, s2, s7)
	s1, s4, s3, s6 = quarterRound(s1, s4, s3, s6)
	s0 += hashChainInj(o0, 0) + blockConstARX[0]
	s1 += hashChainInj(o1, 1) + blockConstARX[1]
	s2 += hashChainInj(o2, 2) + blockConstARX[2]
	s3 += hashChainInj(o3, 3) + blockConstARX[3]
	s4 += hashChainInj(o4, 4) + blockConstARX[4]
	s5 += hashChainInj(o5, 5) + blockConstARX[5]
	s6 += hashChainInj(o6, 6) + blockConstARX[6]
	s7 += hashChainInj(o7, 7) + blockConstARX[7]

	r := rounds - 1
	if r < 1 {
		r = 1
	}

	for ; r > 0; r-- {
		s0, s1, s2, s3 = quarterRound(s0, s1, s2, s3)
		s4, s5, s6, s7 = quarterRound(s4, s5, s6, s7)
		s0, s5, s2, s7 = quarterRound(s0, s5, s2, s7)
		s1, s4, s3, s6 = quarterRound(s1, s4, s3, s6)
	}

	state[0] = (s0 + m0) ^ o0
	state[1] = (s1 + m1) ^ o1
	state[2] = (s2 + m2) ^ o2
	state[3] = (s3 + m3) ^ o3
	state[4] = (s4 + m4) ^ o4
	state[5] = (s5 + m5) ^ o5
	state[6] = (s6 + m6) ^ o6
	state[7] = (s7 + m7) ^ o7
}

// 用于中间块
func compressARX(state *[8]uint32, block []byte, rounds int) {
	ptr := unsafe.Pointer(&block[0])
	m0 := readUint32LE((*byte)(ptr))
	m1 := readUint32LE((*byte)(unsafe.Pointer(uintptr(ptr) + 4)))
	m2 := readUint32LE((*byte)(unsafe.Pointer(uintptr(ptr) + 8)))
	m3 := readUint32LE((*byte)(unsafe.Pointer(uintptr(ptr) + 12)))
	m4 := readUint32LE((*byte)(unsafe.Pointer(uintptr(ptr) + 16)))
	m5 := readUint32LE((*byte)(unsafe.Pointer(uintptr(ptr) + 20)))
	m6 := readUint32LE((*byte)(unsafe.Pointer(uintptr(ptr) + 24)))
	m7 := readUint32LE((*byte)(unsafe.Pointer(uintptr(ptr) + 28)))

	o0, o1, o2, o3 := state[0], state[1], state[2], state[3]
	o4, o5, o6, o7 := state[4], state[5], state[6], state[7]

	s0 := o0 + hashMsgRotate(m0) + blockConstARX[0]
	s1 := o1 + hashMsgRotate(m1) + blockConstARX[1]
	s2 := o2 + hashMsgRotate(m2) + blockConstARX[2]
	s3 := o3 + hashMsgRotate(m3) + blockConstARX[3]
	s4 := o4 + hashMsgRotate(m4) + blockConstARX[4]
	s5 := o5 + hashMsgRotate(m5) + blockConstARX[5]
	s6 := o6 + hashMsgRotate(m6) + blockConstARX[6]
	s7 := o7 + hashMsgRotate(m7) + blockConstARX[7]

	s0, s1, s2, s3 = quarterRound(s0, s1, s2, s3)
	s4, s5, s6, s7 = quarterRound(s4, s5, s6, s7)
	s0, s5, s2, s7 = quarterRound(s0, s5, s2, s7)
	s1, s4, s3, s6 = quarterRound(s1, s4, s3, s6)
	s0 += hashChainInj(o0, 0) + blockConstGF[0]
	s1 += hashChainInj(o1, 1) + blockConstGF[1]
	s2 += hashChainInj(o2, 2) + blockConstGF[2]
	s3 += hashChainInj(o3, 3) + blockConstGF[3]
	s4 += hashChainInj(o4, 4) + blockConstGF[4]
	s5 += hashChainInj(o5, 5) + blockConstGF[5]
	s6 += hashChainInj(o6, 6) + blockConstGF[6]
	s7 += hashChainInj(o7, 7) + blockConstGF[7]

	r := rounds - 1
	if r < 1 {
		r = 1
	}

	for ; r > 0; r-- {
		s0, s1, s2, s3 = quarterRound(s0, s1, s2, s3)
		s4, s5, s6, s7 = quarterRound(s4, s5, s6, s7)
		s0, s5, s2, s7 = quarterRound(s0, s5, s2, s7)
		s1, s4, s3, s6 = quarterRound(s1, s4, s3, s6)
	}

	state[0] = (s0 + m0) ^ o0
	state[1] = (s1 + m1) ^ o1
	state[2] = (s2 + m2) ^ o2
	state[3] = (s3 + m3) ^ o3
	state[4] = (s4 + m4) ^ o4
	state[5] = (s5 + m5) ^ o5
	state[6] = (s6 + m6) ^ o6
	state[7] = (s7 + m7) ^ o7
}

func hashWithState(initialState [8]uint32, input io.Reader, rounds int, out []byte) Status {
	state := initialState
	normRounds := normalizeRounds(rounds)

	buf := bufferPool.Get().([]byte)
	defer bufferPool.Put(buf)
	buffer := buf[:BUFFER_SIZE]

	var pending [2 * BLOCK_SIZE]byte
	pendingLen := 0
	totalBytes := uint64(0)
	isFirstBlock := true

	for {
		n, err := input.Read(buffer)
		if err != nil && err != io.EOF {
			return ErrIO
		}
		if n == 0 && err == io.EOF {
			break
		}
		totalBytes += uint64(n)

		src := buffer[:n]

		if pendingLen > 0 {
			need := BLOCK_SIZE - pendingLen
			if len(src) >= need {
				copy(pending[pendingLen:], src[:need])
				if isFirstBlock {
					compressHead(&state, pending[:BLOCK_SIZE], normRounds)
					isFirstBlock = false
				} else {
					compressARX(&state, pending[:BLOCK_SIZE], normRounds)
				}
				pendingLen = 0
				src = src[need:]
			} else {
				copy(pending[pendingLen:], src)
				pendingLen += len(src)
				src = src[len(src):]
			}
		}

		if len(src) >= BLOCK_SIZE && isFirstBlock {
			compressHead(&state, src[:BLOCK_SIZE], normRounds)
			isFirstBlock = false
			src = src[BLOCK_SIZE:]
		}

		for len(src) >= BLOCK_SIZE {
			compressARX(&state, src[:BLOCK_SIZE], normRounds)
			src = src[BLOCK_SIZE:]
		}

		if len(src) > 0 {
			copy(pending[:], src)
			pendingLen = len(src)
		}
	}

	totalBits := totalBytes * 8
	pending[pendingLen] = 0x80
	pendingLen++
	pad := (BLOCK_SIZE - (pendingLen+8)%BLOCK_SIZE) % BLOCK_SIZE
	for i := 0; i < pad; i++ {
		pending[pendingLen] = 0
		pendingLen++
	}
	binary.LittleEndian.PutUint64(pending[pendingLen:], totalBits)
	pendingLen += 8

	for i := 0; i < pendingLen; i += BLOCK_SIZE {
		compressHead(&state, pending[i:i+BLOCK_SIZE], normRounds)
	}

	finalRounds := normRounds
	finalState := state
	// normRounds 已归一化
	for r := 0; r < finalRounds; r++ {
		swirlRoundInPlace(&finalState)
	}
	for i := 0; i < 8; i++ {
		finalState[i] += state[i]
	}
	stateToBytesWithBuffer(finalState, out)
	return OK
}

// ipad/opad 作为哈希首个数据块参与压缩
func hmacBytes(key, data []byte, rounds int, out []byte) Status {
	if len(out) < BLOCK_SIZE {
		return ErrParam
	}

	ipad, opad, st := prepareHmacPads(key, rounds)
	if st != OK {
		return st
	}

	innerInput := make([]byte, 0, BLOCK_SIZE+len(data))
	innerInput = append(innerInput, ipad[:]...)
	innerInput = append(innerInput, data...)
	var innerHash [BLOCK_SIZE]byte
	if st := hashWithState(cachedFixedState, bytes.NewReader(innerInput), rounds, innerHash[:]); st != OK {
		return st
	}

	outerInput := make([]byte, 0, 2*BLOCK_SIZE)
	outerInput = append(outerInput, opad[:]...)
	outerInput = append(outerInput, innerHash[:]...)
	return hashWithState(cachedFixedState, bytes.NewReader(outerInput), rounds, out)
}

// 供 PBKDF2 迭代复用，超长密钥只哈希一次
func hmacBytesWithPads(ipad, opad *[BLOCK_SIZE]byte, data []byte, rounds int, out []byte) Status {
	if len(out) < BLOCK_SIZE {
		return ErrParam
	}
	normalizedRounds := normalizeRounds(rounds)

	inner := newHashStateWithRounds(normalizedRounds)
	inner.write(ipad[:])
	inner.write(data)
	innerHash := inner.sum()

	outer := newHashStateWithRounds(normalizedRounds)
	outer.write(opad[:])
	outer.write(innerHash)
	copy(out[:BLOCK_SIZE], outer.sum())
	return OK
}

func hmacStream(key []byte, data io.Reader, rounds int, out []byte) Status {
	if len(out) < BLOCK_SIZE {
		return ErrParam
	}

	ipad, opad, st := prepareHmacPads(key, rounds)
	if st != OK {
		return st
	}

	innerReader := io.MultiReader(bytes.NewReader(ipad[:]), data)
	var innerHash [BLOCK_SIZE]byte
	if st := hashWithState(cachedFixedState, innerReader, rounds, innerHash[:]); st != OK {
		return st
	}

	outerReader := io.MultiReader(bytes.NewReader(opad[:]), bytes.NewReader(innerHash[:]))
	return hashWithState(cachedFixedState, outerReader, rounds, out)
}

// 基于 RFC 5869
func hkdfBytes(masterKey, salt, info []byte, length int, rounds int) ([]byte, Status) {
	if length <= 0 || length > 255*BLOCK_SIZE {
		return nil, ErrParam
	}

	if len(salt) == 0 {
		salt = make([]byte, BLOCK_SIZE)
	}
	if len(salt) != BLOCK_SIZE {
		hashedSalt := make([]byte, BLOCK_SIZE)
		if st := hashWithState(cachedFixedState, bytes.NewReader(salt), rounds, hashedSalt); st != OK {
			return nil, st
		}
		salt = hashedSalt
	}

	prk := make([]byte, BLOCK_SIZE)
	if st := hmacBytes(salt, masterKey, rounds, prk); st != OK {
		return nil, st
	}
	defer clearBuffer(prk)

	numBlocks := (length + BLOCK_SIZE - 1) / BLOCK_SIZE
	output := make([]byte, length)
	pos := 0
	var prevBlock [BLOCK_SIZE]byte
	var currentBlock [BLOCK_SIZE]byte

	for i := 1; i <= numBlocks; i++ {
		blockInput := make([]byte, 0, len(info)+1+BLOCK_SIZE)
		if i == 1 {
			blockInput = append(blockInput, info...)
			blockInput = append(blockInput, byte(i))
		} else {
			blockInput = append(blockInput, prevBlock[:]...)
			blockInput = append(blockInput, info...)
			blockInput = append(blockInput, byte(i))
		}

		if st := hmacBytes(prk, blockInput, rounds, currentBlock[:]); st != OK {
			return nil, st
		}

		copy(output[pos:], currentBlock[:])
		pos += BLOCK_SIZE
		copy(prevBlock[:], currentBlock[:])
	}

	return output, OK
}

// 基于 RFC 2898
func pbkdf2Bytes(password, salt []byte, iterations int, out []byte, rounds int) Status {
	if iterations <= 0 {
		return ErrParam
	}
	keyLength := len(out)
	if keyLength <= 0 {
		return ErrParam
	}

	numBlocks := (keyLength + BLOCK_SIZE - 1) / BLOCK_SIZE
	pos := 0

	ipad, opad, st := prepareHmacPads(password, rounds)
	if st != OK {
		return st
	}

	var u [BLOCK_SIZE]byte
	var f [BLOCK_SIZE]byte

	defer func() {
		for k := range u {
			u[k] = 0
		}
		for k := range f {
			f[k] = 0
		}
		for k := range ipad {
			ipad[k] = 0
			opad[k] = 0
		}
	}()

	for i := 1; i <= numBlocks; i++ {
		blockInput := make([]byte, len(salt)+4)
		copy(blockInput, salt)
		binary.LittleEndian.PutUint32(blockInput[len(salt):], uint32(i))

		if st := hmacBytesWithPads(&ipad, &opad, blockInput, rounds, u[:]); st != OK {
			return st
		}

		copy(f[:], u[:])

		for j := 1; j < iterations; j++ {
			if st := hmacBytesWithPads(&ipad, &opad, u[:], rounds, u[:]); st != OK {
				return st
			}
			for k := 0; k < BLOCK_SIZE; k++ {
				f[k] ^= u[k]
			}
		}

		copyLen := BLOCK_SIZE
		if pos+copyLen > keyLength {
			copyLen = keyLength - pos
		}
		copy(out[pos:], f[:copyLen])
		pos += copyLen
	}

	return OK
}

// Hash 计算哈希值（256位摘要）
func Hash(in *Source, rounds int, out *[32]byte) Status {
	r := newSrcReader(in)
	digest := make([]byte, BLOCK_SIZE)
	st := hashWithState(cachedFixedState, r, rounds, digest)
	if st != OK {
		return st
	}
	if st = r.status(); st != OK {
		return st
	}
	copy(out[:], digest)
	return OK
}

// MAC 输出 HMAC 的前 outLen 字节
func MAC(key []byte, msg *Source, out *Sink, outLen uint64, rounds int) Status {
	if outLen == 0 || outLen > BLOCK_SIZE {
		return ErrParam
	}
	w := newSinkW(out)
	if w.st != OK {
		return w.st
	}
	full := make([]byte, BLOCK_SIZE)
	r := newSrcReader(msg)
	if st := hmacStream(key, r, rounds, full); st != OK {
		return st
	}
	if st := r.status(); st != OK {
		return st
	}
	n := int(outLen)
	if _, err := w.Write(full[:n]); err != nil {
		return w.status()
	}
	return OK
}

// MACVerify 常数时间验证 MAC
func MACVerify(key []byte, msg *Source, tag []byte, rounds int) Status {
	if len(tag) == 0 || len(tag) > BLOCK_SIZE {
		return ErrParam
	}
	full := make([]byte, BLOCK_SIZE)
	r := newSrcReader(msg)
	if st := hmacStream(key, r, rounds, full); st != OK {
		return st
	}
	if st := r.status(); st != OK {
		return st
	}
	if constantTimeCompare(full[:len(tag)], tag) {
		return OK
	}
	return ErrAuth
}

// HMAC 计算 32 字节认证码
func HMAC(key []byte, msg *Source, out *[32]byte, rounds int) Status {
	r := newSrcReader(msg)
	digest := make([]byte, BLOCK_SIZE)
	if st := hmacStream(key, r, rounds, digest); st != OK {
		return st
	}
	if st := r.status(); st != OK {
		return st
	}
	copy(out[:], digest)
	return OK
}

// HKDF 密钥派生，流源需 TotalLen 已知
func HKDF(ikm, salt, info *Source, out *Sink, outLen uint64, rounds int) Status {
	length, st := lengthToInt(outLen)
	if st != OK {
		return st
	}
	w := newSinkW(out)
	if w.st != OK {
		return w.st
	}

	ikmBytes, st := sourceAll(ikm)
	if st != OK {
		return st
	}
	saltBytes, st := sourceAll(salt)
	if st != OK {
		return st
	}
	infoBytes, st := sourceAll(info)
	if st != OK {
		return st
	}

	derived, st := hkdfBytes(ikmBytes, saltBytes, infoBytes, length, rounds)
	if st != OK {
		return st
	}
	if _, err := w.Write(derived); err != nil {
		return w.status()
	}
	return OK
}

// PBKDF2 密钥派生
func PBKDF2(password, salt []byte, iterations int, out *Sink, outLen uint64, rounds int) Status {
	length, st := lengthToInt(outLen)
	if st != OK {
		return st
	}
	w := newSinkW(out)
	if w.st != OK {
		return w.st
	}
	derived := make([]byte, length)
	if st := pbkdf2Bytes(password, salt, iterations, derived, rounds); st != OK {
		return st
	}
	if _, err := w.Write(derived); err != nil {
		return w.status()
	}
	return OK
}

// Crypt 加解密同一函数
func Crypt(key, nonce []byte, in *Source, out *Sink, rounds int) Status {
	if st := validateKeyAndNonce(key, nonce); st != OK {
		return st
	}
	w := newSinkW(out)
	if w.st != OK {
		return w.st
	}
	if in != nil && in.Data != nil {
		data := make([]byte, len(in.Data))
		copy(data, in.Data)
		if st := ctrProcess(key, nonce, data, rounds); st != OK {
			return st
		}
		if _, err := w.Write(data); err != nil {
			return w.status()
		}
		return OK
	}
	r := newSrcReader(in)
	if st := ctrStream(key, rounds, r, w, nonce); st != OK {
		return st
	}
	if st := r.status(); st != OK {
		return st
	}
	return w.status()
}

// AEADEncrypt AEAD认证加密
func AEADEncrypt(key, nonce []byte, ad, in *Source, out *Sink, tag *[16]byte, rounds int) Status {
	w := newSinkW(out)
	if w.st != OK {
		return w.st
	}
	adBytes, st := sourceAll(ad)
	if st != OK {
		return st
	}
	r := newSrcReader(in)
	t, st := aeadEncryptInto(key, nonce, r, w, adBytes, rounds)
	if st != OK {
		return st
	}
	if st = r.status(); st != OK {
		return st
	}
	if st = w.status(); st != OK {
		return st
	}
	if tag != nil {
		*tag = t
	}
	return OK
}

// AEADDecrypt 内存路径先验签再输出
func AEADDecrypt(key, nonce []byte, ad, in *Source, out *Sink, tag *[16]byte, rounds int) Status {
	if tag == nil {
		return ErrParam
	}
	w := newSinkW(out)
	if w.st != OK {
		return w.st
	}
	adBytes, st := sourceAll(ad)
	if st != OK {
		return st
	}

	if in != nil && in.Data != nil && out != nil && out.Data != nil && len(in.Data) <= InlineLimit {
		if st := validateKeyAndNonce(key, nonce); st != OK {
			return st
		}
		encryptionKey, authKey, st := deriveKeys(key, nonce, rounds)
		if st != OK {
			return st
		}
		defer clearBuffer(encryptionKey)
		defer clearBuffer(authKey)
		ipad, opad, st := prepareHmacPads(authKey, rounds)
		if st != OK {
			return st
		}
		computed := aeadComputeTag(authKey, ipad[:], opad[:], adBytes, in.Data, rounds)
		if !constantTimeCompare(computed[:], tag[:]) {
			clearBuffer(out.Data)
			return ErrAuth
		}
		buf := make([]byte, len(in.Data))
		copy(buf, in.Data)
		if st := ctrProcess(encryptionKey, nonce, buf, rounds); st != OK {
			return st
		}
		if _, err := w.Write(buf); err != nil {
			return w.status()
		}
		return OK
	}

	r := newSrcReader(in)
	if st := aeadDecryptFrom(key, nonce, r, w, adBytes, *tag, rounds); st != OK {
		return st
	}
	if st = r.status(); st != OK {
		return st
	}
	return w.status()
}

// 前半 K_mac，后半 K_enc
func splitSIVKey(key []byte) (macKey, encKey []byte, st Status) {
	if len(key) != SIV_KEY_SIZE {
		return nil, nil, ErrParam
	}
	macKey = make([]byte, KEY_SIZE)
	encKey = make([]byte, KEY_SIZE)
	copy(macKey, key[:KEY_SIZE])
	copy(encKey, key[KEY_SIZE:])
	return macKey, encKey, OK
}

// 输入编码为 [len(AAD) LE64] || AAD || 明文
func computeSIVV(macKey, additionalData, plaintext []byte, rounds int) ([]byte, Status) {
	input := make([]byte, 0, 8+len(additionalData)+len(plaintext))
	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(additionalData)))
	input = append(input, lenBuf[:]...)
	input = append(input, additionalData...)
	input = append(input, plaintext...)

	fullMac := make([]byte, BLOCK_SIZE)
	if st := hmacBytes(macKey, input, rounds, fullMac); st != OK {
		return nil, st
	}
	v := make([]byte, NONCE_SIZE)
	copy(v, fullMac[:NONCE_SIZE])
	clearBuffer(fullMac)
	return v, OK
}

// SIVEncrypt 输出 V || CTR密文，需两遍处理
func SIVEncrypt(key []byte, ad, in *Source, out *Sink, rounds int) Status {
	macKey, encKey, st := splitSIVKey(key)
	if st != OK {
		return st
	}
	defer clearBuffer(macKey)
	defer clearBuffer(encKey)

	w := newSinkW(out)
	if w.st != OK {
		return w.st
	}
	plaintext, st := sourceAll(in)
	if st != OK {
		return st
	}
	adBytes, st := sourceAll(ad)
	if st != OK {
		return st
	}

	v, st := computeSIVV(macKey, adBytes, plaintext, rounds)
	if st != OK {
		return st
	}
	defer clearBuffer(v)

	if _, err := w.Write(v); err != nil {
		return w.status()
	}

	ciphertext := make([]byte, len(plaintext))
	copy(ciphertext, plaintext)
	if st := ctrProcess(encKey, v, ciphertext, rounds); st != OK {
		return st
	}
	if _, err := w.Write(ciphertext); err != nil {
		return w.status()
	}
	return OK
}

// SIVDecrypt SIV 认证解密
func SIVDecrypt(key []byte, ad, in *Source, out *Sink, rounds int) Status {
	macKey, encKey, st := splitSIVKey(key)
	if st != OK {
		return st
	}
	defer clearBuffer(macKey)
	defer clearBuffer(encKey)

	w := newSinkW(out)
	if w.st != OK {
		return w.st
	}
	data, st := sourceAll(in)
	if st != OK {
		return st
	}
	adBytes, st := sourceAll(ad)
	if st != OK {
		return st
	}

	if len(data) < NONCE_SIZE {
		return ErrParam
	}
	v := make([]byte, NONCE_SIZE)
	copy(v, data[:NONCE_SIZE])
	defer clearBuffer(v)

	plaintext := make([]byte, len(data)-NONCE_SIZE)
	copy(plaintext, data[NONCE_SIZE:])

	if st := ctrProcess(encKey, v, plaintext, rounds); st != OK {
		return st
	}

	vPrime, st := computeSIVV(macKey, adBytes, plaintext, rounds)
	if st != OK {
		return st
	}
	defer clearBuffer(vPrime)

	if !constantTimeCompare(v, vPrime) {
		clearBuffer(plaintext)
		return ErrAuth
	}

	if _, err := w.Write(plaintext); err != nil {
		return w.status()
	}
	return OK
}

// CBCEncrypt CBC模式加密（PKCS7填充）
func CBCEncrypt(key, iv []byte, in *Source, out *Sink, rounds int) Status {
	if st := validateKey(key); st != OK {
		return st
	}
	if len(iv) != BLOCK_SIZE {
		return ErrParam
	}
	w := newSinkW(out)
	if w.st != OK {
		return w.st
	}
	plaintext, st := sourceAll(in)
	if st != OK {
		return st
	}
	padded := pkcs7Pad(plaintext, BLOCK_SIZE)
	ciphertext := make([]byte, len(padded))
	if st := cbcEncryptInto(key, iv, padded, ciphertext, rounds); st != OK {
		return st
	}
	if _, err := w.Write(ciphertext); err != nil {
		return w.status()
	}
	return OK
}

// CBCDecrypt CBC模式解密（PKCS7去填充）
func CBCDecrypt(key, iv []byte, in *Source, out *Sink, rounds int) Status {
	if st := validateKey(key); st != OK {
		return st
	}
	if len(iv) != BLOCK_SIZE {
		return ErrParam
	}
	w := newSinkW(out)
	if w.st != OK {
		return w.st
	}
	ciphertext, st := sourceAll(in)
	if st != OK {
		return st
	}
	plaintext, st := cbcDecryptInto(key, iv, ciphertext, rounds)
	if st != OK {
		return st
	}
	if _, err := w.Write(plaintext); err != nil {
		return w.status()
	}
	return OK
}

// XTSEncrypt XTS模式加密
func XTSEncrypt(key1, key2 []byte, sectorNum uint64, plaintext, ciphertext []byte, rounds int) Status {
	return xtsEncryptInto(key1, key2, sectorNum, plaintext, ciphertext, rounds)
}

// XTSDecrypt XTS模式解密
func XTSDecrypt(key1, key2 []byte, sectorNum uint64, ciphertext, plaintext []byte, rounds int) Status {
	return xtsDecryptInto(key1, key2, sectorNum, ciphertext, plaintext, rounds)
}

// RandomBytes 生成密码学安全随机字节写入 out
func RandomBytes(out *Sink, n uint64) Status {
	if n == 0 {
		return OK
	}
	w := newSinkW(out)
	if w.st != OK {
		return w.st
	}
	const chunkSize = 64 << 10
	remaining := n
	for remaining > 0 {
		nChunk := remaining
		if nChunk > chunkSize {
			nChunk = chunkSize
		}
		buf, st := randomBytes(int(nChunk))
		if st != OK {
			return st
		}
		if _, err := w.Write(buf); err != nil {
			return w.status()
		}
		clearBuffer(buf)
		remaining -= nChunk
	}
	return OK
}

// RandomNonce 生成标准长度随机 Nonce
func RandomNonce(out *[24]byte) Status {
	if out == nil {
		return ErrParam
	}
	buf, st := randomBytes(NONCE_SIZE)
	if st != OK {
		return st
	}
	copy(out[:], buf)
	clearBuffer(buf)
	return OK
}

// HealthTestResult 健康检测结果
type HealthTestResult struct {
	KatPassed              bool   // KAT 测试是否通过
	ContinuousRepeatPassed bool   // 连续输出重复检测是否通过
	Detail                 string // 检测详细信息（KAT 与连续输出重复检测合并）
}

// Zeroize 安全清零
func Zeroize(p []byte) {
	clearBuffer(p)
}
func quarterRoundInverse(a, b, c, d uint32) (uint32, uint32, uint32, uint32) {
	b = bits.RotateLeft32(b, -7)
	b ^= c
	c -= d
	d = bits.RotateLeft32(d, -8)
	d ^= a
	a -= b
	b = bits.RotateLeft32(b, -12)
	b ^= c
	c -= d
	d = bits.RotateLeft32(d, -16)
	d ^= a
	a -= b
	return a, b, c, d
}

func applySwirlRoundsInverse(state *[8]uint32, rounds int) {
	rounds = normalizeRounds(rounds)
	s0, s1, s2, s3 := state[0], state[1], state[2], state[3]
	s4, s5, s6, s7 := state[4], state[5], state[6], state[7]

	for ; rounds > 0; rounds-- {
		s1, s4, s3, s6 = quarterRoundInverse(s1, s4, s3, s6)
		s0, s5, s2, s7 = quarterRoundInverse(s0, s5, s2, s7)
		s4, s5, s6, s7 = quarterRoundInverse(s4, s5, s6, s7)
		s0, s1, s2, s3 = quarterRoundInverse(s0, s1, s2, s3)
	}

	state[0], state[1], state[2], state[3] = s0, s1, s2, s3
	state[4], state[5], state[6], state[7] = s4, s5, s6, s7
}

// Even-Mansour 结构的 K1/K2
func deriveBlockKeys(masterKey []byte, rounds int) (k1, k2 [BLOCK_SIZE]byte, st Status) {
	if st := validateKey(masterKey); st != OK {
		return k1, k2, st
	}
	normalizedRounds := normalizeRounds(rounds)
	k1Bytes, st := hkdfBytes(masterKey, nil, []byte("block-k1"), BLOCK_SIZE, normalizedRounds)
	if st != OK {
		return k1, k2, st
	}
	k2Bytes, st := hkdfBytes(masterKey, nil, []byte("block-k2"), BLOCK_SIZE, normalizedRounds)
	if st != OK {
		clearBuffer(k1Bytes)
		return k1, k2, st
	}
	copy(k1[:], k1Bytes)
	copy(k2[:], k2Bytes)
	clearBuffer(k1Bytes)
	clearBuffer(k2Bytes)
	return k1, k2, OK
}

func blockEncryptWithKeysState(plaintext []byte, k1State, k2State *[8]uint32, rounds int, out []byte) {
	state := keyToState(plaintext)
	for i := 0; i < 8; i++ {
		state[i] ^= k1State[i]
	}

	applySwirlRounds(&state, rounds)

	for i := 0; i < 8; i++ {
		writeUint32LE(&out[i*4], state[i]^k2State[i])
	}
}

func blockDecryptWithKeysState(ciphertext []byte, k1State, k2State *[8]uint32, rounds int, out []byte) {
	state := keyToState(ciphertext)
	for i := 0; i < 8; i++ {
		state[i] ^= k2State[i]
	}

	applySwirlRoundsInverse(&state, rounds)

	for i := 0; i < 8; i++ {
		writeUint32LE(&out[i*4], state[i]^k1State[i])
	}
}

func keyToStateBytes(key []byte) [8]uint32 {
	var st [8]uint32
	for i := 0; i < 8; i++ {
		st[i] = readUint32LE(&key[i*4])
	}
	return st
}

func blockEncryptWithKeys(plaintext []byte, k1, k2 *[BLOCK_SIZE]byte, rounds int) [BLOCK_SIZE]byte {
	var out [BLOCK_SIZE]byte
	k1State := keyToStateBytes(k1[:])
	k2State := keyToStateBytes(k2[:])
	blockEncryptWithKeysState(plaintext, &k1State, &k2State, rounds, out[:])
	return out
}

func blockDecryptWithKeys(ciphertext []byte, k1, k2 *[BLOCK_SIZE]byte, rounds int) [BLOCK_SIZE]byte {
	var out [BLOCK_SIZE]byte
	k1State := keyToStateBytes(k1[:])
	k2State := keyToStateBytes(k2[:])
	blockDecryptWithKeysState(ciphertext, &k1State, &k2State, rounds, out[:])
	return out
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padLen := blockSize - len(data)%blockSize
	padded := make([]byte, len(data)+padLen)
	copy(padded, data)
	for i := len(data); i < len(padded); i++ {
		padded[i] = byte(padLen)
	}
	return padded
}

// 常数时间实现，防止时序侧信道
func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, fmt.Errorf("数据长度无效")
	}
	padLen := int(data[len(data)-1])
	// 常数时间条件：padLen ∈ [1, blockSize]
	bad := 0
	if padLen == 0 || padLen > blockSize {
		bad = 1
	}
	diff := 0
	for i := len(data) - blockSize; i < len(data); i++ {
		inPadRange := 0
		if i >= len(data)-padLen {
			inPadRange = 1
		}
		diff |= inPadRange & (int(data[i]) ^ padLen)
	}
	if (bad | diff) != 0 {
		return nil, errPadding
	}
	return data[:len(data)-padLen], nil
}

func cbcEncryptInto(key, iv, padded, ciphertext []byte, rounds int) Status {
	k1, k2, st := deriveBlockKeys(key, rounds)
	if st != OK {
		return st
	}
	defer func() {
		clearBuffer(k1[:])
		clearBuffer(k2[:])
	}()

	k1State := keyToStateBytes(k1[:])
	k2State := keyToStateBytes(k2[:])

	var prevBlock [BLOCK_SIZE]byte
	copy(prevBlock[:], iv)

	for i := 0; i < len(padded); i += BLOCK_SIZE {
		var block [BLOCK_SIZE]byte
		copy(block[:], padded[i:i+BLOCK_SIZE])

		for j := 0; j < BLOCK_SIZE; j++ {
			block[j] ^= prevBlock[j]
		}

		blockEncryptWithKeysState(block[:], &k1State, &k2State, rounds, ciphertext[i:i+BLOCK_SIZE])
		copy(prevBlock[:], ciphertext[i:i+BLOCK_SIZE])
	}

	return OK
}

// 不含 CBC 链前块异或，可并行
func cbcDecryptBlocks(ciphertext, out []byte, k1, k2 *[BLOCK_SIZE]byte, rounds int, startBlock, endBlock int) {
	k1State := keyToStateBytes(k1[:])
	k2State := keyToStateBytes(k2[:])
	for i := startBlock; i < endBlock; i++ {
		offset := i * BLOCK_SIZE
		blockDecryptWithKeysState(ciphertext[offset:offset+BLOCK_SIZE], &k1State, &k2State, rounds,
			out[offset:offset+BLOCK_SIZE])
	}
}

func cbcDecryptInto(key, iv, ciphertext []byte, rounds int) ([]byte, Status) {
	if len(ciphertext)%BLOCK_SIZE != 0 {
		return nil, ErrParam
	}

	k1, k2, st := deriveBlockKeys(key, rounds)
	if st != OK {
		return nil, st
	}
	defer func() {
		clearBuffer(k1[:])
		clearBuffer(k2[:])
	}()

	numBlocks := len(ciphertext) / BLOCK_SIZE
	decrypted := make([]byte, len(ciphertext))

	workers := getOptimalWorkerCount(len(ciphertext))
	if workers > 1 && numBlocks >= workers*4 {
		blocksPerWorker := (numBlocks + workers - 1) / workers
		var wg sync.WaitGroup
		wg.Add(workers)

		for w := 0; w < workers; w++ {
			startBlock := w * blocksPerWorker
			endBlock := startBlock + blocksPerWorker
			if endBlock > numBlocks {
				endBlock = numBlocks
			}
			if startBlock >= numBlocks {
				wg.Done()
				continue
			}

			go func(startIdx, endIdx int) {
				defer wg.Done()
				cbcDecryptBlocks(ciphertext, decrypted, &k1, &k2, rounds, startIdx, endIdx)
			}(startBlock, endBlock)
		}

		wg.Wait()
	} else {
		cbcDecryptBlocks(ciphertext, decrypted, &k1, &k2, rounds, 0, numBlocks)
	}

	prevBlock := iv
	for i := 0; i < numBlocks; i++ {
		offset := i * BLOCK_SIZE
		for j := 0; j < BLOCK_SIZE; j++ {
			decrypted[offset+j] ^= prevBlock[j]
		}
		prevBlock = ciphertext[offset : offset+BLOCK_SIZE]
	}

	unpadded, err := pkcs7Unpad(decrypted, BLOCK_SIZE)
	if err != nil {
		return nil, ErrAuth
	}
	return unpadded, OK
}

func generateXTSTweakWithKeys(sectorNum uint64, k1, k2 *[BLOCK_SIZE]byte, rounds int) [BLOCK_SIZE]byte {
	var tweak [BLOCK_SIZE]byte
	binary.LittleEndian.PutUint64(tweak[:8], sectorNum)
	return blockEncryptWithKeys(tweak[:], k1, k2, rounds)
}

func precomputeTweaks(initialTweak [BLOCK_SIZE]byte, numBlocks int) [][BLOCK_SIZE]byte {
	tweaks := make([][BLOCK_SIZE]byte, numBlocks)
	if numBlocks > 0 {
		tweaks[0] = initialTweak
		for i := 1; i < numBlocks; i++ {
			tweaks[i] = tweaks[i-1]
			gf256Mul(&tweaks[i])
		}
	}
	return tweaks
}

// tweak 已预计算，可并行
func xtsTransformBlocks(in, out []byte, tweaks [][BLOCK_SIZE]byte, k1, k2 *[BLOCK_SIZE]byte, rounds int, decrypt bool, startBlock, endBlock int) {
	k1State := keyToStateBytes(k1[:])
	k2State := keyToStateBytes(k2[:])
	var block [BLOCK_SIZE]byte
	for i := startBlock; i < endBlock; i++ {
		offset := i * BLOCK_SIZE
		copy(block[:], in[offset:offset+BLOCK_SIZE])
		for j := 0; j < BLOCK_SIZE; j++ {
			block[j] ^= tweaks[i][j]
		}
		if decrypt {
			blockDecryptWithKeysState(block[:], &k1State, &k2State, rounds, block[:])
		} else {
			blockEncryptWithKeysState(block[:], &k1State, &k2State, rounds, block[:])
		}
		for j := 0; j < BLOCK_SIZE; j++ {
			out[offset+j] = block[j] ^ tweaks[i][j]
		}
	}
}

// 约化多项式 x^256 + x^10 + x^5 + x^2 + 1
func gf256Mul(tweak *[BLOCK_SIZE]byte) {
	var carry uint8
	for i := 0; i < BLOCK_SIZE; i++ {
		newCarry := uint8(tweak[i] >> 7)
		tweak[i] = (tweak[i] << 1) | carry
		carry = newCarry
	}
	if carry != 0 {
		tweak[0] ^= 0x25
		tweak[1] ^= 0x04
	}
}

// 剩余块走 ciphertext stealing，方向由 decrypt 决定
func xtsRun(key1, key2 []byte, sectorNum uint64, in, out []byte, rounds int, decrypt bool) Status {
	if st := validateKey(key1); st != OK {
		return st
	}
	if st := validateKey(key2); st != OK {
		return st
	}
	if len(in) == 0 {
		return ErrParam
	}
	if len(out) != len(in) {
		return ErrBuffer
	}

	k1, k2, st := deriveBlockKeys(key1, rounds)
	if st != OK {
		return st
	}
	defer func() {
		clearBuffer(k1[:])
		clearBuffer(k2[:])
	}()

	key2K1, key2K2, st := deriveBlockKeys(key2, rounds)
	if st != OK {
		return st
	}
	defer func() {
		clearBuffer(key2K1[:])
		clearBuffer(key2K2[:])
	}()

	tweak := generateXTSTweakWithKeys(sectorNum, &key2K1, &key2K2, rounds)

	numFullBlocks := len(in) / BLOCK_SIZE
	remaining := len(in) % BLOCK_SIZE

	if remaining == 0 {
		tweaks := precomputeTweaks(tweak, numFullBlocks)

		workers := getOptimalWorkerCount(len(in))
		if workers > 1 && numFullBlocks >= workers*4 {
			blocksPerWorker := (numFullBlocks + workers - 1) / workers
			var wg sync.WaitGroup
			wg.Add(workers)

			for w := 0; w < workers; w++ {
				startBlock := w * blocksPerWorker
				endBlock := startBlock + blocksPerWorker
				if endBlock > numFullBlocks {
					endBlock = numFullBlocks
				}
				if startBlock >= numFullBlocks {
					wg.Done()
					continue
				}

				go func(startIdx, endIdx int) {
					defer wg.Done()
					xtsTransformBlocks(in, out, tweaks, &k1, &k2, rounds, decrypt, startIdx, endIdx)
				}(startBlock, endBlock)
			}

			wg.Wait()
		} else {
			xtsTransformBlocks(in, out, tweaks, &k1, &k2, rounds, decrypt, 0, numFullBlocks)
		}
		return OK
	}

	if numFullBlocks < 1 {
		return ErrParam
	}

	parallelBlocks := numFullBlocks - 1
	tweaks := precomputeTweaks(tweak, parallelBlocks)

	workers := getOptimalWorkerCount(parallelBlocks * BLOCK_SIZE)
	if workers > 1 && parallelBlocks >= workers*4 {
		blocksPerWorker := (parallelBlocks + workers - 1) / workers
		var wg sync.WaitGroup
		wg.Add(workers)

		for w := 0; w < workers; w++ {
			startBlock := w * blocksPerWorker
			endBlock := startBlock + blocksPerWorker
			if endBlock > parallelBlocks {
				endBlock = parallelBlocks
			}
			if startBlock >= parallelBlocks {
				wg.Done()
				continue
			}

			go func(startIdx, endIdx int) {
				defer wg.Done()
				xtsTransformBlocks(in, out, tweaks, &k1, &k2, rounds, decrypt, startIdx, endIdx)
			}(startBlock, endBlock)
		}

		wg.Wait()
	} else {
		xtsTransformBlocks(in, out, tweaks, &k1, &k2, rounds, decrypt, 0, parallelBlocks)
	}

	prevOffset := (numFullBlocks - 1) * BLOCK_SIZE
	remOffset := numFullBlocks * BLOCK_SIZE

	var prevTweak [BLOCK_SIZE]byte
	copy(prevTweak[:], tweak[:])
	for i := 0; i < parallelBlocks; i++ {
		gf256Mul(&prevTweak)
	}
	var lastTweak [BLOCK_SIZE]byte
	copy(lastTweak[:], prevTweak[:])
	gf256Mul(&lastTweak)

	if !decrypt {
		// 加密方向 ciphertext stealing：交换两块尾部
		var prevBlock [BLOCK_SIZE]byte
		copy(prevBlock[:], in[prevOffset:prevOffset+BLOCK_SIZE])

		for j := 0; j < BLOCK_SIZE; j++ {
			prevBlock[j] ^= prevTweak[j]
		}

		encryptedPrev := blockEncryptWithKeys(prevBlock[:], &k1, &k2, rounds)

		for j := 0; j < BLOCK_SIZE; j++ {
			encryptedPrev[j] ^= prevTweak[j]
		}

		var lastBlock [BLOCK_SIZE]byte
		copy(lastBlock[:], in[remOffset:remOffset+remaining])
		copy(lastBlock[remaining:], encryptedPrev[remaining:])

		for j := 0; j < BLOCK_SIZE; j++ {
			lastBlock[j] ^= lastTweak[j]
		}

		encryptedLast := blockEncryptWithKeys(lastBlock[:], &k1, &k2, rounds)

		for j := 0; j < BLOCK_SIZE; j++ {
			encryptedLast[j] ^= lastTweak[j]
		}

		copy(out[prevOffset:], encryptedLast[:])
		copy(out[remOffset:], encryptedPrev[:remaining])
		return OK
	}

	// 解密方向 ciphertext stealing：交换两块尾部
	var lastBlock [BLOCK_SIZE]byte
	copy(lastBlock[:], in[prevOffset:prevOffset+BLOCK_SIZE])

	for j := 0; j < BLOCK_SIZE; j++ {
		lastBlock[j] ^= lastTweak[j]
	}

	decryptedLast := blockDecryptWithKeys(lastBlock[:], &k1, &k2, rounds)

	for j := 0; j < BLOCK_SIZE; j++ {
		decryptedLast[j] ^= lastTweak[j]
	}

	var prevBlock [BLOCK_SIZE]byte
	copy(prevBlock[:], in[remOffset:remOffset+remaining])
	copy(prevBlock[remaining:], decryptedLast[remaining:])

	for j := 0; j < BLOCK_SIZE; j++ {
		prevBlock[j] ^= prevTweak[j]
	}

	decryptedPrev := blockDecryptWithKeys(prevBlock[:], &k1, &k2, rounds)

	for j := 0; j < BLOCK_SIZE; j++ {
		decryptedPrev[j] ^= prevTweak[j]
	}

	copy(out[prevOffset:], decryptedPrev[:])
	copy(out[remOffset:], decryptedLast[:remaining])
	return OK
}

func xtsEncryptInto(key1, key2 []byte, sectorNum uint64, plaintext, ciphertext []byte, rounds int) Status {
	return xtsRun(key1, key2, sectorNum, plaintext, ciphertext, rounds, false)
}

func xtsDecryptInto(key1, key2 []byte, sectorNum uint64, ciphertext, plaintext []byte, rounds int) Status {
	return xtsRun(key1, key2, sectorNum, ciphertext, plaintext, rounds, true)
}

// 缓冲区池
var bufferPool = sync.Pool{
	New: func() interface{} {
		return make([]byte, BUFFER_SIZE)
	},
}

// 解密缓冲区池
var decryptBufPool = sync.Pool{
	New: func() interface{} {
		return make([]byte, BUFFER_SIZE)
	},
}

// pending缓冲区池
var pendingPool = sync.Pool{
	New: func() interface{} {
		return make([]byte, 0, BLOCK_SIZE+TAG_SIZE)
	},
}
