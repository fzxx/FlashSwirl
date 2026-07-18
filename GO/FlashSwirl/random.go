package FlashSwirl

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const poolSize = 512

// 每生成 100 MB 随机数后触发重播种
const reseedInterval = 100 * 1024 * 1024

// 搅拌模式：false = Hash 搅拌，true = 流加密搅拌
const stirWithStreamCipher = true

// drbgState 可拷贝，不含锁
type drbgState struct {
	pool                  [poolSize]byte
	key                   [KEY_SIZE]byte
	nonce                 [NONCE_SIZE]byte
	counter               uint64
	generatedSinceReseed  uint64
	outputSincePoolUpdate uint64
	continuousEntropy     uint64
}

// 主 DRBG 状态
var (
	masterState       drbgState
	masterMu          sync.Mutex
	masterInitialized uint32
)

// NIST SP 800-90A 要求
func runStartupKAT() bool {
	var testState drbgState
	for i := 0; i < poolSize; i++ {
		testState.pool[i] = byte(i)
	}
	savedPool := make([]byte, poolSize)
	copy(savedPool, testState.pool[:])

	stirPoolWithHash(&testState)
	poolChanged := !bytes.Equal(savedPool, testState.pool[:])
	if !poolChanged {
		return false
	}

	deriveKeyNonceFromPool(&testState)

	out1 := make([]byte, 64)
	out2 := make([]byte, 64)
	internalRandomBytesLocked(&testState, out1)
	internalRandomBytesLocked(&testState, out2)

	if bytes.Equal(out1, out2) {
		return false
	}
	allZero := true
	for _, b := range out1 {
		if b != 0 {
			allZero = false
			break
		}
	}
	return !allZero
}

// NIST SP 800-90A 健康检测
func runHealthTest(inst *rngInstance) HealthTestResult {
	var result HealthTestResult

	result.KatPassed = runStartupKAT()
	katDetail := "KAT 测试通过：Hash 搅拌正常、流加密输出非零且非重复"
	if !result.KatPassed {
		katDetail = "KAT 测试失败：Hash 搅拌或流加密功能异常"
	}

	const numTestOutputs = 10
	const outputSize = 64
	prevOutput := make([]byte, outputSize)
	curOutput := make([]byte, outputSize)

	anyRepeat := false
	repeatCount := 0

	internalRandomBytesLocked(&inst.state, prevOutput)

	for i := 1; i < numTestOutputs; i++ {
		internalRandomBytesLocked(&inst.state, curOutput)
		if bytes.Equal(prevOutput, curOutput) {
			anyRepeat = true
			repeatCount++
		}
		copy(prevOutput, curOutput)
	}

	result.ContinuousRepeatPassed = !anyRepeat
	contDetail := "连续输出重复检测通过：10 次连续输出无完全重复"
	if !result.ContinuousRepeatPassed {
		contDetail = fmt.Sprintf("连续输出重复检测失败：10 次连续输出中发现 %d 次完全重复", repeatCount)
	}
	result.Detail = katDetail + "；" + contDetail

	return result
}

// sync.Pool 缓存的实例，自带状态和锁
type rngInstance struct {
	mu          sync.Mutex
	state       drbgState
	initialized bool
	initPid     int
}

var rngPool = sync.Pool{
	New: func() interface{} {
		return &rngInstance{}
	},
}

func readHardwareTick() uint64 {
	return uint64(time.Now().UnixNano())
}

func collectJitter() uint64 {
	var delta uint64
	for i := 0; i < 30; i++ {
		t0 := readHardwareTick()
		var x int
		for j := 0; j < 15; j++ {
			x ^= j * i
		}
		runtime.Gosched()
		t1 := readHardwareTick()
		delta ^= (t1 - t0) ^ ((t1 - t0) << 11) ^ ((t1 - t0) >> 19)
	}
	return delta
}

// 系统熵源（第一重保障）
func osRandomBytes(buf []byte) error {
	_, err := rand.Read(buf)
	return err
}

// Linux /dev/hwrng，非阻塞
func readHwRand64() uint64 {
	if runtime.GOOS != "linux" {
		return 0
	}
	f, err := os.OpenFile("/dev/hwrng", os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return 0
	}
	defer f.Close()
	var buf [8]byte
	n, err := f.Read(buf[:])
	if err != nil || n != 8 {
		return 0
	}
	return binary.LittleEndian.Uint64(buf[:])
}

// 库内熵源交错采集直至填满
func collectLibraryEntropy(buf []byte) {
	if len(buf) == 0 {
		return
	}
	for i := range buf {
		buf[i] = 0
	}
	pos := 0

	writeSample := func(sample uint64) bool {
		if pos+8 > len(buf) {
			return false
		}
		buf[pos] = byte(sample)
		buf[pos+1] = byte(sample >> 8)
		buf[pos+2] = byte(sample >> 16)
		buf[pos+3] = byte(sample >> 24)
		buf[pos+4] = byte(sample >> 32)
		buf[pos+5] = byte(sample >> 40)
		buf[pos+6] = byte(sample >> 48)
		buf[pos+7] = byte(sample >> 56)
		pos += 8
		return true
	}

	// 慢速熵源

	// 大内存访问时序噪声
	{
		largeMem := make([]byte, 1024*1024)
		var jitter uint64
		for i := 0; i < len(largeMem); i += 4096 + (i % 256) {
			t0 := readHardwareTick()
			_ = largeMem[i%len(largeMem)]
			t1 := readHardwareTick()
			jitter ^= (t1 - t0) ^ ((t1 - t0) << 19) ^ ((t1 - t0) >> 7)
		}
		jitter ^= readHardwareTick()
		runtime.KeepAlive(largeMem)
		writeSample(jitter)
	}

	// CPU 缓存行时序噪声
	{
		const cacheSize = 256 * 1024 // L2 缓存大小
		cacheMem := make([]byte, cacheSize)
		var cacheJitter uint64
		for i := 0; i < cacheSize; i += 64 { // 64 字节缓存行
			t0 := readHardwareTick()
			_ = cacheMem[i]
			t1 := readHardwareTick()
			cacheJitter ^= (t1 - t0) ^ ((t1 - t0) << 17) ^ ((t1 - t0) >> 7)
		}
		cacheJitter ^= readHardwareTick()
		runtime.KeepAlive(cacheMem)
		writeSample(cacheJitter)
	}

	// 协程调度时序抖动
	{
		ch := make(chan uint64, 1)
		t0 := readHardwareTick()
		go func() {
			x := readHardwareTick()
			for j := 0; j < 50; j++ {
				x ^= x << 7
				x ^= x >> 13
				x ^= x << 17
				x ^= x >> 11
			}
			ch <- x ^ readHardwareTick()
		}()
		result := <-ch
		t1 := readHardwareTick()
		schedJitter := (t1 - t0) ^ result ^ ((t1 - t0) << 21) ^ ((t1 - t0) >> 9) ^ readHardwareTick()
		writeSample(schedJitter)
	}

	// 硬件 RNG 熵源
	{
		hwRand := readHwRand64()
		hwRand ^= readHardwareTick()
		writeSample(hwRand)
	}

	// 快速熵源
	round := uint64(0)
	for pos < len(buf) {
		round++

		// 高分辨率时间戳 + 单调计数器
		{
			t := readHardwareTick() ^ (round << 32)
			if !writeSample(t) {
				break
			}
		}

		// CPU Jitter 熵
		{
			jitter := collectJitter() ^ readHardwareTick() ^ round
			if !writeSample(jitter) {
				break
			}
		}

		// OS 调用时序抖动
		{
			t0 := readHardwareTick()
			runtime.Gosched()
			t1 := readHardwareTick()
			osJitter := (t1 - t0) ^ ((t1 - t0) << 23) ^ ((t1 - t0) >> 11) ^ readHardwareTick() ^ round
			if !writeSample(osJitter) {
				break
			}
		}

		// 堆分配时序抖动
		{
			t0 := readHardwareTick()
			p := make([]byte, 1024+int(round%256))
			p[0] = byte(t0)
			runtime.KeepAlive(p)
			t1 := readHardwareTick()
			heapJitter := (t1 - t0) ^ ((t1 - t0) << 13) ^ ((t1 - t0) >> 23) ^ readHardwareTick() ^ round
			if !writeSample(heapJitter) {
				break
			}
		}

		// 硬件 RNG 熵源
		{
			hwRand := readHwRand64()
			hwRand ^= readHardwareTick() ^ round
			if !writeSample(hwRand) {
				break
			}
		}
	}
}

func stirPoolWithHash(state *drbgState) {
	for offset := 0; offset < poolSize; offset += BLOCK_SIZE {
		var hash [BLOCK_SIZE]byte
		r := bytes.NewReader(state.pool[offset : offset+BLOCK_SIZE])
		if hashWithState(cachedFixedState, r, 20, hash[:]) == OK {
			for j := 0; j < BLOCK_SIZE && offset+j < poolSize; j++ {
				state.pool[offset+j] = byte(uint16(state.pool[offset+j]) + uint16(hash[j]))
			}
			clearBuffer(hash[:])
		}
	}
}

func stirPoolWithStream(state *drbgState) {
	ctrProcess(state.key[:], state.nonce[:], state.pool[:], 20)
}

func stirPool(state *drbgState, entropy []byte) {
	if len(entropy) > 0 {
		mixLen := len(entropy)
		if mixLen > poolSize {
			mixLen = poolSize
		}
		// 模 256 加法混入（比 XOR 更抗相关攻击）
		for i := 0; i < mixLen; i++ {
			state.pool[i] = byte(uint16(state.pool[i]) + uint16(entropy[i]))
		}
	}

	gen := state.generatedSinceReseed
	cnt := state.counter
	for i := 0; i < 8; i++ {
		state.pool[i] ^= byte(gen >> (i * 8))
		state.pool[i+8] ^= byte(cnt >> (i * 8))
	}

	if stirWithStreamCipher {
		stirPoolWithStream(state) // 快速扩散
		stirPoolWithHash(state)   // 单向保证
	} else {
		stirPoolWithHash(state)
	}
}

func deriveKeyNonceFromPool(state *drbgState) {
	salt := make([]byte, BLOCK_SIZE)
	if poolSize >= BLOCK_SIZE*2 {
		copy(salt, state.pool[poolSize-BLOCK_SIZE:])
	}
	info := []byte("FS-rng")

	derived, st := hkdfBytes(state.pool[:], salt, info, KEY_SIZE+NONCE_SIZE, 20)
	if st == OK {
		copy(state.key[:], derived)
		copy(state.nonce[:], derived[KEY_SIZE:])
		clearBuffer(derived)
	} else {
		digest1 := make([]byte, BLOCK_SIZE)
		if hashWithState(cachedFixedState, bytes.NewReader(state.pool[:BLOCK_SIZE]), 20, digest1) != OK {
			clearBuffer(digest1)
			clearBuffer(state.key[:])
			clearBuffer(state.nonce[:])
			clearBuffer(salt)
			return
		}
		digest2 := make([]byte, BLOCK_SIZE)
		if hashWithState(cachedFixedState, bytes.NewReader(digest1), 20, digest2) != OK {
			clearBuffer(digest1)
			clearBuffer(digest2)
			clearBuffer(state.key[:])
			clearBuffer(state.nonce[:])
			clearBuffer(salt)
			return
		}
		copy(state.key[:], digest1)
		copy(state.nonce[:], digest2)
		clearBuffer(digest1)
		clearBuffer(digest2)
	}
	clearBuffer(salt)
}

func reseed(state *drbgState) {
	sysEntropy := make([]byte, 32)
	err := osRandomBytes(sysEntropy)
	sysOK := err == nil

	libEntropy := make([]byte, poolSize)
	collectLibraryEntropy(libEntropy)

	// 首次初始化：清零池
	if state == &masterState && atomic.LoadUint32(&masterInitialized) == 0 {
		clearBuffer(state.pool[:])
	}

	cont := state.continuousEntropy
	for i := 0; i < 8; i++ {
		state.pool[i] ^= byte(cont >> (i * 8))
	}

	if sysOK {
		stirPool(state, sysEntropy)
	}
	for offset := 0; offset < len(libEntropy); offset += 128 {
		end := offset + 128
		if end > len(libEntropy) {
			end = len(libEntropy)
		}
		stirPool(state, libEntropy[offset:end])
	}

	deriveKeyNonceFromPool(state)

	clearBuffer(sysEntropy)
	clearBuffer(libEntropy)

	state.counter = 0
	state.generatedSinceReseed = 0
	state.outputSincePoolUpdate = 0
	state.continuousEntropy = 0
}

func deriveFromMaster(forceReseed bool) drbgState {
	masterMu.Lock()
	defer masterMu.Unlock()

	if atomic.LoadUint32(&masterInitialized) == 0 || forceReseed {
		reseed(&masterState)
		atomic.StoreUint32(&masterInitialized, 1)
	}

	s := masterState

	// 加入调用方唯一熵
	ptrHash := uint64(uintptr(unsafe.Pointer(&s)))
	timeHash := readHardwareTick()
	for i := 0; i < 8; i++ {
		s.pool[i] ^= byte(ptrHash >> (i * 8))
		s.pool[i+8] ^= byte(timeHash >> (i * 8))
	}
	deriveKeyNonceFromPool(&s)
	s.counter = 0
	s.generatedSinceReseed = 0
	s.outputSincePoolUpdate = 0
	s.continuousEntropy = 0
	return s
}

// 需已持有实例锁
func internalRandomBytesLocked(state *drbgState, out []byte) {
	// counter 异或进 nonce 前 8 字节保证 IV 唯一
	var callNonce [NONCE_SIZE]byte
	copy(callNonce[:], state.nonce[:])
	for i := 0; i < 8 && i < NONCE_SIZE; i++ {
		callNonce[i] ^= byte(state.counter >> (i * 8))
	}

	for i := range out {
		out[i] = 0
	}

	if ctrProcess(state.key[:], callNonce[:], out, 20) != OK {
		return
	}

	state.counter++
	state.generatedSinceReseed += uint64(len(out))

	var feed uint64
	for i := 0; i < len(out); i += 8 {
		var chunk uint64
		chunkLen := 8
		if len(out)-i < 8 {
			chunkLen = len(out) - i
		}
		for j := 0; j < chunkLen; j++ {
			chunk |= uint64(out[i+j]) << (j * 8)
		}
		feed ^= chunk
	}
	state.continuousEntropy ^= feed ^ readHardwareTick()

	// 64KB 正向安全更新
	state.outputSincePoolUpdate += uint64(len(out))
	if state.outputSincePoolUpdate >= 65536 {
		for i := 0; i < 8; i++ {
			state.pool[i] ^= byte(feed >> (i * 8))
		}
		stirPoolWithStream(state) // 快速扩散
		stirPoolWithHash(state)   // 单向保证
		deriveKeyNonceFromPool(state)
		state.counter = 0
		state.outputSincePoolUpdate = 0
	}

}

// sync.Pool 缓存独立 DRBG 实例降低锁竞争
func randomBytes(n int) ([]byte, Status) {
	if n <= 0 {
		return []byte{}, OK
	}

	inst := rngPool.Get().(*rngInstance)
	defer rngPool.Put(inst)

	inst.mu.Lock()
	defer inst.mu.Unlock()

	// fork 检测或首次初始化
	if inst.initialized && inst.initPid != os.Getpid() {
		inst.initialized = false
	}
	if !inst.initialized {
		inst.state = deriveFromMaster(false)
		inst.initialized = true
		inst.initPid = os.Getpid()
	}

	if inst.state.generatedSinceReseed+uint64(n) >= reseedInterval {
		inst.state = deriveFromMaster(true)
		inst.initPid = os.Getpid()
	}

	out := make([]byte, n)
	internalRandomBytesLocked(&inst.state, out)

	const chunkSize = 4096
	var sysBuf [chunkSize]byte
	for offset := 0; offset < n; offset += chunkSize {
		chunk := chunkSize
		if offset+chunk > n {
			chunk = n - offset
		}
		if err := osRandomBytes(sysBuf[:chunk]); err == nil {
			for i := 0; i < chunk; i++ {
				out[offset+i] ^= sysBuf[i]
			}
		}
	}
	clearBuffer(sysBuf[:])

	return out, OK
}

// RunHealthTest NIST SP 800-90A 健康检测
func RunHealthTest() HealthTestResult {
	inst := rngPool.Get().(*rngInstance)
	defer rngPool.Put(inst)

	inst.mu.Lock()
	defer inst.mu.Unlock()

	if !inst.initialized {
		inst.state = deriveFromMaster(false)
		inst.initialized = true
		inst.initPid = os.Getpid()
	}

	return runHealthTest(inst)
}
