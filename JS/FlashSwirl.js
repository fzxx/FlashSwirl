// FlashSwirl 闪旋 算法库  https://github.com/fzxx/FlashSwirl

'use strict';

const BLOCK_SIZE = 32;      // 算法块大小，单位为字节
const KEY_SIZE = 32;        // 密钥长度，单位为字节
const SIV_KEY_SIZE = 64;    // SIV密钥长度，单位为字节
const NONCE_SIZE = 24;      // 随机数长度，单位为字节
const TAG_SIZE = 16;        // AEAD 认证标签长度，单位为字节
const HASH_SIZE = 32;       // 哈希输出长度，单位为字节
const MAC_SIZE = 32;        // MAC 默认输出长度，单位为字节
const STREAM_BLOCK = 4 << 20; // 4MB缓冲区
const INLINE_LIMIT = 1 << 20; // 1MB 阈值
const LEN_UNKNOWN = Number.MAX_SAFE_INTEGER; // 流源总长未知的取值

// 统一状态码（与 C 接口一致）
const Status = {
	OK: 0,
	E_PARAM: -1,
	E_IO: -2,
	E_AUTH: -3,
	E_STATE: -4,
	E_NOMEM: -5,
	E_UNSUPPORTED: -6,
	E_BUFFER: -7
};

class FlashSwirlError extends Error {
	constructor(code, message) {
		super(message);
		this.name = 'FlashSwirlError';
		this.code = code;
	}
}

// 初始状态
const FIXED_INITIAL_STATE = new Uint8Array([
	0x46, 0x6c, 0x61, 0x73, 0x68, 0x53, 0x77, 0x69,
	0x72, 0x6c, 0xe9, 0x97, 0xaa, 0xe6, 0x97, 0x8b,
	0x20, 0x46, 0x65, 0x6e, 0x67, 0x5a, 0x68, 0x69,
	0x58, 0x69, 0x61, 0x58, 0x69, 0x61, 0x6e, 0x67,
]);

let cachedFixedState = null;

function initCachedFixedState() {
	cachedFixedState = keyToState(FIXED_INITIAL_STATE);
}

initCachedFixedState();

const bufferPool = {
	buffers: [],
	get() {
		const len = this.buffers.length;
		return len > 0 ? this.buffers.pop() : new Uint8Array(BUFFER_SIZE);
	},
	put(buffer) {
		if (this.buffers.length < 10) {
			this.buffers.push(buffer);
		}
	}
};
const BUFFER_SIZE = 4 << 20;

function validateKey(key) {
	if (!(key instanceof Uint8Array) || key.length !== KEY_SIZE) {
		throw new FlashSwirlError(Status.E_PARAM, `密钥长度必须为 ${KEY_SIZE} 字节`);
	}
}

function validateNonce(nonce) {
	if (!(nonce instanceof Uint8Array) || nonce.length !== NONCE_SIZE) {
		throw new FlashSwirlError(Status.E_PARAM, `随机Nonce长度必须为 ${NONCE_SIZE} 字节`);
	}
}

function validateKeyAndNonce(key, nonce) {
	validateKey(key);
	validateNonce(nonce);
}

function clearBuffer(buf) {
	buf.fill(0);
}

function prepareHmacPads(key, ipad, opad) {
	for (let i = 0; i < BLOCK_SIZE; i++) {
		const keyByte = i < key.length ? key[i] : 0;
		ipad[i] = keyByte ^ 0x36;
		opad[i] = keyByte ^ 0x5C;
	}
}

function constantTimeCompare(a, b) {
	if (a.length !== b.length) return false;
	let result = 0;
	for (let i = 0; i < a.length; i++) {
		result |= a[i] ^ b[i];
	}
	return result === 0;
}

function xorBytes(dst, src, n) {
	const full = n - (n % 8);
	const dvD = new DataView(dst.buffer, dst.byteOffset, dst.byteLength);
	const dvS = new DataView(src.buffer, src.byteOffset, src.byteLength);
	for (let i = 0; i < full; i += 8) {
		dvD.setUint32(i, dvD.getUint32(i, true) ^ dvS.getUint32(i, true), true);
		dvD.setUint32(i + 4, dvD.getUint32(i + 4, true) ^ dvS.getUint32(i + 4, true), true);
	}
	for (let i = full; i < n; i++) {
		dst[i] ^= src[i];
	}
}

function writeUint64LE(buf, offset, value) {
	const high = Number((value >> 32n) & 0xffffffffn);
	const low = Number(value & 0xffffffffn);
	buf[offset] = low & 0xff;
	buf[offset + 1] = (low >> 8) & 0xff;
	buf[offset + 2] = (low >> 16) & 0xff;
	buf[offset + 3] = (low >> 24) & 0xff;
	buf[offset + 4] = high & 0xff;
	buf[offset + 5] = (high >> 8) & 0xff;
	buf[offset + 6] = (high >> 16) & 0xff;
	buf[offset + 7] = (high >> 24) & 0xff;
}

function swirlRound(state) {
	let a = state[0], b = state[1], c = state[2], d = state[3];
	a = (a + b) >>> 0; d = ((d ^ a) << 16 | (d ^ a) >>> 16) >>> 0;
	c = (c + d) >>> 0; b = ((b ^ c) << 12 | (b ^ c) >>> 20) >>> 0;
	a = (a + b) >>> 0; d = ((d ^ a) << 8 | (d ^ a) >>> 24) >>> 0;
	c = (c + d) >>> 0; b = ((b ^ c) << 7 | (b ^ c) >>> 25) >>> 0;
	state[0] = a; state[1] = b; state[2] = c; state[3] = d;

	let e = state[4], f = state[5], g = state[6], h = state[7];
	e = (e + f) >>> 0; h = ((h ^ e) << 16 | (h ^ e) >>> 16) >>> 0;
	g = (g + h) >>> 0; f = ((f ^ g) << 12 | (f ^ g) >>> 20) >>> 0;
	e = (e + f) >>> 0; h = ((h ^ e) << 8 | (h ^ e) >>> 24) >>> 0;
	g = (g + h) >>> 0; f = ((f ^ g) << 7 | (f ^ g) >>> 25) >>> 0;
	state[4] = e; state[5] = f; state[6] = g; state[7] = h;

	a = state[0], f = state[5], c = state[2], h = state[7];
	a = (a + f) >>> 0; h = ((h ^ a) << 16 | (h ^ a) >>> 16) >>> 0;
	c = (c + h) >>> 0; f = ((f ^ c) << 12 | (f ^ c) >>> 20) >>> 0;
	a = (a + f) >>> 0; h = ((h ^ a) << 8 | (h ^ a) >>> 24) >>> 0;
	c = (c + h) >>> 0; f = ((f ^ c) << 7 | (f ^ c) >>> 25) >>> 0;
	state[0] = a; state[5] = f; state[2] = c; state[7] = h;

	b = state[1], e = state[4], d = state[3], g = state[6];
	b = (b + e) >>> 0; g = ((g ^ b) << 16 | (g ^ b) >>> 16) >>> 0;
	d = (d + g) >>> 0; e = ((e ^ d) << 12 | (e ^ d) >>> 20) >>> 0;
	b = (b + e) >>> 0; g = ((g ^ b) << 8 | (g ^ b) >>> 24) >>> 0;
	d = (d + g) >>> 0; e = ((e ^ d) << 7 | (e ^ d) >>> 25) >>> 0;
	state[1] = b; state[4] = e; state[3] = d; state[6] = g;
}

function normalizeRounds(rounds) {
	return (rounds === 8 || rounds === 20) ? rounds / 2 : 10;
}

function applyRoundLoop(state, rounds) {
	let a = state[0] | 0, b = state[1] | 0, c = state[2] | 0, d = state[3] | 0;
	let e = state[4] | 0, f = state[5] | 0, g = state[6] | 0, h = state[7] | 0;
	for (let i = 0; i < rounds; i++) {
		a = (a + b) | 0; d = (d ^ a) << 16 | (d ^ a) >>> 16;
		c = (c + d) | 0; b = (b ^ c) << 12 | (b ^ c) >>> 20;
		a = (a + b) | 0; d = (d ^ a) << 8 | (d ^ a) >>> 24;
		c = (c + d) | 0; b = (b ^ c) << 7 | (b ^ c) >>> 25;

		e = (e + f) | 0; h = (h ^ e) << 16 | (h ^ e) >>> 16;
		g = (g + h) | 0; f = (f ^ g) << 12 | (f ^ g) >>> 20;
		e = (e + f) | 0; h = (h ^ e) << 8 | (h ^ e) >>> 24;
		g = (g + h) | 0; f = (f ^ g) << 7 | (f ^ g) >>> 25;

		a = (a + f) | 0; h = (h ^ a) << 16 | (h ^ a) >>> 16;
		c = (c + h) | 0; f = (f ^ c) << 12 | (f ^ c) >>> 20;
		a = (a + f) | 0; h = (h ^ a) << 8 | (h ^ a) >>> 24;
		c = (c + h) | 0; f = (f ^ c) << 7 | (f ^ c) >>> 25;

		b = (b + e) | 0; g = (g ^ b) << 16 | (g ^ b) >>> 16;
		d = (d + g) | 0; e = (e ^ d) << 12 | (e ^ d) >>> 20;
		b = (b + e) | 0; g = (g ^ b) << 8 | (g ^ b) >>> 24;
		d = (d + g) | 0; e = (e ^ d) << 7 | (e ^ d) >>> 25;
	}
	state[0] = a; state[1] = b; state[2] = c; state[3] = d;
	state[4] = e; state[5] = f; state[6] = g; state[7] = h;
}

function applySwirlRounds(state, rounds) {
	const actualRounds = normalizeRounds(rounds);
	let a = state[0], b = state[1], c = state[2], d = state[3];
	let e = state[4], f = state[5], g = state[6], h = state[7];
	for (let i = 0; i < actualRounds; i++) {
		a = (a + b) >>> 0; d = ((d ^ a) << 16 | (d ^ a) >>> 16) >>> 0;
		c = (c + d) >>> 0; b = ((b ^ c) << 12 | (b ^ c) >>> 20) >>> 0;
		a = (a + b) >>> 0; d = ((d ^ a) << 8 | (d ^ a) >>> 24) >>> 0;
		c = (c + d) >>> 0; b = ((b ^ c) << 7 | (b ^ c) >>> 25) >>> 0;

		e = (e + f) >>> 0; h = ((h ^ e) << 16 | (h ^ e) >>> 16) >>> 0;
		g = (g + h) >>> 0; f = ((f ^ g) << 12 | (f ^ g) >>> 20) >>> 0;
		e = (e + f) >>> 0; h = ((h ^ e) << 8 | (h ^ e) >>> 24) >>> 0;
		g = (g + h) >>> 0; f = ((f ^ g) << 7 | (f ^ g) >>> 25) >>> 0;

		let t = a; a = (a + f) >>> 0; h = ((h ^ a) << 16 | (h ^ a) >>> 16) >>> 0;
		c = (c + h) >>> 0; f = ((f ^ c) << 12 | (f ^ c) >>> 20) >>> 0;
		a = (a + f) >>> 0; h = ((h ^ a) << 8 | (h ^ a) >>> 24) >>> 0;
		c = (c + h) >>> 0; f = ((f ^ c) << 7 | (f ^ c) >>> 25) >>> 0;

		t = b; b = (b + e) >>> 0; g = ((g ^ b) << 16 | (g ^ b) >>> 16) >>> 0;
		d = (d + g) >>> 0; e = ((e ^ d) << 12 | (e ^ d) >>> 20) >>> 0;
		b = (b + e) >>> 0; g = ((g ^ b) << 8 | (g ^ b) >>> 24) >>> 0;
		d = (d + g) >>> 0; e = ((e ^ d) << 7 | (e ^ d) >>> 25) >>> 0;
	}
	state[0] = a; state[1] = b; state[2] = c; state[3] = d;
	state[4] = e; state[5] = f; state[6] = g; state[7] = h;
}

function readUint32LE(buf, offset) {
	return ((buf[offset]) | (buf[offset + 1] << 8) | (buf[offset + 2] << 16) | (buf[offset + 3] << 24)) >>> 0;
}

function writeUint32LE(buf, offset, value) {
	buf[offset] = value & 0xff;
	buf[offset + 1] = (value >> 8) & 0xff;
	buf[offset + 2] = (value >> 16) & 0xff;
	buf[offset + 3] = (value >> 24) & 0xff;
}

function keyToState(key) {
	const state = new Uint32Array(8);
	for (let i = 0; i < 8; i++) {
		const offset = i * 4;
		if (offset + 4 <= key.length) {
			state[i] = readUint32LE(key, offset);
		} else {
			let tmp = 0;
			for (let j = 0; j < 4; j++) {
				if (offset + j < key.length) {
					tmp |= key[offset + j] << (j * 8);
				}
			}
			state[i] = tmp >>> 0;
		}
	}
	return state;
}

function stateToBytes(state, buffer) {
	const out = buffer || new Uint8Array(BLOCK_SIZE);
	for (let i = 0; i < 8; i++) {
		writeUint32LE(out, i * 4, state[i]);
	}
	return out;
}

function bytesToState(bytes, offset = 0) {
	const state = new Uint32Array(8);
	for (let i = 0; i < 8; i++) {
		state[i] = readUint32LE(bytes, offset + i * 4);
	}
	return state;
}

function copyState(src) {
	return new Uint32Array(src);
}

function makeBaseNonce(key, nonce) {
	validateKeyAndNonce(key, nonce);
	const keyState = keyToState(key);
	const baseNonceState = new Uint32Array(8);

	for (let i = 0; i < 8; i++) {
		baseNonceState[i] = (keyState[i] ^ cachedFixedState[i]) >>> 0;
	}

	for (let i = 0; i < NONCE_SIZE / 4; i++) {
		const word = (nonce[4 * i] |
			(nonce[4 * i + 1] << 8) |
			(nonce[4 * i + 2] << 16) |
			(nonce[4 * i + 3] << 24)) >>> 0;
		baseNonceState[i] = (baseNonceState[i] + word) >>> 0;
	}

	applySwirlRounds(baseNonceState, 20);

	for (let i = 0; i < 8; i++) {
		baseNonceState[i] = (baseNonceState[i] + keyState[i]) >>> 0;
	}

	const baseNonce = stateToBytes(baseNonceState);
	clearBuffer(baseNonceState);
	clearBuffer(keyState);
	return baseNonce;
}

// 热循环复用的状态缓冲
const scratchState = new Uint32Array(8);
const scratchOriginal = new Uint32Array(8);

function keystreamBlockCoreInto(baseNonce, counter, rounds) {
	const state = scratchState;
	for (let i = 0; i < 8; i++) state[i] = readUint32LE(baseNonce, i * 4);
	state[6] ^= Math.floor(counter / 0x100000000) >>> 0;
	state[7] ^= (counter >>> 0) >>> 0;
	const original = scratchOriginal;
	for (let i = 0; i < 8; i++) original[i] = state[i];
	for (let i = 0; i < rounds; i++) {
		swirlRound(state);
	}
	for (let i = 0; i < 8; i++) {
		state[i] = (state[i] + original[i]) >>> 0;
	}
	return state;
}

function generateKeystreamBlock(baseNonce, counter, normalizedRounds) {
	const st = keystreamBlockCoreInto(baseNonce, Number(counter), normalizedRounds);
	const out = new Uint8Array(BLOCK_SIZE);
	stateToBytes(st, out);
	return out;
}

function processKeystreamBlocks(baseNonce, counter, normalizedRounds, dst) {
	const numBlocks = Math.floor(dst.length / BLOCK_SIZE);
	// 转成 int32 避免热循环反复去优化
	const n0 = readUint32LE(baseNonce, 0) | 0;
	const n1 = readUint32LE(baseNonce, 4) | 0;
	const n2 = readUint32LE(baseNonce, 8) | 0;
	const n3 = readUint32LE(baseNonce, 12) | 0;
	const n4 = readUint32LE(baseNonce, 16) | 0;
	const n5 = readUint32LE(baseNonce, 20) | 0;
	const n6 = readUint32LE(baseNonce, 24) | 0;
	const n7 = readUint32LE(baseNonce, 28) | 0;

	let words = null;
	let dv = null;
	if (((dst.byteOffset | dst.byteLength) & 3) === 0) {
		words = new Uint32Array(dst.buffer, dst.byteOffset, dst.byteLength >>> 2);
	} else {
		dv = new DataView(dst.buffer, dst.byteOffset, dst.byteLength);
	}

	const base = Number(counter);
	let cLow = base >>> 0;
	let cHigh = Math.floor(base / 0x100000000);

	for (let i = 0; i < numBlocks; i++) {
		let s0 = n0, s1 = n1, s2 = n2, s3 = n3, s4 = n4, s5 = n5;
		let s6 = (n6 ^ cHigh) | 0;
		let s7 = (n7 ^ cLow) | 0;
		const o0 = s0, o1 = s1, o2 = s2, o3 = s3;
		const o4 = s4, o5 = s5, o6 = s6, o7 = s7;

		for (let r = 0; r < normalizedRounds; r++) {
			s0 = (s0 + s1) | 0; s3 = (s3 ^ s0) << 16 | (s3 ^ s0) >>> 16;
			s2 = (s2 + s3) | 0; s1 = (s1 ^ s2) << 12 | (s1 ^ s2) >>> 20;
			s0 = (s0 + s1) | 0; s3 = (s3 ^ s0) << 8 | (s3 ^ s0) >>> 24;
			s2 = (s2 + s3) | 0; s1 = (s1 ^ s2) << 7 | (s1 ^ s2) >>> 25;

			s4 = (s4 + s5) | 0; s7 = (s7 ^ s4) << 16 | (s7 ^ s4) >>> 16;
			s6 = (s6 + s7) | 0; s5 = (s5 ^ s6) << 12 | (s5 ^ s6) >>> 20;
			s4 = (s4 + s5) | 0; s7 = (s7 ^ s4) << 8 | (s7 ^ s4) >>> 24;
			s6 = (s6 + s7) | 0; s5 = (s5 ^ s6) << 7 | (s5 ^ s6) >>> 25;

			s0 = (s0 + s5) | 0; s7 = (s7 ^ s0) << 16 | (s7 ^ s0) >>> 16;
			s2 = (s2 + s7) | 0; s5 = (s5 ^ s2) << 12 | (s5 ^ s2) >>> 20;
			s0 = (s0 + s5) | 0; s7 = (s7 ^ s0) << 8 | (s7 ^ s0) >>> 24;
			s2 = (s2 + s7) | 0; s5 = (s5 ^ s2) << 7 | (s5 ^ s2) >>> 25;

			s1 = (s1 + s4) | 0; s6 = (s6 ^ s1) << 16 | (s6 ^ s1) >>> 16;
			s3 = (s3 + s6) | 0; s4 = (s4 ^ s3) << 12 | (s4 ^ s3) >>> 20;
			s1 = (s1 + s4) | 0; s6 = (s6 ^ s1) << 8 | (s6 ^ s1) >>> 24;
			s3 = (s3 + s6) | 0; s4 = (s4 ^ s3) << 7 | (s4 ^ s3) >>> 25;
		}

		const v0 = (s0 + o0) | 0, v1 = (s1 + o1) | 0, v2 = (s2 + o2) | 0, v3 = (s3 + o3) | 0;
		const v4 = (s4 + o4) | 0, v5 = (s5 + o5) | 0, v6 = (s6 + o6) | 0, v7 = (s7 + o7) | 0;
		if (words !== null) {
			const w = i << 3;
			words[w] ^= v0; words[w + 1] ^= v1; words[w + 2] ^= v2; words[w + 3] ^= v3;
			words[w + 4] ^= v4; words[w + 5] ^= v5; words[w + 6] ^= v6; words[w + 7] ^= v7;
		} else {
			const off = i * BLOCK_SIZE;
			dv.setUint32(off, dv.getUint32(off, true) ^ v0, true);
			dv.setUint32(off + 4, dv.getUint32(off + 4, true) ^ v1, true);
			dv.setUint32(off + 8, dv.getUint32(off + 8, true) ^ v2, true);
			dv.setUint32(off + 12, dv.getUint32(off + 12, true) ^ v3, true);
			dv.setUint32(off + 16, dv.getUint32(off + 16, true) ^ v4, true);
			dv.setUint32(off + 20, dv.getUint32(off + 20, true) ^ v5, true);
			dv.setUint32(off + 24, dv.getUint32(off + 24, true) ^ v6, true);
			dv.setUint32(off + 28, dv.getUint32(off + 28, true) ^ v7, true);
		}

		cLow = (cLow + 1) >>> 0;
		if (cLow === 0) cHigh = (cHigh + 1) | 0;
	}
	return counter + BigInt(numBlocks);
}

// 尾部不足一块时留在缓冲区头部累积，保证密钥流偏移一致
function processStreamCore(baseNonce, normalizedRounds, input, output, onChunk) {
	const buf = bufferPool.get();
	let counter = 0n;
	let pendingLen = 0; // buf 头部暂存的不足一块数据长度
	let n;
	try {
		do {
			n = pendingLen > 0 ? input.read(buf.subarray(pendingLen)) : input.read(buf);
			if (n > 0) {
				const total = pendingLen + n;
				const processable = Math.floor(total / BLOCK_SIZE) * BLOCK_SIZE;
				if (processable > 0) {
					counter = processKeystreamBlocks(baseNonce, counter, normalizedRounds, buf.subarray(0, processable));
					const chunk = buf.subarray(0, processable);
					if (onChunk) onChunk(chunk, processable, 0);
					output.write(chunk);
				}
				pendingLen = total - processable;
				if (pendingLen > 0) buf.copyWithin(0, processable, total);
			}
		} while (n > 0);
		if (pendingLen > 0) {
			const keystream = generateKeystreamBlock(baseNonce, counter, normalizedRounds);
			const chunk = buf.subarray(0, pendingLen);
			xorBytes(chunk, keystream, pendingLen);
			if (onChunk) onChunk(chunk, 0, pendingLen);
			output.write(chunk);
		}
	} finally {
		bufferPool.put(buf);
	}
}

function streamProcess(key, rounds, input, output, randomNonce) {
	const normalizedRounds = normalizeRounds(rounds);
	const baseNonce = makeBaseNonce(key, randomNonce);
	try {
		processStreamCore(baseNonce, normalizedRounds, input, output);
	} finally {
		clearBuffer(baseNonce);
	}
}

class MemoryReader {
	constructor(data) {
		this.data = data;
		this.dataLen = data.length;
		this.position = 0;
	}

	read(buffer) {
		const remaining = this.dataLen - this.position;
		if (remaining <= 0) return 0;
		const bufLen = buffer.length;
		const toRead = remaining < bufLen ? remaining : bufLen;
		buffer.set(this.data.subarray(this.position, this.position + toRead));
		this.position += toRead;
		return toRead;
	}
}

class MemoryWriter {
	constructor(initialCapacity = 4096) {
		this.buffer = new Uint8Array(initialCapacity);
		this.length = 0;
	}

	write(data) {
		const dataLen = data.length;
		const needed = this.length + dataLen;
		if (needed > this.buffer.length) {
			const newLen = Math.max(needed, this.buffer.length * 2);
			const newBuf = new Uint8Array(newLen);
			newBuf.set(this.buffer.subarray(0, this.length));
			this.buffer = newBuf;
		}
		this.buffer.set(data, this.length);
		this.length += dataLen;
	}

	getResult() {
		return this.buffer.subarray(0, this.length);
	}
}

class HashState {
	constructor(rounds) {
		this.state = new Uint32Array(cachedFixedState);
		this.pending = new Uint8Array(2 * BLOCK_SIZE);
		this.pendingLen = 0;
		this.total = 0n;
		this.rounds = rounds;
		this.isFirstBlock = true;
	}

	// HMAC 的 ipad/opad 由调用方作为首个数据块写入
	static withRounds(normalizedRounds) {
		return new HashState(normalizedRounds);
	}

	compressBlock(block, blockOffset = 0) {
		if (this.isFirstBlock) {
			compressHead(this.state, block, this.rounds, false, blockOffset);
			this.isFirstBlock = false;
		} else {
			compressARX(this.state, block, this.rounds, false, blockOffset);
		}
	}

	write(data) {
		this.total += BigInt(data.length);
		if (this.pendingLen > 0) {
			const need = BLOCK_SIZE - this.pendingLen;
			if (data.length >= need) {
				this.pending.set(data.subarray(0, need), this.pendingLen);
				this.compressBlock(this.pending, 0);
				this.pendingLen = 0;
				data = data.subarray(need);
			} else {
				this.pending.set(data, this.pendingLen);
				this.pendingLen += data.length;
				return;
			}
		}
		let pos = 0;
		if (this.isFirstBlock && data.length >= BLOCK_SIZE) {
			compressHead(this.state, data, this.rounds, false, 0);
			this.isFirstBlock = false;
			pos = BLOCK_SIZE;
		}
		const fullEnd = data.length - (data.length % BLOCK_SIZE);
		while (pos < fullEnd) {
			compressARX(this.state, data, this.rounds, false, pos);
			pos += BLOCK_SIZE;
		}
		if (fullEnd < data.length) {
			this.pending.set(data.subarray(fullEnd, data.length));
			this.pendingLen = data.length - fullEnd;
		}
	}

	sum() {
		const state = copyState(this.state);
		const pending = new Uint8Array(this.pending);
		let pendingLen = this.pendingLen;

		pending[pendingLen++] = 0x80;
		const pad = (BLOCK_SIZE - (pendingLen + 8) % BLOCK_SIZE) % BLOCK_SIZE;
		for (let i = 0; i < pad; i++) {
			pending[pendingLen++] = 0;
		}
		writeUint64LE(pending, pendingLen, this.total * 8n);
		pendingLen += 8;

		for (let i = 0; i < pendingLen; i += BLOCK_SIZE) {
			const end = Math.min(i + BLOCK_SIZE, pendingLen);
			compressHead(state, pending.subarray(i, end), this.rounds, false);
		}

		const finalRounds = this.rounds;
		const preFinal = copyState(state);
		let a = state[0], b = state[1], c = state[2], d = state[3];
		let e = state[4], f = state[5], g = state[6], h = state[7];
		for (let r = 0; r < finalRounds; r++) {
			a = (a + b) >>> 0; d = ((d ^ a) << 16 | (d ^ a) >>> 16) >>> 0;
			c = (c + d) >>> 0; b = ((b ^ c) << 12 | (b ^ c) >>> 20) >>> 0;
			a = (a + b) >>> 0; d = ((d ^ a) << 8 | (d ^ a) >>> 24) >>> 0;
			c = (c + d) >>> 0; b = ((b ^ c) << 7 | (b ^ c) >>> 25) >>> 0;

			e = (e + f) >>> 0; h = ((h ^ e) << 16 | (h ^ e) >>> 16) >>> 0;
			g = (g + h) >>> 0; f = ((f ^ g) << 12 | (f ^ g) >>> 20) >>> 0;
			e = (e + f) >>> 0; h = ((h ^ e) << 8 | (h ^ e) >>> 24) >>> 0;
			g = (g + h) >>> 0; f = ((f ^ g) << 7 | (f ^ g) >>> 25) >>> 0;

			a = (a + f) >>> 0; h = ((h ^ a) << 16 | (h ^ a) >>> 16) >>> 0;
			c = (c + h) >>> 0; f = ((f ^ c) << 12 | (f ^ c) >>> 20) >>> 0;
			a = (a + f) >>> 0; h = ((h ^ a) << 8 | (h ^ a) >>> 24) >>> 0;
			c = (c + h) >>> 0; f = ((f ^ c) << 7 | (f ^ c) >>> 25) >>> 0;

			b = (b + e) >>> 0; g = ((g ^ b) << 16 | (g ^ b) >>> 16) >>> 0;
			d = (d + g) >>> 0; e = ((e ^ d) << 12 | (e ^ d) >>> 20) >>> 0;
			b = (b + e) >>> 0; g = ((g ^ b) << 8 | (g ^ b) >>> 24) >>> 0;
			d = (d + g) >>> 0; e = ((e ^ d) << 7 | (e ^ d) >>> 25) >>> 0;
		}
		state[0] = a; state[1] = b; state[2] = c; state[3] = d;
		state[4] = e; state[5] = f; state[6] = g; state[7] = h;
		for (let i = 0; i < 8; i++) {
			state[i] = (state[i] + preFinal[i]) >>> 0;
		}

		return stateToBytes(state);
	}
}

// MAC 输入按 RFC 8439 帧格式：AD‖补零‖密文‖补零‖le64(AD长)‖le64(密文长)
function aeadMacWriteAd(inner, ad) {
	if (ad && ad.length > 0) {
		inner.write(ad);
		const pad = BLOCK_SIZE - (ad.length % BLOCK_SIZE);
		if (pad !== BLOCK_SIZE) inner.write(new Uint8Array(pad));
	}
}

function aeadMacFinish(inner, adLen, ctLen) {
	const ctMod = ctLen % BigInt(BLOCK_SIZE);
	if (ctMod > 0n) inner.write(new Uint8Array(BLOCK_SIZE - Number(ctMod)));
	const lens = new Uint8Array(16);
	writeUint64LE(lens, 0, adLen);
	writeUint64LE(lens, 8, ctLen);
	inner.write(lens);
}

function deriveKeys(masterKey, nonce, rounds) {
	validateKey(masterKey);
	const normalizedRounds = normalizeRounds(rounds);
	const encryptionKey = hkdfInternal(masterKey, nonce, new TextEncoder().encode("aead-key"), BLOCK_SIZE, normalizedRounds);
	const authKey = hkdfInternal(masterKey, nonce, new TextEncoder().encode("tag-key"), BLOCK_SIZE, normalizedRounds);
	return [encryptionKey, authKey];
}

function prepareAeadHmac(authKey, rounds) {
	let processedAuthKey = authKey;
	if (authKey.length > BLOCK_SIZE) {
		const hashWriter = new MemoryWriter();
		hashInternal(new MemoryReader(authKey), rounds, hashWriter);
		processedAuthKey = hashWriter.getResult();
	}
	const ipad = new Uint8Array(BLOCK_SIZE);
	const opad = new Uint8Array(BLOCK_SIZE);
	prepareHmacPads(processedAuthKey, ipad, opad);
	return { ipad, opad };
}

// 循环左移 17 位，旋转是双射，保证注入对消息字单射
function hashMsgRotate(m) {
	return ((m << 17) | (m >>> 15)) >>> 0;
}

// 字 i 旋转 (3i+2) 位注入，破坏差分传播对称性
function hashChainInj(o, i) {
	const r = (i * 3 + 2) & 31;
	return (o + (((o << r) | (o >>> (32 - r))) >>> 0)) >>> 0;
}

// 打破轮间对称、区分两条压缩路径的固定常量
const blockConstGF = [0x6A09E667, 0xF3BCC908, 0xBB67AE85, 0x84CAA73B,
	0x3C6EF372, 0xFE94F82B, 0xA54FF53A, 0x5F1D36F1];
const blockConstARX = [0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344,
	0xA4093822, 0x299F31D0, 0x082EFA98, 0xEC4E6C89];

// 热循环复用的临时缓冲
const cmpMsgBuf = new Uint32Array(8);
const cmpOldBuf = new Uint32Array(8);
const cmpTempBuf = new Uint32Array(8);

function compressHead(state, block, rounds, normalize = true, blockOffset = 0) {
	const m = cmpMsgBuf;
	for (let i = 0; i < 8; i++) m[i] = readUint32LE(block, blockOffset + i * 4);
	const old = cmpOldBuf;
	for (let i = 0; i < 8; i++) old[i] = state[i];

	const temp = cmpTempBuf;
	for (let i = 0; i < 8; i++) {
		temp[i] = (old[i] + blockConstGF[i]) >>> 0;
	}

	applyRoundLoop(temp, 1);
	for (let i = 0; i < 8; i++) {
		temp[i] = (temp[i] + hashChainInj(old[i], i) + blockConstARX[i]) >>> 0;
	}

	let r = (normalize ? normalizeRounds(rounds) : rounds) - 1;
	if (r < 1) r = 1;
	applyRoundLoop(temp, r);

	for (let i = 0; i < 8; i++) {
		state[i] = ((((temp[i] + m[i]) >>> 0) ^ old[i]) >>> 0);
	}
}

function compressARX(state, block, rounds, normalize = true, blockOffset = 0) {
	const m = cmpMsgBuf;
	for (let i = 0; i < 8; i++) m[i] = readUint32LE(block, blockOffset + i * 4);
	const old = cmpOldBuf;
	for (let i = 0; i < 8; i++) old[i] = state[i];

	const temp = cmpTempBuf;
	for (let i = 0; i < 8; i++) {
		temp[i] = (old[i] + hashMsgRotate(m[i]) + blockConstARX[i]) >>> 0;
	}

	applyRoundLoop(temp, 1);
	for (let i = 0; i < 8; i++) {
		temp[i] = (temp[i] + hashChainInj(old[i], i) + blockConstGF[i]) >>> 0;
	}

	let r = (normalize ? normalizeRounds(rounds) : rounds) - 1;
	if (r < 1) r = 1;
	applyRoundLoop(temp, r);

	for (let i = 0; i < 8; i++) {
		state[i] = ((((temp[i] + m[i]) >>> 0) ^ old[i]) >>> 0);
	}
}

const hashReadBuf = new Uint8Array(64 * 1024);

function hashWithState(initialState, input, rounds, out) {
	const state = copyState(initialState);

	const buf = hashReadBuf;
	const pending = new Uint8Array(2 * BLOCK_SIZE);
	let pendingLen = 0;
	let totalBytes = 0n;
	let isFirstBlock = true;

	let n;
	do {
		n = input.read(buf);
		if (n > 0) {
			totalBytes += BigInt(n);
			let pos = 0;

			if (pendingLen > 0) {
				const need = BLOCK_SIZE - pendingLen;
				if (n >= need) {
					pending.set(buf.subarray(0, need), pendingLen);
					if (isFirstBlock) {
						compressHead(state, pending, rounds, true, 0);
						isFirstBlock = false;
					} else {
						compressARX(state, pending, rounds, true, 0);
					}
					pendingLen = 0;
					pos = need;
				} else {
					pending.set(buf.subarray(0, n), pendingLen);
					pendingLen += n;
					pos = n;
				}
			}

			if (isFirstBlock && pos + BLOCK_SIZE <= n) {
				compressHead(state, buf, rounds, true, pos);
				isFirstBlock = false;
				pos += BLOCK_SIZE;
			}

			while (pos + BLOCK_SIZE <= n) {
				compressARX(state, buf, rounds, true, pos);
				pos += BLOCK_SIZE;
			}

			if (pos < n) {
				pending.set(buf.subarray(pos, n), 0);
				pendingLen = n - pos;
			}
		}
	} while (n > 0);

	const totalBits = totalBytes * 8n;
	pending[pendingLen++] = 0x80;
	const pad = (BLOCK_SIZE - (pendingLen + 8) % BLOCK_SIZE) % BLOCK_SIZE;
	for (let i = 0; i < pad; i++) {
		pending[pendingLen++] = 0;
	}
	writeUint64LE(pending, pendingLen, totalBits);
	pendingLen += 8;

	for (let i = 0; i < pendingLen; i += BLOCK_SIZE) {
		const end = Math.min(i + BLOCK_SIZE, pendingLen);
		compressHead(state, pending.subarray(i, end), rounds);
	}

	const finalRounds = normalizeRounds(rounds);
	const finalState = copyState(state);
	let a = finalState[0], b = finalState[1], c = finalState[2], d = finalState[3];
	let e = finalState[4], f = finalState[5], g = finalState[6], h = finalState[7];
	for (let r = 0; r < finalRounds; r++) {
		a = (a + b) >>> 0; d = ((d ^ a) << 16 | (d ^ a) >>> 16) >>> 0;
		c = (c + d) >>> 0; b = ((b ^ c) << 12 | (b ^ c) >>> 20) >>> 0;
		a = (a + b) >>> 0; d = ((d ^ a) << 8 | (d ^ a) >>> 24) >>> 0;
		c = (c + d) >>> 0; b = ((b ^ c) << 7 | (b ^ c) >>> 25) >>> 0;

		e = (e + f) >>> 0; h = ((h ^ e) << 16 | (h ^ e) >>> 16) >>> 0;
		g = (g + h) >>> 0; f = ((f ^ g) << 12 | (f ^ g) >>> 20) >>> 0;
		e = (e + f) >>> 0; h = ((h ^ e) << 8 | (h ^ e) >>> 24) >>> 0;
		g = (g + h) >>> 0; f = ((f ^ g) << 7 | (f ^ g) >>> 25) >>> 0;

		a = (a + f) >>> 0; h = ((h ^ a) << 16 | (h ^ a) >>> 16) >>> 0;
		c = (c + h) >>> 0; f = ((f ^ c) << 12 | (f ^ c) >>> 20) >>> 0;
		a = (a + f) >>> 0; h = ((h ^ a) << 8 | (h ^ a) >>> 24) >>> 0;
		c = (c + h) >>> 0; f = ((f ^ c) << 7 | (f ^ c) >>> 25) >>> 0;

		b = (b + e) >>> 0; g = ((g ^ b) << 16 | (g ^ b) >>> 16) >>> 0;
		d = (d + g) >>> 0; e = ((e ^ d) << 12 | (e ^ d) >>> 20) >>> 0;
		b = (b + e) >>> 0; g = ((g ^ b) << 8 | (g ^ b) >>> 24) >>> 0;
		d = (d + g) >>> 0; e = ((e ^ d) << 7 | (e ^ d) >>> 25) >>> 0;
	}
	finalState[0] = a; finalState[1] = b; finalState[2] = c; finalState[3] = d;
	finalState[4] = e; finalState[5] = f; finalState[6] = g; finalState[7] = h;
	for (let i = 0; i < 8; i++) {
		finalState[i] = (finalState[i] + state[i]) >>> 0;
	}
	stateToBytes(finalState, out);
}

function hashBytes(data, rounds) {
	const out = new Uint8Array(BLOCK_SIZE);
	hashWithState(cachedFixedState, new MemoryReader(data), rounds, out);
	return out;
}

function hashInternal(input, rounds, output) {
	const out = new Uint8Array(BLOCK_SIZE);
	hashWithState(cachedFixedState, input, rounds, out);
	if (output) output.write(out);
	return out;
}

function hmacTo(key, data, rounds, out) {
	if (out.length < BLOCK_SIZE) throw new FlashSwirlError(Status.E_BUFFER, "输出缓冲区太小");

	let processedKey = key;
	if (key.length > BLOCK_SIZE) {
		const hashWriter = new MemoryWriter();
		hashInternal(new MemoryReader(key), rounds, hashWriter);
		processedKey = hashWriter.getResult();
	}
	const keyIpad = new Uint8Array(BLOCK_SIZE);
	const keyOpad = new Uint8Array(BLOCK_SIZE);
	prepareHmacPads(processedKey, keyIpad, keyOpad);

	const normalizedRounds = normalizeRounds(rounds);

	const inner = HashState.withRounds(normalizedRounds);
	inner.write(keyIpad);
	const buf = bufferPool.get();
	try {
		let n;
		do {
			n = data.read(buf);
			if (n > 0) inner.write(buf.subarray(0, n));
		} while (n > 0);
	} finally {
		bufferPool.put(buf);
	}
	const innerHash = inner.sum();

	const outer = HashState.withRounds(normalizedRounds);
	outer.write(keyOpad);
	outer.write(innerHash);
	out.set(outer.sum());

	clearBuffer(keyIpad);
	clearBuffer(keyOpad);
	clearBuffer(innerHash);
}

function hmacBytes(key, data, rounds) {
	const out = new Uint8Array(BLOCK_SIZE);
	hmacTo(key, new MemoryReader(data), rounds, out);
	return out;
}

// 供 PBKDF2 迭代复用已准备的 ipad/opad
function hmacBytesWithPads(keyIpad, keyOpad, data, rounds, out) {
	const normalizedRounds = normalizeRounds(rounds);

	const inner = HashState.withRounds(normalizedRounds);
	inner.write(keyIpad);
	inner.write(data);
	const innerHash = inner.sum();

	const outer = HashState.withRounds(normalizedRounds);
	outer.write(keyOpad);
	outer.write(innerHash);
	out.set(outer.sum());
	clearBuffer(innerHash);
}

function hkdfInternal(masterKey, salt, info, length, rounds) {
	if (length <= 0 || length > 255 * BLOCK_SIZE) {
		throw new FlashSwirlError(Status.E_PARAM, `输出长度必须在 1 到 ${255 * BLOCK_SIZE} 字节之间`);
	}

	let processedSalt;
	if (!salt || salt.length === 0) {
		processedSalt = new Uint8Array(BLOCK_SIZE);
	} else if (salt.length !== BLOCK_SIZE) {
		const hashWriter = new MemoryWriter();
		hashInternal(new MemoryReader(salt), rounds, hashWriter);
		processedSalt = hashWriter.getResult();
	} else {
		processedSalt = salt;
	}

	const prk = new Uint8Array(BLOCK_SIZE);
	hmacTo(processedSalt, new MemoryReader(masterKey), rounds, prk);
	try {
		const numBlocks = Math.ceil(length / BLOCK_SIZE);
		const output = new Uint8Array(length);
		let pos = 0;
		const prevBlock = new Uint8Array(BLOCK_SIZE);
		const currentBlock = new Uint8Array(BLOCK_SIZE);

		for (let i = 1; i <= numBlocks; i++) {
			const blockInput = i === 1
				? new Uint8Array([...info, i])
				: new Uint8Array([...prevBlock, ...info, i]);

			hmacTo(prk, new MemoryReader(blockInput), rounds, currentBlock);

			const copyLen = Math.min(BLOCK_SIZE, length - pos);
			output.set(currentBlock.subarray(0, copyLen), pos);
			pos += copyLen;
			prevBlock.set(currentBlock);
		}
		return output;
	} finally {
		clearBuffer(prk);
	}
}

function pbkdf2Internal(password, salt, iterations, keyLength, rounds) {
	if (!Number.isSafeInteger(iterations) || iterations <= 0) {
		throw new FlashSwirlError(Status.E_PARAM, "迭代次数必须大于0");
	}
	if (!Number.isSafeInteger(keyLength) || keyLength <= 0) {
		throw new FlashSwirlError(Status.E_PARAM, "密钥长度必须大于0");
	}

	const numBlocks = Math.ceil(keyLength / BLOCK_SIZE);
	const output = new Uint8Array(keyLength);
	let pos = 0;
	const u = new Uint8Array(BLOCK_SIZE);
	const f = new Uint8Array(BLOCK_SIZE);

	let processedKey = password;
	if (password.length > BLOCK_SIZE) {
		const hashWriter = new MemoryWriter();
		hashInternal(new MemoryReader(password), rounds, hashWriter);
		processedKey = hashWriter.getResult();
	}
	const keyIpad = new Uint8Array(BLOCK_SIZE);
	const keyOpad = new Uint8Array(BLOCK_SIZE);
	prepareHmacPads(processedKey, keyIpad, keyOpad);

	try {
		for (let i = 1; i <= numBlocks; i++) {
			const blockInput = new Uint8Array(salt.length + 4);
			blockInput.set(salt, 0);
			writeUint32LE(blockInput, salt.length, i);

			hmacBytesWithPads(keyIpad, keyOpad, blockInput, rounds, u);

			f.set(u);
			for (let j = 1; j < iterations; j++) {
				hmacBytesWithPads(keyIpad, keyOpad, u, rounds, u);
				for (let k = 0; k < BLOCK_SIZE; k++) {
					f[k] ^= u[k];
				}
			}

			const copyLen = Math.min(BLOCK_SIZE, keyLength - pos);
			output.set(f.subarray(0, copyLen), pos);
			pos += copyLen;
		}
		return output;
	} finally {
		clearBuffer(u);
		clearBuffer(f);
		clearBuffer(keyIpad);
		clearBuffer(keyOpad);
	}
}

function quarterRoundInverse(a, b, c, d) {
	b = ((b >>> 7) | (b << 25)) >>> 0;
	b ^= c;
	c = (c - d) >>> 0;
	d = ((d >>> 8) | (d << 24)) >>> 0;
	d ^= a;
	a = (a - b) >>> 0;
	b = ((b >>> 12) | (b << 20)) >>> 0;
	b ^= c;
	c = (c - d) >>> 0;
	d = ((d >>> 16) | (d << 16)) >>> 0;
	d ^= a;
	a = (a - b) >>> 0;
	return [a, b, c, d];
}

function applySwirlRoundsInverse(state, rounds) {
	const actualRounds = normalizeRounds(rounds);
	let s0 = state[0], s1 = state[1], s2 = state[2], s3 = state[3];
	let s4 = state[4], s5 = state[5], s6 = state[6], s7 = state[7];
	for (let i = 0; i < actualRounds; i++) {
		[s1, s4, s3, s6] = quarterRoundInverse(s1, s4, s3, s6);
		[s0, s5, s2, s7] = quarterRoundInverse(s0, s5, s2, s7);
		[s4, s5, s6, s7] = quarterRoundInverse(s4, s5, s6, s7);
		[s0, s1, s2, s3] = quarterRoundInverse(s0, s1, s2, s3);
	}
	state[0] = s0; state[1] = s1; state[2] = s2; state[3] = s3;
	state[4] = s4; state[5] = s5; state[6] = s6; state[7] = s7;
}

function deriveBlockKeys(masterKey, rounds) {
	validateKey(masterKey);
	const normalizedRounds = normalizeRounds(rounds);
	const k1 = hkdfInternal(masterKey, null, new TextEncoder().encode("block-k1"), BLOCK_SIZE, normalizedRounds);
	const k2 = hkdfInternal(masterKey, null, new TextEncoder().encode("block-k2"), BLOCK_SIZE, normalizedRounds);
	return [k1, k2];
}

function blockEncryptWithKeysState(plaintext, k1State, k2State, rounds) {
	const state = bytesToState(plaintext);
	for (let i = 0; i < 8; i++) {
		state[i] ^= k1State[i];
	}

	applySwirlRounds(state, rounds);

	for (let i = 0; i < 8; i++) {
		state[i] ^= k2State[i];
	}

	return stateToBytes(state);
}

function blockDecryptWithKeysState(ciphertext, k1State, k2State, rounds) {
	const state = bytesToState(ciphertext);
	for (let i = 0; i < 8; i++) {
		state[i] ^= k2State[i];
	}

	applySwirlRoundsInverse(state, rounds);

	for (let i = 0; i < 8; i++) {
		state[i] ^= k1State[i];
	}

	return stateToBytes(state);
}

function blockEncryptWithKeys(plaintext, k1, k2, rounds) {
	return blockEncryptWithKeysState(plaintext, bytesToState(k1), bytesToState(k2), rounds);
}

function blockDecryptWithKeys(ciphertext, k1, k2, rounds) {
	return blockDecryptWithKeysState(ciphertext, bytesToState(k1), bytesToState(k2), rounds);
}

function pkcs7Pad(data, blockSize) {
	const padLen = blockSize - (data.length % blockSize);
	const padded = new Uint8Array(data.length + padLen);
	padded.set(data);
	for (let i = data.length; i < padded.length; i++) {
		padded[i] = padLen;
	}
	return padded;
}

// PKCS#7 去填充（常数时间）
function pkcs7Unpad(data, blockSize) {
	if (data.length === 0 || data.length % blockSize !== 0) {
		throw new FlashSwirlError(Status.E_PARAM, "数据长度无效");
	}
	const padLen = data[data.length - 1];
	let bad = (padLen === 0 || padLen > blockSize) ? 1 : 0;
	let diff = 0;
	for (let i = data.length - blockSize; i < data.length; i++) {
		const inPadRange = (i >= data.length - padLen) ? 1 : 0;
		diff |= inPadRange & (data[i] ^ padLen);
	}
	if ((bad | diff) !== 0) {
		throw new FlashSwirlError(Status.E_PARAM, "填充无效");
	}
	return data.subarray(0, data.length - padLen);
}

function encryptCBCInternal(key, iv, plaintext, rounds) {
	if (!(iv instanceof Uint8Array) || iv.length !== BLOCK_SIZE) {
		throw new FlashSwirlError(Status.E_PARAM, `IV长度必须为 ${BLOCK_SIZE} 字节`);
	}
	validateKey(key);

	const [k1, k2] = deriveBlockKeys(key, rounds);

	const k1State = bytesToState(k1);
	const k2State = bytesToState(k2);

	try {
		const padded = pkcs7Pad(plaintext, BLOCK_SIZE);
		const ciphertext = new Uint8Array(padded.length);
		const prevBlock = new Uint8Array(iv);

		for (let i = 0; i < padded.length; i += BLOCK_SIZE) {
			const block = new Uint8Array(BLOCK_SIZE);
			for (let j = 0; j < BLOCK_SIZE; j++) {
				block[j] = padded[i + j] ^ prevBlock[j];
			}

			const encrypted = blockEncryptWithKeysState(block, k1State, k2State, rounds);
			ciphertext.set(encrypted, i);
			prevBlock.set(encrypted);
		}

		return ciphertext;
	} finally {
		clearBuffer(k1);
		clearBuffer(k2);
	}
}

function decryptCBCInternal(key, iv, ciphertext, rounds) {
	if (!(iv instanceof Uint8Array) || iv.length !== BLOCK_SIZE) {
		throw new FlashSwirlError(Status.E_PARAM, `IV长度必须为 ${BLOCK_SIZE} 字节`);
	}
	validateKey(key);

	if (ciphertext.length % BLOCK_SIZE !== 0) {
		throw new FlashSwirlError(Status.E_PARAM, "密文长度必须是块大小的整数倍");
	}

	const [k1, k2] = deriveBlockKeys(key, rounds);

	const k1State = bytesToState(k1);
	const k2State = bytesToState(k2);

	try {
		const plaintext = new Uint8Array(ciphertext.length);
		const prevBlock = new Uint8Array(iv);

		for (let i = 0; i < ciphertext.length; i += BLOCK_SIZE) {
			const block = ciphertext.subarray(i, i + BLOCK_SIZE);
			const decrypted = blockDecryptWithKeysState(block, k1State, k2State, rounds);

			for (let j = 0; j < BLOCK_SIZE; j++) {
				plaintext[i + j] = decrypted[j] ^ prevBlock[j];
			}
			prevBlock.set(block);
		}

		return pkcs7Unpad(plaintext, BLOCK_SIZE);
	} finally {
		clearBuffer(k1);
		clearBuffer(k2);
	}
}

// GF(2^256) 乘法，约化多项式 x^256 + x^10 + x^5 + x^2 + 1
function gf256Mul(tweak) {
	let carry = 0;
	for (let i = 0; i < BLOCK_SIZE; i++) {
		const newCarry = tweak[i] >> 7;
		tweak[i] = ((tweak[i] << 1) | carry) & 0xff;
		carry = newCarry;
	}
	if (carry) {
		tweak[0] ^= 0x25;
		tweak[1] ^= 0x04;
	}
}

function generateXTSTweakWithKeys(key2, sectorNum, rounds) {
	const tweak = new Uint8Array(BLOCK_SIZE);
	writeUint64LE(tweak, 0, BigInt(sectorNum));

	const [k1, k2] = deriveBlockKeys(key2, rounds);

	try {
		return blockEncryptWithKeys(tweak, k1, k2, rounds);
	} finally {
		clearBuffer(k1);
		clearBuffer(k2);
	}
}

function encryptXTSInternal(key1, key2, sectorNum, plaintext, rounds) {
	validateKey(key1);
	validateKey(key2);
	if (!(plaintext instanceof Uint8Array) || plaintext.length === 0) {
		throw new FlashSwirlError(Status.E_PARAM, "明文不能为空");
	}

	const [k1, k2] = deriveBlockKeys(key1, rounds);

	const k1State = bytesToState(k1);
	const k2State = bytesToState(k2);

	try {
		const tweak = generateXTSTweakWithKeys(key2, sectorNum, rounds);
		const ciphertext = new Uint8Array(plaintext.length);
		const numFullBlocks = Math.floor(plaintext.length / BLOCK_SIZE);
		const remaining = plaintext.length % BLOCK_SIZE;

		if (remaining === 0) {
			for (let i = 0; i < numFullBlocks; i++) {
				const offset = i * BLOCK_SIZE;
				const block = new Uint8Array(BLOCK_SIZE);
				block.set(plaintext.subarray(offset, offset + BLOCK_SIZE));

				for (let j = 0; j < BLOCK_SIZE; j++) {
					block[j] ^= tweak[j];
				}

				const encrypted = blockEncryptWithKeysState(block, k1State, k2State, rounds);

				for (let j = 0; j < BLOCK_SIZE; j++) {
					ciphertext[offset + j] = encrypted[j] ^ tweak[j];
				}

				gf256Mul(tweak);
			}
		} else {
			if (numFullBlocks < 1) {
				throw new FlashSwirlError(Status.E_PARAM, "XTS模式需要至少一个完整块");
			}

			for (let i = 0; i < numFullBlocks - 1; i++) {
				const offset = i * BLOCK_SIZE;
				const block = new Uint8Array(BLOCK_SIZE);
				block.set(plaintext.subarray(offset, offset + BLOCK_SIZE));

				for (let j = 0; j < BLOCK_SIZE; j++) {
					block[j] ^= tweak[j];
				}

				const encrypted = blockEncryptWithKeysState(block, k1State, k2State, rounds);

				for (let j = 0; j < BLOCK_SIZE; j++) {
					ciphertext[offset + j] = encrypted[j] ^ tweak[j];
				}

				gf256Mul(tweak);
			}

			const prevOffset = (numFullBlocks - 1) * BLOCK_SIZE;
			const remOffset = numFullBlocks * BLOCK_SIZE;

			const prevTweak = new Uint8Array(tweak);
			gf256Mul(tweak);

			const prevBlock = new Uint8Array(BLOCK_SIZE);
			prevBlock.set(plaintext.subarray(prevOffset, prevOffset + BLOCK_SIZE));

			for (let j = 0; j < BLOCK_SIZE; j++) {
				prevBlock[j] ^= prevTweak[j];
			}

			const encryptedPrev = blockEncryptWithKeysState(prevBlock, k1State, k2State, rounds);

			for (let j = 0; j < BLOCK_SIZE; j++) {
				encryptedPrev[j] ^= prevTweak[j];
			}

			const lastBlock = new Uint8Array(BLOCK_SIZE);
			lastBlock.set(plaintext.subarray(remOffset, remOffset + remaining));
			lastBlock.set(encryptedPrev.subarray(remaining), remaining);

			for (let j = 0; j < BLOCK_SIZE; j++) {
				lastBlock[j] ^= tweak[j];
			}

			const encryptedLast = blockEncryptWithKeysState(lastBlock, k1State, k2State, rounds);

			for (let j = 0; j < BLOCK_SIZE; j++) {
				encryptedLast[j] ^= tweak[j];
			}

			ciphertext.set(encryptedLast, prevOffset);
			ciphertext.set(encryptedPrev.subarray(0, remaining), remOffset);
		}

		return ciphertext;
	} finally {
		clearBuffer(k1);
		clearBuffer(k2);
	}
}

function decryptXTSInternal(key1, key2, sectorNum, ciphertext, rounds) {
	validateKey(key1);
	validateKey(key2);
	if (!(ciphertext instanceof Uint8Array) || ciphertext.length === 0) {
		throw new FlashSwirlError(Status.E_PARAM, "密文不能为空");
	}

	const [k1, k2] = deriveBlockKeys(key1, rounds);

	const k1State = bytesToState(k1);
	const k2State = bytesToState(k2);

	try {
		const tweak = generateXTSTweakWithKeys(key2, sectorNum, rounds);
		const plaintext = new Uint8Array(ciphertext.length);
		const numFullBlocks = Math.floor(ciphertext.length / BLOCK_SIZE);
		const remaining = ciphertext.length % BLOCK_SIZE;

		if (remaining === 0) {
			for (let i = 0; i < numFullBlocks; i++) {
				const offset = i * BLOCK_SIZE;
				const block = new Uint8Array(BLOCK_SIZE);
				block.set(ciphertext.subarray(offset, offset + BLOCK_SIZE));

				for (let j = 0; j < BLOCK_SIZE; j++) {
					block[j] ^= tweak[j];
				}

				const decrypted = blockDecryptWithKeysState(block, k1State, k2State, rounds);

				for (let j = 0; j < BLOCK_SIZE; j++) {
					plaintext[offset + j] = decrypted[j] ^ tweak[j];
				}

				gf256Mul(tweak);
			}
		} else {
			if (numFullBlocks < 1) {
				throw new FlashSwirlError(Status.E_PARAM, "XTS模式需要至少一个完整块");
			}

			for (let i = 0; i < numFullBlocks - 1; i++) {
				const offset = i * BLOCK_SIZE;
				const block = new Uint8Array(BLOCK_SIZE);
				block.set(ciphertext.subarray(offset, offset + BLOCK_SIZE));

				for (let j = 0; j < BLOCK_SIZE; j++) {
					block[j] ^= tweak[j];
				}

				const decrypted = blockDecryptWithKeysState(block, k1State, k2State, rounds);

				for (let j = 0; j < BLOCK_SIZE; j++) {
					plaintext[offset + j] = decrypted[j] ^ tweak[j];
				}

				gf256Mul(tweak);
			}

			const prevOffset = (numFullBlocks - 1) * BLOCK_SIZE;
			const remOffset = numFullBlocks * BLOCK_SIZE;

			const prevTweak = new Uint8Array(tweak);
			gf256Mul(tweak);

			const lastBlock = new Uint8Array(BLOCK_SIZE);
			lastBlock.set(ciphertext.subarray(prevOffset, prevOffset + BLOCK_SIZE));

			for (let j = 0; j < BLOCK_SIZE; j++) {
				lastBlock[j] ^= tweak[j];
			}

			const decryptedLast = blockDecryptWithKeysState(lastBlock, k1State, k2State, rounds);

			for (let j = 0; j < BLOCK_SIZE; j++) {
				decryptedLast[j] ^= tweak[j];
			}

			const prevBlock = new Uint8Array(BLOCK_SIZE);
			prevBlock.set(ciphertext.subarray(remOffset, remOffset + remaining));
			prevBlock.set(decryptedLast.subarray(remaining), remaining);

			for (let j = 0; j < BLOCK_SIZE; j++) {
				prevBlock[j] ^= prevTweak[j];
			}

			const decryptedPrev = blockDecryptWithKeysState(prevBlock, k1State, k2State, rounds);

			for (let j = 0; j < BLOCK_SIZE; j++) {
				decryptedPrev[j] ^= prevTweak[j];
			}

			plaintext.set(decryptedPrev, prevOffset);
			plaintext.set(decryptedLast.subarray(0, remaining), remOffset);
		}

		return plaintext;
	} finally {
		clearBuffer(k1);
		clearBuffer(k2);
	}
}

// 返回 16 字节标签，与密文分离
function aeadEncryptCore(key, nonce, input, output, additionalData, rounds) {
	validateKeyAndNonce(key, nonce);

	const [encryptionKey, authKey] = deriveKeys(key, nonce, rounds);
	try {
		const { ipad, opad } = prepareAeadHmac(authKey, rounds);
		const normalizedRounds = normalizeRounds(rounds);
		// 标签哈希与哈希本体使用相同的归一化轮数
		const hashRounds = normalizedRounds;

		const inner = HashState.withRounds(hashRounds);
		inner.write(ipad);
		aeadMacWriteAd(inner, additionalData);

		const baseNonce = makeBaseNonce(encryptionKey, nonce);

		try {
			let ctLen = 0n;
			processStreamCore(baseNonce, normalizedRounds, input, output, (chunk, fullBlockSize, remaining) => {
				if (fullBlockSize > 0) inner.write(chunk.subarray(0, fullBlockSize));
				if (remaining > 0) inner.write(chunk.subarray(fullBlockSize, fullBlockSize + remaining));
				ctLen += BigInt(fullBlockSize + remaining);
			});

			aeadMacFinish(inner, BigInt(additionalData ? additionalData.length : 0), ctLen);
			const outer = HashState.withRounds(hashRounds);
			outer.write(opad);
			outer.write(inner.sum());
			return outer.sum().subarray(0, TAG_SIZE);
		} finally {
			clearBuffer(baseNonce);
		}
	} finally {
		clearBuffer(encryptionKey);
		clearBuffer(authKey);
	}
}

// expectedTag 为独立标签，验证失败抛 E_AUTH
function aeadDecryptCore(key, nonce, ciphertext, expectedTag, additionalData, rounds) {
	validateKeyAndNonce(key, nonce);
	if (!(expectedTag instanceof Uint8Array) || expectedTag.length !== TAG_SIZE) {
		throw new FlashSwirlError(Status.E_PARAM, `标签长度必须为 ${TAG_SIZE} 字节`);
	}

	const [encryptionKey, authKey] = deriveKeys(key, nonce, rounds);
	try {
		const { ipad, opad } = prepareAeadHmac(authKey, rounds);
		const normalizedRounds = normalizeRounds(rounds);
		const hashRounds = normalizedRounds;

		const inner = HashState.withRounds(hashRounds);
		inner.write(ipad);
		aeadMacWriteAd(inner, additionalData);
		inner.write(ciphertext);
		aeadMacFinish(inner, BigInt(additionalData ? additionalData.length : 0), BigInt(ciphertext.length));
		const outer = HashState.withRounds(hashRounds);
		outer.write(opad);
		outer.write(inner.sum());
		if (!constantTimeCompare(outer.sum().subarray(0, TAG_SIZE), expectedTag)) {
			throw new FlashSwirlError(Status.E_AUTH, "认证失败");
		}

		const baseNonce = makeBaseNonce(encryptionKey, nonce);
		try {
			const output = new MemoryWriter();
			processStreamCore(baseNonce, normalizedRounds, new MemoryReader(ciphertext), output);
			return output.getResult();
		} finally {
			clearBuffer(baseNonce);
		}
	} finally {
		clearBuffer(encryptionKey);
		clearBuffer(authKey);
	}
}

function splitSIVKey(key) {
	if (!(key instanceof Uint8Array) || key.length !== SIV_KEY_SIZE) {
		throw new FlashSwirlError(Status.E_PARAM, `SIV密钥长度必须为 ${SIV_KEY_SIZE} 字节`);
	}
	return [new Uint8Array(key.subarray(0, KEY_SIZE)), new Uint8Array(key.subarray(KEY_SIZE, SIV_KEY_SIZE))];
}

// MAC 输入为 len(AD)‖AD‖明文，长度前缀避免边界歧义
function computeSIVV(macKey, additionalData, plaintext, rounds) {
	const lenBuf = new Uint8Array(8);
	new DataView(lenBuf.buffer).setBigUint64(0, BigInt(additionalData.length), true);
	const macInput = new Uint8Array(8 + additionalData.length + plaintext.length);
	macInput.set(lenBuf, 0);
	macInput.set(additionalData, 8);
	macInput.set(plaintext, 8 + additionalData.length);
	const fullMac = hmacBytes(macKey, macInput, rounds);
	const v = new Uint8Array(NONCE_SIZE);
	v.set(fullMac.subarray(0, NONCE_SIZE));
	clearBuffer(fullMac);
	return v;
}

// 输出格式 V || CTR密文
function encryptSIVInternal(key, plaintext, additionalData, rounds) {
	const [macKey, encKey] = splitSIVKey(key);
	let v = null;
	try {
		v = computeSIVV(macKey, additionalData, plaintext, rounds);

		const writer = new MemoryWriter();
		streamProcess(encKey, rounds, new MemoryReader(plaintext), writer, v);
		const ct = new Uint8Array(NONCE_SIZE + writer.length);
		ct.set(v, 0);
		ct.set(writer.getResult(), NONCE_SIZE);
		clearBuffer(writer.buffer);
		return ct;
	} finally {
		if (v) clearBuffer(v);
		clearBuffer(macKey);
		clearBuffer(encKey);
	}
}

// 输入为 V || 密文，V 不匹配抛 E_AUTH
function decryptSIVInternal(key, data, additionalData, rounds) {
	const [macKey, encKey] = splitSIVKey(key);
	let v = null;
	let plaintext = null;
	try {
		if (!(data instanceof Uint8Array) || data.length < NONCE_SIZE) {
			throw new FlashSwirlError(Status.E_PARAM, "输入数据过短，缺少 SIV 向量");
		}

		v = new Uint8Array(data.subarray(0, NONCE_SIZE));
		const ciphertext = data.subarray(NONCE_SIZE);

		const ptWriter = new MemoryWriter();
		streamProcess(encKey, rounds, new MemoryReader(ciphertext), ptWriter, v);
		plaintext = ptWriter.getResult();

		const vPrime = computeSIVV(macKey, additionalData, plaintext, rounds);
		if (!constantTimeCompare(v, vPrime)) {
			clearBuffer(plaintext);
			plaintext = null;
			throw new FlashSwirlError(Status.E_AUTH, "SIV验证失败：V不匹配");
		}

		const out = new Uint8Array(plaintext);
		clearBuffer(plaintext);
		plaintext = null;
		return out;
	} finally {
		if (v) clearBuffer(v);
		if (plaintext) clearBuffer(plaintext);
		clearBuffer(macKey);
		clearBuffer(encKey);
	}
}

const EMPTY_BYTES = new Uint8Array(0);

// 流源 read 回调填入 buf 返回字节数，0 表示结束
function normIn(src, optional = false, label = '输入') {
	if (src === null || src === undefined) {
		if (optional) return null;
		throw new FlashSwirlError(Status.E_PARAM, `缺少${label}描述`);
	}
	if (src instanceof Uint8Array) {
		return { data: src, read: null, pos: 0, totalLen: src.length };
	}
	if (src.data instanceof Uint8Array) {
		return { data: src.data, read: null, pos: 0, totalLen: src.data.length };
	}
	if (typeof src.read === 'function') {
		const total = (src.totalLen === undefined || src.totalLen === null) ? LEN_UNKNOWN : src.totalLen;
		if (total !== LEN_UNKNOWN && (!Number.isSafeInteger(total) || total < 0)) {
			throw new FlashSwirlError(Status.E_PARAM, `${label} totalLen 无效`);
		}
		return { data: null, read: src.read, pos: 0, totalLen: total };
	}
	return { data: EMPTY_BYTES, read: null, pos: 0, totalLen: 0 };
}

function normOut(sink, label = '输出') {
	if (sink === null || sink === undefined) {
		throw new FlashSwirlError(Status.E_PARAM, `缺少${label}描述`);
	}
	if (sink.data instanceof Uint8Array) {
		return { data: sink.data, cap: sink.data.length, write: null, pos: 0 };
	}
	if (typeof sink.write === 'function') {
		return { data: null, cap: Infinity, write: sink.write, pos: 0 };
	}
	// 都为空时容量为零，任何写出都报容量不足
	return { data: null, cap: 0, write: null, pos: 0 };
}

// 返回 buf 上的视图，null 表示输入结束；流源数据会复制进 buf
async function readChunk(cur, buf) {
	if (cur.data !== null) {
		if (cur.pos >= cur.data.length) return null;
		const end = Math.min(cur.pos + buf.length, cur.data.length);
		const n = end - cur.pos;
		buf.set(cur.data.subarray(cur.pos, end));
		cur.pos = end;
		return buf.subarray(0, n);
	}
	let r;
	try {
		r = await cur.read(buf);
	} catch (e) {
		throw new FlashSwirlError(Status.E_IO, '读取回调失败');
	}
	if (r === null || r === undefined || r === 0) return null;
	if (typeof r === 'number') {
		if (r < 0 || r > buf.length) throw new FlashSwirlError(Status.E_IO, '读取回调返回长度无效');
		return buf.subarray(0, r);
	}
	if (r instanceof Uint8Array) {
		if (r.length === 0) return null;
		if (r.length > buf.length) throw new FlashSwirlError(Status.E_IO, '读取回调返回长度超过请求长度');
		if (r.buffer !== buf.buffer) buf.set(r);
		return buf.subarray(0, r.length);
	}
	throw new FlashSwirlError(Status.E_IO, '读取回调返回值无效');
}

// 写入回调拿到独立副本，可保留数据
async function sinkWrite(w, chunk) {
	const n = chunk.length;
	if (n === 0) return;
	if (w.data !== null) {
		if (w.pos + n > w.cap) throw new FlashSwirlError(Status.E_BUFFER, '输出容量不足');
		w.data.set(chunk, w.pos);
		w.pos += n;
		return;
	}
	if (w.write === null) throw new FlashSwirlError(Status.E_BUFFER, '输出容量不足');
	try {
		await w.write(new Uint8Array(chunk));
	} catch (e) {
		if (e instanceof FlashSwirlError) throw e;
		throw new FlashSwirlError(Status.E_IO, '写入回调失败');
	}
	w.pos += n;
}

// 返回独立副本，用完可安全清零
async function collectIn(cur, label = '输入') {
	if (cur.data !== null) return new Uint8Array(cur.data);
	const writer = new MemoryWriter();
	const buf = new Uint8Array(STREAM_BLOCK);
	try {
		let chunk;
		while ((chunk = await readChunk(cur, buf)) !== null) {
			writer.write(chunk);
		}
	} finally {
		buf.fill(0);
	}
	const out = new Uint8Array(writer.length);
	out.set(writer.getResult());
	return out;
}

function requireSourceLen(cur, label) {
	if (cur.data !== null) return;
	if (cur.totalLen === LEN_UNKNOWN) {
		throw new FlashSwirlError(Status.E_UNSUPPORTED, `${label} 流源必须提供 totalLen（长度未知时无法处理）`);
	}
}

async function absorbChunks(st, cur) {
	if (cur.data !== null) {
		if (cur.data.length > 0) st.write(cur.data);
		return;
	}
	const buf = new Uint8Array(STREAM_BLOCK);
	try {
		let chunk;
		while ((chunk = await readChunk(cur, buf)) !== null) {
			st.write(chunk);
		}
	} finally {
		buf.fill(0);
	}
}

function requireOutLen(len) {
	if (typeof len !== 'number' || !Number.isInteger(len) || len < 0) {
		throw new FlashSwirlError(Status.E_PARAM, '输出长度必须是非负整数');
	}
	if (!Number.isSafeInteger(len)) {
		throw new FlashSwirlError(Status.E_UNSUPPORTED, '输出长度超出可表示范围');
	}
	return len;
}

function toBytes(value, label) {
	if (value === null || value === undefined) return EMPTY_BYTES;
	if (value instanceof Uint8Array) return value;
	if (value.data instanceof Uint8Array) return value.data;
	throw new FlashSwirlError(Status.E_PARAM, `${label}必须是 Uint8Array`);
}

// 前 32 字节为 HMAC 输出，更长时由 PRK 链式扩展
function macExpand(key, msg, outLen, rounds) {
	const prk = hmacBytes(key, msg, rounds);
	if (outLen <= BLOCK_SIZE) {
		return prk.subarray(0, outLen);
	}
	const out = new Uint8Array(outLen);
	out.set(prk, 0);
	let pos = BLOCK_SIZE;
	let prev = prk;
	let counter = 1n;
	while (pos < outLen) {
		const buf = new Uint8Array(BLOCK_SIZE + 8);
		buf.set(prev, 0);
		writeUint64LE(buf, BLOCK_SIZE, counter);
		prev = hmacBytes(prk, buf, rounds);
		clearBuffer(buf);
		const n = Math.min(BLOCK_SIZE, outLen - pos);
		out.set(prev.subarray(0, n), pos);
		pos += n;
		counter += 1n;
	}
	clearBuffer(prk);
	return out;
}

async function fsHash(inSource, rounds = 20) {
	const cur = normIn(inSource, false, '输入');
	const nr = normalizeRounds(rounds);
	if (cur.data !== null) {
		return hashBytes(cur.data, rounds);
	}
	const st = HashState.withRounds(nr);
	try {
		await absorbChunks(st, cur);
		return st.sum();
	} finally {
		st.state.fill(0);
		st.pending.fill(0);
	}
}

async function fsMac(key, msgSource, outSink, outLen, rounds = 20) {
	validateKey(key);
	const cur = normIn(msgSource, false, '消息');
	const w = normOut(outSink);
	requireOutLen(outLen);
	if (outLen === 0) return;

	const msg = await collectIn(cur, '消息');
	try {
		const tag = macExpand(key, msg, outLen, rounds);
		await sinkWrite(w, tag);
		if (tag.length !== outLen) clearBuffer(tag);
	} finally {
		clearBuffer(msg);
	}
}

async function fsMacVerify(key, msgSource, tag, rounds = 20) {
	validateKey(key);
	if (!(tag instanceof Uint8Array) || tag.length === 0) {
		throw new FlashSwirlError(Status.E_PARAM, '标签不能为空');
	}
	const cur = normIn(msgSource, false, '消息');
	const msg = await collectIn(cur, '消息');
	try {
		const expected = macExpand(key, msg, tag.length, rounds);
		const ok = constantTimeCompare(expected, tag);
		if (expected.length === tag.length) {
			// 视图指向中间缓冲，由垃圾回收处理
		} else {
			clearBuffer(expected);
		}
		return ok;
	} finally {
		clearBuffer(msg);
	}
}

async function fsHmac(key, msgSource, rounds = 20) {
	const cur = normIn(msgSource, false, '消息');
	const msg = await collectIn(cur, '消息');
	try {
		return hmacBytes(key, msg, rounds);
	} finally {
		clearBuffer(msg);
	}
}

async function fsHkdf(ikmSource, saltSource, infoSource, outSink, outLen, rounds = 20) {
	const ikmCur = normIn(ikmSource, true, 'ikm');
	const saltCur = normIn(saltSource, true, 'salt');
	const infoCur = normIn(infoSource, true, 'info');
	const w = normOut(outSink);
	requireOutLen(outLen);
	if (outLen === 0) return;

	if (ikmCur !== null) requireSourceLen(ikmCur, 'ikm');
	if (saltCur !== null) requireSourceLen(saltCur, 'salt');
	if (infoCur !== null) requireSourceLen(infoCur, 'info');

	const ikm = ikmCur === null ? EMPTY_BYTES : await collectIn(ikmCur, 'ikm');
	const salt = saltCur === null ? EMPTY_BYTES : await collectIn(saltCur, 'salt');
	const info = infoCur === null ? EMPTY_BYTES : await collectIn(infoCur, 'info');
	try {
		const out = hkdfInternal(ikm, salt, info, outLen, rounds);
		await sinkWrite(w, out);
		clearBuffer(out);
	} finally {
		if (ikm.length > 0) clearBuffer(ikm);
		if (salt.length > 0) clearBuffer(salt);
	}
}

async function fsPbkdf2(password, salt, iterations, outSink, outLen, rounds = 20) {
	const pwd = toBytes(password, '密码');
	const saltBytes = toBytes(salt, 'salt');
	const w = normOut(outSink);
	requireOutLen(outLen);
	if (outLen === 0) return;

	const out = pbkdf2Internal(pwd, saltBytes, iterations, outLen, rounds);
	await sinkWrite(w, out);
	clearBuffer(out);
}

// CTR 型，加解密同一函数
async function fsCrypt(key, nonce, inSource, outSink, rounds = 20) {
	validateKeyAndNonce(key, nonce);
	const cur = normIn(inSource, false, '输入');
	const w = normOut(outSink);
	const nr = normalizeRounds(rounds);

	if (cur.data !== null && w.data !== null && cur.data.length <= INLINE_LIMIT) {
		const len = cur.data.length;
		if (w.cap < len) throw new FlashSwirlError(Status.E_BUFFER, '输出容量不足');
		const writer = { buffer: w.data, length: 0, write(c) { this.buffer.set(c, this.length); this.length += c.length; } };
		const baseNonce = makeBaseNonce(key, nonce);
		try {
			processStreamCore(baseNonce, nr, new MemoryReader(cur.data), writer);
		} finally {
			clearBuffer(baseNonce);
		}
		w.pos = len;
		return;
	}

	const baseNonce = makeBaseNonce(key, nonce);
	const buf = new Uint8Array(STREAM_BLOCK);
	try {
		let counter = 0n;
		let pendingLen = 0; // buf 头部暂存的不足一块数据长度
		let chunk;
		while ((chunk = await readChunk(cur, pendingLen > 0 ? buf.subarray(pendingLen) : buf)) !== null) {
			const total = pendingLen + chunk.length;
			const processable = Math.floor(total / BLOCK_SIZE) * BLOCK_SIZE;
			if (processable > 0) {
				counter = processKeystreamBlocks(baseNonce, counter, nr, buf.subarray(0, processable));
				await sinkWrite(w, buf.subarray(0, processable));
			}
			pendingLen = total - processable;
			if (pendingLen > 0) buf.copyWithin(0, processable, total);
		}
		if (pendingLen > 0) {
			const keystream = generateKeystreamBlock(baseNonce, counter, nr);
			xorBytes(buf.subarray(0, pendingLen), keystream, pendingLen);
			await sinkWrite(w, buf.subarray(0, pendingLen));
		}
	} finally {
		buf.fill(0);
		clearBuffer(baseNonce);
	}
}

async function fsAeadDecrypt(key, nonce, adSource, inSource, outSink, tag, rounds = 20) {
	validateKeyAndNonce(key, nonce);
	const adCur = normIn(adSource, true, '附加数据');
	const cur = normIn(inSource, false, '输入');
	const w = normOut(outSink);
	const ad = adCur === null ? EMPTY_BYTES : await collectIn(adCur, '附加数据');

	const ciphertext = await collectIn(cur, '密文');
	let plaintext = null;
	try {
		plaintext = aeadDecryptCore(key, nonce, ciphertext, tag, ad, rounds);
		if (plaintext.length > w.cap - w.pos) throw new FlashSwirlError(Status.E_BUFFER, '输出容量不足');
		await sinkWrite(w, plaintext);
	} finally {
		if (plaintext) clearBuffer(plaintext);
		clearBuffer(ciphertext);
	}
}

async function fsSivEncrypt(key64, adSource, inSource, outSink, rounds = 20) {
	const adCur = normIn(adSource, true, '附加数据');
	const cur = normIn(inSource, false, '输入');
	const w = normOut(outSink);
	const ad = adCur === null ? EMPTY_BYTES : await collectIn(adCur, '附加数据');
	const plaintext = await collectIn(cur, '明文');
	try {
		const out = encryptSIVInternal(key64, plaintext, ad, rounds);
		await sinkWrite(w, out);
	} finally {
		if (plaintext.length > 0) clearBuffer(plaintext);
	}
}

async function fsSivDecrypt(key64, adSource, inSource, outSink, rounds = 20) {
	const adCur = normIn(adSource, true, '附加数据');
	const cur = normIn(inSource, false, '输入');
	const w = normOut(outSink);
	const ad = adCur === null ? EMPTY_BYTES : await collectIn(adCur, '附加数据');
	const data = await collectIn(cur, '密文');
	try {
		const out = decryptSIVInternal(key64, data, ad, rounds);
		await sinkWrite(w, out);
	} finally {
		clearBuffer(data);
	}
}

async function fsCbcEncrypt(key, iv, inSource, outSink, rounds = 20) {
	validateKey(key);
	const cur = normIn(inSource, false, '输入');
	const w = normOut(outSink);
	const plaintext = await collectIn(cur, '明文');
	try {
		const out = encryptCBCInternal(key, iv, plaintext, rounds);
		await sinkWrite(w, out);
	} finally {
		if (plaintext.length > 0) clearBuffer(plaintext);
	}
}

async function fsCbcDecrypt(key, iv, inSource, outSink, rounds = 20) {
	validateKey(key);
	const cur = normIn(inSource, false, '输入');
	const w = normOut(outSink);
	const ciphertext = await collectIn(cur, '密文');
	try {
		const out = decryptCBCInternal(key, iv, ciphertext, rounds);
		await sinkWrite(w, out);
	} finally {
		clearBuffer(ciphertext);
	}
}

function fsXtsEncrypt(key1, key2, sector, data, rounds = 20) {
	return encryptXTSInternal(key1, key2, BigInt(sector), data, rounds);
}

function fsXtsDecrypt(key1, key2, sector, data, rounds = 20) {
	return decryptXTSInternal(key1, key2, BigInt(sector), data, rounds);
}

async function fsRandomBytes(n) {
	requireOutLen(n);
	const out = new Uint8Array(n);
	if (n === 0) return out;
	const cryptoObj = typeof globalThis !== 'undefined' ? globalThis.crypto : undefined;
	if (!cryptoObj || typeof cryptoObj.getRandomValues !== 'function') {
		throw new FlashSwirlError(Status.E_UNSUPPORTED, '当前环境不支持密码学安全随机数');
	}
	// getRandomValues 单次最多 65536 字节
	for (let pos = 0; pos < n; pos += 65536) {
		cryptoObj.getRandomValues(out.subarray(pos, Math.min(pos + 65536, n)));
	}
	return out;
}

async function fsRandomNonce() {
	return fsRandomBytes(NONCE_SIZE);
}

// KAT：hash("FlashSwirl", 20轮) 的标准摘要
const KAT_MESSAGE = new TextEncoder().encode('FlashSwirl');
const KAT_DIGEST_ROUNDS20 = new Uint8Array([
	0x51, 0x3f, 0xa2, 0x74, 0xcb, 0xaa, 0x7d, 0x77,
	0x42, 0x96, 0x23, 0x14, 0x87, 0xaf, 0xd7, 0xca,
	0x89, 0x77, 0xfe, 0x97, 0xea, 0x1d, 0x97, 0xf1,
	0x91, 0x21, 0xc6, 0x1e, 0x7c, 0x8b, 0xe0, 0xa2
]);

// NIST SP 800-90A 风格健康检测
async function fsHealthTest() {
	const result = {
		katPassed: false,
		continuousRepeatPassed: false,
		katDetail: '',
		continuousDetail: ''
	};

	const digest = hashBytes(KAT_MESSAGE, 20);
	if (constantTimeCompare(digest, KAT_DIGEST_ROUNDS20)) {
		result.katPassed = true;
		result.katDetail = 'KAT通过：hash("FlashSwirl", 20轮) 摘要匹配';
	} else {
		result.katDetail = 'KAT失败：hash("FlashSwirl", 20轮) 摘要不匹配';
	}

	if (result.katPassed) {
		try {
			const key = new Uint8Array(KEY_SIZE);
			const nonce = new Uint8Array(NONCE_SIZE);
			const data = new TextEncoder().encode('health test');
			const enc = new Uint8Array(data.length);
			const dec = new Uint8Array(data.length);
			const nw = { buffer: enc, length: 0, write(c) { this.buffer.set(c, this.length); this.length += c.length; } };
			streamProcess(key, 20, new MemoryReader(data), nw, nonce);
			const dw = { buffer: dec, length: 0, write(c) { this.buffer.set(c, this.length); this.length += c.length; } };
			streamProcess(key, 20, new MemoryReader(enc), dw, nonce);
			if (!constantTimeCompare(dec, data)) {
				result.katPassed = false;
				result.katDetail = 'KAT失败：流加密解密回环不一致';
			} else {
				result.katDetail += '；流加密解密回环通过';
			}
		} catch (e) {
			result.katPassed = false;
			result.katDetail = 'KAT失败：流加密解密回环异常';
		}
	}

	try {
		const r1 = await fsRandomBytes(32);
		const r2 = await fsRandomBytes(32);
		result.continuousRepeatPassed = !constantTimeCompare(r1, r2);
		result.continuousDetail = result.continuousRepeatPassed
			? '连续随机输出重复检测通过'
			: '连续随机输出重复检测失败：两次输出相同';
	} catch (e) {
		result.continuousDetail = '连续随机输出重复检测失败：随机数不可用';
	}

	return result;
}

function fsZeroize(buf) {
	if (buf instanceof Uint8Array) buf.fill(0);
	else if (buf instanceof ArrayBuffer) new Uint8Array(buf).fill(0);
}

async function fsAeadEncryptFull(key, nonce, adSource, inSource, outSink, rounds = 20) {
	validateKeyAndNonce(key, nonce);
	const adCur = normIn(adSource, true, '附加数据');
	const cur = normIn(inSource, false, '输入');
	const w = normOut(outSink);
	const ad = adCur === null ? EMPTY_BYTES : await collectIn(adCur, '附加数据');
	const plaintext = await collectIn(cur, '明文');
	try {
		const writer = new MemoryWriter(plaintext.length + 64);
		const tag = aeadEncryptCore(key, nonce, new MemoryReader(plaintext), writer, ad, rounds);
		if (writer.length > w.cap - w.pos) throw new FlashSwirlError(Status.E_BUFFER, '输出容量不足');
		await sinkWrite(w, writer.getResult());
		clearBuffer(writer.buffer);
		return new Uint8Array(tag);
	} finally {
		if (plaintext.length > 0) clearBuffer(plaintext);
	}
}

const FlashSwirl = {
	BLOCK_SIZE,
	KEY_SIZE,
	SIV_KEY_SIZE,
	NONCE_SIZE,
	TAG_SIZE,
	HASH_SIZE,
	MAC_SIZE,
	INLINE_LIMIT,
	STREAM_BLOCK,
	LEN_UNKNOWN,

	Status,

	hash: fsHash,
	mac: fsMac,
	macVerify: fsMacVerify,
	hmac: fsHmac,
	hkdf: fsHkdf,
	pbkdf2: fsPbkdf2,
	crypt: fsCrypt,
	aeadEncrypt: fsAeadEncryptFull,
	aeadDecrypt: fsAeadDecrypt,
	sivEncrypt: fsSivEncrypt,
	sivDecrypt: fsSivDecrypt,
	cbcEncrypt: fsCbcEncrypt,
	cbcDecrypt: fsCbcDecrypt,
	xtsEncrypt: fsXtsEncrypt,
	xtsDecrypt: fsXtsDecrypt,
	randomBytes: fsRandomBytes,
	randomNonce: fsRandomNonce,
	healthTest: fsHealthTest,
	zeroize: fsZeroize,

	FlashSwirlError,
};

if (typeof module !== 'undefined' && module.exports) {
	module.exports = FlashSwirl;
} else if (typeof window !== 'undefined') {
	window.FlashSwirl = FlashSwirl;
}
