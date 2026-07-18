// arm64 NEON 批量密钥流：128 位 NEON 一次 4 块
// r_k = [4 块的同一个状态字 k]，四分之一轮的每条标量指令升级为 128 位向量指令
// plan9 ARM64 指令形式：三操作数指令最后一个是目的（VADD Vx, Vy, Vz 表示 Vz = Vy + Vx）

#include "textflag.h"

// rotl32(x, R) = (x << R) | (x >> (32-R))，V8/V9 作临时；x 需带 .S4 后缀，dst 可与 x 同寄存器
#define ROTL32_NEON(x, R, dst) \
	VSHL $R, x, V8.S4; \
	VUSHR $(32-R), x, V9.S4; \
	VORR V9.B16, V8.B16, dst.B16

// 四分之一轮：a+=b; d^=a; d=rotl16(d); c+=d; b^=c; b=rotl12(b);
//             a+=b; d^=a; d=rotl8(d); c+=d; b^=c; b=rotl7(b)
#define QR_NEON(a, b, c, d) \
	VADD b.S4, a.S4, a.S4; \
	VEOR a.B16, d.B16, d.B16; \
	ROTL32_NEON(d.S4, 16, d); \
	VADD d.S4, c.S4, c.S4; \
	VEOR c.B16, b.B16, b.B16; \
	ROTL32_NEON(b.S4, 12, b); \
	VADD b.S4, a.S4, a.S4; \
	VEOR a.B16, d.B16, d.B16; \
	ROTL32_NEON(d.S4, 8, d); \
	VADD d.S4, c.S4, c.S4; \
	VEOR c.B16, b.B16, b.B16; \
	ROTL32_NEON(b.S4, 7, b)

// 单轮闪旋：四个四分之一轮
#define SWIRL_ROUND_NEON(r0, r1, r2, r3, r4, r5, r6, r7) \
	QR_NEON(r0, r1, r2, r3); \
	QR_NEON(r4, r5, r6, r7); \
	QR_NEON(r0, r5, r2, r7); \
	QR_NEON(r1, r4, r3, r6)

// 4x4 转置：块序 V0-V7 ↔ 状态字序（zip 按 32 位元素两两交错 + 按 64 位元素组合）
// lo0..lo3 = 4 块的前 16B，hi0..hi3 = 后 16B；临时用 V8-V11
#define TRANSPOSE4_NEON(lo0, lo1, lo2, lo3, hi0, hi1, hi2, hi3) \
	VZIP1 lo1.S4, lo0.S4, V8.S4; \
	VZIP2 lo1.S4, lo0.S4, V9.S4; \
	VZIP1 lo3.S4, lo2.S4, V10.S4; \
	VZIP2 lo3.S4, lo2.S4, V11.S4; \
	VZIP1 V10.D2, V8.D2, lo0.D2; \
	VZIP2 V10.D2, V8.D2, lo1.D2; \
	VZIP1 V11.D2, V9.D2, lo2.D2; \
	VZIP2 V11.D2, V9.D2, lo3.D2; \
	VZIP1 hi1.S4, hi0.S4, V8.S4; \
	VZIP2 hi1.S4, hi0.S4, V9.S4; \
	VZIP1 hi3.S4, hi2.S4, V10.S4; \
	VZIP2 hi3.S4, hi2.S4, V11.S4; \
	VZIP1 V10.D2, V8.D2, hi0.D2; \
	VZIP2 V10.D2, V8.D2, hi1.D2; \
	VZIP1 V11.D2, V9.D2, hi2.D2; \
	VZIP2 V11.D2, V9.D2, hi3.D2

// asmKeystream4NEON NEON 一次处理 blocks 块（4 的整数倍）
// 参数：baseNonce(0) counter(8) rounds(16) dst(24) src(32) blocks(40)，共 48 字节参数区
// 通用寄存器：R0=baseNonce R2=rounds R3=dst R4=src R5=blocks R6=i R7=轮计数 R9=临时
// 向量：V0-V7=状态字 V8-V11=临时 V12-V19=初始状态 V20-V27=n0-n7 广播常驻
TEXT ·asmKeystream4NEON(SB), NOSPLIT, $0-48
	MOVD baseNonce+0(FP), R0
	MOVD counter+8(FP), R1
	MOVD rounds+16(FP), R2
	MOVD dst+24(FP), R3
	MOVD src+32(FP), R4
	MOVD blocks+40(FP), R5

	// n0-n7 广播常驻（VLD1R 不支持立即偏移，先算地址再加载）
	VLD1R (R0), [V20.S4]
	ADD $4, R0, R9
	VLD1R (R9), [V21.S4]
	ADD $4, R9, R9
	VLD1R (R9), [V22.S4]
	ADD $4, R9, R9
	VLD1R (R9), [V23.S4]
	ADD $4, R9, R9
	VLD1R (R9), [V24.S4]
	ADD $4, R9, R9
	VLD1R (R9), [V25.S4]
	ADD $4, R9, R9
	VLD1R (R9), [V26.S4]
	ADD $4, R9, R9
	VLD1R (R9), [V27.S4]

	MOVD $0, R6

loop:
	CMP R5, R6
	BGE done

	// 恢复本批 n0-n5 广播状态到 V0-V5
	VMOV V20.B16, V0.B16
	VMOV V21.B16, V1.B16
	VMOV V22.B16, V2.B16
	VMOV V23.B16, V3.B16
	VMOV V24.B16, V4.B16
	VMOV V25.B16, V5.B16

	// 组装 V6=[c0.hi..c3.hi]（与 n6 异或）、V7=[c0.lo..c3.lo]（与 n7 异或）
	MOVD R1, R8
	ADD R6, R8, R8                    // c0 = counter + i
	VMOV R8, V7.S[0]
	LSR $32, R8, R9
	VMOV R9, V6.S[0]
	ADD $1, R8, R8
	VMOV R8, V7.S[1]
	LSR $32, R8, R9
	VMOV R9, V6.S[1]
	ADD $1, R8, R8
	VMOV R8, V7.S[2]
	LSR $32, R8, R9
	VMOV R9, V6.S[2]
	ADD $1, R8, R8
	VMOV R8, V7.S[3]
	LSR $32, R8, R9
	VMOV R9, V6.S[3]
	VEOR V26.B16, V6.B16, V6.B16      // V6 = n6 ^ [c.hi]
	VEOR V27.B16, V7.B16, V7.B16      // V7 = n7 ^ [c.lo]

	// 初始状态 → V12-V19（轮运算结束后加回）
	VMOV V0.B16, V12.B16
	VMOV V1.B16, V13.B16
	VMOV V2.B16, V14.B16
	VMOV V3.B16, V15.B16
	VMOV V4.B16, V16.B16
	VMOV V5.B16, V17.B16
	VMOV V6.B16, V18.B16
	VMOV V7.B16, V19.B16

	// 轮循环：rounds 次单轮闪旋
	MOVD R2, R7
roundloop:
	CBZ  R7, rounddone
	SWIRL_ROUND_NEON(V0, V1, V2, V3, V4, V5, V6, V7)
	SUB $1, R7, R7
	JMP roundloop
rounddone:
	// 状态 + 初始状态
	VADD V12.S4, V0.S4, V0.S4
	VADD V13.S4, V1.S4, V1.S4
	VADD V14.S4, V2.S4, V2.S4
	VADD V15.S4, V3.S4, V3.S4
	VADD V16.S4, V4.S4, V4.S4
	VADD V17.S4, V5.S4, V5.S4
	VADD V18.S4, V6.S4, V6.S4
	VADD V19.S4, V7.S4, V7.S4

	// 转置：V0-V3 → 块 0-3 前 16B，V4-V7 → 后 16B
	TRANSPOSE4_NEON(V0, V1, V2, V3, V4, V5, V6, V7)

	// 与输入异或写出 4 块（每块 2 个 16B：前 16B = lo，后 16B = hi）
	VLD1.P 16(R4), [V8.B16]
	VEOR V0.B16, V8.B16, V8.B16
	VST1.P [V8.B16], 16(R3)
	VLD1.P 16(R4), [V8.B16]
	VEOR V4.B16, V8.B16, V8.B16
	VST1.P [V8.B16], 16(R3)
	VLD1.P 16(R4), [V8.B16]
	VEOR V1.B16, V8.B16, V8.B16
	VST1.P [V8.B16], 16(R3)
	VLD1.P 16(R4), [V8.B16]
	VEOR V5.B16, V8.B16, V8.B16
	VST1.P [V8.B16], 16(R3)
	VLD1.P 16(R4), [V8.B16]
	VEOR V2.B16, V8.B16, V8.B16
	VST1.P [V8.B16], 16(R3)
	VLD1.P 16(R4), [V8.B16]
	VEOR V6.B16, V8.B16, V8.B16
	VST1.P [V8.B16], 16(R3)
	VLD1.P 16(R4), [V8.B16]
	VEOR V3.B16, V8.B16, V8.B16
	VST1.P [V8.B16], 16(R3)
	VLD1.P 16(R4), [V8.B16]
	VEOR V7.B16, V8.B16, V8.B16
	VST1.P [V8.B16], 16(R3)

	ADD $4, R6
	JMP loop
done:
	RET
