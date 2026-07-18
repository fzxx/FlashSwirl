// amd64 硬件 SIMD 批量密钥流：SSE2 一次 4 块、AVX2 一次 8 块
// r_k = [N 块的同一个状态字 k]，轮运算后经 4x4 转置恢复块序再与数据异或
// 只用 caller-saved 寄存器；plan9 助记符：PSLLL/PSRLL=32 位移位，PUNPCKLDQ/HDQ=解包低/高 32 位

#include "textflag.h"

// rotl32(x, R) = (x << R) | (x >> (32-R))，X8 作临时
#define ROTL32_SSE(x, R) \
	MOVOU x, X8; \
	PSLLL $R, X8; \
	PSRLL $(32-R), x; \
	POR X8, x

// 四分之一轮：a+=b; d^=a; d=rotl16(d); c+=d; b^=c; b=rotl12(b);
//             a+=b; d^=a; d=rotl8(d); c+=d; b^=c; b=rotl7(b)
#define QR_SSE(a, b, c, d) \
	PADDL b, a; \
	PXOR a, d; \
	ROTL32_SSE(d, 16); \
	PADDL d, c; \
	PXOR c, b; \
	ROTL32_SSE(b, 12); \
	PADDL b, a; \
	PXOR a, d; \
	ROTL32_SSE(d, 8); \
	PADDL d, c; \
	PXOR c, b; \
	ROTL32_SSE(b, 7)

// 单轮闪旋：四个四分之一轮
#define SWIRL_ROUND_SSE(r0, r1, r2, r3, r4, r5, r6, r7) \
	QR_SSE(r0, r1, r2, r3); \
	QR_SSE(r4, r5, r6, r7); \
	QR_SSE(r0, r5, r2, r7); \
	QR_SSE(r1, r4, r3, r6)

// 4x4 转置：状态字序 → 块序（a-d 的 lane j 是块 j 的同一状态字，转置后 a-d 变成块 0-3 的字 0-3）
// 临时用 X8-X13，结果写回 a-d
#define TRANSPOSE4_SSE(a, b, c, d) \
	MOVOU a, X8; \
	PUNPCKLLQ b, X8; \
	MOVOU a, X9; \
	PUNPCKHLQ b, X9; \
	MOVOU c, X10; \
	PUNPCKLLQ d, X10; \
	MOVOU c, X11; \
	PUNPCKHLQ d, X11; \
	MOVOU X8, X12; \
	PUNPCKLQDQ X10, X12; \
	MOVOU X12, a; \
	MOVOU X8, X12; \
	PUNPCKHQDQ X10, X12; \
	MOVOU X12, b; \
	MOVOU X9, X12; \
	PUNPCKLQDQ X11, X12; \
	MOVOU X12, c; \
	MOVOU X9, X12; \
	PUNPCKHQDQ X11, X12; \
	MOVOU X12, d

// AVX2 rotl32(x, R) = (x << R) | (x >> (32-R))，Y8 作临时
#define ROTL32_AVX(x, R) \
	VPSLLD $R, x, Y8; \
	VPSRLD $(32-R), x, x; \
	VPOR Y8, x, x

// AVX2 四分之一轮，语义与 QR_SSE 相同
#define QR8_AVX(a, b, c, d) \
	VPADDD b, a, a; \
	VPXOR a, d, d; \
	ROTL32_AVX(d, 16); \
	VPADDD d, c, c; \
	VPXOR c, b, b; \
	ROTL32_AVX(b, 12); \
	VPADDD b, a, a; \
	VPXOR a, d, d; \
	ROTL32_AVX(d, 8); \
	VPADDD d, c, c; \
	VPXOR c, b, b; \
	ROTL32_AVX(b, 7)

// AVX2 转置：每个 128 位 lane 内 4x4 转置（转置后 a 低 lane = 块 0-3 的字 0-3，高 lane = 块 4-7 的字 0-3），临时 Y8-Y11
// plan9 三操作数顺序为 [src2, src1, dst]，解包指令的第二源写在最前
#define TRANSPOSE_LANE_AVX(a, b, c, d) \
	VPUNPCKLDQ b, a, Y8; \
	VPUNPCKHDQ b, a, Y9; \
	VPUNPCKLDQ d, c, Y10; \
	VPUNPCKHDQ d, c, Y11; \
	VPUNPCKLQDQ Y10, Y8, a; \
	VPUNPCKHQDQ Y10, Y8, b; \
	VPUNPCKLQDQ Y11, Y9, c; \
	VPUNPCKHQDQ Y11, Y9, d

// detectSIMD 启动时检测一次：1=SSE2（amd64 必有），2=AVX2
TEXT ·detectSIMD(SB), NOSPLIT, $8-8
	MOVQ BX, 0(SP)                  // CPUID 会破坏 EBX，先存栈
	MOVL $1, AX
	CPUID
	TESTL $0x08000000, CX           // ECX bit27 = OSXSAVE
	JZ    sse2_only
	TESTL $0x18000000, CX           // ECX bit28 = AVX
	JZ    sse2_only
	XORL CX, CX                     // XGETBV(0)：读 XCR0，结果在 EDX:EAX
	BYTE $0x0F
	BYTE $0x01
	BYTE $0xD0                      // XGETBV
	ANDL $0x6, AX                   // bit1 = XMM 状态启用，bit2 = YMM 状态启用
	CMPL AX, $0x6
	JNE   sse2_only
	MOVL $7, AX
	XORL CX, CX
	CPUID
	TESTL $0x20, BX                 // EBX bit5 = AVX2
	JZ    sse2_only
	MOVQ 0(SP), BX
	MOVQ $2, AX
	MOVQ AX, ret+0(FP)
	RET
sse2_only:
	MOVQ 0(SP), BX
	MOVQ $1, AX
	MOVQ AX, ret+0(FP)
	RET

// asmKeystream4SSE2 SSE2 一次处理 blocks 块（4 的整数倍）
// 参数：baseNonce(0) counter(8) rounds(16) dst(24) src(32) blocks(40)，共 48 字节参数区
// 栈：0..15(SP)=4 个计数器低 32 位，16..31(SP)=高 32 位，32..159(SP)=初始状态 o0-o7
TEXT ·asmKeystream4SSE2(SB), NOSPLIT, $160-48
	MOVQ baseNonce+0(FP), AX
	MOVQ counter+8(FP), BX
	MOVQ normalizedRounds+16(FP), CX
	MOVQ dst+24(FP), DX
	MOVQ src+32(FP), SI
	MOVQ blocks+40(FP), DI
	XORQ R8, R8

loop4:
	CMPQ R8, DI
	JGE  done4

	// X0-X5 = baseNonce[0..5] 广播（每批重建，轮循环会破坏这些寄存器）
	MOVL 0(AX), R9
	MOVL R9, X0
	PSHUFD $0, X0, X0
	MOVL 4(AX), R9
	MOVL R9, X1
	PSHUFD $0, X1, X1
	MOVL 8(AX), R9
	MOVL R9, X2
	PSHUFD $0, X2, X2
	MOVL 12(AX), R9
	MOVL R9, X3
	PSHUFD $0, X3, X3
	MOVL 16(AX), R9
	MOVL R9, X4
	PSHUFD $0, X4, X4
	MOVL 20(AX), R9
	MOVL R9, X5
	PSHUFD $0, X5, X5

	// c0 = counter + i，四个连续计数器的低/高 32 位写栈
	LEAQ (BX)(R8*1), R9
	MOVL R9, 0(SP)
	MOVQ R9, R10
	SHRQ $32, R10
	MOVL R10, 16(SP)
	LEAQ 1(R9), R10
	MOVL R10, 4(SP)
	MOVQ R10, R11
	SHRQ $32, R11
	MOVL R11, 20(SP)
	LEAQ 2(R9), R10
	MOVL R10, 8(SP)
	MOVQ R10, R11
	SHRQ $32, R11
	MOVL R11, 24(SP)
	LEAQ 3(R9), R10
	MOVL R10, 12(SP)
	MOVQ R10, R11
	SHRQ $32, R11
	MOVL R11, 28(SP)

	// X6 = n6 ^ [c0.hi..c3.hi]，X7 = n7 ^ [c0.lo..c3.lo]
	MOVL 24(AX), R9
	MOVL R9, X6
	PSHUFD $0, X6, X6
	MOVOU 16(SP), X9
	PXOR X9, X6
	MOVL 28(AX), R9
	MOVL R9, X7
	PSHUFD $0, X7, X7
	MOVOU 0(SP), X9
	PXOR X9, X7

	// 初始状态存栈（轮运算结束后加回）
	MOVOU X0, 32(SP)
	MOVOU X1, 48(SP)
	MOVOU X2, 64(SP)
	MOVOU X3, 80(SP)
	MOVOU X4, 96(SP)
	MOVOU X5, 112(SP)
	MOVOU X6, 128(SP)
	MOVOU X7, 144(SP)

	// 轮循环：rounds 次单轮闪旋
	MOVQ CX, R9
round4:
	TESTQ R9, R9
	JZ    roundsdone4
	SWIRL_ROUND_SSE(X0, X1, X2, X3, X4, X5, X6, X7)
	DECQ R9
	JMP  round4
roundsdone4:
	// 状态 + 初始状态
	MOVOU 32(SP), X8
	PADDL X8, X0
	MOVOU 48(SP), X8
	PADDL X8, X1
	MOVOU 64(SP), X8
	PADDL X8, X2
	MOVOU 80(SP), X8
	PADDL X8, X3
	MOVOU 96(SP), X8
	PADDL X8, X4
	MOVOU 112(SP), X8
	PADDL X8, X5
	MOVOU 128(SP), X8
	PADDL X8, X6
	MOVOU 144(SP), X8
	PADDL X8, X7

	// 转置：X0-X3 → 块 0-3 前 16B，X4-X7 → 块 0-3 后 16B
	TRANSPOSE4_SSE(X0, X1, X2, X3)
	TRANSPOSE4_SSE(X4, X5, X6, X7)

	// 与输入异或写出 4 块（每块 2 个 16B：前 16B = lo，后 16B = hi）
	MOVOU 0(SI), X8
	PXOR X0, X8
	MOVOU X8, 0(DX)
	MOVOU 16(SI), X8
	PXOR X4, X8
	MOVOU X8, 16(DX)
	MOVOU 32(SI), X8
	PXOR X1, X8
	MOVOU X8, 32(DX)
	MOVOU 48(SI), X8
	PXOR X5, X8
	MOVOU X8, 48(DX)
	MOVOU 64(SI), X8
	PXOR X2, X8
	MOVOU X8, 64(DX)
	MOVOU 80(SI), X8
	PXOR X6, X8
	MOVOU X8, 80(DX)
	MOVOU 96(SI), X8
	PXOR X3, X8
	MOVOU X8, 96(DX)
	MOVOU 112(SI), X8
	PXOR X7, X8
	MOVOU X8, 112(DX)

	ADDQ $128, SI
	ADDQ $128, DX
	ADDQ $4, R8
	JMP  loop4
done4:
	RET

// asmKeystream8AVX2 AVX2 一次处理 blocks 块（8 的整数倍），语义同 4 块版
// 栈：0..31(SP)=8 个计数器低 32 位，32..63(SP)=高 32 位，64..319(SP)=初始状态 o0-o7
TEXT ·asmKeystream8AVX2(SB), NOSPLIT, $352-48
	MOVQ baseNonce+0(FP), AX
	MOVQ counter+8(FP), BX
	MOVQ normalizedRounds+16(FP), CX
	MOVQ dst+24(FP), DX
	MOVQ src+32(FP), SI
	MOVQ blocks+40(FP), DI
	XORQ R8, R8

loop8:
	CMPQ R8, DI
	JGE  done8

	// c0 = counter + i，八个连续计数器的低/高 32 位写栈
	LEAQ (BX)(R8*1), R9
	MOVL R9, 0(SP)
	MOVQ R9, R10
	SHRQ $32, R10
	MOVL R10, 32(SP)
	LEAQ 1(R9), R10
	MOVL R10, 4(SP)
	MOVQ R10, R11
	SHRQ $32, R11
	MOVL R11, 36(SP)
	LEAQ 2(R9), R10
	MOVL R10, 8(SP)
	MOVQ R10, R11
	SHRQ $32, R11
	MOVL R11, 40(SP)
	LEAQ 3(R9), R10
	MOVL R10, 12(SP)
	MOVQ R10, R11
	SHRQ $32, R11
	MOVL R11, 44(SP)
	LEAQ 4(R9), R10
	MOVL R10, 16(SP)
	MOVQ R10, R11
	SHRQ $32, R11
	MOVL R11, 48(SP)
	LEAQ 5(R9), R10
	MOVL R10, 20(SP)
	MOVQ R10, R11
	SHRQ $32, R11
	MOVL R11, 52(SP)
	LEAQ 6(R9), R10
	MOVL R10, 24(SP)
	MOVQ R10, R11
	SHRQ $32, R11
	MOVL R11, 56(SP)
	LEAQ 7(R9), R10
	MOVL R10, 28(SP)
	MOVQ R10, R11
	SHRQ $32, R11
	MOVL R11, 60(SP)

	// Y0-Y5 = n0-n5 广播；Y6 = n6 ^ [c0.hi..c7.hi]，Y7 = n7 ^ [c0.lo..c7.lo]
	VPBROADCASTD 0(AX), Y0
	VPBROADCASTD 4(AX), Y1
	VPBROADCASTD 8(AX), Y2
	VPBROADCASTD 12(AX), Y3
	VPBROADCASTD 16(AX), Y4
	VPBROADCASTD 20(AX), Y5
	VMOVDQU 32(SP), Y6
	VPBROADCASTD 24(AX), Y9
	VPXOR Y9, Y6, Y6
	VMOVDQU 0(SP), Y7
	VPBROADCASTD 28(AX), Y9
	VPXOR Y9, Y7, Y7

	// 初始状态存栈（轮运算结束后加回）
	VMOVDQU Y0, 64(SP)
	VMOVDQU Y1, 96(SP)
	VMOVDQU Y2, 128(SP)
	VMOVDQU Y3, 160(SP)
	VMOVDQU Y4, 192(SP)
	VMOVDQU Y5, 224(SP)
	VMOVDQU Y6, 256(SP)
	VMOVDQU Y7, 288(SP)

	// 轮循环：rounds 次单轮闪旋
	MOVQ CX, R9
round8:
	TESTQ R9, R9
	JZ    roundsdone8
	QR8_AVX(Y0, Y1, Y2, Y3)
	QR8_AVX(Y4, Y5, Y6, Y7)
	QR8_AVX(Y0, Y5, Y2, Y7)
	QR8_AVX(Y1, Y4, Y3, Y6)
	DECQ R9
	JMP  round8
roundsdone8:
	// 状态 + 初始状态（内存操作数先加载到临时寄存器）
	VMOVDQU 64(SP), Y8
	VPADDD Y8, Y0, Y0
	VMOVDQU 96(SP), Y8
	VPADDD Y8, Y1, Y1
	VMOVDQU 128(SP), Y8
	VPADDD Y8, Y2, Y2
	VMOVDQU 160(SP), Y8
	VPADDD Y8, Y3, Y3
	VMOVDQU 192(SP), Y8
	VPADDD Y8, Y4, Y4
	VMOVDQU 224(SP), Y8
	VPADDD Y8, Y5, Y5
	VMOVDQU 256(SP), Y8
	VPADDD Y8, Y6, Y6
	VMOVDQU 288(SP), Y8
	VPADDD Y8, Y7, Y7

	// 每个 128 位 lane 内 4x4 转置：Y0-Y3 → u0-u3，Y4-Y7 → v0-v3
	TRANSPOSE_LANE_AVX(Y0, Y1, Y2, Y3)
	TRANSPOSE_LANE_AVX(Y4, Y5, Y6, Y7)

	// 拼接 lane 并异或输出：ks0-ks3 = 块 0-3（0x20 各取两源低 lane），ks4-ks7 = 块 4-7（0x31 各取高 lane）
	VPERM2I128 $0x20, Y4, Y0, Y8
	VMOVDQU 0(SI), Y9
	VPXOR Y8, Y9, Y9
	VMOVDQU Y9, 0(DX)
	VPERM2I128 $0x20, Y5, Y1, Y8
	VMOVDQU 32(SI), Y9
	VPXOR Y8, Y9, Y9
	VMOVDQU Y9, 32(DX)
	VPERM2I128 $0x20, Y6, Y2, Y8
	VMOVDQU 64(SI), Y9
	VPXOR Y8, Y9, Y9
	VMOVDQU Y9, 64(DX)
	VPERM2I128 $0x20, Y7, Y3, Y8
	VMOVDQU 96(SI), Y9
	VPXOR Y8, Y9, Y9
	VMOVDQU Y9, 96(DX)
	VPERM2I128 $0x31, Y4, Y0, Y8
	VMOVDQU 128(SI), Y9
	VPXOR Y8, Y9, Y9
	VMOVDQU Y9, 128(DX)
	VPERM2I128 $0x31, Y5, Y1, Y8
	VMOVDQU 160(SI), Y9
	VPXOR Y8, Y9, Y9
	VMOVDQU Y9, 160(DX)
	VPERM2I128 $0x31, Y6, Y2, Y8
	VMOVDQU 192(SI), Y9
	VPXOR Y8, Y9, Y9
	VMOVDQU Y9, 192(DX)
	VPERM2I128 $0x31, Y7, Y3, Y8
	VMOVDQU 224(SI), Y9
	VPXOR Y8, Y9, Y9
	VMOVDQU Y9, 224(DX)

	ADDQ $256, SI
	ADDQ $256, DX
	ADDQ $8, R8
	JMP  loop8
done8:
	RET
