
pub mod neon_impl {
    use core::arch::aarch64::*;

    /// 状态字序转块序
    #[inline]
    unsafe fn transpose_4x4(
        r0: uint32x4_t, r1: uint32x4_t, r2: uint32x4_t, r3: uint32x4_t,
    ) -> (uint32x4_t, uint32x4_t, uint32x4_t, uint32x4_t) {
        let t0 = vzip1q_u32(r0, r1);
        let t1 = vzip2q_u32(r0, r1);
        let t2 = vzip1q_u32(r2, r3);
        let t3 = vzip2q_u32(r2, r3);
        (
            vcombine_u32(vget_low_u32(t0), vget_low_u32(t2)),
            vcombine_u32(vget_high_u32(t0), vget_high_u32(t2)),
            vcombine_u32(vget_low_u32(t1), vget_low_u32(t3)),
            vcombine_u32(vget_high_u32(t1), vget_high_u32(t3)),
        )
    }

    macro_rules! fs_neon_rotl {
        ($x:expr, $r:expr) => {
            vorrq_u32(vshlq_n_u32($x, $r), vshrq_n_u32($x, 32 - $r))
        };
    }

    macro_rules! fs_neon_qr {
        ($a:expr, $b:expr, $c:expr, $d:expr) => {{
            $a = vaddq_u32($a, $b);
            $d = veorq_u32($d, $a);
            $d = fs_neon_rotl!($d, 16);
            $c = vaddq_u32($c, $d);
            $b = veorq_u32($b, $c);
            $b = fs_neon_rotl!($b, 12);
            $a = vaddq_u32($a, $b);
            $d = veorq_u32($d, $a);
            $d = fs_neon_rotl!($d, 8);
            $c = vaddq_u32($c, $d);
            $b = veorq_u32($b, $c);
            $b = fs_neon_rotl!($b, 7);
        }};
    }

    macro_rules! fs_neon_swirl_round {
        ($r0:expr, $r1:expr, $r2:expr, $r3:expr, $r4:expr, $r5:expr, $r6:expr, $r7:expr) => {{
            fs_neon_qr!($r0, $r1, $r2, $r3);
            fs_neon_qr!($r4, $r5, $r6, $r7);
            fs_neon_qr!($r0, $r5, $r2, $r7);
            fs_neon_qr!($r1, $r4, $r3, $r6);
        }};
    }

    /// dst 与 src 允许同址
    pub unsafe fn keystream4(
        base_nonce: &[u32; 8],
        counter: u64,
        normalized_rounds: i32,
        dst: *mut u8,
        src: *const u8,
    ) {
        let mut r0 = vdupq_n_u32(base_nonce[0]);
        let mut r1 = vdupq_n_u32(base_nonce[1]);
        let mut r2 = vdupq_n_u32(base_nonce[2]);
        let mut r3 = vdupq_n_u32(base_nonce[3]);
        let mut r4 = vdupq_n_u32(base_nonce[4]);
        let mut r5 = vdupq_n_u32(base_nonce[5]);

        // lane k = 块 k
        let ctr_lo: [u32; 4] = [
            counter as u32,
            (counter + 1) as u32,
            (counter + 2) as u32,
            (counter + 3) as u32,
        ];
        let ctr_hi: [u32; 4] = [
            (counter >> 32) as u32,
            ((counter + 1) >> 32) as u32,
            ((counter + 2) >> 32) as u32,
            ((counter + 3) >> 32) as u32,
        ];
        let mut r6 = veorq_u32(vdupq_n_u32(base_nonce[6]), vld1q_u32(ctr_hi.as_ptr()));
        let mut r7 = veorq_u32(vdupq_n_u32(base_nonce[7]), vld1q_u32(ctr_lo.as_ptr()));

        let o0 = r0; let o1 = r1; let o2 = r2; let o3 = r3;
        let o4 = r4; let o5 = r5; let o6 = r6; let o7 = r7;

        let mut rounds = normalized_rounds;
        while rounds >= 2 {
            fs_neon_swirl_round!(r0, r1, r2, r3, r4, r5, r6, r7);
            fs_neon_swirl_round!(r0, r1, r2, r3, r4, r5, r6, r7);
            rounds -= 2;
        }
        if rounds > 0 {
            fs_neon_swirl_round!(r0, r1, r2, r3, r4, r5, r6, r7);
        }

        let r0 = vaddq_u32(r0, o0);
        let r1 = vaddq_u32(r1, o1);
        let r2 = vaddq_u32(r2, o2);
        let r3 = vaddq_u32(r3, o3);
        let r4 = vaddq_u32(r4, o4);
        let r5 = vaddq_u32(r5, o5);
        let r6 = vaddq_u32(r6, o6);
        let r7 = vaddq_u32(r7, o7);

        write_blocks(dst, src, r0, r1, r2, r3, r4, r5, r6, r7);
    }

    /// 与输入异或写出（每块 2 个 16B：前 16B = lo，后 16B = hi）
    #[inline]
    #[allow(clippy::too_many_arguments)]
    unsafe fn write_blocks(
        dst: *mut u8, src: *const u8,
        r0: uint32x4_t, r1: uint32x4_t, r2: uint32x4_t, r3: uint32x4_t,
        r4: uint32x4_t, r5: uint32x4_t, r6: uint32x4_t, r7: uint32x4_t,
    ) {
        let (out0_lo, out1_lo, out2_lo, out3_lo) = transpose_4x4(r0, r1, r2, r3);
        let (out0_hi, out1_hi, out2_hi, out3_hi) = transpose_4x4(r4, r5, r6, r7);

        let s = src as *const u32;
        let d = dst as *mut u32;

        vst1q_u32(d.add(0), veorq_u32(vld1q_u32(s.add(0)), out0_lo));
        vst1q_u32(d.add(4), veorq_u32(vld1q_u32(s.add(4)), out0_hi));
        vst1q_u32(d.add(8), veorq_u32(vld1q_u32(s.add(8)), out1_lo));
        vst1q_u32(d.add(12), veorq_u32(vld1q_u32(s.add(12)), out1_hi));
        vst1q_u32(d.add(16), veorq_u32(vld1q_u32(s.add(16)), out2_lo));
        vst1q_u32(d.add(20), veorq_u32(vld1q_u32(s.add(20)), out2_hi));
        vst1q_u32(d.add(24), veorq_u32(vld1q_u32(s.add(24)), out3_lo));
        vst1q_u32(d.add(28), veorq_u32(vld1q_u32(s.add(28)), out3_hi));
    }
}
