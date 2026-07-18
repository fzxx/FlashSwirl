
pub fn detect_simd_level() -> i32 {
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        let mut level = 0i32;

        if is_x86_feature_detected!("sse2") {
            level = 1;
        }

        if level >= 1 && is_x86_feature_detected!("avx2") {
            level = 2;
        }

        level
    }
    #[cfg(target_arch = "aarch64")]
    {
        // NEON 128 位宽度等价 SSE2 级别
        1
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")))]
    {
        0
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
pub mod sse2_impl {
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;

    #[inline]
    unsafe fn prefetch(p: *const i8) {
        #[cfg(target_arch = "x86_64")]
        { core::arch::x86_64::_mm_prefetch(p, _MM_HINT_T0); }
        #[cfg(target_arch = "x86")]
        { core::arch::x86::_mm_prefetch(p, _MM_HINT_T0); }
    }

    // 旋转用纯 SSE2 移位实现，兼容所有 SSE2 处理器
    macro_rules! fs_sse2_qr {
        ($a:expr, $b:expr, $c:expr, $d:expr) => {{
            $a = _mm_add_epi32($a, $b);
            $d = _mm_xor_si128($d, $a);
            $d = _mm_or_si128(_mm_slli_epi32($d, 16), _mm_srli_epi32($d, 16));
            $c = _mm_add_epi32($c, $d);
            $b = _mm_xor_si128($b, $c);
            $b = _mm_or_si128(_mm_slli_epi32($b, 12), _mm_srli_epi32($b, 20));
            $a = _mm_add_epi32($a, $b);
            $d = _mm_xor_si128($d, $a);
            $d = _mm_or_si128(_mm_slli_epi32($d, 8), _mm_srli_epi32($d, 24));
            $c = _mm_add_epi32($c, $d);
            $b = _mm_xor_si128($b, $c);
            $b = _mm_or_si128(_mm_slli_epi32($b, 7), _mm_srli_epi32($b, 25));
        }};
    }

    macro_rules! fs_sse2_swirl_round {
        ($r0:expr, $r1:expr, $r2:expr, $r3:expr, $r4:expr, $r5:expr, $r6:expr, $r7:expr) => {{
            fs_sse2_qr!($r0, $r1, $r2, $r3);
            fs_sse2_qr!($r4, $r5, $r6, $r7);
            fs_sse2_qr!($r0, $r5, $r2, $r7);
            fs_sse2_qr!($r1, $r4, $r3, $r6);
        }};
    }

    #[inline]
    unsafe fn transpose_4x4(
        r0: __m128i, r1: __m128i, r2: __m128i, r3: __m128i,
    ) -> (__m128i, __m128i, __m128i, __m128i) {
        let t0 = _mm_unpacklo_epi32(r0, r1);
        let t1 = _mm_unpackhi_epi32(r0, r1);
        let t2 = _mm_unpacklo_epi32(r2, r3);
        let t3 = _mm_unpackhi_epi32(r2, r3);
        let o0 = _mm_unpacklo_epi64(t0, t2);
        let o1 = _mm_unpackhi_epi64(t0, t2);
        let o2 = _mm_unpacklo_epi64(t1, t3);
        let o3 = _mm_unpackhi_epi64(t1, t3);
        (o0, o1, o2, o3)
    }

    // dst 与 src 允许同址
    #[target_feature(enable = "sse2")]
    pub unsafe fn keystream4(
        base_nonce: &[u32; 8],
        counter: u64,
        normalized_rounds: i32,
        dst: *mut u8,
        src: *const u8,
    ) {
        prefetch(src as *const i8);
        prefetch(src.add(64) as *const i8);
        prefetch(src.add(128) as *const i8);
        prefetch(dst as *const i8);
        prefetch(dst.add(64) as *const i8);
        prefetch(dst.add(128) as *const i8);

        let mut r0 = _mm_set1_epi32(base_nonce[0] as i32);
        let mut r1 = _mm_set1_epi32(base_nonce[1] as i32);
        let mut r2 = _mm_set1_epi32(base_nonce[2] as i32);
        let mut r3 = _mm_set1_epi32(base_nonce[3] as i32);
        let mut r4 = _mm_set1_epi32(base_nonce[4] as i32);
        let mut r5 = _mm_set1_epi32(base_nonce[5] as i32);
        let mut r6 = _mm_set_epi32(
            (base_nonce[6] ^ ((counter.wrapping_add(3)) >> 32) as u32) as i32,
            (base_nonce[6] ^ ((counter.wrapping_add(2)) >> 32) as u32) as i32,
            (base_nonce[6] ^ ((counter.wrapping_add(1)) >> 32) as u32) as i32,
            (base_nonce[6] ^ (counter >> 32) as u32) as i32,
        );
        let mut r7 = _mm_set_epi32(
            (base_nonce[7] ^ (counter.wrapping_add(3)) as u32) as i32,
            (base_nonce[7] ^ (counter.wrapping_add(2)) as u32) as i32,
            (base_nonce[7] ^ (counter.wrapping_add(1)) as u32) as i32,
            (base_nonce[7] ^ counter as u32) as i32,
        );

        let o0 = r0; let o1 = r1; let o2 = r2; let o3 = r3;
        let o4 = r4; let o5 = r5; let o6 = r6; let o7 = r7;

        let mut rounds = normalized_rounds;
        while rounds >= 2 {
            fs_sse2_swirl_round!(r0, r1, r2, r3, r4, r5, r6, r7);
            fs_sse2_swirl_round!(r0, r1, r2, r3, r4, r5, r6, r7);
            rounds -= 2;
        }
        if rounds > 0 {
            fs_sse2_swirl_round!(r0, r1, r2, r3, r4, r5, r6, r7);
        }

        let r0 = _mm_add_epi32(r0, o0);
        let r1 = _mm_add_epi32(r1, o1);
        let r2 = _mm_add_epi32(r2, o2);
        let r3 = _mm_add_epi32(r3, o3);
        let r4 = _mm_add_epi32(r4, o4);
        let r5 = _mm_add_epi32(r5, o5);
        let r6 = _mm_add_epi32(r6, o6);
        let r7 = _mm_add_epi32(r7, o7);

        let (out0_lo, out1_lo, out2_lo, out3_lo) = transpose_4x4(r0, r1, r2, r3);
        let (out0_hi, out1_hi, out2_hi, out3_hi) = transpose_4x4(r4, r5, r6, r7);

        let s = src as *const __m128i;
        let o = dst as *mut __m128i;

        let d = _mm_loadu_si128(s.add(0));
        _mm_storeu_si128(o.add(0), _mm_xor_si128(d, out0_lo));
        let d = _mm_loadu_si128(s.add(1));
        _mm_storeu_si128(o.add(1), _mm_xor_si128(d, out0_hi));
        let d = _mm_loadu_si128(s.add(2));
        _mm_storeu_si128(o.add(2), _mm_xor_si128(d, out1_lo));
        let d = _mm_loadu_si128(s.add(3));
        _mm_storeu_si128(o.add(3), _mm_xor_si128(d, out1_hi));
        let d = _mm_loadu_si128(s.add(4));
        _mm_storeu_si128(o.add(4), _mm_xor_si128(d, out2_lo));
        let d = _mm_loadu_si128(s.add(5));
        _mm_storeu_si128(o.add(5), _mm_xor_si128(d, out2_hi));
        let d = _mm_loadu_si128(s.add(6));
        _mm_storeu_si128(o.add(6), _mm_xor_si128(d, out3_lo));
        let d = _mm_loadu_si128(s.add(7));
        _mm_storeu_si128(o.add(7), _mm_xor_si128(d, out3_hi));
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
pub mod avx2_impl {
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;

    #[inline]
    unsafe fn prefetch(p: *const i8) {
        #[cfg(target_arch = "x86_64")]
        { core::arch::x86_64::_mm_prefetch(p, _MM_HINT_T0); }
        #[cfg(target_arch = "x86")]
        { core::arch::x86::_mm_prefetch(p, _MM_HINT_T0); }
    }

    macro_rules! fs_avx2_qr {
        ($a:expr, $b:expr, $c:expr, $d:expr) => {{
            $a = _mm256_add_epi32($a, $b);
            $d = _mm256_xor_si256($d, $a);
            let mask16 = _mm256_set_epi8(
                13,12,15,14, 9,8,11,10, 5,4,7,6, 1,0,3,2,
                13,12,15,14, 9,8,11,10, 5,4,7,6, 1,0,3,2,
            );
            $d = _mm256_shuffle_epi8($d, mask16);
            $c = _mm256_add_epi32($c, $d);
            $b = _mm256_xor_si256($b, $c);
            $b = _mm256_or_si256(_mm256_slli_epi32($b, 12), _mm256_srli_epi32($b, 20));
            $a = _mm256_add_epi32($a, $b);
            $d = _mm256_xor_si256($d, $a);
            let mask8 = _mm256_set_epi8(
                14,13,12,15, 10,9,8,11, 6,5,4,7, 2,1,0,3,
                14,13,12,15, 10,9,8,11, 6,5,4,7, 2,1,0,3,
            );
            $d = _mm256_shuffle_epi8($d, mask8);
            $c = _mm256_add_epi32($c, $d);
            $b = _mm256_xor_si256($b, $c);
            $b = _mm256_or_si256(_mm256_slli_epi32($b, 7), _mm256_srli_epi32($b, 25));
        }};
    }

    macro_rules! fs_avx2_swirl_round {
        ($r0:expr, $r1:expr, $r2:expr, $r3:expr, $r4:expr, $r5:expr, $r6:expr, $r7:expr) => {{
            fs_avx2_qr!($r0, $r1, $r2, $r3);
            fs_avx2_qr!($r4, $r5, $r6, $r7);
            fs_avx2_qr!($r0, $r5, $r2, $r7);
            fs_avx2_qr!($r1, $r4, $r3, $r6);
        }};
    }

    // dst 与 src 允许同址
    #[target_feature(enable = "avx2")]
    pub unsafe fn keystream8(
        base_nonce: &[u32; 8],
        counter: u64,
        normalized_rounds: i32,
        dst: *mut u8,
        src: *const u8,
    ) {
        prefetch(src as *const i8);
        prefetch(src.add(64) as *const i8);
        prefetch(src.add(128) as *const i8);
        prefetch(src.add(192) as *const i8);
        prefetch(src.add(256) as *const i8);
        prefetch(dst as *const i8);
        prefetch(dst.add(64) as *const i8);
        prefetch(dst.add(128) as *const i8);
        prefetch(dst.add(192) as *const i8);
        prefetch(dst.add(256) as *const i8);

        let mut r0 = _mm256_set1_epi32(base_nonce[0] as i32);
        let mut r1 = _mm256_set1_epi32(base_nonce[1] as i32);
        let mut r2 = _mm256_set1_epi32(base_nonce[2] as i32);
        let mut r3 = _mm256_set1_epi32(base_nonce[3] as i32);
        let mut r4 = _mm256_set1_epi32(base_nonce[4] as i32);
        let mut r5 = _mm256_set1_epi32(base_nonce[5] as i32);
        let mut r6 = _mm256_set_epi32(
            (base_nonce[6] ^ ((counter.wrapping_add(7)) >> 32) as u32) as i32,
            (base_nonce[6] ^ ((counter.wrapping_add(6)) >> 32) as u32) as i32,
            (base_nonce[6] ^ ((counter.wrapping_add(5)) >> 32) as u32) as i32,
            (base_nonce[6] ^ ((counter.wrapping_add(4)) >> 32) as u32) as i32,
            (base_nonce[6] ^ ((counter.wrapping_add(3)) >> 32) as u32) as i32,
            (base_nonce[6] ^ ((counter.wrapping_add(2)) >> 32) as u32) as i32,
            (base_nonce[6] ^ ((counter.wrapping_add(1)) >> 32) as u32) as i32,
            (base_nonce[6] ^ (counter >> 32) as u32) as i32,
        );
        let mut r7 = _mm256_set_epi32(
            (base_nonce[7] ^ (counter.wrapping_add(7)) as u32) as i32,
            (base_nonce[7] ^ (counter.wrapping_add(6)) as u32) as i32,
            (base_nonce[7] ^ (counter.wrapping_add(5)) as u32) as i32,
            (base_nonce[7] ^ (counter.wrapping_add(4)) as u32) as i32,
            (base_nonce[7] ^ (counter.wrapping_add(3)) as u32) as i32,
            (base_nonce[7] ^ (counter.wrapping_add(2)) as u32) as i32,
            (base_nonce[7] ^ (counter.wrapping_add(1)) as u32) as i32,
            (base_nonce[7] ^ counter as u32) as i32,
        );

        let o0 = r0; let o1 = r1; let o2 = r2; let o3 = r3;
        let o4 = r4; let o5 = r5; let o6 = r6; let o7 = r7;

        let mut rounds = normalized_rounds;
        while rounds >= 2 {
            fs_avx2_swirl_round!(r0, r1, r2, r3, r4, r5, r6, r7);
            fs_avx2_swirl_round!(r0, r1, r2, r3, r4, r5, r6, r7);
            rounds -= 2;
        }
        if rounds > 0 {
            fs_avx2_swirl_round!(r0, r1, r2, r3, r4, r5, r6, r7);
        }

        let r0 = _mm256_add_epi32(r0, o0);
        let r1 = _mm256_add_epi32(r1, o1);
        let r2 = _mm256_add_epi32(r2, o2);
        let r3 = _mm256_add_epi32(r3, o3);
        let r4 = _mm256_add_epi32(r4, o4);
        let r5 = _mm256_add_epi32(r5, o5);
        let r6 = _mm256_add_epi32(r6, o6);
        let r7 = _mm256_add_epi32(r7, o7);

        let t0 = _mm256_unpacklo_epi32(r0, r1);
        let t1 = _mm256_unpackhi_epi32(r0, r1);
        let t2 = _mm256_unpacklo_epi32(r2, r3);
        let t3 = _mm256_unpackhi_epi32(r2, r3);

        let u0 = _mm256_unpacklo_epi64(t0, t2);
        let u1 = _mm256_unpackhi_epi64(t0, t2);
        let u2 = _mm256_unpacklo_epi64(t1, t3);
        let u3 = _mm256_unpackhi_epi64(t1, t3);

        let t0 = _mm256_unpacklo_epi32(r4, r5);
        let t1 = _mm256_unpackhi_epi32(r4, r5);
        let t2 = _mm256_unpacklo_epi32(r6, r7);
        let t3 = _mm256_unpackhi_epi32(r6, r7);

        let v0 = _mm256_unpacklo_epi64(t0, t2);
        let v1 = _mm256_unpackhi_epi64(t0, t2);
        let v2 = _mm256_unpacklo_epi64(t1, t3);
        let v3 = _mm256_unpackhi_epi64(t1, t3);

        let ks0 = _mm256_permute2x128_si256(u0, v0, 0x20);
        let ks4 = _mm256_permute2x128_si256(u0, v0, 0x31);
        let ks1 = _mm256_permute2x128_si256(u1, v1, 0x20);
        let ks5 = _mm256_permute2x128_si256(u1, v1, 0x31);
        let ks2 = _mm256_permute2x128_si256(u2, v2, 0x20);
        let ks6 = _mm256_permute2x128_si256(u2, v2, 0x31);
        let ks3 = _mm256_permute2x128_si256(u3, v3, 0x20);
        let ks7 = _mm256_permute2x128_si256(u3, v3, 0x31);

        let s = src as *const __m256i;
        let o = dst as *mut __m256i;

        let d = _mm256_loadu_si256(s.add(0));
        _mm256_storeu_si256(o.add(0), _mm256_xor_si256(d, ks0));
        let d = _mm256_loadu_si256(s.add(1));
        _mm256_storeu_si256(o.add(1), _mm256_xor_si256(d, ks1));
        let d = _mm256_loadu_si256(s.add(2));
        _mm256_storeu_si256(o.add(2), _mm256_xor_si256(d, ks2));
        let d = _mm256_loadu_si256(s.add(3));
        _mm256_storeu_si256(o.add(3), _mm256_xor_si256(d, ks3));
        let d = _mm256_loadu_si256(s.add(4));
        _mm256_storeu_si256(o.add(4), _mm256_xor_si256(d, ks4));
        let d = _mm256_loadu_si256(s.add(5));
        _mm256_storeu_si256(o.add(5), _mm256_xor_si256(d, ks5));
        let d = _mm256_loadu_si256(s.add(6));
        _mm256_storeu_si256(o.add(6), _mm256_xor_si256(d, ks6));
        let d = _mm256_loadu_si256(s.add(7));
        _mm256_storeu_si256(o.add(7), _mm256_xor_si256(d, ks7));

        _mm256_zeroupper();
    }
}