
use std::io::{self, Read, Write};

pub const BLOCK_SIZE: usize = 32;
pub const KEY_SIZE: usize = 32;
pub const SIV_KEY_SIZE: usize = 64;
pub const NONCE_SIZE: usize = 24;
pub const TAG_SIZE: usize = 16;
pub const RANDOM_NONCE_SIZE: usize = 24;
/// Source::ReaderLen 的"长度未知"取值。
pub const LEN_UNKNOWN: u64 = u64::MAX;
/// 内存源与内存目标且不超过该值时一次性处理，不分块。
pub const INLINE_LIMIT: u64 = 1024 * 1024;
pub const STREAM_BLOCK: usize = 4 << 20;
const PARALLEL_THRESHOLD: usize = 64 << 10; // 64KB以上启用并行处理
const PARALLEL_SPAWN_MIN: usize = 1 << 20; // 新建系统线程开销数百微秒，数据达 1MB 才摊薄

// 统一返回值
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok = 0,
    ErrParam = -1,
    ErrIo = -2,
    ErrAuth = -3,
    ErrState = -4,
    ErrNoMem = -5,
    ErrUnsupported = -6,
    ErrBuffer = -7,
}

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Status::Ok => "成功",
            Status::ErrParam => "参数错误",
            Status::ErrIo => "读写错误",
            Status::ErrAuth => "认证标签校验失败",
            Status::ErrState => "状态错误",
            Status::ErrNoMem => "内存分配失败",
            Status::ErrUnsupported => "参数超出算法可表示范围",
            Status::ErrBuffer => "输出容量不足",
        };
        f.write_str(text)
    }
}

impl std::error::Error for Status {}

impl Status {
    /// 非 Ok 时以指定消息 panic。
    pub fn expect(self, msg: &str) -> Status {
        if self == Status::Ok {
            Status::Ok
        } else {
            panic!("{}: {}", msg, self)
        }
    }
}

pub enum Source<'a> {
    Memory(&'a [u8]),
    Reader(&'a mut dyn Read),
    ReaderLen(&'a mut dyn Read, u64),
}

pub enum Sink<'a> {
    Memory(&'a mut [u8]),
    Writer(&'a mut dyn Write),
}

mod flashswirl_simd;
#[cfg(target_arch = "aarch64")]
mod flashswirl_simd_arm;
mod random;

pub(crate) use random::random_nonce as random_nonce_raw;

// 常驻线程池，摊掉新建系统线程的开销
mod thread_pool {
    use std::sync::mpsc::{self, Sender};
    use std::sync::{Arc, Condvar, Mutex, OnceLock};

    type Job = Box<dyn FnOnce() + Send + 'static>;

    struct Shared {
        remaining: Mutex<usize>,
        done: Condvar,
    }

    struct Pool {
        tx: Sender<Job>,
        shared: Arc<Shared>,
    }

    // 完成守卫：Drop（含 panic 展开）时自减计数
    struct Completion {
        shared: Arc<Shared>,
    }

    impl Drop for Completion {
        fn drop(&mut self) {
            // 锁被 panic 毒化时取回内部数据继续计数
            let mut count = self.shared.remaining.lock().unwrap_or_else(|e| e.into_inner());
            if *count > 0 {
                *count -= 1;
            }
            if *count == 0 {
                self.shared.done.notify_all();
            }
        }
    }

    static POOL: OnceLock<Pool> = OnceLock::new();

    fn pool() -> &'static Pool {
        POOL.get_or_init(|| {
            let (tx, rx) = mpsc::channel::<Job>();
            let shared = Arc::new(Shared {
                remaining: Mutex::new(0),
                done: Condvar::new(),
            });
            let rx = Arc::new(Mutex::new(rx));
            let workers = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1);
            for i in 0..workers {
                let rx = Arc::clone(&rx);
                let shared = Arc::clone(&shared);
                let _ = std::thread::Builder::new()
                    .name(format!("flashswirl-{}", i))
                    .spawn(move || loop {
                        // Receiver 非 Sync，用互斥量串行取任务；任务本身在锁外执行
                        let job = {
                            let guard = match rx.lock() {
                                Ok(g) => g,
                                Err(_) => break,
                            };
                            guard.recv()
                        };
                        match job {
                            Ok(job) => {
                                let _completion = Completion { shared: Arc::clone(&shared) };
                                job();
                            }
                            Err(_) => break,
                        }
                    });
            }
            Pool { tx, shared }
        })
    }

    pub fn run(jobs: Vec<Job>) {
        if jobs.is_empty() {
            return;
        }
        let p = pool();
        let total = jobs.len();
        {
            let mut count = p.shared.remaining.lock().unwrap_or_else(|e| e.into_inner());
            *count += total;
        }

        let mut sent = 0usize;
        for job in jobs {
            if p.tx.send(job).is_err() {
                break;
            }
            sent += 1;
        }
        if sent < total {
            // 未提交的作业不会执行，扣掉计数避免永久等待
            let mut count = p.shared.remaining.lock().unwrap_or_else(|e| e.into_inner());
            *count = (*count).saturating_sub(total - sent);
            if *count == 0 {
                p.shared.done.notify_all();
            }
        }

        let mut count = p.shared.remaining.lock().unwrap_or_else(|e| e.into_inner());
        while *count > 0 {
            count = p.shared.done.wait(count).unwrap_or_else(|e| e.into_inner());
        }
    }
}

// 初始状态: "FlashSwirl闪旋FengZhiXiaXiang"
#[rustfmt::skip]
const FIXED_INITIAL_STATE: [u8; 32] = [
    0x46, 0x6c, 0x61, 0x73, 0x68, 0x53, 0x77, 0x69,
    0x72, 0x6c, 0xe9, 0x97, 0xaa, 0xe6, 0x97, 0x8b,
    0x20, 0x46, 0x65, 0x6e, 0x67, 0x5a, 0x68, 0x69,
    0x58, 0x69, 0x61, 0x58, 0x69, 0x61, 0x6e, 0x67,
];

// 缓存的固定初始状态
static CACHED_FIXED_STATE: std::sync::OnceLock<[u32; 8]> = std::sync::OnceLock::new();

#[inline]
fn read_u32_le(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}

#[inline]
fn write_u32_le(p: &mut [u8], v: u32) {
    let bytes = v.to_le_bytes();
    p[0..4].copy_from_slice(&bytes);
}

#[inline]
fn write_u64_le(p: &mut [u8], v: u64) {
    let bytes = v.to_le_bytes();
    p[0..8].copy_from_slice(&bytes);
}

// 平台清零绑定：Linux/BSD 用 explicit_bzero，Darwin 用 memset_s，Windows 走 volatile 写入
#[cfg(all(
    not(windows),
    any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )
))]
extern "C" {
    fn explicit_bzero(ptr: *mut core::ffi::c_void, len: usize);
}

#[cfg(all(
    not(windows),
    any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos"
    )
))]
extern "C" {
    fn memset_s(ptr: *mut core::ffi::c_void, destsz: usize, ch: core::ffi::c_int, count: usize) -> core::ffi::c_int;
}

// 返回 true 表示已由平台接口完成清零
#[inline]
#[allow(unused_variables, unreachable_code)]
fn platform_secure_zero(ptr: *mut u8, len: usize) -> bool {
    #[cfg(all(
        not(windows),
        any(
            target_os = "linux",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        )
    ))]
    unsafe {
        explicit_bzero(ptr as *mut core::ffi::c_void, len);
        return true;
    }
    #[cfg(all(
        not(windows),
        any(
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "watchos"
        )
    ))]
    unsafe {
        memset_s(ptr as *mut core::ffi::c_void, len, 0, len);
        return true;
    }
    false
}

// 优先平台接口，回退 volatile 写入 + 全序屏障（LLVM 不删除 volatile 存储）
#[inline]
fn secure_zero<T: Default>(buf: &mut [T]) {
    let bytes = std::mem::size_of_val(buf);
    if bytes > 0 && !platform_secure_zero(buf.as_mut_ptr() as *mut u8, bytes) {
        for item in buf.iter_mut() {
            unsafe { std::ptr::write_volatile(item, T::default()); }
        }
    }
    std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
}

#[inline]
fn constant_time_compare(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut result: u8 = 0;
    for i in 0..a.len() {
        result |= a[i] ^ b[i];
    }
    result == 0
}

#[inline]
fn normalize_rounds(rounds: i32) -> i32 {
    if rounds == 8 || rounds == 20 {
        rounds / 2
    } else {
        10
    }
}

// 对外轮数（8/20）转归一化轮数，非法值收敛到默认
#[inline]
fn api_rounds(rounds: u32) -> i32 {
    normalize_rounds(match rounds {
        8 | 20 => rounds as i32,
        _ => 0,
    })
}

fn optimal_worker_count(data_len: usize) -> usize {
    let cpu_count = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    if cpu_count <= 1 {
        return 1;
    }
    let blocks = data_len / BLOCK_SIZE;
    if blocks < cpu_count * 256 {
        let max_workers = blocks / 256;
        if max_workers < 1 { return 1; }
        return max_workers;
    }
    if cpu_count > 8 { return 8; }
    cpu_count
}

#[inline]
fn key_to_state(key: &[u8]) -> [u32; 8] {
    let mut state = [0u32; 8];
    for i in 0..8 {
        state[i] = read_u32_le(&key[i * 4..]);
    }
    state
}

#[inline]
fn state_to_bytes(state: &[u32; 8]) -> [u8; 32] {
    let mut buf = [0u8; 32];
    for i in 0..8 {
        write_u32_le(&mut buf[i * 4..], state[i]);
    }
    buf
}

fn source_len(src: &Source<'_>) -> Option<u64> {
    match src {
        Source::Memory(d) => Some(d.len() as u64),
        Source::ReaderLen(_, n) => Some(*n),
        Source::Reader(_) => None,
    }
}

fn read_source(src: &mut Source<'_>, handle: &mut dyn FnMut(&[u8]) -> Status) -> Status {
    match src {
        Source::Memory(d) => {
            let mut rest: &[u8] = d;
            while !rest.is_empty() {
                let n = rest.len().min(STREAM_BLOCK);
                let st = handle(&rest[..n]);
                if st != Status::Ok {
                    return st;
                }
                rest = &rest[n..];
            }
            Status::Ok
        }
        Source::Reader(r) => {
            let mut buf = vec![0u8; STREAM_BLOCK];
            loop {
                match r.read(&mut buf) {
                    Ok(0) => return Status::Ok,
                    Ok(n) => {
                        let st = handle(&buf[..n]);
                        if st != Status::Ok {
                            return st;
                        }
                    }
                    Err(_) => return Status::ErrIo,
                }
            }
        }
        Source::ReaderLen(r, total) => {
            if *total == LEN_UNKNOWN {
                return Status::ErrUnsupported;
            }
            let mut buf = vec![0u8; STREAM_BLOCK];
            let mut remain = *total;
            while remain > 0 {
                let cap = remain.min(STREAM_BLOCK as u64) as usize;
                match r.read(&mut buf[..cap]) {
                    Ok(0) => return Status::ErrIo,
                    Ok(n) => {
                        remain -= n as u64;
                        let st = handle(&buf[..n]);
                        if st != Status::Ok {
                            return st;
                        }
                    }
                    Err(_) => return Status::ErrIo,
                }
            }
            Status::Ok
        }
    }
}

struct SinkWriter<'s, 'a> {
    sink: &'s mut Sink<'a>,
    pos: usize,
}

impl<'s, 'a> SinkWriter<'s, 'a> {
    fn new(sink: &'s mut Sink<'a>) -> Self {
        SinkWriter { sink, pos: 0 }
    }

    fn write(&mut self, data: &[u8]) -> Status {
        if data.is_empty() {
            return Status::Ok;
        }
        let start = self.pos;
        match &mut *self.sink {
            Sink::Memory(m) => {
                let end = match start.checked_add(data.len()) {
                    Some(e) => e,
                    None => return Status::ErrBuffer,
                };
                if end > m.len() {
                    return Status::ErrBuffer;
                }
                m[start..end].copy_from_slice(data);
            }
            Sink::Writer(w) => {
                if w.write_all(data).is_err() {
                    return Status::ErrIo;
                }
            }
        }
        self.pos = start + data.len();
        Status::Ok
    }
}

fn collect_source(src: &mut Source<'_>) -> Result<Vec<u8>, Status> {
    let mut out = Vec::new();
    match src {
        Source::Memory(d) => {
            out.try_reserve_exact(d.len()).map_err(|_| Status::ErrNoMem)?;
            out.extend_from_slice(d);
        }
        Source::Reader(_) => {
            let st = read_source(src, &mut |chunk| {
                out.extend_from_slice(chunk);
                Status::Ok
            });
            if st != Status::Ok {
                return Err(st);
            }
        }
        Source::ReaderLen(_, n) => {
            if *n == LEN_UNKNOWN {
                return Err(Status::ErrUnsupported);
            }
            if out.try_reserve_exact(*n as usize).is_err() {
                return Err(Status::ErrNoMem);
            }
            let st = read_source(src, &mut |chunk| {
                out.extend_from_slice(chunk);
                Status::Ok
            });
            if st != Status::Ok {
                return Err(st);
            }
        }
    }
    Ok(out)
}

#[inline]
fn quarter_round(mut a: u32, mut b: u32, mut c: u32, mut d: u32) -> (u32, u32, u32, u32) {
    a = a.wrapping_add(b);
    d ^= a;
    d = d.rotate_left(16);
    c = c.wrapping_add(d);
    b ^= c;
    b = b.rotate_left(12);
    a = a.wrapping_add(b);
    d ^= a;
    d = d.rotate_left(8);
    c = c.wrapping_add(d);
    b ^= c;
    b = b.rotate_left(7);
    (a, b, c, d)
}

#[inline]
fn apply_swirl_rounds(state: &mut [u32; 8], rounds: i32) {
    // 状态字全程留在寄存器，不逐轮读写数组
    let (mut s0, mut s1, mut s2, mut s3) = (state[0], state[1], state[2], state[3]);
    let (mut s4, mut s5, mut s6, mut s7) = (state[4], state[5], state[6], state[7]);
    let mut r = rounds;
    while r >= 4 {
        (s0, s1, s2, s3, s4, s5, s6, s7) = swirl_round_inline(s0, s1, s2, s3, s4, s5, s6, s7);
        (s0, s1, s2, s3, s4, s5, s6, s7) = swirl_round_inline(s0, s1, s2, s3, s4, s5, s6, s7);
        (s0, s1, s2, s3, s4, s5, s6, s7) = swirl_round_inline(s0, s1, s2, s3, s4, s5, s6, s7);
        (s0, s1, s2, s3, s4, s5, s6, s7) = swirl_round_inline(s0, s1, s2, s3, s4, s5, s6, s7);
        r -= 4;
    }
    while r > 0 {
        (s0, s1, s2, s3, s4, s5, s6, s7) = swirl_round_inline(s0, s1, s2, s3, s4, s5, s6, s7);
        r -= 1;
    }
    state[0] = s0; state[1] = s1; state[2] = s2; state[3] = s3;
    state[4] = s4; state[5] = s5; state[6] = s6; state[7] = s7;
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn swirl_round_inline(
    s0: u32, s1: u32, s2: u32, s3: u32,
    s4: u32, s5: u32, s6: u32, s7: u32,
) -> (u32, u32, u32, u32, u32, u32, u32, u32) {
    let (s0, s1, s2, s3) = quarter_round(s0, s1, s2, s3);
    let (s4, s5, s6, s7) = quarter_round(s4, s5, s6, s7);
    let (s0, s5, s2, s7) = quarter_round(s0, s5, s2, s7);
    let (s1, s4, s3, s6) = quarter_round(s1, s4, s3, s6);
    (s0, s1, s2, s3, s4, s5, s6, s7)
}

#[inline]
fn quarter_round_inverse(mut a: u32, mut b: u32, mut c: u32, mut d: u32) -> (u32, u32, u32, u32) {
    b = b.rotate_right(7);
    b ^= c;
    c = c.wrapping_sub(d);
    d = d.rotate_right(8);
    d ^= a;
    a = a.wrapping_sub(b);
    b = b.rotate_right(12);
    b ^= c;
    c = c.wrapping_sub(d);
    d = d.rotate_right(16);
    d ^= a;
    a = a.wrapping_sub(b);
    (a, b, c, d)
}

#[inline]
fn apply_swirl_rounds_inverse(state: &mut [u32; 8], rounds: i32) {
    // 状态字全程留在寄存器，不逐轮读写数组
    let (mut s0, mut s1, mut s2, mut s3) = (state[0], state[1], state[2], state[3]);
    let (mut s4, mut s5, mut s6, mut s7) = (state[4], state[5], state[6], state[7]);
    let mut r = rounds;
    while r >= 4 {
        (s1, s4, s3, s6) = quarter_round_inverse(s1, s4, s3, s6);
        (s0, s5, s2, s7) = quarter_round_inverse(s0, s5, s2, s7);
        (s4, s5, s6, s7) = quarter_round_inverse(s4, s5, s6, s7);
        (s0, s1, s2, s3) = quarter_round_inverse(s0, s1, s2, s3);
        (s1, s4, s3, s6) = quarter_round_inverse(s1, s4, s3, s6);
        (s0, s5, s2, s7) = quarter_round_inverse(s0, s5, s2, s7);
        (s4, s5, s6, s7) = quarter_round_inverse(s4, s5, s6, s7);
        (s0, s1, s2, s3) = quarter_round_inverse(s0, s1, s2, s3);
        (s1, s4, s3, s6) = quarter_round_inverse(s1, s4, s3, s6);
        (s0, s5, s2, s7) = quarter_round_inverse(s0, s5, s2, s7);
        (s4, s5, s6, s7) = quarter_round_inverse(s4, s5, s6, s7);
        (s0, s1, s2, s3) = quarter_round_inverse(s0, s1, s2, s3);
        (s1, s4, s3, s6) = quarter_round_inverse(s1, s4, s3, s6);
        (s0, s5, s2, s7) = quarter_round_inverse(s0, s5, s2, s7);
        (s4, s5, s6, s7) = quarter_round_inverse(s4, s5, s6, s7);
        (s0, s1, s2, s3) = quarter_round_inverse(s0, s1, s2, s3);
        r -= 4;
    }
    while r > 0 {
        (s1, s4, s3, s6) = quarter_round_inverse(s1, s4, s3, s6);
        (s0, s5, s2, s7) = quarter_round_inverse(s0, s5, s2, s7);
        (s4, s5, s6, s7) = quarter_round_inverse(s4, s5, s6, s7);
        (s0, s1, s2, s3) = quarter_round_inverse(s0, s1, s2, s3);
        r -= 1;
    }
    state[0] = s0; state[1] = s1; state[2] = s2; state[3] = s3;
    state[4] = s4; state[5] = s5; state[6] = s6; state[7] = s7;
}

fn make_base_nonce(key: &[u8], nonce: &[u8]) -> [u32; 8] {
    if key.len() != KEY_SIZE || nonce.len() != NONCE_SIZE {
        return [0u32; 8];
    }

    let mut key_state = key_to_state(key);
    let fixed_state = *get_fixed_state();
    let mut base = [0u32; 8];
    for i in 0..8 {
        base[i] = key_state[i] ^ fixed_state[i];
    }
    for i in 0..NONCE_SIZE / 4 {
        base[i] = base[i].wrapping_add(read_u32_le(&nonce[i * 4..]));
    }
    apply_swirl_rounds(&mut base, normalize_rounds(20));
    // 末端密钥白化
    for i in 0..8 {
        base[i] = base[i].wrapping_add(key_state[i]);
    }

    secure_zero(&mut key_state);
    base
}

fn generate_keystream_block(base_nonce: &[u32; 8], counter: u64, rounds: i32) -> [u8; 32] {
    let mut state = *base_nonce;
    state[6] ^= (counter >> 32) as u32;
    state[7] ^= counter as u32;

    let original = state;

    apply_swirl_rounds(&mut state, rounds);

    for i in 0..8 {
        state[i] = state[i].wrapping_add(original[i]);
    }

    state_to_bytes(&state)
}

fn process_keystream_blocks_batch(
    base_nonce: &[u32; 8],
    counter: u64,
    normalized_rounds: i32,
    dst: &mut [u8],
    src: &[u8],
) -> u64 {
    let data_len = dst.len().min(src.len());
    let num_blocks = data_len / BLOCK_SIZE;
    if num_blocks == 0 {
        return counter;
    }

    let mut i = 0usize;
    let nb = num_blocks;
    let simd_level = flashswirl_simd::detect_simd_level();

    if simd_level >= 2 {
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        {
            while i + 7 < nb {
                let offset = i * BLOCK_SIZE;
                unsafe {
                    flashswirl_simd::avx2_impl::keystream8(
                        base_nonce, counter.wrapping_add(i as u64), normalized_rounds,
                        dst.as_mut_ptr().add(offset),
                        src.as_ptr().add(offset),
                    );
                }
                i += 8;
            }
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
        {
            // 非x86平台回退到标量
        }
    }

    if simd_level >= 1 {
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        {
            while i + 3 < nb {
                let offset = i * BLOCK_SIZE;
                unsafe {
                    flashswirl_simd::sse2_impl::keystream4(
                        base_nonce, counter.wrapping_add(i as u64), normalized_rounds,
                        dst.as_mut_ptr().add(offset),
                        src.as_ptr().add(offset),
                    );
                }
                i += 4;
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            while i + 3 < nb {
                let offset = i * BLOCK_SIZE;
                unsafe {
                    flashswirl_simd_arm::neon_impl::keystream4(
                        base_nonce, counter.wrapping_add(i as u64), normalized_rounds,
                        dst.as_mut_ptr().add(offset),
                        src.as_ptr().add(offset),
                    );
                }
                i += 4;
            }
        }
    }

    while i < nb {
        let offset = i * BLOCK_SIZE;
        unsafe {
            xor_block_scalar(
                base_nonce, counter.wrapping_add(i as u64), normalized_rounds,
                dst.as_mut_ptr().add(offset),
                src.as_ptr().add(offset),
            );
        }
        i += 1;
    }

    counter.wrapping_add(num_blocks as u64)
}

// dst 与 src 允许同址
#[inline]
unsafe fn xor_block_scalar(
    base_nonce: &[u32; 8],
    block_counter: u64,
    normalized_rounds: i32,
    dst: *mut u8,
    src: *const u8,
) {
    let (mut s0, mut s1, mut s2, mut s3) = (base_nonce[0], base_nonce[1], base_nonce[2], base_nonce[3]);
    let (mut s4, mut s5, mut s6, mut s7) = (base_nonce[4], base_nonce[5], base_nonce[6], base_nonce[7]);

    s6 ^= (block_counter >> 32) as u32;
    s7 ^= block_counter as u32;

    let (o0, o1, o2, o3, o4, o5, o6, o7) = (s0, s1, s2, s3, s4, s5, s6, s7);

    let mut r = normalized_rounds;
    while r >= 4 {
        let res = swirl_round_inline(s0, s1, s2, s3, s4, s5, s6, s7);
        s0 = res.0; s1 = res.1; s2 = res.2; s3 = res.3;
        s4 = res.4; s5 = res.5; s6 = res.6; s7 = res.7;
        let res = swirl_round_inline(s0, s1, s2, s3, s4, s5, s6, s7);
        s0 = res.0; s1 = res.1; s2 = res.2; s3 = res.3;
        s4 = res.4; s5 = res.5; s6 = res.6; s7 = res.7;
        let res = swirl_round_inline(s0, s1, s2, s3, s4, s5, s6, s7);
        s0 = res.0; s1 = res.1; s2 = res.2; s3 = res.3;
        s4 = res.4; s5 = res.5; s6 = res.6; s7 = res.7;
        let res = swirl_round_inline(s0, s1, s2, s3, s4, s5, s6, s7);
        s0 = res.0; s1 = res.1; s2 = res.2; s3 = res.3;
        s4 = res.4; s5 = res.5; s6 = res.6; s7 = res.7;
        r -= 4;
    }
    while r > 0 {
        let res = swirl_round_inline(s0, s1, s2, s3, s4, s5, s6, s7);
        s0 = res.0; s1 = res.1; s2 = res.2; s3 = res.3;
        s4 = res.4; s5 = res.5; s6 = res.6; s7 = res.7;
        r -= 1;
    }

    s0 = s0.wrapping_add(o0);
    s1 = s1.wrapping_add(o1);
    s2 = s2.wrapping_add(o2);
    s3 = s3.wrapping_add(o3);
    s4 = s4.wrapping_add(o4);
    s5 = s5.wrapping_add(o5);
    s6 = s6.wrapping_add(o6);
    s7 = s7.wrapping_add(o7);

    // 密钥流小端序 32 字节，按字节组装异或，不要求 8 字节对齐
    let ks = state_to_bytes(&[s0, s1, s2, s3, s4, s5, s6, s7]);
    for c in 0..4 {
        let off = c * 8;
        let mut s8 = [0u8; 8];
        s8.copy_from_slice(std::slice::from_raw_parts(src.add(off), 8));
        let mut k8 = [0u8; 8];
        k8.copy_from_slice(&ks[c * 8..c * 8 + 8]);
        let v = u64::from_le_bytes(s8) ^ u64::from_le_bytes(k8);
        std::ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), dst.add(off), 8);
    }
}

fn process_keystream_blocks_parallel(
    base_nonce: &[u32; 8],
    counter: u64,
    rounds: i32,
    dst: &mut [u8],
    src: &[u8],
) -> u64 {
    let data_len = dst.len().min(src.len());
    let num_blocks = data_len / BLOCK_SIZE;
    if num_blocks == 0 {
        return counter;
    }

    let workers = optimal_worker_count(data_len);
    if workers <= 1 {
        return process_keystream_blocks_batch(base_nonce, counter, rounds, dst, src);
    }

    let blocks_per_worker = num_blocks.div_ceil(workers);
    let normalized_rounds = rounds;

    let nonce = *base_nonce;

    let mut jobs: Vec<Box<dyn FnOnce() + Send>> = Vec::with_capacity(workers);
    for w in 0..workers {
        let start_block = w * blocks_per_worker;
        let end_block = (start_block + blocks_per_worker).min(num_blocks);
        if start_block >= num_blocks { continue; }
        let chunk_dst = unsafe {
            std::slice::from_raw_parts_mut(dst.as_mut_ptr().add(start_block * BLOCK_SIZE), (end_block - start_block) * BLOCK_SIZE)
        };
        let chunk_src = unsafe {
            std::slice::from_raw_parts(src.as_ptr().add(start_block * BLOCK_SIZE), (end_block - start_block) * BLOCK_SIZE)
        };
        let counter = counter.wrapping_add(start_block as u64);
        jobs.push(Box::new(move || {
            process_keystream_blocks_batch(
                &nonce, counter, normalized_rounds,
                chunk_dst, chunk_src,
            );
        }));
    }
    thread_pool::run(jobs);

    counter.wrapping_add(num_blocks as u64)
}

fn process_keystream_blocks(
    base_nonce: &[u32; 8],
    counter: u64,
    rounds: i32,
    dst: &mut [u8],
    src: &[u8],
) -> u64 {
    let data_len = dst.len().min(src.len());
    if data_len >= PARALLEL_THRESHOLD {
        process_keystream_blocks_parallel(base_nonce, counter, rounds, dst, src)
    } else {
        process_keystream_blocks_batch(base_nonce, counter, rounds, dst, src)
    }
}

// 以指针传参避免对同一缓冲建立可变与不可变引用
unsafe fn process_keystream_blocks_batch_ptr(
    base_nonce: &[u32; 8],
    counter: u64,
    normalized_rounds: i32,
    dst: *mut u8,
    src: *const u8,
    num_blocks: usize,
) -> u64 {
    let mut i = 0usize;
    let simd_level = flashswirl_simd::detect_simd_level();

    if simd_level >= 2 {
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        {
            while i + 7 < num_blocks {
                let offset = i * BLOCK_SIZE;
                flashswirl_simd::avx2_impl::keystream8(
                    base_nonce, counter.wrapping_add(i as u64), normalized_rounds,
                    dst.add(offset),
                    src.add(offset),
                );
                i += 8;
            }
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
        {
            // 非x86平台回退到标量
        }
    }

    if simd_level >= 1 {
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        {
            while i + 3 < num_blocks {
                let offset = i * BLOCK_SIZE;
                flashswirl_simd::sse2_impl::keystream4(
                    base_nonce, counter.wrapping_add(i as u64), normalized_rounds,
                    dst.add(offset),
                    src.add(offset),
                );
                i += 4;
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            while i + 3 < num_blocks {
                let offset = i * BLOCK_SIZE;
                flashswirl_simd_arm::neon_impl::keystream4(
                    base_nonce, counter.wrapping_add(i as u64), normalized_rounds,
                    dst.add(offset),
                    src.add(offset),
                );
                i += 4;
            }
        }
    }

    while i < num_blocks {
        let offset = i * BLOCK_SIZE;
        xor_block_scalar(
            base_nonce, counter.wrapping_add(i as u64), normalized_rounds,
            dst.add(offset),
            src.add(offset),
        );
        i += 1;
    }

    counter.wrapping_add(num_blocks as u64)
}

fn process_keystream_blocks_inplace(
    base_nonce: &[u32; 8],
    counter: u64,
    rounds: i32,
    data: &mut [u8],
) -> u64 {
    let data_len = data.len();
    let num_blocks = data_len / BLOCK_SIZE;
    if num_blocks == 0 {
        return counter;
    }

    let workers = optimal_worker_count(data_len);
    if workers <= 1 || data_len < PARALLEL_THRESHOLD {
        return unsafe {
            process_keystream_blocks_batch_ptr(
                base_nonce, counter, rounds,
                data.as_mut_ptr(), data.as_ptr(), num_blocks,
            )
        };
    }

    let blocks_per_worker = num_blocks.div_ceil(workers);
    let normalized_rounds = rounds;
    let base_addr = data.as_mut_ptr() as usize;
    let nonce = *base_nonce;

    let mut jobs: Vec<Box<dyn FnOnce() + Send>> = Vec::with_capacity(workers);
    let mut start = 0usize;
    while start < num_blocks {
        let end = (start + blocks_per_worker).min(num_blocks);
        if start >= end { break; }
        let count = end - start;
        let chunk_addr = base_addr + start * BLOCK_SIZE;
        let counter_start = counter.wrapping_add(start as u64);
        jobs.push(Box::new(move || unsafe {
            process_keystream_blocks_batch_ptr(
                &nonce, counter_start, normalized_rounds,
                chunk_addr as *mut u8, chunk_addr as *const u8, count,
            );
        }));
        start = end;
    }
    thread_pool::run(jobs);

    counter.wrapping_add(num_blocks as u64)
}

fn ctr_transform_buf(base_nonce: &[u32; 8], mut counter: u64, rounds: i32, data: &mut [u8]) -> u64 {
    let n = data.len();
    let full_bytes = (n / BLOCK_SIZE) * BLOCK_SIZE;
    if full_bytes > 0 {
        counter = process_keystream_blocks_inplace(base_nonce, counter, rounds, &mut data[..full_bytes]);
    }
    let remaining = n - full_bytes;
    if remaining > 0 {
        let ks = generate_keystream_block(base_nonce, counter, rounds);
        for i in 0..remaining {
            data[full_bytes + i] ^= ks[i];
        }
        counter += 1;
    }
    counter
}

fn ctr_transform_pair(base_nonce: &[u32; 8], mut counter: u64, rounds: i32, dst: &mut [u8], src: &[u8]) -> u64 {
    let n = dst.len().min(src.len());
    let full_bytes = (n / BLOCK_SIZE) * BLOCK_SIZE;
    if full_bytes > 0 {
        counter = process_keystream_blocks(base_nonce, counter, rounds, &mut dst[..full_bytes], &src[..full_bytes]);
    }
    let remaining = n - full_bytes;
    if remaining > 0 {
        let ks = generate_keystream_block(base_nonce, counter, rounds);
        for i in 0..remaining {
            dst[full_bytes + i] = src[full_bytes + i] ^ ks[i];
        }
        counter += 1;
    }
    counter
}

// 旋转是双射，保证首段注入对消息字单射
#[inline(always)]
fn hash_msg_rotate(m: u32) -> u32 {
    m.rotate_left(17)
}

// 链值按字索引旋转 (3i+2) 位注入，破坏差分对称性
#[inline(always)]
fn hash_chain_inj(o: u32, i: i32) -> u32 {
    o.wrapping_add(o.rotate_left(((i * 3 + 2) & 31) as u32))
}

// GF/ARX 交叉注入的固定常量，打破轮间对称并消除全零不动点
const BLOCK_CONST_GF: [u32; 8] = [
    0x6A09E667, 0xF3BCC908, 0xBB67AE85, 0x84CAA73B,
    0x3C6EF372, 0xFE94F82B, 0xA54FF53A, 0x5F1D36F1,
];
const BLOCK_CONST_ARX: [u32; 8] = [
    0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344,
    0xA4093822, 0x299F31D0, 0x082EFA98, 0xEC4E6C89,
];

fn compress_head_direct(state: &mut [u32; 8], block: &[u8], rounds: i32) {
    let m0 = read_u32_le(&block[0..]);
    let m1 = read_u32_le(&block[4..]);
    let m2 = read_u32_le(&block[8..]);
    let m3 = read_u32_le(&block[12..]);
    let m4 = read_u32_le(&block[16..]);
    let m5 = read_u32_le(&block[20..]);
    let m6 = read_u32_le(&block[24..]);
    let m7 = read_u32_le(&block[28..]);

    let o0 = state[0]; let o1 = state[1]; let o2 = state[2]; let o3 = state[3];
    let o4 = state[4]; let o5 = state[5]; let o6 = state[6]; let o7 = state[7];

    // 首段注入：链值加 C_GF，消息块不进轮运算
    let mut s0 = o0.wrapping_add(BLOCK_CONST_GF[0]);
    let mut s1 = o1.wrapping_add(BLOCK_CONST_GF[1]);
    let mut s2 = o2.wrapping_add(BLOCK_CONST_GF[2]);
    let mut s3 = o3.wrapping_add(BLOCK_CONST_GF[3]);
    let mut s4 = o4.wrapping_add(BLOCK_CONST_GF[4]);
    let mut s5 = o5.wrapping_add(BLOCK_CONST_GF[5]);
    let mut s6 = o6.wrapping_add(BLOCK_CONST_GF[6]);
    let mut s7 = o7.wrapping_add(BLOCK_CONST_GF[7]);

    // 链值旋转版本与 C_ARX 注入轮状态中段
    let res = swirl_round_inline(s0, s1, s2, s3, s4, s5, s6, s7);
    s0 = res.0; s1 = res.1; s2 = res.2; s3 = res.3;
    s4 = res.4; s5 = res.5; s6 = res.6; s7 = res.7;
    s0 = s0.wrapping_add(hash_chain_inj(o0, 0)).wrapping_add(BLOCK_CONST_ARX[0]);
    s1 = s1.wrapping_add(hash_chain_inj(o1, 1)).wrapping_add(BLOCK_CONST_ARX[1]);
    s2 = s2.wrapping_add(hash_chain_inj(o2, 2)).wrapping_add(BLOCK_CONST_ARX[2]);
    s3 = s3.wrapping_add(hash_chain_inj(o3, 3)).wrapping_add(BLOCK_CONST_ARX[3]);
    s4 = s4.wrapping_add(hash_chain_inj(o4, 4)).wrapping_add(BLOCK_CONST_ARX[4]);
    s5 = s5.wrapping_add(hash_chain_inj(o5, 5)).wrapping_add(BLOCK_CONST_ARX[5]);
    s6 = s6.wrapping_add(hash_chain_inj(o6, 6)).wrapping_add(BLOCK_CONST_ARX[6]);
    s7 = s7.wrapping_add(hash_chain_inj(o7, 7)).wrapping_add(BLOCK_CONST_ARX[7]);

    let mut r = rounds - 1;
    if r < 1 { r = 1; }

    while r >= 4 {
        let res = swirl_round_inline(s0, s1, s2, s3, s4, s5, s6, s7);
        s0 = res.0; s1 = res.1; s2 = res.2; s3 = res.3;
        s4 = res.4; s5 = res.5; s6 = res.6; s7 = res.7;
        let res = swirl_round_inline(s0, s1, s2, s3, s4, s5, s6, s7);
        s0 = res.0; s1 = res.1; s2 = res.2; s3 = res.3;
        s4 = res.4; s5 = res.5; s6 = res.6; s7 = res.7;
        let res = swirl_round_inline(s0, s1, s2, s3, s4, s5, s6, s7);
        s0 = res.0; s1 = res.1; s2 = res.2; s3 = res.3;
        s4 = res.4; s5 = res.5; s6 = res.6; s7 = res.7;
        let res = swirl_round_inline(s0, s1, s2, s3, s4, s5, s6, s7);
        s0 = res.0; s1 = res.1; s2 = res.2; s3 = res.3;
        s4 = res.4; s5 = res.5; s6 = res.6; s7 = res.7;
        r -= 4;
    }
    while r > 0 {
        let res = swirl_round_inline(s0, s1, s2, s3, s4, s5, s6, s7);
        s0 = res.0; s1 = res.1; s2 = res.2; s3 = res.3;
        s4 = res.4; s5 = res.5; s6 = res.6; s7 = res.7;
        r -= 1;
    }

    // 非对称前馈：轮输出加消息后异或原始链值，对链值是双射
    state[0] = s0.wrapping_add(m0) ^ o0;
    state[1] = s1.wrapping_add(m1) ^ o1;
    state[2] = s2.wrapping_add(m2) ^ o2;
    state[3] = s3.wrapping_add(m3) ^ o3;
    state[4] = s4.wrapping_add(m4) ^ o4;
    state[5] = s5.wrapping_add(m5) ^ o5;
    state[6] = s6.wrapping_add(m6) ^ o6;
    state[7] = s7.wrapping_add(m7) ^ o7;
}

fn compress_arx_direct(state: &mut [u32; 8], block: &[u8], rounds: i32) {
    let m0 = read_u32_le(&block[0..]);
    let m1 = read_u32_le(&block[4..]);
    let m2 = read_u32_le(&block[8..]);
    let m3 = read_u32_le(&block[12..]);
    let m4 = read_u32_le(&block[16..]);
    let m5 = read_u32_le(&block[20..]);
    let m6 = read_u32_le(&block[24..]);
    let m7 = read_u32_le(&block[28..]);

    let o0 = state[0]; let o1 = state[1]; let o2 = state[2]; let o3 = state[3];
    let o4 = state[4]; let o5 = state[5]; let o6 = state[6]; let o7 = state[7];

    let mut s0 = o0.wrapping_add(hash_msg_rotate(m0)).wrapping_add(BLOCK_CONST_ARX[0]);
    let mut s1 = o1.wrapping_add(hash_msg_rotate(m1)).wrapping_add(BLOCK_CONST_ARX[1]);
    let mut s2 = o2.wrapping_add(hash_msg_rotate(m2)).wrapping_add(BLOCK_CONST_ARX[2]);
    let mut s3 = o3.wrapping_add(hash_msg_rotate(m3)).wrapping_add(BLOCK_CONST_ARX[3]);
    let mut s4 = o4.wrapping_add(hash_msg_rotate(m4)).wrapping_add(BLOCK_CONST_ARX[4]);
    let mut s5 = o5.wrapping_add(hash_msg_rotate(m5)).wrapping_add(BLOCK_CONST_ARX[5]);
    let mut s6 = o6.wrapping_add(hash_msg_rotate(m6)).wrapping_add(BLOCK_CONST_ARX[6]);
    let mut s7 = o7.wrapping_add(hash_msg_rotate(m7)).wrapping_add(BLOCK_CONST_ARX[7]);

    // 链值旋转版本与 C_GF 注入轮状态中段
    let res = swirl_round_inline(s0, s1, s2, s3, s4, s5, s6, s7);
    s0 = res.0; s1 = res.1; s2 = res.2; s3 = res.3;
    s4 = res.4; s5 = res.5; s6 = res.6; s7 = res.7;
    s0 = s0.wrapping_add(hash_chain_inj(o0, 0)).wrapping_add(BLOCK_CONST_GF[0]);
    s1 = s1.wrapping_add(hash_chain_inj(o1, 1)).wrapping_add(BLOCK_CONST_GF[1]);
    s2 = s2.wrapping_add(hash_chain_inj(o2, 2)).wrapping_add(BLOCK_CONST_GF[2]);
    s3 = s3.wrapping_add(hash_chain_inj(o3, 3)).wrapping_add(BLOCK_CONST_GF[3]);
    s4 = s4.wrapping_add(hash_chain_inj(o4, 4)).wrapping_add(BLOCK_CONST_GF[4]);
    s5 = s5.wrapping_add(hash_chain_inj(o5, 5)).wrapping_add(BLOCK_CONST_GF[5]);
    s6 = s6.wrapping_add(hash_chain_inj(o6, 6)).wrapping_add(BLOCK_CONST_GF[6]);
    s7 = s7.wrapping_add(hash_chain_inj(o7, 7)).wrapping_add(BLOCK_CONST_GF[7]);

    let mut r = rounds - 1;
    if r < 1 { r = 1; }

    while r >= 4 {
        let res = swirl_round_inline(s0, s1, s2, s3, s4, s5, s6, s7);
        s0 = res.0; s1 = res.1; s2 = res.2; s3 = res.3;
        s4 = res.4; s5 = res.5; s6 = res.6; s7 = res.7;
        let res = swirl_round_inline(s0, s1, s2, s3, s4, s5, s6, s7);
        s0 = res.0; s1 = res.1; s2 = res.2; s3 = res.3;
        s4 = res.4; s5 = res.5; s6 = res.6; s7 = res.7;
        let res = swirl_round_inline(s0, s1, s2, s3, s4, s5, s6, s7);
        s0 = res.0; s1 = res.1; s2 = res.2; s3 = res.3;
        s4 = res.4; s5 = res.5; s6 = res.6; s7 = res.7;
        let res = swirl_round_inline(s0, s1, s2, s3, s4, s5, s6, s7);
        s0 = res.0; s1 = res.1; s2 = res.2; s3 = res.3;
        s4 = res.4; s5 = res.5; s6 = res.6; s7 = res.7;
        r -= 4;
    }
    while r > 0 {
        let res = swirl_round_inline(s0, s1, s2, s3, s4, s5, s6, s7);
        s0 = res.0; s1 = res.1; s2 = res.2; s3 = res.3;
        s4 = res.4; s5 = res.5; s6 = res.6; s7 = res.7;
        r -= 1;
    }

    // 非对称前馈：轮输出加消息后异或原始链值，对链值是双射
    state[0] = s0.wrapping_add(m0) ^ o0;
    state[1] = s1.wrapping_add(m1) ^ o1;
    state[2] = s2.wrapping_add(m2) ^ o2;
    state[3] = s3.wrapping_add(m3) ^ o3;
    state[4] = s4.wrapping_add(m4) ^ o4;
    state[5] = s5.wrapping_add(m5) ^ o5;
    state[6] = s6.wrapping_add(m6) ^ o6;
    state[7] = s7.wrapping_add(m7) ^ o7;
}

#[derive(Clone, Copy)]
struct HashState {
    state: [u32; 8],
    pending: [u8; 64],
    pending_len: usize,
    total: u64,
    rounds: i32,
    is_first_block: bool,
}

impl HashState {
    // ipad/opad 由调用方作为首个数据块写入
    fn new(normalized_rounds: i32) -> Self {
        HashState {
            state: *get_fixed_state(),
            pending: [0u8; 64],
            pending_len: 0,
            total: 0,
            rounds: normalized_rounds,
            is_first_block: true,
        }
    }

    fn compress_block(&mut self, block: &[u8]) {
        if self.is_first_block {
            compress_head_direct(&mut self.state, block, self.rounds);
            self.is_first_block = false;
        } else {
            compress_arx_direct(&mut self.state, block, self.rounds);
        }
    }

    fn write(&mut self, data: &[u8]) {
        self.total += data.len() as u64;

        if data.is_empty() {
            return;
        }

        let mut src = data;

        if self.pending_len > 0 {
            let need = BLOCK_SIZE - self.pending_len;
            if src.len() >= need {
                let mut tmp = [0u8; BLOCK_SIZE];
                tmp[..self.pending_len].copy_from_slice(&self.pending[..self.pending_len]);
                tmp[self.pending_len..self.pending_len + need].copy_from_slice(&src[..need]);
                self.pending_len = 0;
                self.compress_block(&tmp);
                src = &src[need..];
            } else {
                self.pending[self.pending_len..self.pending_len + src.len()].copy_from_slice(src);
                self.pending_len += src.len();
                return;
            }
        }

        // 仅首块走常量注入，其余走 ARX 注入
        if self.is_first_block && src.len() >= BLOCK_SIZE {
            compress_head_direct(&mut self.state, &src[..BLOCK_SIZE], self.rounds);
            self.is_first_block = false;
            src = &src[BLOCK_SIZE..];
        }
        while src.len() >= BLOCK_SIZE {
            compress_arx_direct(&mut self.state, &src[..BLOCK_SIZE], self.rounds);
            src = &src[BLOCK_SIZE..];
        }

        if !src.is_empty() {
            self.pending[..src.len()].copy_from_slice(src);
            self.pending_len = src.len();
        }
    }

    fn sum(&self) -> [u8; 32] {
        let mut state = self.state;
        let mut pending = [0u8; 64];
        pending[..self.pending_len].copy_from_slice(&self.pending[..self.pending_len]);
        let mut pending_len = self.pending_len;

        pending[pending_len] = 0x80;
        pending_len += 1;

        let pad = (BLOCK_SIZE - (pending_len + 8) % BLOCK_SIZE) % BLOCK_SIZE;
        for _ in 0..pad {
            pending[pending_len] = 0;
            pending_len += 1;
        }

        write_u64_le(&mut pending[pending_len..], self.total * 8);
        pending_len += 8;

        let mut i = 0;
        while i < pending_len {
            compress_head_direct(&mut state, &pending[i..i + BLOCK_SIZE], self.rounds);
            i += BLOCK_SIZE;
        }

        let final_rounds = self.rounds;
        let pre_final = state;
        let mut final_state = state;
        // self.rounds 已归一化，直接展开轮循环
        let (mut a, mut b, mut c, mut d) = (final_state[0], final_state[1], final_state[2], final_state[3]);
        let (mut e, mut f, mut g, mut h) = (final_state[4], final_state[5], final_state[6], final_state[7]);
        let mut r = final_rounds;
        while r >= 4 {
            (a, b, c, d, e, f, g, h) = swirl_round_inline(a, b, c, d, e, f, g, h);
            (a, b, c, d, e, f, g, h) = swirl_round_inline(a, b, c, d, e, f, g, h);
            (a, b, c, d, e, f, g, h) = swirl_round_inline(a, b, c, d, e, f, g, h);
            (a, b, c, d, e, f, g, h) = swirl_round_inline(a, b, c, d, e, f, g, h);
            r -= 4;
        }
        while r > 0 {
            (a, b, c, d, e, f, g, h) = swirl_round_inline(a, b, c, d, e, f, g, h);
            r -= 1;
        }
        final_state[0] = a; final_state[1] = b; final_state[2] = c; final_state[3] = d;
        final_state[4] = e; final_state[5] = f; final_state[6] = g; final_state[7] = h;
        for i in 0..8 {
            final_state[i] = final_state[i].wrapping_add(pre_final[i]);
        }

        state_to_bytes(&final_state)
    }
}

fn hash_slice(prefix: &[u8], data: &[u8], rounds: i32) -> [u8; 32] {
    let mut h = HashState::new(rounds);
    h.write(prefix);
    h.write(data);
    h.sum()
}

// key 超过块长时先哈希截短
fn hmac_pads(key: &[u8], rounds: i32) -> ([u8; BLOCK_SIZE], [u8; BLOCK_SIZE]) {
    let use_key: [u8; BLOCK_SIZE] = if key.len() > BLOCK_SIZE {
        hash_slice(&[], key, rounds)
    } else {
        let mut buf = [0u8; BLOCK_SIZE];
        buf[..key.len()].copy_from_slice(key);
        buf
    };

    let mut ipad = [0u8; BLOCK_SIZE];
    let mut opad = [0u8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        let k = use_key[i];
        ipad[i] = k ^ 0x36;
        opad[i] = k ^ 0x5C;
    }
    (ipad, opad)
}

fn hmac_slice(key: &[u8], data: &[u8], rounds: i32) -> [u8; 32] {
    let (ipad, opad) = hmac_pads(key, rounds);
    hmac_slice_with_pads(&ipad, &opad, data, rounds)
}

fn hmac_slice_with_pads(
    ipad: &[u8; BLOCK_SIZE],
    opad: &[u8; BLOCK_SIZE],
    data: &[u8],
    rounds: i32,
) -> [u8; 32] {
    let inner = hash_slice(ipad, data, rounds);
    hash_slice(opad, &inner, rounds)
}

// prefix 用于域分离
fn hmac_stream(key: &[u8], prefix: &[u8], msg: &mut Source<'_>, rounds: i32) -> Result<[u8; 32], Status> {
    let (ipad, opad) = hmac_pads(key, rounds);
    let mut inner = HashState::new(rounds);
    inner.write(&ipad);
    if !prefix.is_empty() {
        inner.write(prefix);
    }
    let st = read_source(msg, &mut |chunk| {
        inner.write(chunk);
        Status::Ok
    });
    if st != Status::Ok {
        return Err(st);
    }
    let inner_hash = inner.sum();
    Ok(hash_slice(&opad, &inner_hash, rounds))
}

fn hkdf_slice(master_key: &[u8], salt: &[u8], info: &[u8], length: usize, rounds: i32) -> Vec<u8> {
    if length == 0 || length > 255 * BLOCK_SIZE {
        return Vec::new();
    }

    let salt_buf: [u8; BLOCK_SIZE];
    let use_salt: &[u8] = if salt.is_empty() {
        salt_buf = [0u8; BLOCK_SIZE];
        &salt_buf
    } else if salt.len() != BLOCK_SIZE {
        salt_buf = hash_slice(&[], salt, rounds);
        &salt_buf
    } else {
        salt
    };

    let prk = hmac_slice(use_salt, master_key, rounds);

    let num_blocks = length.div_ceil(BLOCK_SIZE);
    let mut out = Vec::with_capacity(length);
    let mut prev_block = [0u8; BLOCK_SIZE];

    for i in 1..=num_blocks {
        let mut block_input = Vec::new();
        if i != 1 {
            block_input.extend_from_slice(&prev_block);
        }
        block_input.extend_from_slice(info);
        block_input.push(i as u8);

        let current_block = hmac_slice(&prk, &block_input, rounds);

        let copy_len = BLOCK_SIZE.min(length - out.len());
        out.extend_from_slice(&current_block[..copy_len]);

        prev_block = current_block;
    }

    out
}

// 块数上限 2^32-1，超出返回空
fn pbkdf2_slice(password: &[u8], salt: &[u8], iterations: u32, key_length: usize, rounds: i32) -> Vec<u8> {
    if iterations == 0 || key_length == 0 {
        return Vec::new();
    }

    let num_blocks = key_length.div_ceil(BLOCK_SIZE);
    if num_blocks > u32::MAX as usize {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(key_length);
    let mut u = [0u8; BLOCK_SIZE];
    let mut f = [0u8; BLOCK_SIZE];
    // ipad/opad 只取决于密码，迭代前算一次
    let (ipad, opad) = hmac_pads(password, rounds);
    // 输入缓冲跨块复用，避免每块堆分配
    let mut block_input = Vec::with_capacity(salt.len() + 4);
    block_input.extend_from_slice(salt);
    block_input.extend_from_slice(&[0u8; 4]);

    for i in 1..=num_blocks {
        write_u32_le(&mut block_input[salt.len()..], i as u32);

        u = hmac_slice_with_pads(&ipad, &opad, &block_input, rounds);
        f = u;

        for _ in 1..iterations {
            u = hmac_slice_with_pads(&ipad, &opad, &u, rounds);
            for k in 0..BLOCK_SIZE {
                f[k] ^= u[k];
            }
        }

        let copy_len = BLOCK_SIZE.min(key_length - out.len());
        out.extend_from_slice(&f[..copy_len]);
    }

    secure_zero(&mut u);
    secure_zero(&mut f);
    out
}

fn fill_keystream(base_nonce: &[u32; 8], counter: u64, rounds: i32, buf: &mut [u8]) -> u64 {
    buf.fill(0);
    ctr_transform_buf(base_nonce, counter, rounds, buf)
}

fn derive_keys(master_key: &[u8], nonce: &[u8], rounds: i32) -> ([u8; KEY_SIZE], [u8; KEY_SIZE]) {
    // 轮数在此再收敛一次（4/10 → 10）
    let kdf_rounds = normalize_rounds(rounds);
    let aead_key_info = b"aead-key";
    let mut encryption_key = hkdf_slice(master_key, nonce, aead_key_info, KEY_SIZE, kdf_rounds);

    let tag_key_info = b"tag-key";
    let mut auth_key = hkdf_slice(master_key, nonce, tag_key_info, KEY_SIZE, kdf_rounds);

    let mut ek = [0u8; KEY_SIZE];
    let mut ak = [0u8; KEY_SIZE];
    ek.copy_from_slice(&encryption_key);
    ak.copy_from_slice(&auth_key);

    // Vec::drop 不会自动清零
    secure_zero(&mut encryption_key);
    secure_zero(&mut auth_key);

    (ek, ak)
}

// 认证输入按 RFC 8439 帧格式：AD ‖ 密文 ‖ le64(两段长度)，段间补零到块边界
fn aead_mac_pad_ad(inner: &mut HashState, ad_len: u64) {
    if ad_len > 0 {
        let pad = (BLOCK_SIZE - (ad_len as usize) % BLOCK_SIZE) % BLOCK_SIZE;
        if pad > 0 {
            inner.write(&vec![0u8; pad]);
        }
    }
}

fn aead_mac_finish(inner: &mut HashState, ad_len: u64, ct_len: u64) {
    let ct_mod = (ct_len % BLOCK_SIZE as u64) as usize;
    if ct_mod > 0 {
        inner.write(&vec![0u8; BLOCK_SIZE - ct_mod]);
    }
    let mut lens = [0u8; 16];
    write_u64_le(&mut lens[..8], ad_len);
    write_u64_le(&mut lens[8..], ct_len);
    inner.write(&lens);
}

fn aead_tag(inner: &HashState, opad: &[u8; BLOCK_SIZE], hash_rounds: i32) -> [u8; 32] {
    let inner_hash = inner.sum();
    let mut outer = HashState::new(hash_rounds);
    outer.write(opad);
    outer.write(&inner_hash);
    outer.sum()
}

// Even-Mansour 结构加密，K1/K2 为已派生的轮密钥状态
fn block_encrypt(block: &[u8], k1: &[u32; 8], k2: &[u32; 8], rounds: i32) -> [u8; BLOCK_SIZE] {
    let mut state = key_to_state(block);
    for i in 0..8 {
        state[i] ^= k1[i];
    }
    apply_swirl_rounds(&mut state, rounds);
    for i in 0..8 {
        state[i] ^= k2[i];
    }
    state_to_bytes(&state)
}

fn block_decrypt(block: &[u8], k1: &[u32; 8], k2: &[u32; 8], rounds: i32) -> [u8; BLOCK_SIZE] {
    let mut state = key_to_state(block);
    for i in 0..8 {
        state[i] ^= k2[i];
    }
    apply_swirl_rounds_inverse(&mut state, rounds);
    for i in 0..8 {
        state[i] ^= k1[i];
    }
    state_to_bytes(&state)
}

fn derive_block_keys(key: &[u8], rounds: i32) -> ([u32; 8], [u32; 8]) {
    // 轮数在此再收敛一次（4/10 → 10）
    let kdf_rounds = normalize_rounds(rounds);
    let k1b = hkdf_slice(key, &[], b"block-k1", BLOCK_SIZE, kdf_rounds);
    let k2b = hkdf_slice(key, &[], b"block-k2", BLOCK_SIZE, kdf_rounds);
    (key_to_state(&k1b), key_to_state(&k2b))
}

fn gf256_mul(tweak: &mut [u8; 32]) {
    let mut carry: u8 = 0;
    for item in tweak.iter_mut() {
        let new_carry = *item >> 7;
        *item = (*item << 1) | carry;
        carry = new_carry;
    }
    if carry != 0 {
        tweak[0] ^= 0x25;
        tweak[1] ^= 0x04;
    }
}

fn xts_transform_block(
    block: &[u8; BLOCK_SIZE],
    tw: &[u8],
    k1: &[u32; 8],
    k2: &[u32; 8],
    rounds: i32,
    decrypt: bool,
) -> [u8; BLOCK_SIZE] {
    let mut x = *block;
    for j in 0..BLOCK_SIZE {
        x[j] ^= tw[j];
    }
    let mut out = if decrypt {
        block_decrypt(&x, k1, k2, rounds)
    } else {
        block_encrypt(&x, k1, k2, rounds)
    };
    for j in 0..BLOCK_SIZE {
        out[j] ^= tw[j];
    }
    out
}

fn xts_transform(
    key1: &[u8],
    key2: &[u8],
    sector_num: u64,
    data: &mut [u8],
    rounds: i32,
    decrypt: bool,
) -> bool {
    if key1.len() != KEY_SIZE || key2.len() != KEY_SIZE || data.is_empty() {
        return false;
    }

    let (k1_state, k2_state) = derive_block_keys(key1, rounds);
    let (key2_k1_state, key2_k2_state) = derive_block_keys(key2, rounds);

    let mut tweak = [0u8; BLOCK_SIZE];
    write_u64_le(&mut tweak, sector_num);
    let initial_tweak = block_encrypt(&tweak, &key2_k1_state, &key2_k2_state, rounds);

    let num_full_blocks = data.len() / BLOCK_SIZE;
    let remaining = data.len() % BLOCK_SIZE;

    if remaining == 0 {
        let mut tweaks = vec![0u8; num_full_blocks * BLOCK_SIZE];
        tweaks[..BLOCK_SIZE].copy_from_slice(&initial_tweak);
        for i in 1..num_full_blocks {
            let prev_offset = (i - 1) * BLOCK_SIZE;
            let cur_offset = i * BLOCK_SIZE;
            let mut prev_tweak = [0u8; BLOCK_SIZE];
            prev_tweak.copy_from_slice(&tweaks[prev_offset..prev_offset + BLOCK_SIZE]);
            gf256_mul(&mut prev_tweak);
            tweaks[cur_offset..cur_offset + BLOCK_SIZE].copy_from_slice(&prev_tweak);
        }

        let workers = optimal_worker_count(data.len());
        if workers > 1 && data.len() >= PARALLEL_SPAWN_MIN && num_full_blocks >= workers * 4 {
            let blocks_per_worker = num_full_blocks.div_ceil(workers);
            let base = data.as_mut_ptr() as usize;
            let tw_base = tweaks.as_ptr() as usize;
            std::thread::scope(|s| {
                for w in 0..workers {
                    let start = w * blocks_per_worker;
                    let end = (start + blocks_per_worker).min(num_full_blocks);
                    if start >= num_full_blocks { continue; }
                    s.spawn(move || {
                        for i in start..end {
                            let offset = i * BLOCK_SIZE;
                            let mut block = [0u8; BLOCK_SIZE];
                            unsafe {
                                std::ptr::copy_nonoverlapping((base + offset) as *const u8, block.as_mut_ptr(), BLOCK_SIZE);
                            }
                            let tw = unsafe { std::slice::from_raw_parts((tw_base + i * BLOCK_SIZE) as *const u8, BLOCK_SIZE) };
                            let out = xts_transform_block(&block, tw, &k1_state, &k2_state, rounds, decrypt);
                            unsafe {
                                std::ptr::copy_nonoverlapping(out.as_ptr(), (base + offset) as *mut u8, BLOCK_SIZE);
                            }
                        }
                    });
                }
            });
        } else {
            for i in 0..num_full_blocks {
                let offset = i * BLOCK_SIZE;
                let mut block = [0u8; BLOCK_SIZE];
                block.copy_from_slice(&data[offset..offset + BLOCK_SIZE]);
                let tw = &tweaks[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE];
                let out = xts_transform_block(&block, tw, &k1_state, &k2_state, rounds, decrypt);
                data[offset..offset + BLOCK_SIZE].copy_from_slice(&out);
            }
        }
    } else {
        if num_full_blocks < 1 { return false; }
        let parallel_blocks = num_full_blocks - 1;
        if parallel_blocks > 0 {
            let mut tweaks = vec![0u8; parallel_blocks * BLOCK_SIZE];
            tweaks[..BLOCK_SIZE].copy_from_slice(&initial_tweak);
            for i in 1..parallel_blocks {
                let prev_offset = (i - 1) * BLOCK_SIZE;
                let cur_offset = i * BLOCK_SIZE;
                let mut prev_tweak = [0u8; BLOCK_SIZE];
                prev_tweak.copy_from_slice(&tweaks[prev_offset..prev_offset + BLOCK_SIZE]);
                gf256_mul(&mut prev_tweak);
                tweaks[cur_offset..cur_offset + BLOCK_SIZE].copy_from_slice(&prev_tweak);
            }

            let workers = optimal_worker_count(parallel_blocks * BLOCK_SIZE);
            if workers > 1 && data.len() >= PARALLEL_SPAWN_MIN && parallel_blocks >= workers * 4 {
                let blocks_per_worker = parallel_blocks.div_ceil(workers);
                let base = data.as_mut_ptr() as usize;
                let tw_base = tweaks.as_ptr() as usize;
                std::thread::scope(|s| {
                    for w in 0..workers {
                        let start = w * blocks_per_worker;
                        let end = (start + blocks_per_worker).min(parallel_blocks);
                        if start >= parallel_blocks { continue; }
                        s.spawn(move || {
                            for i in start..end {
                                let offset = i * BLOCK_SIZE;
                                let mut block = [0u8; BLOCK_SIZE];
                                unsafe {
                                    std::ptr::copy_nonoverlapping((base + offset) as *const u8, block.as_mut_ptr(), BLOCK_SIZE);
                                }
                                let tw = unsafe { std::slice::from_raw_parts((tw_base + i * BLOCK_SIZE) as *const u8, BLOCK_SIZE) };
                                let out = xts_transform_block(&block, tw, &k1_state, &k2_state, rounds, decrypt);
                                unsafe {
                                    std::ptr::copy_nonoverlapping(out.as_ptr(), (base + offset) as *mut u8, BLOCK_SIZE);
                                }
                            }
                        });
                    }
                });
            } else {
                for i in 0..parallel_blocks {
                    let offset = i * BLOCK_SIZE;
                    let mut block = [0u8; BLOCK_SIZE];
                    block.copy_from_slice(&data[offset..offset + BLOCK_SIZE]);
                    let tw = &tweaks[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE];
                    let out = xts_transform_block(&block, tw, &k1_state, &k2_state, rounds, decrypt);
                    data[offset..offset + BLOCK_SIZE].copy_from_slice(&out);
                }
            }
        }

        let prev_offset = (num_full_blocks - 1) * BLOCK_SIZE;
        let rem_offset = num_full_blocks * BLOCK_SIZE;

        let mut tweak_cursor = initial_tweak;
        for _ in 0..parallel_blocks {
            gf256_mul(&mut tweak_cursor);
        }
        let prev_tweak = tweak_cursor;
        let mut last_tweak = tweak_cursor;
        gf256_mul(&mut last_tweak);

        if decrypt {
            // CTS 解密：先解最后一块，再重组倒数第二块
            let mut last_block = [0u8; BLOCK_SIZE];
            last_block.copy_from_slice(&data[prev_offset..prev_offset + BLOCK_SIZE]);
            let decrypted_last = xts_transform_block(&last_block, &last_tweak, &k1_state, &k2_state, rounds, true);

            let mut prev_block = [0u8; BLOCK_SIZE];
            prev_block[..remaining].copy_from_slice(&data[rem_offset..]);
            prev_block[remaining..].copy_from_slice(&decrypted_last[remaining..]);
            let decrypted_prev = xts_transform_block(&prev_block, &prev_tweak, &k1_state, &k2_state, rounds, true);

            data[prev_offset..prev_offset + BLOCK_SIZE].copy_from_slice(&decrypted_prev);
            data[rem_offset..].copy_from_slice(&decrypted_last[..remaining]);
        } else {
            // CTS 加密：先加密倒数第二块，再重组最后一块
            let mut prev_block = [0u8; BLOCK_SIZE];
            prev_block.copy_from_slice(&data[prev_offset..prev_offset + BLOCK_SIZE]);
            let encrypted_prev = xts_transform_block(&prev_block, &prev_tweak, &k1_state, &k2_state, rounds, false);

            let mut last_block = [0u8; BLOCK_SIZE];
            last_block[..remaining].copy_from_slice(&data[rem_offset..]);
            last_block[remaining..].copy_from_slice(&encrypted_prev[remaining..]);
            let encrypted_last = xts_transform_block(&last_block, &last_tweak, &k1_state, &k2_state, rounds, false);

            data[prev_offset..prev_offset + BLOCK_SIZE].copy_from_slice(&encrypted_last);
            data[rem_offset..].copy_from_slice(&encrypted_prev[..remaining]);
        }
    }

    true
}

pub fn init() {
    CACHED_FIXED_STATE.get_or_init(|| key_to_state(&FIXED_INITIAL_STATE));
}

fn get_fixed_state() -> &'static [u32; 8] {
    CACHED_FIXED_STATE.get_or_init(|| key_to_state(&FIXED_INITIAL_STATE))
}

pub fn hash(input: &mut Source<'_>, rounds: u32, out: &mut [u8; 32]) -> Status {
    let normalized = api_rounds(rounds);
    let mut h = HashState::new(normalized);
    let st = read_source(input, &mut |chunk| {
        h.write(chunk);
        Status::Ok
    });
    if st != Status::Ok {
        return st;
    }
    *out = h.sum();
    Status::Ok
}

fn xof_expand(digest: &[u8; 32], rounds: i32, w: &mut SinkWriter, out_len: u64) -> Status {
    if out_len == 0 {
        return Status::Ok;
    }
    let base = make_base_nonce(digest, &[0u8; NONCE_SIZE]);
    match &mut *w.sink {
        Sink::Memory(m) => {
            if out_len > m.len() as u64 {
                return Status::ErrBuffer;
            }
            let n = out_len as usize;
            m[..n].fill(0);
            ctr_transform_buf(&base, 0, rounds, &mut m[..n]);
            w.pos = n;
            Status::Ok
        }
        Sink::Writer(_) => {
            let mut buf = vec![0u8; STREAM_BLOCK];
            let mut counter = 0u64;
            let mut remain = out_len;
            while remain > 0 {
                let chunk = remain.min(STREAM_BLOCK as u64) as usize;
                counter = fill_keystream(&base, counter, rounds, &mut buf[..chunk]);
                let st = w.write(&buf[..chunk]);
                if st != Status::Ok {
                    return st;
                }
                remain -= chunk as u64;
            }
            Status::Ok
        }
    }
}

/// 摘要 = HMAC(key, b"mac" ‖ msg)，输出扩展为 out_len 字节。
pub fn mac(key: &[u8], msg: &mut Source<'_>, out: &mut Sink<'_>, out_len: u64, rounds: u32) -> Status {
    if key.is_empty() {
        return Status::ErrParam;
    }
    let normalized = api_rounds(rounds);
    let digest = match hmac_stream(key, b"mac", msg, normalized) { Ok(d) => d, Err(e) => return e };
    let mut w = SinkWriter::new(out);
    xof_expand(&digest, normalized, &mut w, out_len)
}

/// 常数时间验证，失败返回 ErrAuth。
pub fn mac_verify(key: &[u8], msg: &mut Source<'_>, tag: &[u8], rounds: u32) -> Status {
    if key.is_empty() || tag.is_empty() {
        return Status::ErrParam;
    }
    let mut expected = vec![0u8; tag.len()];
    {
        let mut sink = Sink::Memory(&mut expected);
        mac(key, msg, &mut sink, tag.len() as u64, rounds);
    }
    let ok = constant_time_compare(&expected, tag);
    secure_zero(&mut expected);
    if ok {
        Status::Ok
    } else {
        Status::ErrAuth
    }
}

pub fn hmac(key: &[u8], msg: &mut Source<'_>, out: &mut [u8; 32], rounds: u32) -> Status {
    if key.is_empty() {
        return Status::ErrParam;
    }
    let normalized = api_rounds(rounds);
    match hmac_stream(key, &[], msg, normalized) {
        Ok(d) => *out = d,
        Err(e) => return e,
    }
    Status::Ok
}

/// 流源必须用 ReaderLen 给出总长度，否则返回 ErrUnsupported。
pub fn hkdf(ikm: &mut Source<'_>, salt: &mut Source<'_>, info: &mut Source<'_>, out: &mut Sink<'_>, out_len: u64, rounds: u32) -> Status {
    let normalized = api_rounds(rounds);
    if out_len == 0 {
        return Status::Ok;
    }
    if out_len > 255 * BLOCK_SIZE as u64 {
        return Status::ErrUnsupported;
    }
    if source_len(ikm).is_none() || source_len(salt).is_none() || source_len(info).is_none() {
        return Status::ErrUnsupported;
    }

    let salt_data = match collect_source(salt) { Ok(v) => v, Err(e) => return e };
    let info_data = match collect_source(info) { Ok(v) => v, Err(e) => return e };

    let use_salt: Vec<u8> = if salt_data.is_empty() {
        vec![0u8; BLOCK_SIZE]
    } else if salt_data.len() != BLOCK_SIZE {
        hash_slice(&[], &salt_data, normalized).to_vec()
    } else {
        salt_data
    };

    // 提取阶段：PRK = HMAC(salt, ikm)
    let prk = match hmac_stream(&use_salt, &[], ikm, normalized) { Ok(d) => d, Err(e) => return e };

    // 扩展阶段：T(i) = HMAC(PRK, T(i-1) ‖ info ‖ i)
    let num_blocks = out_len.div_ceil(BLOCK_SIZE as u64);
    let mut w = SinkWriter::new(out);
    let mut prev_block = [0u8; BLOCK_SIZE];
    let mut written = 0u64;
    for i in 1..=num_blocks {
        let mut block_input = Vec::new();
        if i != 1 {
            block_input.extend_from_slice(&prev_block);
        }
        block_input.extend_from_slice(&info_data);
        block_input.push(i as u8);

        let current = hmac_slice(&prk, &block_input, normalized);
        let copy_len = (BLOCK_SIZE as u64).min(out_len - written) as usize;
        let st = w.write(&current[..copy_len]);
        if st != Status::Ok {
            return st;
        }
        written += copy_len as u64;
        prev_block = current;
    }
    Status::Ok
}

pub fn pbkdf2(password: &[u8], salt: &[u8], iterations: u32, out: &mut Sink<'_>, out_len: u64, rounds: u32) -> Status {
    if iterations == 0 || out_len == 0 || out_len > usize::MAX as u64 {
        return Status::ErrParam;
    }
    if let Sink::Memory(m) = out {
        if out_len > m.len() as u64 {
            return Status::ErrBuffer;
        }
    }
    let normalized = api_rounds(rounds);
    let derived = pbkdf2_slice(password, salt, iterations, out_len as usize, normalized);
    let mut w = SinkWriter::new(out);
    w.write(&derived)
}

/// CTR 型，加解密同一函数。
pub fn crypt(key: &[u8], nonce: &[u8], input: &mut Source<'_>, out: &mut Sink<'_>, rounds: u32) -> Status {
    if key.len() != KEY_SIZE || nonce.len() != NONCE_SIZE {
        return Status::ErrParam;
    }
    let normalized = api_rounds(rounds);
    let base_nonce = make_base_nonce(key, nonce);

    match (input, out) {
        (Source::Memory(d), Sink::Memory(o)) => {
            if o.len() < d.len() {
                return Status::ErrBuffer;
            }
            let n = d.len();
            o[..n].copy_from_slice(d);
            ctr_transform_buf(&base_nonce, 0, normalized, &mut o[..n]);
            Status::Ok
        }
        (src, out) => {
            let mut w = SinkWriter::new(out);
            // 多预留一块，不足一块的尾部跨读取累积
            let mut buf = vec![0u8; STREAM_BLOCK + BLOCK_SIZE];
            let mut pending_len = 0usize;
            let mut counter = 0u64;
            let st = read_source(src, &mut |chunk| {
                buf[pending_len..pending_len + chunk.len()].copy_from_slice(chunk);
                let total = pending_len + chunk.len();
                let processable = total / BLOCK_SIZE * BLOCK_SIZE;
                if processable > 0 {
                    counter = ctr_transform_buf(&base_nonce, counter, normalized, &mut buf[..processable]);
                    let st = w.write(&buf[..processable]);
                    if st != Status::Ok {
                        return st;
                    }
                }
                pending_len = total - processable;
                if pending_len > 0 {
                    buf.copy_within(processable..total, 0);
                }
                Status::Ok
            });
            if st != Status::Ok {
                return st;
            }
            // 尾部用当前计数器块密钥流的前缀
            if pending_len > 0 {
                let ks = generate_keystream_block(&base_nonce, counter, normalized);
                for i in 0..pending_len {
                    buf[i] ^= ks[i];
                }
                return w.write(&buf[..pending_len]);
            }
            Status::Ok
        }
    }
}

// 密文经通道发给工作线程更新 HMAC，通道容量 2 形成双缓冲
struct MacPipeline {
    inline_state: Option<HashState>,
    tx: Option<std::sync::mpsc::SyncSender<Vec<u8>>>,
    handle: Option<std::thread::JoinHandle<()>>,
    shared: Option<std::sync::Arc<std::sync::Mutex<HashState>>>,
}

impl MacPipeline {
    fn new(state: HashState, threaded: bool) -> Self {
        if !threaded {
            return MacPipeline { inline_state: Some(state), tx: None, handle: None, shared: None };
        }
        let shared = std::sync::Arc::new(std::sync::Mutex::new(state));
        let worker_state = std::sync::Arc::clone(&shared);
        let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(2);
        let handle = std::thread::spawn(move || {
            while let Ok(buf) = rx.recv() {
                let mut guard = worker_state.lock().unwrap_or_else(|e| e.into_inner());
                guard.write(&buf);
            }
        });
        MacPipeline { inline_state: None, tx: Some(tx), handle: Some(handle), shared: Some(shared) }
    }

    fn submit(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if let Some(tx) = &self.tx {
            // 通道满时阻塞形成背压
            let _ = tx.send(data.to_vec());
        } else if let Some(state) = &mut self.inline_state {
            state.write(data);
        }
    }

    fn finish(mut self) -> HashState {
        self.tx.take();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        if let Some(shared) = self.shared.take() {
            let guard = shared.lock().unwrap_or_else(|e| e.into_inner());
            *guard
        } else {
            self.inline_state.take().expect("inline hash state")
        }
    }
}

impl Drop for MacPipeline {
    fn drop(&mut self) {
        // 错误路径也要关通道并回收工作线程
        self.tx.take();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// 标签与密文分离写入 tag。
pub fn aead_encrypt(
    key: &[u8],
    nonce: &[u8],
    ad: &mut Source<'_>,
    input: &mut Source<'_>,
    out: &mut Sink<'_>,
    tag: &mut [u8; 16],
    rounds: u32,
) -> Status {
    if key.len() != KEY_SIZE || nonce.len() != NONCE_SIZE {
        return Status::ErrParam;
    }
    let normalized = api_rounds(rounds);
    let hash_rounds = normalized;

    let (mut encryption_key, mut auth_key) = derive_keys(key, nonce, normalized);

    let mut ipad = [0u8; BLOCK_SIZE];
    let mut opad = [0u8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        let k = if i < KEY_SIZE { auth_key[i] } else { 0 };
        ipad[i] = k ^ 0x36;
        opad[i] = k ^ 0x5C;
    }

    let mut inner = HashState::new(hash_rounds);
    inner.write(&ipad);

    let mut ad_len = 0u64;
    let st = read_source(ad, &mut |chunk| {
        ad_len += chunk.len() as u64;
        inner.write(chunk);
        Status::Ok
    });
    if st != Status::Ok {
        secure_zero(&mut encryption_key);
        secure_zero(&mut auth_key);
        return st;
    }
    aead_mac_pad_ad(&mut inner, ad_len);

    let base_nonce = make_base_nonce(&encryption_key, nonce);

    let known_large = match input {
        Source::Memory(d) => d.len() >= (1 << 20),
        Source::ReaderLen(_, n) => *n >= (1 << 20) as u64,
        Source::Reader(_) => false,
    };
    let mut mac: Option<MacPipeline> = None;
    let mut inner_state = inner;

    let mut w = SinkWriter::new(out);
    // 多预留一块，不足一块的尾部跨读取累积
    let mut buf = vec![0u8; STREAM_BLOCK + BLOCK_SIZE];
    let mut pending_len = 0usize;
    let mut counter = 0u64;
    let mut ct_len = 0u64;
    let st = read_source(input, &mut |chunk| {
        buf[pending_len..pending_len + chunk.len()].copy_from_slice(chunk);
        let total = pending_len + chunk.len();
        let processable = total / BLOCK_SIZE * BLOCK_SIZE;
        if processable > 0 {
            counter = ctr_transform_buf(&base_nonce, counter, normalized, &mut buf[..processable]);
            // 首块后启用流水线，避免小数据建线程开销
            if mac.is_none() && (known_large || processable >= (1 << 20)) {
                mac = Some(MacPipeline::new(inner_state, true));
            }
            match &mut mac {
                Some(m) => m.submit(&buf[..processable]),
                None => inner_state.write(&buf[..processable]),
            }
            ct_len += processable as u64;
            let st = w.write(&buf[..processable]);
            if st != Status::Ok {
                return st;
            }
        }
        pending_len = total - processable;
        if pending_len > 0 {
            buf.copy_within(processable..total, 0);
        }
        Status::Ok
    });
    if st != Status::Ok {
        secure_zero(&mut encryption_key);
        secure_zero(&mut auth_key);
        return st;
    }

    if pending_len > 0 {
        let ks = generate_keystream_block(&base_nonce, counter, normalized);
        for i in 0..pending_len {
            buf[i] ^= ks[i];
        }
        match &mut mac {
            Some(m) => m.submit(&buf[..pending_len]),
            None => inner_state.write(&buf[..pending_len]),
        }
        ct_len += pending_len as u64;
        let st = w.write(&buf[..pending_len]);
        if st != Status::Ok {
            secure_zero(&mut encryption_key);
            secure_zero(&mut auth_key);
            return st;
        }
    }

    let mut final_inner = match mac {
        Some(m) => m.finish(),
        None => inner_state,
    };
    aead_mac_finish(&mut final_inner, ad_len, ct_len);
    let t = aead_tag(&final_inner, &opad, hash_rounds);
    tag.copy_from_slice(&t[..TAG_SIZE]);

    secure_zero(&mut encryption_key);
    secure_zero(&mut auth_key);
    Status::Ok
}

/// 小数据先验签再输出，流式边解边写，验签失败返回 ErrAuth。
pub fn aead_decrypt(
    key: &[u8],
    nonce: &[u8],
    ad: &mut Source<'_>,
    input: &mut Source<'_>,
    out: &mut Sink<'_>,
    tag: &[u8; 16],
    rounds: u32,
) -> Status {
    if key.len() != KEY_SIZE || nonce.len() != NONCE_SIZE {
        return Status::ErrParam;
    }
    let normalized = api_rounds(rounds);
    let hash_rounds = normalized;

    let (mut encryption_key, mut auth_key) = derive_keys(key, nonce, normalized);

    let mut ipad = [0u8; BLOCK_SIZE];
    let mut opad = [0u8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        let k = if i < KEY_SIZE { auth_key[i] } else { 0 };
        ipad[i] = k ^ 0x36;
        opad[i] = k ^ 0x5C;
    }

    let mut inner = HashState::new(hash_rounds);
    inner.write(&ipad);

    let mut ad_len = 0u64;
    let st = read_source(ad, &mut |chunk| {
        ad_len += chunk.len() as u64;
        inner.write(chunk);
        Status::Ok
    });
    if st != Status::Ok {
        secure_zero(&mut encryption_key);
        secure_zero(&mut auth_key);
        return st;
    }
    aead_mac_pad_ad(&mut inner, ad_len);

    let base_nonce = make_base_nonce(&encryption_key, nonce);

    if let Source::Memory(c) = input {
        if let Sink::Memory(o) = out {
            if (c.len() as u64) <= INLINE_LIMIT {
                if o.len() < c.len() {
                    secure_zero(&mut encryption_key);
                    secure_zero(&mut auth_key);
                    return Status::ErrBuffer;
                }
                inner.write(c);
                aead_mac_finish(&mut inner, ad_len, c.len() as u64);
                let t = aead_tag(&inner, &opad, hash_rounds);
                if !constant_time_compare(&t[..TAG_SIZE], tag) {
                    secure_zero(o);
                    secure_zero(&mut encryption_key);
                    secure_zero(&mut auth_key);
                    return Status::ErrAuth;
                }
                ctr_transform_pair(&base_nonce, 0, normalized, o, c);
                secure_zero(&mut encryption_key);
                secure_zero(&mut auth_key);
                return Status::Ok;
            }
        }
    }

    let mut mac: Option<MacPipeline> = None;
    let mut inner_state = inner;
    let mut w = SinkWriter::new(out);
    let mut counter = 0u64;
    let mut ct_total = 0u64;
    let mut pending: Vec<u8> = Vec::new();

    let st = read_source(input, &mut |chunk| {
        pending.extend_from_slice(chunk);
        let processable = (pending.len() / BLOCK_SIZE) * BLOCK_SIZE;
        if processable > 0 {
            if mac.is_none() && processable >= (1 << 20) {
                mac = Some(MacPipeline::new(inner_state, true));
            }
            match &mut mac {
                Some(m) => m.submit(&pending[..processable]),
                None => inner_state.write(&pending[..processable]),
            }
            ct_total += processable as u64;
            counter = ctr_transform_buf(&base_nonce, counter, normalized, &mut pending[..processable]);
            let st = w.write(&pending[..processable]);
            if st != Status::Ok {
                return st;
            }
            pending.drain(..processable);
        }
        Status::Ok
    });
    if st != Status::Ok {
        secure_zero(&mut encryption_key);
        secure_zero(&mut auth_key);
        return st;
    }

    let mut final_inner = match mac {
        Some(m) => m.finish(),
        None => inner_state,
    };
    if !pending.is_empty() {
        final_inner.write(&pending);
        ct_total += pending.len() as u64;
        ctr_transform_buf(&base_nonce, counter, normalized, &mut pending);
        let st = w.write(&pending);
        if st != Status::Ok {
            secure_zero(&mut encryption_key);
            secure_zero(&mut auth_key);
            return st;
        }
    }
    aead_mac_finish(&mut final_inner, ad_len, ct_total);
    let t = aead_tag(&final_inner, &opad, hash_rounds);
    let ok = constant_time_compare(&t[..TAG_SIZE], tag);

    // 验签失败时清零已写出的内存输出
    if !ok && w.pos <= INLINE_LIMIT as usize {
        if let Sink::Memory(m) = &mut *w.sink {
            secure_zero(&mut m[..w.pos]);
        }
    }

    secure_zero(&mut encryption_key);
    secure_zero(&mut auth_key);
    if ok {
        Status::Ok
    } else {
        Status::ErrAuth
    }
}

/// 抗 nonce 误用：V = HMAC(K_mac, le64(AD长度)‖AD‖明文)[:24]，先算后加密。
pub fn siv_encrypt(key: &[u8], ad: &mut Source<'_>, input: &mut Source<'_>, out: &mut Sink<'_>, rounds: u32) -> Status {
    if key.len() != SIV_KEY_SIZE {
        return Status::ErrParam;
    }
    let normalized = api_rounds(rounds);

    let mut mac_key = [0u8; KEY_SIZE];
    let mut enc_key = [0u8; KEY_SIZE];
    mac_key.copy_from_slice(&key[..KEY_SIZE]);
    enc_key.copy_from_slice(&key[KEY_SIZE..]);

    let ad_data = match collect_source(ad) { Ok(v) => v, Err(e) => return e };
    let plaintext = match collect_source(input) { Ok(v) => v, Err(e) => return e };

    let mut mac_input = Vec::with_capacity(8 + ad_data.len() + plaintext.len());
    mac_input.extend_from_slice(&(ad_data.len() as u64).to_le_bytes());
    mac_input.extend_from_slice(&ad_data);
    mac_input.extend_from_slice(&plaintext);
    let full_mac = hmac_slice(&mac_key, &mac_input, normalized);

    let mut w = SinkWriter::new(out);
    let st = w.write(&full_mac[..NONCE_SIZE]);
    if st != Status::Ok {
        secure_zero(&mut mac_input);
        return st;
    }

    let base_nonce = make_base_nonce(&enc_key, &full_mac[..NONCE_SIZE]);
    let mut cipher = vec![0u8; plaintext.len()];
    cipher.copy_from_slice(&plaintext);
    ctr_transform_buf(&base_nonce, 0, normalized, &mut cipher);
    let st = w.write(&cipher);

    secure_zero(&mut mac_input);
    secure_zero(&mut cipher);
    st
}

/// in 为 V ‖ 密文，验签通过才写出明文。
pub fn siv_decrypt(key: &[u8], ad: &mut Source<'_>, input: &mut Source<'_>, out: &mut Sink<'_>, rounds: u32) -> Status {
    if key.len() != SIV_KEY_SIZE {
        return Status::ErrParam;
    }
    let normalized = api_rounds(rounds);

    let mut mac_key = [0u8; KEY_SIZE];
    let mut enc_key = [0u8; KEY_SIZE];
    mac_key.copy_from_slice(&key[..KEY_SIZE]);
    enc_key.copy_from_slice(&key[KEY_SIZE..]);

    let all = match collect_source(input) { Ok(v) => v, Err(e) => return e };
    if all.len() < NONCE_SIZE {
        return Status::ErrParam;
    }
    let v: [u8; NONCE_SIZE] = all[..NONCE_SIZE].try_into().unwrap();
    let cipher = all[NONCE_SIZE..].to_vec();

    let base_nonce = make_base_nonce(&enc_key, &v);
    let mut plaintext = vec![0u8; cipher.len()];
    plaintext.copy_from_slice(&cipher);
    ctr_transform_buf(&base_nonce, 0, normalized, &mut plaintext);

    let ad_data = match collect_source(ad) { Ok(v) => v, Err(e) => return e };
    let mut mac_input = Vec::with_capacity(8 + ad_data.len() + plaintext.len());
    mac_input.extend_from_slice(&(ad_data.len() as u64).to_le_bytes());
    mac_input.extend_from_slice(&ad_data);
    mac_input.extend_from_slice(&plaintext);
    let full_mac = hmac_slice(&mac_key, &mac_input, normalized);
    let ok = constant_time_compare(&v, &full_mac[..NONCE_SIZE]);

    secure_zero(&mut mac_input);

    if !ok {
        secure_zero(&mut plaintext);
        return Status::ErrAuth;
    }

    let mut w = SinkWriter::new(out);
    let st = w.write(&plaintext);
    secure_zero(&mut plaintext);
    st
}

pub fn cbc_encrypt(key: &[u8], iv: &[u8], input: &mut Source<'_>, out: &mut Sink<'_>, rounds: u32) -> Status {
    if iv.len() != BLOCK_SIZE || key.len() != KEY_SIZE {
        return Status::ErrParam;
    }
    let normalized = api_rounds(rounds);
    let (k1, k2) = derive_block_keys(key, normalized);

    let mut prev = [0u8; BLOCK_SIZE];
    prev.copy_from_slice(iv);

    let mut w = SinkWriter::new(out);
    // 不足一块的尾部留到 EOF 补填充
    let mut tail: Vec<u8> = Vec::with_capacity(BLOCK_SIZE);

    let st = read_source(input, &mut |chunk| {
        let (data, n_avail): (&[u8], usize) = if tail.is_empty() {
            (chunk, chunk.len())
        } else {
            tail.extend_from_slice(chunk);
            (&tail, tail.len())
        };
        let full = n_avail - n_avail % BLOCK_SIZE;
        for off in (0..full).step_by(BLOCK_SIZE) {
            let mut blk = [0u8; BLOCK_SIZE];
            blk.copy_from_slice(&data[off..off + BLOCK_SIZE]);
            for j in 0..BLOCK_SIZE {
                blk[j] ^= prev[j];
            }
            let ct = block_encrypt(&blk, &k1, &k2, normalized);
            let st = w.write(&ct);
            if st != Status::Ok {
                return st;
            }
            prev = ct;
        }
        if !tail.is_empty() {
            tail.drain(..full);
        } else {
            tail.extend_from_slice(&chunk[full..]);
        }
        Status::Ok
    });
    if st != Status::Ok {
        return st;
    }

    let pad_len = (BLOCK_SIZE - tail.len()) as u8;
    let mut blk = [0u8; BLOCK_SIZE];
    blk[..tail.len()].copy_from_slice(&tail);
    blk[tail.len()..].fill(pad_len);
    for j in 0..BLOCK_SIZE {
        blk[j] ^= prev[j];
    }
    let ct = block_encrypt(&blk, &k1, &k2, normalized);
    w.write(&ct)
}

/// 密文长度必须是块大小整数倍。
pub fn cbc_decrypt(key: &[u8], iv: &[u8], input: &mut Source<'_>, out: &mut Sink<'_>, rounds: u32) -> Status {
    if iv.len() != BLOCK_SIZE || key.len() != KEY_SIZE {
        return Status::ErrParam;
    }
    let normalized = api_rounds(rounds);
    let (k1, k2) = derive_block_keys(key, normalized);

    let mut prev = [0u8; BLOCK_SIZE];
    prev.copy_from_slice(iv);

    let mut w = SinkWriter::new(out);
    // 上一块明文暂存，确认为最后一块后再去填充
    let mut held: Option<[u8; BLOCK_SIZE]> = None;
    let mut tail: Vec<u8> = Vec::with_capacity(BLOCK_SIZE);
    let mut bad_len = false;

    let st = read_source(input, &mut |chunk| {
        let (data, n_avail): (&[u8], usize) = if tail.is_empty() {
            (chunk, chunk.len())
        } else {
            tail.extend_from_slice(chunk);
            (&tail, tail.len())
        };
        let full = n_avail - n_avail % BLOCK_SIZE;
        for off in (0..full).step_by(BLOCK_SIZE) {
            let block_storage = &data[off..off + BLOCK_SIZE];
            let dec = block_decrypt(block_storage, &k1, &k2, normalized);
            let mut pt = [0u8; BLOCK_SIZE];
            for j in 0..BLOCK_SIZE {
                pt[j] = dec[j] ^ prev[j];
            }
            if let Some(hp) = held.take() {
                let st = w.write(&hp);
                if st != Status::Ok {
                    return st;
                }
            }
            held = Some(pt);
            prev.copy_from_slice(block_storage);
        }
        if !tail.is_empty() {
            tail.drain(..full);
            if !tail.is_empty() {
                bad_len = true;
            }
        } else {
            tail.extend_from_slice(&chunk[full..]);
        }
        Status::Ok
    });
    if st != Status::Ok {
        return st;
    }

    if bad_len || !tail.is_empty() {
        return Status::ErrParam;
    }

    // 常数时间校验填充（padLen ∈ [1, BLOCK_SIZE] 且填充区取值一致）
    let hp = match held {
        Some(hp) => hp,
        None => return Status::ErrParam,
    };
    let pad_byte = hp[BLOCK_SIZE - 1] as usize;
    let bad = (pad_byte == 0 || pad_byte > BLOCK_SIZE) as u8;
    // 非法填充字节时钳制，避免下溢（bad 已置 1，仍返回错误）
    let pad = pad_byte.min(BLOCK_SIZE);
    let mut diff: u8 = 0;
    for (i, &b) in hp.iter().enumerate().take(BLOCK_SIZE) {
        let in_pad_range = if i >= BLOCK_SIZE - pad { 1u8 } else { 0u8 };
        diff |= in_pad_range & (b ^ pad as u8);
    }
    if (bad | diff) != 0 {
        return Status::ErrAuth;
    }
    w.write(&hp[..BLOCK_SIZE - pad])
}

pub fn xts_encrypt(key1: &[u8], key2: &[u8], sector: u64, data: &mut [u8], rounds: u32) -> Status {
    let normalized = api_rounds(rounds);
    if xts_transform(key1, key2, sector, data, normalized, false) {
        Status::Ok
    } else {
        Status::ErrParam
    }
}

pub fn xts_decrypt(key1: &[u8], key2: &[u8], sector: u64, data: &mut [u8], rounds: u32) -> Status {
    let normalized = api_rounds(rounds);
    if xts_transform(key1, key2, sector, data, normalized, true) {
        Status::Ok
    } else {
        Status::ErrParam
    }
}

pub struct HealthTestResult {
    pub kat_passed: bool,
    pub continuous_repeat_passed: bool,
    pub kat_detail: String,
    pub continuous_detail: String,
}

pub fn health_test() -> HealthTestResult {
    let (kat_passed, continuous_passed, detail) = random::run_health_test();
    let mut lines = detail.splitn(2, '\n');
    let kat_detail = lines.next().unwrap_or("").to_string();
    let continuous_detail = lines.next().unwrap_or("").to_string();
    HealthTestResult {
        kat_passed,
        continuous_repeat_passed: continuous_passed,
        kat_detail,
        continuous_detail,
    }
}

pub fn random_bytes(out: &mut Sink<'_>, n: u64) -> Status {
    if n == 0 {
        return Status::Ok;
    }
    match out {
        Sink::Memory(m) => {
            if n > m.len() as u64 {
                return Status::ErrBuffer;
            }
            random::random_bytes(&mut m[..n as usize]);
            Status::Ok
        }
        Sink::Writer(w) => {
            let mut buf = vec![0u8; STREAM_BLOCK];
            let mut remain = n;
            while remain > 0 {
                let chunk = remain.min(STREAM_BLOCK as u64) as usize;
                random::random_bytes(&mut buf[..chunk]);
                if w.write_all(&buf[..chunk]).is_err() {
                    return Status::ErrIo;
                }
                remain -= chunk as u64;
            }
            secure_zero(&mut buf);
            Status::Ok
        }
    }
}

pub fn random_nonce(out: &mut [u8; 24]) -> Status {
    random_nonce_raw(out);
    Status::Ok
}

/// 不会被编译器优化掉。
pub fn zeroize(p: &mut [u8]) {
    secure_zero(p);
}

pub(crate) fn hash_io(input: impl Read, rounds: i32) -> io::Result<[u8; 32]> {
    let mut h = HashState::new(rounds);
    let mut buf = vec![0u8; STREAM_BLOCK];
    let mut input = input;
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.write(&buf[..n]);
    }
    Ok(h.sum())
}

pub(crate) fn encrypt_io(
    key: &[u8],
    nonce: &[u8],
    input: &mut impl Read,
    output: &mut impl Write,
    rounds: i32,
) -> io::Result<()> {
    if key.len() != KEY_SIZE || nonce.len() != NONCE_SIZE {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "密钥或Nonce长度非法"));
    }
    let base_nonce = make_base_nonce(key, nonce);
    // 多预留一块，不足一块的尾部跨读取累积
    let mut buf = vec![0u8; STREAM_BLOCK + BLOCK_SIZE];
    let mut pending_len = 0usize;
    let mut counter = 0u64;
    loop {
        let n = input.read(&mut buf[pending_len..])?;
        if n == 0 {
            break;
        }
        let total = pending_len + n;
        let processable = total / BLOCK_SIZE * BLOCK_SIZE;
        if processable > 0 {
            counter = ctr_transform_buf(&base_nonce, counter, rounds, &mut buf[..processable]);
            output.write_all(&buf[..processable])?;
        }
        pending_len = total - processable;
        if pending_len > 0 {
            buf.copy_within(processable..total, 0);
        }
    }
    if pending_len > 0 {
        let ks = generate_keystream_block(&base_nonce, counter, rounds);
        for i in 0..pending_len {
            buf[i] ^= ks[i];
        }
        output.write_all(&buf[..pending_len])?;
    }
    Ok(())
}

pub(crate) fn hkdf_io(master_key: &[u8], salt: &[u8], info: &[u8], length: usize, rounds: i32) -> Vec<u8> {
    hkdf_slice(master_key, salt, info, length, rounds)
}
