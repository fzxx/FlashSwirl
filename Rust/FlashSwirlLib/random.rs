// 系统熵与库内 CSPRNG 两路随机流按字节 XOR 输出

use std::cell::{Cell, RefCell};
use std::io::Cursor;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::secure_zero;
use crate::{BLOCK_SIZE, KEY_SIZE, NONCE_SIZE, RANDOM_NONCE_SIZE};
use crate::{encrypt_io, hash_io, hkdf_io};

// 熵池大小
const POOL_SIZE: usize = 512;
// 每生成 100 MB 触发重播种
const RESEED_INTERVAL: u64 = 100 * 1024 * 1024;
const SYS_ENTROPY_SIZE: usize = 32;
// 对应对外轮数 20 的归一化值
const CSPRNG_ROUNDS: i32 = 10;

// 可拷贝，用于线程本地实例
#[derive(Clone)]
struct DrbgState {
    pool: [u8; POOL_SIZE],
    key: [u8; KEY_SIZE],
    nonce: [u8; NONCE_SIZE],
    counter: u64,
    generated_since_reseed: u64,
    output_since_pool_update: u64,
    continuous_entropy: u64,
}

impl DrbgState {
    const fn new() -> Self {
        DrbgState {
            pool: [0u8; POOL_SIZE],
            key: [0u8; KEY_SIZE],
            nonce: [0u8; NONCE_SIZE],
            counter: 0,
            generated_since_reseed: 0,
            output_since_pool_update: 0,
            continuous_entropy: 0,
        }
    }
}

impl Drop for DrbgState {
    fn drop(&mut self) {
        secure_zero(&mut self.pool);
        secure_zero(&mut self.key);
        secure_zero(&mut self.nonce);
    }
}

// 主 CSPRNG 上下文
fn master_ctx() -> &'static Mutex<DrbgState> {
    static MASTER: OnceLock<Mutex<DrbgState>> = OnceLock::new();
    MASTER.get_or_init(|| Mutex::new(DrbgState::new()))
}

static MASTER_INITIALIZED: AtomicBool = AtomicBool::new(false);

// 热路径无锁
thread_local! {
    static TL_DRBG: RefCell<Option<DrbgState>> = const { RefCell::new(None) };
    static TL_INIT_PID: Cell<u32> = const { Cell::new(0) };
}

// RDRAND，先检测 CPU 特性避免非法指令
#[cfg(target_arch = "x86_64")]
fn read_rdrand64() -> u64 {
    if !is_x86_feature_detected!("rdrand") {
        return 0;
    }
    unsafe {
        let mut val: u64 = 0;
        for _ in 0..10 {
            if std::arch::x86_64::_rdrand64_step(&mut val) == 1 { return val; }
        }
    }
    0
}

#[cfg(target_arch = "x86")]
fn read_rdrand64() -> u64 {
    if !is_x86_feature_detected!("rdrand") {
        return 0;
    }
    unsafe {
        let mut lo: u32 = 0;
        let mut hi: u32 = 0;
        for _ in 0..10 {
            if std::arch::x86::_rdrand32_step(&mut lo) == 1
                && std::arch::x86::_rdrand32_step(&mut hi) == 1 {
                return (hi as u64) << 32 | lo as u64;
            }
        }
    }
    0
}

// 无硬件 RNG 的架构返回 0
#[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
fn read_rdrand64() -> u64 { 0 }

// 失败时调用方降级为仅用库内 CSPRNG 输出
fn os_random_bytes(buf: &mut [u8]) -> bool {
    use rand::RngCore;
    let mut rng = rand::rngs::OsRng;
    rng.try_fill_bytes(buf).is_ok()
}

#[cfg(target_arch = "x86_64")]
fn read_hardware_tick() -> u64 {
    unsafe { std::arch::x86_64::_rdtsc() }
}

#[cfg(target_arch = "x86")]
fn read_hardware_tick() -> u64 {
    unsafe { std::arch::x86::_rdtsc() }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
fn read_hardware_tick() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos() as u64
}

fn collect_jitter() -> u64 {
    let mut delta = 0u64;
    for i in 0..50 {
        let t0 = read_hardware_tick();
        let mut x = 0i32;
        for j in 0..20 { x ^= j * i; }
        std::hint::black_box(x);
        let t1 = read_hardware_tick();
        delta ^= (t1 - t0) ^ ((t1 - t0) << 17) ^ ((t1 - t0) >> 13);
    }
    delta
}

// 密码学条件化（NIST SP 800-90B）：Hash(原始值 + 时间戳) 取前 8 字节
fn conditioned_hw_rand64() -> u64 {
    let raw = read_rdrand64();
    if raw == 0 {
        return read_hardware_tick();
    }

    let mut input = [0u8; 16];
    input[..8].copy_from_slice(&raw.to_le_bytes());
    let t = read_hardware_tick();
    input[8..].copy_from_slice(&t.to_le_bytes());

    match hash_io(Cursor::new(&input[..]), CSPRNG_ROUNDS) {
        Ok(digest) => u64::from_le_bytes(digest[..8].try_into().unwrap()),
        // 回退到简单 XOR 条件化
        Err(_) => raw ^ (raw >> 32) ^ t,
    }
}

fn stir_pool_with_hash(state: &mut DrbgState) {
    for offset in (0..POOL_SIZE).step_by(BLOCK_SIZE) {
        let block = &state.pool[offset..offset + BLOCK_SIZE];
        let digest = hash_io(Cursor::new(block), CSPRNG_ROUNDS).unwrap_or_default();
        let pool_slice = &mut state.pool[offset..offset + BLOCK_SIZE];
        for (p, d) in pool_slice.iter_mut().zip(digest.iter()) {
            *p = p.wrapping_add(*d);
        }
    }
}

fn stir_pool_with_stream(state: &mut DrbgState) {
    let mut keystream = Vec::with_capacity(POOL_SIZE);
    encrypt_io(&state.key, &state.nonce, &mut Cursor::new(&state.pool[..]), &mut keystream, CSPRNG_ROUNDS)
        .expect("CSPRNG加密失败");
    state.pool.copy_from_slice(&keystream);
}

fn stir_pool(state: &mut DrbgState, entropy: &[u8]) {
    let mix_len = entropy.len().min(POOL_SIZE);
    for (p, e) in state.pool[..mix_len].iter_mut().zip(entropy.iter()) {
        *p = p.wrapping_add(*e);
    }

    let gen = state.generated_since_reseed;
    let cnt = state.counter;
    for i in 0..8 {
        state.pool[i] ^= (gen >> (i * 8)) as u8;
        state.pool[i + 8] ^= (cnt >> (i * 8)) as u8;
    }

    stir_pool_with_stream(state);
    stir_pool_with_hash(state);
}

fn derive_key_nonce_from_pool(state: &mut DrbgState) {
    let salt = &state.pool[POOL_SIZE - BLOCK_SIZE..];
    let info = b"FS-rng";
    let derived = hkdf_io(&state.pool, salt, info, KEY_SIZE + NONCE_SIZE, CSPRNG_ROUNDS);
    state.key.copy_from_slice(&derived[..KEY_SIZE]);
    state.nonce.copy_from_slice(&derived[KEY_SIZE..]);
}

// 收集库内熵源
fn collect_library_entropy(buf: &mut [u8]) {
    buf.fill(0);
    let len = buf.len();
    let mut pos = 0;
    let mut round = 0u64;

    macro_rules! write_sample {
        ($sample:expr) => {
            if pos + 8 <= len {
                buf[pos..pos + 8].copy_from_slice(&$sample.to_le_bytes());
                pos += 8;
            }
        };
    }

    // 慢速熵源

    // 大内存访问时序噪声
    {
        let large_mem = vec![0u8; 1024 * 1024];
        let mut jitter = 0u64;
        let mut i = 0;
        while i < large_mem.len() {
            let t0 = read_hardware_tick();
            let _val = std::hint::black_box(large_mem[i % large_mem.len()]);
            let t1 = read_hardware_tick();
            jitter ^= (t1 - t0) ^ ((t1 - t0) << 19) ^ ((t1 - t0) >> 7);
            i += 4096 + (i % 256);
        }
        jitter ^= read_hardware_tick();
        write_sample!(jitter);
    }

    // CPU 缓存行时序噪声（避免文件系统可见的副作用）
    {
        let cache_mem = vec![0u8; 256 * 1024];
        let mut cache_jitter = 0u64;
        let mut i = 0;
        while i < cache_mem.len() {
            let t0 = read_hardware_tick();
            let _val = std::hint::black_box(cache_mem[i]);
            let t1 = read_hardware_tick();
            cache_jitter ^= (t1 - t0) ^ ((t1 - t0) << 17) ^ ((t1 - t0) >> 7);
            i += 64;
        }
        cache_jitter ^= read_hardware_tick();
        write_sample!(cache_jitter);
    }

    // 线程调度时序抖动
    {
        let worker = move || {
            let mut x = read_hardware_tick();
            for _ in 0..50 {
                x ^= x << 7;
                x ^= x >> 13;
                x ^= x << 17;
                x ^= x >> 11;
            }
            x ^ read_hardware_tick()
        };
        let t0 = read_hardware_tick();
        let result = std::thread::spawn(worker).join().unwrap_or(0);
        let t1 = read_hardware_tick();
        let sched_jitter = (t1 - t0) ^ result ^ ((t1 - t0) << 21) ^ ((t1 - t0) >> 9) ^ read_hardware_tick();
        write_sample!(sched_jitter);
    }

    // 硬件 RNG 熵源（经密码学条件化）
    {
        let hw_rand = conditioned_hw_rand64();
        write_sample!(hw_rand);
    }

    // 快速熵源：循环交错采集直到填满
    while pos + 8 <= len {
        round += 1;

        // 高分辨率时间戳 + 硬件计数器
        {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
            let t = (now.as_nanos() as u64) ^ read_hardware_tick() ^ (round << 32);
            write_sample!(t);
        }

        // CPU Jitter 熵
        {
            let jitter = collect_jitter() ^ read_hardware_tick() ^ round;
            write_sample!(jitter);
        }

        // OS 调用时序抖动
        {
            let t0 = read_hardware_tick();
            let _tid = std::hint::black_box(std::thread::current().id());
            let t1 = read_hardware_tick();
            let os_jitter = (t1 - t0) ^ ((t1 - t0) << 23) ^ ((t1 - t0) >> 11)
                ^ read_hardware_tick() ^ round;
            write_sample!(os_jitter);
        }

        // 堆分配时序抖动
        {
            let t0 = read_hardware_tick();
            let heap_size = 1024 + (round % 256) as usize;
            let mut heap_mem = vec![0u8; heap_size];
            heap_mem[0] = (t0 & 0xFF) as u8;
            std::hint::black_box(&heap_mem);
            drop(heap_mem);
            let t1 = read_hardware_tick();
            let heap_jitter = (t1 - t0) ^ ((t1 - t0) << 13) ^ ((t1 - t0) >> 23)
                ^ read_hardware_tick() ^ round;
            write_sample!(heap_jitter);
        }

        // 硬件 RNG 熵源（经密码学条件化）
        {
            let hw_rand = conditioned_hw_rand64() ^ round;
            write_sample!(hw_rand);
        }
    }
}

// 调用者必须已持有 master_ctx 的锁
fn reseed_master_locked(master: &mut DrbgState) {
    let mut sys_entropy = [0u8; SYS_ENTROPY_SIZE];
    let sys_ok = os_random_bytes(&mut sys_entropy);

    let mut lib_entropy = [0u8; POOL_SIZE];
    collect_library_entropy(&mut lib_entropy);

    if !MASTER_INITIALIZED.load(Ordering::Acquire) {
        master.pool.fill(0);
    }

    let cont = master.continuous_entropy;
    for i in 0..8 {
        master.pool[i] ^= (cont >> (i * 8)) as u8;
    }

    if sys_ok {
        stir_pool(master, &sys_entropy);
    }
    for chunk in lib_entropy.chunks(128) {
        stir_pool(master, chunk);
    }

    derive_key_nonce_from_pool(master);
    secure_zero(&mut sys_entropy);
    secure_zero(&mut lib_entropy);

    master.counter = 0;
    master.generated_since_reseed = 0;
    master.output_since_pool_update = 0;
    master.continuous_entropy = 0;
    MASTER_INITIALIZED.store(true, Ordering::Release);
}

fn reseed_master() {
    let mut master = master_ctx().lock().unwrap();
    if !MASTER_INITIALIZED.load(Ordering::Acquire) {
        reseed_master_locked(&mut master);
    }
    if master.generated_since_reseed >= RESEED_INTERVAL {
        reseed_master_locked(&mut master);
    }
}

fn derive_thread_state_direct() -> DrbgState {
    let mut master = master_ctx().lock().unwrap();
    if !MASTER_INITIALIZED.load(Ordering::Acquire) {
        reseed_master_locked(&mut master);
    }
    let mut state = master.clone();

    // 加入线程唯一熵，确保各线程初始状态不同
    let tid_hash = {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        std::thread::current().id().hash(&mut hasher);
        hasher.finish()
    };
    let time_hash = read_hardware_tick();
    for i in 0..8 {
        state.pool[i] ^= (tid_hash >> (i * 8)) as u8;
        state.pool[i + 8] ^= (time_hash >> (i * 8)) as u8;
    }
    derive_key_nonce_from_pool(&mut state);
    state.continuous_entropy = 0;
    state.generated_since_reseed = 0;
    state.output_since_pool_update = 0;
    state
}

// 基于 FlashSwirl 流加密的计数器模式
fn internal_generate_bytes(state: &mut DrbgState, out: &mut [u8]) {
    // counter XOR 进 nonce 前 8 字节，每次调用唯一 IV
    let mut call_nonce = state.nonce;
    for (i, b) in call_nonce[..8.min(NONCE_SIZE)].iter_mut().enumerate() {
        *b ^= (state.counter >> (i * 8)) as u8;
    }

    let zero_buf = vec![0u8; out.len()];
    let mut keystream = Vec::with_capacity(out.len());
    encrypt_io(&state.key, &call_nonce, &mut Cursor::new(&zero_buf), &mut keystream, CSPRNG_ROUNDS)
        .expect("CSPRNG加密失败");
    out.copy_from_slice(&keystream);

    state.counter += 1;
    state.generated_since_reseed += out.len() as u64;

    // 折叠整个输出到 8 字节反馈值
    let mut feed = 0u64;
    for chunk in out.chunks(8) {
        let mut val = 0u64;
        for (j, &b) in chunk.iter().enumerate() {
            val |= (b as u64) << (j * 8);
        }
        feed ^= val;
    }
    state.continuous_entropy ^= feed ^ read_hardware_tick();

    // 每 64KB 正向安全更新
    state.output_since_pool_update += out.len() as u64;
    if state.output_since_pool_update >= 65536 {
        state.output_since_pool_update = 0;
        for i in 0..8 {
            state.pool[i] ^= (feed >> (i * 8)) as u8;
        }
        stir_pool_with_stream(state);
        stir_pool_with_hash(state);
        derive_key_nonce_from_pool(state);
        state.counter = 0;
    }

}

// 固定种子初始化临时 DRBG 验证基本功能
fn run_startup_kat() -> bool {
    let mut test_state = DrbgState::new();
    for i in 0..POOL_SIZE {
        test_state.pool[i] = i as u8;
    }
    let saved_pool = test_state.pool;
    stir_pool_with_hash(&mut test_state);
    // 池内容必须发生变化
    if test_state.pool == saved_pool { return false; }

    derive_key_nonce_from_pool(&mut test_state);
    let mut output1 = [0u8; 64];
    let mut output2 = [0u8; 64];
    internal_generate_bytes(&mut test_state, &mut output1);
    internal_generate_bytes(&mut test_state, &mut output2);
    // 两次输出不应相同
    if output1 == output2 { return false; }
    // 输出不应全零
    if output1.iter().all(|&b| b == 0) { return false; }

    secure_zero(&mut output1);
    secure_zero(&mut output2);
    secure_zero(&mut test_state.pool);
    secure_zero(&mut test_state.key);
    secure_zero(&mut test_state.nonce);
    true
}

pub fn run_health_test() -> (bool, bool, String) {
    let kat_passed = run_startup_kat();
    let kat_detail = if kat_passed {
        "KAT 测试通过：Hash 搅拌正常、流加密输出非零且非重复"
    } else {
        "KAT 测试失败：Hash 搅拌或流加密功能异常"
    };

    const NUM_OUTPUTS: usize = 10;
    const OUTPUT_SIZE: usize = 64;
    let mut prev = [0u8; OUTPUT_SIZE];
    let mut cur = [0u8; OUTPUT_SIZE];

    let mut has_repeat = false;
    let mut repeat_count = 0;

    let mut test_state = DrbgState::new();
    {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let seed = now.as_nanos() as u64;
        for i in 0..8 {
            test_state.pool[i] = (seed >> (i * 8)) as u8;
        }
    }
    stir_pool_with_hash(&mut test_state);
    derive_key_nonce_from_pool(&mut test_state);

    internal_generate_bytes(&mut test_state, &mut prev);
    for _ in 1..NUM_OUTPUTS {
        internal_generate_bytes(&mut test_state, &mut cur);
        if prev == cur {
            has_repeat = true;
            repeat_count += 1;
        }
        prev = cur;
    }

    let continuous_passed = !has_repeat;
    let continuous_detail = if continuous_passed {
        "连续输出重复检测通过：10 次连续输出无完全重复".to_string()
    } else {
        format!("连续输出重复检测失败：10 次连续输出中发现 {} 次完全重复", repeat_count)
    };

    secure_zero(&mut prev);
    secure_zero(&mut cur);
    secure_zero(&mut test_state.pool);
    secure_zero(&mut test_state.key);
    secure_zero(&mut test_state.nonce);

    let detail = format!("{}\n{}", kat_detail, continuous_detail);
    (kat_passed, continuous_passed, detail)
}

pub fn random_bytes(buf: &mut [u8]) {
    if buf.is_empty() { return; }

    TL_DRBG.with(|tl| {
        let mut tl_borrow = tl.borrow_mut();

        // fork 后线程状态需重新派生
        if tl_borrow.is_some() && TL_INIT_PID.get() != std::process::id() {
            *tl_borrow = None;
        }

        if tl_borrow.is_none() {
            *tl_borrow = Some(derive_thread_state_direct());
            TL_INIT_PID.set(std::process::id());
        }
        let state = tl_borrow.as_mut().unwrap();

        if state.generated_since_reseed.saturating_add(buf.len() as u64) >= RESEED_INTERVAL {
            reseed_master();
            *state = derive_thread_state_direct();
            TL_INIT_PID.set(std::process::id());
        }

        internal_generate_bytes(state, buf);
    });

    // 系统熵不可用时直接保留库内输出，已是密码学安全
    let mut sys_buf = vec![0u8; buf.len()];
    if os_random_bytes(&mut sys_buf) {
        for i in 0..buf.len() {
            buf[i] ^= sys_buf[i];
        }
    }
    secure_zero(&mut sys_buf);
}

pub fn random_nonce(out: &mut [u8; RANDOM_NONCE_SIZE]) {
    random_bytes(out);
}
