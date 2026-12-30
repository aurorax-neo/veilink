//! GF(256) sliding-window systematic FEC (`TYPE_SOURCE` / `TYPE_REPAIR`).
//!
//! Uses primitive polynomial `0x11D` (`x^8 + x^4 + x^3 + x^2 + 1`), a static
//! `256x256` multiplication table, Cauchy coefficients `1 / ((0x80 | seed) ^ (seq & 0x7F))`,
//! and an incremental reduced row-echelon Gaussian-elimination decoder.

use std::cmp::Ordering;
use std::collections::VecDeque;

pub const TYPE_SOURCE: u8 = 0x10;
pub const TYPE_REPAIR: u8 = 0x11;

pub const FEC_WINDOW_SIZE: usize = 256;
pub const FEC_MAX_SPAN: usize = 128;
pub const FEC_MAX_MISSING: usize = 16;

const SOURCE_HDR_LEN: usize = 5; // [type(1), seq(4)]
const REPAIR_HDR_LEN: usize = 7; // [type(1), first_seq(4), count(1), seed(1)]
const MAX_FEC_SYMBOL_LEN: usize = 2048;
pub const MAX_FEC_PAYLOAD_LEN: usize = MAX_FEC_SYMBOL_LEN - 2;
const LOSS_MIN_SAMPLE: u32 = 16;
const LOSS_SAMPLE_LAG: u32 = 16;
const LOSS_SAMPLE_SPAN: u32 = 80;

const fn build_gf_exp_log() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if (x & 0x100) != 0 {
            x ^= 0x11D;
        }
        i += 1;
    }
    exp[510] = exp[0];
    exp[511] = exp[1];
    (exp, log)
}

const fn build_gf_mul(exp: &[u8; 512], log: &[u8; 256]) -> [[u8; 256]; 256] {
    let mut table = [[0u8; 256]; 256];
    let mut a = 1usize;
    while a < 256 {
        let la = log[a] as usize;
        let mut b = 1usize;
        while b < 256 {
            table[a][b] = exp[la + log[b] as usize];
            b += 1;
        }
        a += 1;
    }
    table
}

#[derive(Clone, Copy)]
struct NibbleTables {
    lo: [u8; 16],
    hi: [u8; 16],
}

const fn build_gf_nibble_tables(mul: &[[u8; 256]; 256]) -> [NibbleTables; 256] {
    let mut out = [NibbleTables {
        lo: [0u8; 16],
        hi: [0u8; 16],
    }; 256];
    let mut c = 0usize;
    while c < 256 {
        let mut i = 0usize;
        while i < 16 {
            out[c].lo[i] = mul[c][i];
            out[c].hi[i] = mul[c][i << 4];
            i += 1;
        }
        c += 1;
    }
    out
}

static GF_TABLES: ([u8; 512], [u8; 256]) = build_gf_exp_log();
static GF_MUL: [[u8; 256]; 256] = build_gf_mul(&GF_TABLES.0, &GF_TABLES.1);
static GF_NIBBLE: [NibbleTables; 256] = build_gf_nibble_tables(&GF_MUL);

#[inline]
pub fn gmul(a: u8, b: u8) -> u8 {
    GF_MUL[a as usize][b as usize]
}

#[inline]
pub fn ginv(a: u8) -> u8 {
    if a == 0 {
        debug_assert!(false, "GF(256) inverse of zero");
        return 0;
    }
    GF_TABLES.0[255 - GF_TABLES.1[a as usize] as usize]
}

#[inline]
fn gf256_xor_scalar(dst: &mut [u8], src: &[u8]) {
    let n = dst.len().min(src.len());
    let mut i = 0usize;
    let d_ptr = dst.as_mut_ptr();
    let s_ptr = src.as_ptr();
    while i + 8 <= n {
        // SAFETY: `i + 8 <= n <= dst.len(), src.len()`; unaligned 8-byte reads/writes are valid.
        unsafe {
            let dv = (d_ptr.add(i) as *const u64).read_unaligned();
            let sv = (s_ptr.add(i) as *const u64).read_unaligned();
            (d_ptr.add(i) as *mut u64).write_unaligned(dv ^ sv);
        }
        i += 8;
    }
    while i < n {
        dst[i] ^= src[i];
        i += 1;
    }
}

#[inline]
fn gf256_add_mul_scalar(dst: &mut [u8], src: &[u8], coeff: u8) {
    let n = dst.len().min(src.len());
    let row = &GF_MUL[coeff as usize];
    for (d, &s) in dst[..n].iter_mut().zip(src[..n].iter()) {
        *d ^= row[s as usize];
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn gf256_xor_avx2(dst: &mut [u8], src: &[u8]) {
    use std::arch::x86_64::*;
    let n = dst.len().min(src.len());
    let d_ptr = dst.as_mut_ptr();
    let s_ptr = src.as_ptr();
    let mut i = 0usize;
    while i + 64 <= n {
        let d0 = _mm256_loadu_si256(d_ptr.add(i) as *const __m256i);
        let s0 = _mm256_loadu_si256(s_ptr.add(i) as *const __m256i);
        let d1 = _mm256_loadu_si256(d_ptr.add(i + 32) as *const __m256i);
        let s1 = _mm256_loadu_si256(s_ptr.add(i + 32) as *const __m256i);
        _mm256_storeu_si256(d_ptr.add(i) as *mut __m256i, _mm256_xor_si256(d0, s0));
        _mm256_storeu_si256(d_ptr.add(i + 32) as *mut __m256i, _mm256_xor_si256(d1, s1));
        i += 64;
    }
    if i + 32 <= n {
        let d0 = _mm256_loadu_si256(d_ptr.add(i) as *const __m256i);
        let s0 = _mm256_loadu_si256(s_ptr.add(i) as *const __m256i);
        _mm256_storeu_si256(d_ptr.add(i) as *mut __m256i, _mm256_xor_si256(d0, s0));
        i += 32;
    }
    if i < n {
        gf256_xor_scalar(&mut dst[i..n], &src[i..n]);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn gf256_add_mul_avx2(dst: &mut [u8], src: &[u8], lo_tbl: &[u8; 16], hi_tbl: &[u8; 16], coeff: u8) {
    use std::arch::x86_64::*;
    let n = dst.len().min(src.len());
    let d_ptr = dst.as_mut_ptr();
    let s_ptr = src.as_ptr();
    let lo128 = _mm_loadu_si128(lo_tbl.as_ptr() as *const __m128i);
    let hi128 = _mm_loadu_si128(hi_tbl.as_ptr() as *const __m128i);
    let tbl_lo = _mm256_broadcastsi128_si256(lo128);
    let tbl_hi = _mm256_broadcastsi128_si256(hi128);
    let mask_0f = _mm256_set1_epi8(0x0f);

    let mut i = 0usize;
    while i + 64 <= n {
        let s0 = _mm256_loadu_si256(s_ptr.add(i) as *const __m256i);
        let s1 = _mm256_loadu_si256(s_ptr.add(i + 32) as *const __m256i);

        let lo0 = _mm256_and_si256(s0, mask_0f);
        let hi0 = _mm256_and_si256(_mm256_srli_epi16(s0, 4), mask_0f);
        let p0 = _mm256_xor_si256(
            _mm256_shuffle_epi8(tbl_lo, lo0),
            _mm256_shuffle_epi8(tbl_hi, hi0),
        );

        let lo1 = _mm256_and_si256(s1, mask_0f);
        let hi1 = _mm256_and_si256(_mm256_srli_epi16(s1, 4), mask_0f);
        let p1 = _mm256_xor_si256(
            _mm256_shuffle_epi8(tbl_lo, lo1),
            _mm256_shuffle_epi8(tbl_hi, hi1),
        );

        let d0 = _mm256_loadu_si256(d_ptr.add(i) as *const __m256i);
        let d1 = _mm256_loadu_si256(d_ptr.add(i + 32) as *const __m256i);
        _mm256_storeu_si256(d_ptr.add(i) as *mut __m256i, _mm256_xor_si256(d0, p0));
        _mm256_storeu_si256(d_ptr.add(i + 32) as *mut __m256i, _mm256_xor_si256(d1, p1));
        i += 64;
    }
    if i + 32 <= n {
        let s0 = _mm256_loadu_si256(s_ptr.add(i) as *const __m256i);
        let lo0 = _mm256_and_si256(s0, mask_0f);
        let hi0 = _mm256_and_si256(_mm256_srli_epi16(s0, 4), mask_0f);
        let p0 = _mm256_xor_si256(
            _mm256_shuffle_epi8(tbl_lo, lo0),
            _mm256_shuffle_epi8(tbl_hi, hi0),
        );
        let d0 = _mm256_loadu_si256(d_ptr.add(i) as *const __m256i);
        _mm256_storeu_si256(d_ptr.add(i) as *mut __m256i, _mm256_xor_si256(d0, p0));
        i += 32;
    }
    if i + 16 <= n {
        let mask128 = _mm_set1_epi8(0x0f);
        let s0 = _mm_loadu_si128(s_ptr.add(i) as *const __m128i);
        let lo0 = _mm_and_si128(s0, mask128);
        let hi0 = _mm_and_si128(_mm_srli_epi16(s0, 4), mask128);
        let p0 = _mm_xor_si128(
            _mm_shuffle_epi8(lo128, lo0),
            _mm_shuffle_epi8(hi128, hi0),
        );
        let d0 = _mm_loadu_si128(d_ptr.add(i) as *const __m128i);
        _mm_storeu_si128(d_ptr.add(i) as *mut __m128i, _mm_xor_si128(d0, p0));
        i += 16;
    }
    if i < n {
        gf256_add_mul_scalar(&mut dst[i..n], &src[i..n], coeff);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "ssse3")]
unsafe fn gf256_add_mul_ssse3(dst: &mut [u8], src: &[u8], lo_tbl: &[u8; 16], hi_tbl: &[u8; 16], coeff: u8) {
    use std::arch::x86_64::*;
    let n = dst.len().min(src.len());
    let d_ptr = dst.as_mut_ptr();
    let s_ptr = src.as_ptr();
    let tbl_lo = _mm_loadu_si128(lo_tbl.as_ptr() as *const __m128i);
    let tbl_hi = _mm_loadu_si128(hi_tbl.as_ptr() as *const __m128i);
    let mask_0f = _mm_set1_epi8(0x0f);

    let mut i = 0usize;
    while i + 32 <= n {
        let s0 = _mm_loadu_si128(s_ptr.add(i) as *const __m128i);
        let s1 = _mm_loadu_si128(s_ptr.add(i + 16) as *const __m128i);

        let lo0 = _mm_and_si128(s0, mask_0f);
        let hi0 = _mm_and_si128(_mm_srli_epi16(s0, 4), mask_0f);
        let p0 = _mm_xor_si128(_mm_shuffle_epi8(tbl_lo, lo0), _mm_shuffle_epi8(tbl_hi, hi0));

        let lo1 = _mm_and_si128(s1, mask_0f);
        let hi1 = _mm_and_si128(_mm_srli_epi16(s1, 4), mask_0f);
        let p1 = _mm_xor_si128(_mm_shuffle_epi8(tbl_lo, lo1), _mm_shuffle_epi8(tbl_hi, hi1));

        let d0 = _mm_loadu_si128(d_ptr.add(i) as *const __m128i);
        let d1 = _mm_loadu_si128(d_ptr.add(i + 16) as *const __m128i);
        _mm_storeu_si128(d_ptr.add(i) as *mut __m128i, _mm_xor_si128(d0, p0));
        _mm_storeu_si128(d_ptr.add(i + 16) as *mut __m128i, _mm_xor_si128(d1, p1));
        i += 32;
    }
    if i + 16 <= n {
        let s0 = _mm_loadu_si128(s_ptr.add(i) as *const __m128i);
        let lo0 = _mm_and_si128(s0, mask_0f);
        let hi0 = _mm_and_si128(_mm_srli_epi16(s0, 4), mask_0f);
        let p0 = _mm_xor_si128(_mm_shuffle_epi8(tbl_lo, lo0), _mm_shuffle_epi8(tbl_hi, hi0));
        let d0 = _mm_loadu_si128(d_ptr.add(i) as *const __m128i);
        _mm_storeu_si128(d_ptr.add(i) as *mut __m128i, _mm_xor_si128(d0, p0));
        i += 16;
    }
    if i < n {
        gf256_add_mul_scalar(&mut dst[i..n], &src[i..n], coeff);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn gf256_xor_neon(dst: &mut [u8], src: &[u8]) {
    use std::arch::aarch64::*;
    let n = dst.len().min(src.len());
    let d_ptr = dst.as_mut_ptr();
    let s_ptr = src.as_ptr();
    let mut i = 0usize;
    while i + 32 <= n {
        let d0 = vld1q_u8(d_ptr.add(i));
        let s0 = vld1q_u8(s_ptr.add(i));
        let d1 = vld1q_u8(d_ptr.add(i + 16));
        let s1 = vld1q_u8(s_ptr.add(i + 16));
        vst1q_u8(d_ptr.add(i), veorq_u8(d0, s0));
        vst1q_u8(d_ptr.add(i + 16), veorq_u8(d1, s1));
        i += 32;
    }
    if i + 16 <= n {
        let d0 = vld1q_u8(d_ptr.add(i));
        let s0 = vld1q_u8(s_ptr.add(i));
        vst1q_u8(d_ptr.add(i), veorq_u8(d0, s0));
        i += 16;
    }
    if i < n {
        gf256_xor_scalar(&mut dst[i..n], &src[i..n]);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn gf256_add_mul_neon(dst: &mut [u8], src: &[u8], lo_tbl: &[u8; 16], hi_tbl: &[u8; 16], coeff: u8) {
    use std::arch::aarch64::*;
    let n = dst.len().min(src.len());
    let d_ptr = dst.as_mut_ptr();
    let s_ptr = src.as_ptr();
    let tbl_lo = vld1q_u8(lo_tbl.as_ptr());
    let tbl_hi = vld1q_u8(hi_tbl.as_ptr());
    let mask_0f = vdupq_n_u8(0x0f);

    let mut i = 0usize;
    while i + 32 <= n {
        let s0 = vld1q_u8(s_ptr.add(i));
        let s1 = vld1q_u8(s_ptr.add(i + 16));

        let lo0 = vandq_u8(s0, mask_0f);
        let hi0 = vshrq_n_u8::<4>(s0);
        let p0 = veorq_u8(vqtbl1q_u8(tbl_lo, lo0), vqtbl1q_u8(tbl_hi, hi0));

        let lo1 = vandq_u8(s1, mask_0f);
        let hi1 = vshrq_n_u8::<4>(s1);
        let p1 = veorq_u8(vqtbl1q_u8(tbl_lo, lo1), vqtbl1q_u8(tbl_hi, hi1));

        let d0 = vld1q_u8(d_ptr.add(i));
        let d1 = vld1q_u8(d_ptr.add(i + 16));
        vst1q_u8(d_ptr.add(i), veorq_u8(d0, p0));
        vst1q_u8(d_ptr.add(i + 16), veorq_u8(d1, p1));
        i += 32;
    }
    if i + 16 <= n {
        let s0 = vld1q_u8(s_ptr.add(i));
        let lo0 = vandq_u8(s0, mask_0f);
        let hi0 = vshrq_n_u8::<4>(s0);
        let p0 = veorq_u8(vqtbl1q_u8(tbl_lo, lo0), vqtbl1q_u8(tbl_hi, hi0));
        let d0 = vld1q_u8(d_ptr.add(i));
        vst1q_u8(d_ptr.add(i), veorq_u8(d0, p0));
        i += 16;
    }
    if i < n {
        gf256_add_mul_scalar(&mut dst[i..n], &src[i..n], coeff);
    }
}

#[inline]
pub fn gf256_xor_slice(dst: &mut [u8], src: &[u8]) {
    let n = dst.len().min(src.len());
    if n == 0 {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 runtime feature detected; slices have exact length `n`.
            unsafe { gf256_xor_avx2(&mut dst[..n], &src[..n]) };
            return;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is baseline mandatory on all aarch64 targets; slices have length `n`.
        unsafe { gf256_xor_neon(&mut dst[..n], &src[..n]) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    gf256_xor_scalar(&mut dst[..n], &src[..n]);
}

#[inline]
pub fn gf256_add_mul_slice(dst: &mut [u8], src: &[u8], coeff: u8) {
    if coeff == 0 {
        return;
    }
    let n = dst.len().min(src.len());
    if n == 0 {
        return;
    }
    if coeff == 1 {
        gf256_xor_slice(&mut dst[..n], &src[..n]);
        return;
    }
    let nt = &GF_NIBBLE[coeff as usize];
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 runtime feature detected; slices have exact length `n`.
            unsafe { gf256_add_mul_avx2(&mut dst[..n], &src[..n], &nt.lo, &nt.hi, coeff) };
            return;
        }
        if std::arch::is_x86_feature_detected!("ssse3") {
            // SAFETY: SSSE3 runtime feature detected; slices have exact length `n`.
            unsafe { gf256_add_mul_ssse3(&mut dst[..n], &src[..n], &nt.lo, &nt.hi, coeff) };
            return;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is baseline mandatory on all aarch64 targets; slices have length `n`.
        unsafe { gf256_add_mul_neon(&mut dst[..n], &src[..n], &nt.lo, &nt.hi, coeff) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    gf256_add_mul_scalar(&mut dst[..n], &src[..n], coeff);
}

#[inline]
pub fn add_mul(dst: &mut [u8], src: &[u8], coeff: u8) {
    gf256_add_mul_slice(dst, src, coeff);
}

#[inline]
fn cauchy_coeff(seed: u8, seq: u32) -> u8 {
    // Disjoint domains guarantee `x ^ y` is always in `0x80..=0xFF` (never zero)
    // and every square submatrix across up to 128 consecutive source packets and
    // 128 distinct repair seeds is invertible over GF(256).
    let x = 0x80u8 | (seed & 0x7F);
    let y = (seq as u8) & 0x7F;
    ginv(x ^ y)
}

#[inline]
fn seq_cmp(a: u32, b: u32) -> Ordering {
    (a.wrapping_sub(b) as i32).cmp(&0)
}

#[inline]
fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

#[inline]
fn encode_symbol(payload: &[u8]) -> Vec<u8> {
    let mut sym = Vec::with_capacity(2 + payload.len());
    sym.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    sym.extend_from_slice(payload);
    sym
}

#[inline]
fn decode_symbol(rhs: &[u8]) -> Option<Vec<u8>> {
    if rhs.len() < 2 {
        return None;
    }
    let orig_len = u16::from_be_bytes([rhs[0], rhs[1]]) as usize;
    if 2 + orig_len > rhs.len() {
        return None;
    }
    Some(rhs[2..2 + orig_len].to_vec())
}

pub struct SlidingFecEncoder {
    fec_enabled: bool,
    window_size: usize,
    loss_rate: f64,
    ring: Vec<Option<(u32, Vec<u8>)>>,
    next_seq: u32,
    emitted_total: usize,
    contiguous_ring_len: usize,
    unrepaired_count: usize,
    unrepaired_span: usize,
    credit: f64,
    repair_seed: u8,
}

impl SlidingFecEncoder {
    pub fn new(fec_enabled: bool, window_size: usize) -> Self {
        Self {
            fec_enabled,
            window_size: window_size.clamp(1, FEC_MAX_SPAN),
            loss_rate: 0.0,
            ring: vec![None; FEC_WINDOW_SIZE],
            next_seq: 0,
            emitted_total: 0,
            contiguous_ring_len: 0,
            unrepaired_count: 0,
            unrepaired_span: 0,
            credit: 0.0,
            repair_seed: 0,
        }
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.fec_enabled = enabled;
        if !enabled {
            self.credit = 0.0;
            self.unrepaired_count = 0;
            self.unrepaired_span = 0;
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.fec_enabled
    }

    pub fn set_loss_rate(&mut self, loss_rate: f64) {
        if loss_rate.is_nan() {
            return;
        }
        self.loss_rate = loss_rate.clamp(0.0, 1.0);
    }

    pub fn redundancy_ratio(&self) -> f64 {
        if !self.fec_enabled {
            return 0.0;
        }
        if self.loss_rate <= 0.0 {
            // Minimum 1 repair per burst window when FEC is enabled.
            (1.0 / (self.window_size.max(2) as f64)).clamp(0.0, 0.50)
        } else {
            (self.loss_rate * 1.7 + 0.06).clamp(0.0, 0.50)
        }
    }

    /// Wraps `payload` as a sequenced `TYPE_SOURCE` frame so the receiver's `SlidingFecDecoder`
    /// still tracks sequence gaps / `observed_loss_rate()`, while taking the zero-copy fast path
    /// (`contiguous_ring_len = 0`) when `unrepaired_count == 0`. When `unrepaired_count > 0`
    /// (pending unrepaired UDP datagram / stream-open frames exist in the window), preserves FEC
    /// `credit` + `unrepaired_count`, records the symbol in `ring`, and flushes a repair frame
    /// before the oldest unrepaired protected packet scrolls past `window_size`.
    pub fn encode_source_unprotected(&mut self, payload: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
        debug_assert!(payload.len() <= u16::MAX as usize);
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.emitted_total = self.emitted_total.saturating_add(1);

        let mut frame = Vec::with_capacity(SOURCE_HDR_LEN + payload.len());
        frame.push(TYPE_SOURCE);
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(payload);

        if !self.fec_enabled || self.unrepaired_count == 0 {
            self.contiguous_ring_len = 0;
            self.unrepaired_span = 0;
            self.credit = 0.0;
            return (frame, Vec::new());
        }

        let sym = encode_symbol(payload);
        self.ring[(seq as usize) % FEC_WINDOW_SIZE] = Some((seq, sym));
        self.contiguous_ring_len = (self.contiguous_ring_len + 1).min(self.window_size);
        self.unrepaired_span = self.unrepaired_span.saturating_add(1);
        if self.unrepaired_span >= self.window_size {
            let repairs = self.flush_repairs();
            (frame, repairs)
        } else {
            (frame, Vec::new())
        }
    }

    pub fn encode_source(&mut self, payload: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
        debug_assert!(payload.len() <= u16::MAX as usize);
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.emitted_total = self.emitted_total.saturating_add(1);

        let mut frame = Vec::with_capacity(SOURCE_HDR_LEN + payload.len());
        frame.push(TYPE_SOURCE);
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(payload);

        let sym = encode_symbol(payload);
        self.ring[(seq as usize) % FEC_WINDOW_SIZE] = Some((seq, sym));
        self.contiguous_ring_len = (self.contiguous_ring_len + 1).min(self.window_size);

        let mut repairs = Vec::new();
        if self.fec_enabled {
            self.unrepaired_count = self.unrepaired_count.saturating_add(1);
            self.unrepaired_span = self.unrepaired_span.saturating_add(1);
            let ratio = self.redundancy_ratio();
            self.credit += ratio;
            while self.credit >= 1.0 || self.unrepaired_span >= self.window_size {
                let span = self.contiguous_ring_len.min(self.window_size);
                if span > 0 {
                    let first_seq = self.next_seq.wrapping_sub(span as u32);
                    if let Some(repair) = self.emit_repair_single(first_seq, span) {
                        repairs.push(repair);
                    }
                }
                self.credit = (self.credit - 1.0).max(0.0);
                self.unrepaired_count = 0;
                self.unrepaired_span = 0;
                if self.credit < 1.0 {
                    break;
                }
            }
        }
        (frame, repairs)
    }

    pub fn emit_repairs_for_window(
        &mut self,
        first_seq: u32,
        count: usize,
        num_repairs: usize,
    ) -> Vec<Vec<u8>> {
        if count == 0 || count > FEC_MAX_SPAN || num_repairs == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(num_repairs);
        for _ in 0..num_repairs {
            if let Some(r) = self.emit_repair_single(first_seq, count) {
                out.push(r);
            } else {
                break;
            }
        }
        out
    }

    pub fn flush_repairs(&mut self) -> Vec<Vec<u8>> {
        let span = self.contiguous_ring_len.min(self.window_size);
        if !self.fec_enabled || self.unrepaired_count == 0 || span == 0 {
            return Vec::new();
        }
        let pending = self.unrepaired_count;
        let num_repairs = ((pending as f64 * self.redundancy_ratio()).ceil() as usize)
            .max(1)
            .min(pending.min(4));
        let first_seq = self.next_seq.wrapping_sub(span as u32);
        let repairs = self.emit_repairs_for_window(first_seq, span, num_repairs);
        self.unrepaired_count = 0;
        self.unrepaired_span = 0;
        self.credit = 0.0;
        repairs
    }

    fn emit_repair_single(&mut self, first_seq: u32, count: usize) -> Option<Vec<u8>> {
        if count == 0 || count > FEC_MAX_SPAN {
            return None;
        }
        let mut max_sym_len = 0usize;
        for i in 0..count {
            let seq = first_seq.wrapping_add(i as u32);
            match &self.ring[(seq as usize) % FEC_WINDOW_SIZE] {
                Some((stored_seq, sym)) if *stored_seq == seq => {
                    max_sym_len = max_sym_len.max(sym.len());
                }
                _ => return None,
            }
        }
        let seed = self.repair_seed;
        self.repair_seed = self.repair_seed.wrapping_add(1) & 0x7F;

        let mut frame = vec![0u8; REPAIR_HDR_LEN + max_sym_len];
        frame[0] = TYPE_REPAIR;
        frame[1..5].copy_from_slice(&first_seq.to_be_bytes());
        frame[5] = count as u8;
        frame[6] = seed;

        for i in 0..count {
            let seq = first_seq.wrapping_add(i as u32);
            if let Some((_, sym)) = &self.ring[(seq as usize) % FEC_WINDOW_SIZE] {
                let coeff = cauchy_coeff(seed, seq);
                add_mul(&mut frame[REPAIR_HDR_LEN..], sym, coeff);
            }
        }
        Some(frame)
    }
}

#[derive(Clone)]
struct SourceEntry {
    seq: u32,
    payload: Vec<u8>,
}

#[derive(Clone)]
struct EquationRow {
    terms: Vec<(u32, u8)>, // sorted by seq_cmp, terms[0].1 == 1
    rhs: Vec<u8>,
}

impl EquationRow {
    fn contains(&self, seq: u32) -> bool {
        self.terms.iter().any(|&(s, _)| s == seq)
    }

    fn pivot_seq(&self) -> u32 {
        self.terms[0].0
    }

    fn normalize(&mut self) {
        if self.terms.is_empty() {
            return;
        }
        let lead = self.terms[0].1;
        if lead == 1 {
            return;
        }
        let inv = ginv(lead);
        for (_, coeff) in &mut self.terms {
            *coeff = gmul(*coeff, inv);
        }
        if !self.rhs.is_empty() {
            let mut scaled = vec![0u8; self.rhs.len()];
            gf256_add_mul_slice(&mut scaled, &self.rhs, inv);
            self.rhs = scaled;
        }
    }

    /// Subtracts `factor * pivot` from `self`, maintaining sorted non-zero terms.
    fn subtract_scaled(&mut self, pivot: &EquationRow, factor: u8) {
        if factor == 0 {
            return;
        }
        let mut merged = Vec::with_capacity(self.terms.len() + pivot.terms.len());
        let mut i = 0usize;
        let mut j = 0usize;
        while i < self.terms.len() && j < pivot.terms.len() {
            let (sa, ca) = self.terms[i];
            let (sb, cb) = pivot.terms[j];
            match seq_cmp(sa, sb) {
                Ordering::Less => {
                    merged.push((sa, ca));
                    i += 1;
                }
                Ordering::Greater => {
                    let prod = gmul(factor, cb);
                    if prod != 0 {
                        merged.push((sb, prod));
                    }
                    j += 1;
                }
                Ordering::Equal => {
                    let combined = ca ^ gmul(factor, cb);
                    if combined != 0 {
                        merged.push((sa, combined));
                    }
                    i += 1;
                    j += 1;
                }
            }
        }
        merged.extend_from_slice(&self.terms[i..]);
        while j < pivot.terms.len() {
            let (sb, cb) = pivot.terms[j];
            let prod = gmul(factor, cb);
            if prod != 0 {
                merged.push((sb, prod));
            }
            j += 1;
        }
        self.terms = merged;

        if pivot.rhs.len() > self.rhs.len() {
            self.rhs.resize(pivot.rhs.len(), 0);
        }
        add_mul(&mut self.rhs, &pivot.rhs, factor);
    }

    fn eliminate_known(&mut self, seq: u32, payload: &[u8]) {
        if let Some(pos) = self.terms.iter().position(|&(s, _)| s == seq) {
            let coeff = self.terms.remove(pos).1;
            let len_bytes = (payload.len() as u16).to_be_bytes();
            let need = 2 + payload.len();
            if need > self.rhs.len() {
                self.rhs.resize(need, 0);
            }
            add_mul(&mut self.rhs[..2], &len_bytes, coeff);
            add_mul(&mut self.rhs[2..], payload, coeff);
        }
    }
}

pub struct SlidingFecDecoder {
    ring: Vec<Option<SourceEntry>>,
    raw_seen: Vec<Option<u32>>,
    latest_seq: Option<u32>,
    first_expected_seq: Option<u32>,
    equations: Vec<EquationRow>,
}

impl SlidingFecDecoder {
    pub fn new() -> Self {
        Self {
            ring: vec![None; FEC_WINDOW_SIZE],
            raw_seen: vec![None; FEC_WINDOW_SIZE],
            latest_seq: None,
            first_expected_seq: None,
            equations: Vec::with_capacity(FEC_MAX_MISSING),
        }
    }

    pub fn ingest_frame(&mut self, frame: &[u8]) -> Vec<(u32, Vec<u8>)> {
        let Some(&tag) = frame.first() else {
            return Vec::new();
        };
        match tag & 0x3F {
            TYPE_SOURCE => {
                if frame.len() < SOURCE_HDR_LEN {
                    return Vec::new();
                }
                let seq = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]);
                self.ingest_source(seq, &frame[SOURCE_HDR_LEN..])
            }
            TYPE_REPAIR => {
                if frame.len() < REPAIR_HDR_LEN + 2 {
                    return Vec::new();
                }
                let first_seq = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]);
                let count = frame[5] as usize;
                let seed = frame[6];
                let sym = &frame[REPAIR_HDR_LEN..];
                if count == 0 || count > FEC_MAX_SPAN || sym.len() > MAX_FEC_SYMBOL_LEN {
                    return Vec::new();
                }
                self.ingest_repair(first_seq, count, seed, sym)
            }
            _ => Vec::new(),
        }
    }

    /// Estimates **pre-FEC** source packet loss rate over the recent aged window
    /// so FEC redundancy does not artificially dial down when repairs succeed.
    pub fn observed_loss_rate(&self) -> f64 {
        let (Some(first), Some(last)) = (self.first_expected_seq, self.latest_seq) else {
            return 0.0;
        };
        let total_span = last.wrapping_sub(first).saturating_add(1);
        if total_span < LOSS_MIN_SAMPLE {
            return 0.0;
        }
        let (start, span) = if total_span > LOSS_SAMPLE_LAG + LOSS_SAMPLE_SPAN {
            (
                last.wrapping_sub(LOSS_SAMPLE_LAG + LOSS_SAMPLE_SPAN - 1),
                LOSS_SAMPLE_SPAN,
            )
        } else if total_span > LOSS_SAMPLE_LAG + LOSS_MIN_SAMPLE {
            let s = total_span - LOSS_SAMPLE_LAG;
            (first, s.min(LOSS_SAMPLE_SPAN))
        } else {
            (first, total_span.min(LOSS_SAMPLE_SPAN))
        };
        if span == 0 {
            return 0.0;
        }

        let mut seen = 0u32;
        for i in 0..span {
            let seq = start.wrapping_add(i);
            if self.raw_seen[(seq as usize) % FEC_WINDOW_SIZE] == Some(seq) {
                seen += 1;
            }
        }
        if seen == 0 {
            return 1.0;
        }
        ((span - seen) as f64 / span as f64).clamp(0.0, 1.0)
    }

    fn advance_latest(&mut self, seq: u32) {
        let should_advance = match self.latest_seq {
            None => true,
            Some(cur) => seq_gt(seq, cur),
        };
        if !should_advance {
            return;
        }
        self.latest_seq = Some(seq);
        for slot in &mut self.ring {
            if let Some(entry) = slot {
                if seq.wrapping_sub(entry.seq) >= FEC_WINDOW_SIZE as u32 {
                    *slot = None;
                }
            }
        }
        for slot in &mut self.raw_seen {
            if let Some(s) = *slot {
                if seq.wrapping_sub(s) >= FEC_WINDOW_SIZE as u32 {
                    *slot = None;
                }
            }
        }
        self.equations.retain(|row| {
            row.terms
                .iter()
                .all(|&(s, _)| seq.wrapping_sub(s) < FEC_MAX_SPAN as u32)
        });
    }

    fn is_stale(&self, seq: u32) -> bool {
        match self.latest_seq {
            Some(latest) => {
                seq_gt(latest, seq) && latest.wrapping_sub(seq) >= FEC_WINDOW_SIZE as u32
            }
            None => false,
        }
    }

    fn has_source(&self, seq: u32) -> Option<&[u8]> {
        self.ring[(seq as usize) % FEC_WINDOW_SIZE]
            .as_ref()
            .filter(|e| e.seq == seq)
            .map(|e| e.payload.as_slice())
    }

    fn store_source(&mut self, seq: u32, payload: Vec<u8>) -> bool {
        if self.is_stale(seq) {
            return false;
        }
        self.advance_latest(seq);
        let slot = &mut self.ring[(seq as usize) % FEC_WINDOW_SIZE];
        if slot.as_ref().is_some_and(|e| e.seq == seq) {
            return false;
        }
        *slot = Some(SourceEntry { seq, payload });
        true
    }

    fn record_expected(&mut self, seq: u32) {
        match self.first_expected_seq {
            None => self.first_expected_seq = Some(seq),
            Some(cur) if seq_gt(cur, seq) && cur.wrapping_sub(seq) < FEC_WINDOW_SIZE as u32 => {
                self.first_expected_seq = Some(seq);
            }
            _ => {}
        }
    }

    fn record_raw_seen(&mut self, seq: u32) {
        self.record_expected(seq);
        let slot = &mut self.raw_seen[(seq as usize) % FEC_WINDOW_SIZE];
        *slot = Some(seq);
    }

    fn ingest_source(&mut self, seq: u32, payload: &[u8]) -> Vec<(u32, Vec<u8>)> {
        if payload.len() > u16::MAX as usize {
            return Vec::new();
        }
        self.advance_latest(seq);
        if self.is_stale(seq) {
            return Vec::new();
        }
        self.record_raw_seen(seq);

        if self.has_source(seq).is_some() {
            return Vec::new();
        }
        let owned = payload.to_vec();
        if !self.store_source(seq, owned.clone()) {
            return Vec::new();
        }

        let mut emitted = vec![(seq, owned.clone())];
        let mut worklist = VecDeque::new();
        worklist.push_back((seq, owned));
        self.drain_worklist(&mut worklist, &mut emitted, false);
        emitted
    }

    fn ingest_repair(
        &mut self,
        first_seq: u32,
        count: usize,
        seed: u8,
        sym: &[u8],
    ) -> Vec<(u32, Vec<u8>)> {
        self.record_expected(first_seq);
        let last_in_window = first_seq.wrapping_add((count - 1) as u32);
        self.advance_latest(last_in_window);
        let Some(latest) = self.latest_seq else {
            return Vec::new();
        };

        let mut rhs = sym.to_vec();
        let mut terms = Vec::with_capacity(count);
        for i in 0..count {
            let seq = first_seq.wrapping_add(i as u32);
            let coeff = cauchy_coeff(seed, seq);
            if let Some(payload) = self.has_source(seq) {
                let len_bytes = (payload.len() as u16).to_be_bytes();
                let need = 2 + payload.len();
                if need > rhs.len() {
                    rhs.resize(need, 0);
                }
                add_mul(&mut rhs[..2], &len_bytes, coeff);
                add_mul(&mut rhs[2..], payload, coeff);
            } else if latest.wrapping_sub(seq) < FEC_MAX_SPAN as u32 {
                terms.push((seq, coeff));
            } else {
                // References a sequence already aged past the Cauchy uniqueness span.
                return Vec::new();
            }
        }
        if terms.is_empty() {
            return Vec::new();
        }
        terms.sort_by(|a, b| seq_cmp(a.0, b.0));

        let row = EquationRow { terms, rhs };
        let mut emitted = Vec::new();
        let mut worklist = VecDeque::new();
        self.reduce_and_insert(row, &mut worklist);
        self.drain_worklist(&mut worklist, &mut emitted, true);
        emitted
    }

    fn drain_worklist(
        &mut self,
        worklist: &mut VecDeque<(u32, Vec<u8>)>,
        emitted: &mut Vec<(u32, Vec<u8>)>,
        emit_head: bool,
    ) {
        let mut first = true;
        while let Some((seq, payload)) = worklist.pop_front() {
            if !first || emit_head {
                if self.store_source(seq, payload.clone()) {
                    emitted.push((seq, payload.clone()));
                } else if first {
                    continue;
                }
            }
            first = false;

            let old = std::mem::take(&mut self.equations);
            let mut reinsert = Vec::new();
            for mut row in old {
                if !row.contains(seq) {
                    self.equations.push(row);
                    continue;
                }
                row.eliminate_known(seq, &payload);
                if row.terms.is_empty() {
                    continue;
                }
                if row.terms.len() == 1 {
                    row.normalize();
                    if let Some(decoded) = decode_symbol(&row.rhs) {
                        let s = row.terms[0].0;
                        if self.has_source(s).is_none() {
                            worklist.push_back((s, decoded));
                        }
                    }
                } else {
                    reinsert.push(row);
                }
            }
            for row in reinsert {
                self.reduce_and_insert(row, worklist);
            }
        }
    }

    fn reduce_and_insert(
        &mut self,
        mut row: EquationRow,
        worklist: &mut VecDeque<(u32, Vec<u8>)>,
    ) {
        // Fully reduce against EVERY existing pivot anywhere in `row.terms`
        // so the equation table remains strictly in reduced row-echelon form (RREF).
        loop {
            let match_info = row.terms.iter().find_map(|&(term_seq, term_coeff)| {
                self.equations
                    .iter()
                    .position(|r| r.pivot_seq() == term_seq)
                    .map(|eq_idx| (eq_idx, term_coeff))
            });
            let Some((eq_idx, factor)) = match_info else {
                break;
            };
            let existing_clone = self.equations[eq_idx].clone();
            row.subtract_scaled(&existing_clone, factor);
            if row.terms.is_empty() {
                return;
            }
        }

        row.normalize();
        let pivot_seq = row.pivot_seq();

        // If already reduced to a single unknown, queue immediate decode.
        if row.terms.len() == 1 {
            if let Some(decoded) = decode_symbol(&row.rhs) {
                if self.has_source(pivot_seq).is_none() {
                    worklist.push_back((pivot_seq, decoded));
                }
            }
            return;
        }

        // Enforce bounded concurrent missing-symbol equation table.
        if self.equations.len() >= FEC_MAX_MISSING {
            if let Some(oldest_idx) = self
                .equations
                .iter()
                .enumerate()
                .min_by(|(_, a), (_, b)| seq_cmp(a.pivot_seq(), b.pivot_seq()))
                .map(|(idx, _)| idx)
            {
                self.equations.swap_remove(oldest_idx);
            }
        }

        // Back-substitute the new pivot into all existing rows so every row remains reduced.
        let mut newly_solved = Vec::new();
        let mut idx = 0usize;
        while idx < self.equations.len() {
            if let Some(pos) = self.equations[idx]
                .terms
                .iter()
                .position(|&(s, _)| s == pivot_seq)
            {
                let factor = self.equations[idx].terms[pos].1;
                self.equations[idx].subtract_scaled(&row, factor);
                if self.equations[idx].terms.is_empty() {
                    self.equations.swap_remove(idx);
                    continue;
                }
                self.equations[idx].normalize();
                if self.equations[idx].terms.len() == 1 {
                    let solved_row = self.equations.swap_remove(idx);
                    newly_solved.push(solved_row);
                    continue;
                }
            }
            idx += 1;
        }

        self.equations.push(row);
        self.equations
            .sort_by(|a, b| seq_cmp(a.pivot_seq(), b.pivot_seq()));

        for solved in newly_solved {
            let s = solved.terms[0].0;
            if let Some(decoded) = decode_symbol(&solved.rhs) {
                if self.has_source(s).is_none() {
                    worklist.push_back((s, decoded));
                }
            }
        }
    }
}

impl Default for SlidingFecDecoder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};

    #[test]
    fn gf256_field_identities_and_gaussian_burst_recovery() {
        // Field multiplicative identity & inverse for all non-zero elements.
        for x in 1u8..=255 {
            let inv = ginv(x);
            assert_eq!(gmul(x, inv), 1, "gmul({x}, ginv({x})) != 1");
            assert_eq!(gmul(inv, x), 1, "gmul(ginv({x}), {x}) != 1");
            assert_eq!(gmul(x, 0), 0);
            assert_eq!(gmul(0, x), 0);
            assert_eq!(gmul(x, 1), x);
        }

        // Verify add_mul matches scalar formula.
        let src = [0x12u8, 0x34, 0xab, 0xff, 0x00, 0x7e];
        let mut dst = [0x55u8, 0xaa, 0x01, 0x02, 0x03, 0x04];
        let mut expected = dst;
        for (d, &s) in expected.iter_mut().zip(src.iter()) {
            *d ^= gmul(0x57, s);
        }
        add_mul(&mut dst, &src, 0x57);
        assert_eq!(dst, expected);

        // Encode 32 variable-length packets (40B..=1200B) with 8 Cauchy repair symbols.
        let mut enc = SlidingFecEncoder::new(false, 32);
        let mut originals: HashMap<u32, Vec<u8>> = HashMap::new();
        let mut source_frames: Vec<(u32, Vec<u8>)> = Vec::new();
        for i in 0u32..32 {
            let len = 40 + ((i as usize * 37) % 1161);
            assert!((40..=1200).contains(&len));
            let mut payload = vec![0u8; len];
            for (j, b) in payload.iter_mut().enumerate() {
                *b = ((i as usize * 131 + j * 17 + (j >> 3) * 29) & 0xff) as u8;
            }
            let (frame, auto_repairs) = enc.encode_source(&payload);
            assert!(auto_repairs.is_empty());
            assert_eq!(frame[0], TYPE_SOURCE);
            let seq = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]);
            assert_eq!(seq, i);
            originals.insert(seq, payload);
            source_frames.push((seq, frame));
        }

        let repairs = enc.emit_repairs_for_window(0, 32, 8);
        assert_eq!(repairs.len(), 8);
        for r in &repairs {
            assert_eq!(r[0], TYPE_REPAIR);
        }

        // Drop contiguous burst of 6 source packets (10..=15) + 2 random packets (3, 27).
        let dropped: HashSet<u32> = [3, 10, 11, 12, 13, 14, 15, 27].into_iter().collect();

        // Feed remaining source packets + 8 repairs out of order into decoder.
        let mut feed: Vec<Vec<u8>> = source_frames
            .into_iter()
            .filter(|(seq, _)| !dropped.contains(seq))
            .map(|(_, f)| f)
            .collect();
        feed.extend(repairs);

        // Deterministic Fisher-Yates shuffle.
        let mut rng: u64 = 0x5EED_CAFE_BABE_1234;
        for i in (1..feed.len()).rev() {
            rng = rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let j = ((rng >> 33) as usize) % (i + 1);
            feed.swap(i, j);
        }

        let mut dec = SlidingFecDecoder::new();
        let mut recovered: HashMap<u32, Vec<u8>> = HashMap::new();
        for pkt in feed {
            for (seq, payload) in dec.ingest_frame(&pkt) {
                if let Some(prev) = recovered.insert(seq, payload.clone()) {
                    assert_eq!(prev, payload, "conflicting decode for seq {seq}");
                }
            }
        }

        assert_eq!(recovered.len(), 32);
        for seq in 0u32..32 {
            assert_eq!(
                recovered.get(&seq),
                originals.get(&seq),
                "mismatch for packet seq {seq}"
            );
        }
    }

    #[test]
    fn systematic_zero_latency_and_adaptive_redundancy_bounds() {
        let mut enc = SlidingFecEncoder::new(true, 16);
        enc.set_loss_rate(0.0);
        assert!(enc.redundancy_ratio() > 0.0 && enc.redundancy_ratio() <= 0.50);

        enc.set_loss_rate(0.20);
        let r20 = enc.redundancy_ratio();
        assert!((0.25..=0.50).contains(&r20), "unexpected ratio {r20}");

        enc.set_loss_rate(0.95);
        assert_eq!(enc.redundancy_ratio(), 0.50);

        let mut dec = SlidingFecDecoder::new();
        let payload = b"immediate-systematic".to_vec();
        let (src, _repairs) = enc.encode_source(&payload);
        let out = dec.ingest_frame(&src);
        assert_eq!(out, vec![(0, payload)]);
        // Duplicate source packet yields empty vec.
        assert!(dec.ingest_frame(&src).is_empty());
        // Flush on short flight emits at least 1 repair protecting seq 0.
        let tail = enc.flush_repairs();
        assert!(!tail.is_empty());
        // Repeated flush while idle emits nothing.
        assert!(enc.flush_repairs().is_empty());
    }

    #[test]
    fn max_16_concurrent_missing_symbols_and_wraparound() {
        let mut enc = SlidingFecEncoder::new(false, 48);
        enc.next_seq = u32::MAX - 10;

        let mut originals = HashMap::new();
        let mut sources = Vec::new();
        let first = enc.next_seq;
        for i in 0u32..48 {
            let seq = first.wrapping_add(i);
            let payload = vec![(i ^ 0x5A) as u8; 60 + (i as usize * 19) % 500];
            let (frame, _) = enc.encode_source(&payload);
            originals.insert(seq, payload);
            sources.push((seq, frame));
        }
        let repairs = enc.emit_repairs_for_window(first, 48, 16);
        assert_eq!(repairs.len(), 16);

        let dropped: HashSet<u32> = (0u32..16).map(|k| first.wrapping_add(k * 3)).collect();
        let mut dec = SlidingFecDecoder::new();
        let mut recovered = HashMap::new();
        for (seq, f) in sources {
            if !dropped.contains(&seq) {
                for (s, p) in dec.ingest_frame(&f) {
                    recovered.insert(s, p);
                }
            }
        }
        for r in repairs {
            for (s, p) in dec.ingest_frame(&r) {
                recovered.insert(s, p);
            }
        }
        // Truncated/invalid repair frames must be ignored safely.
        assert!(dec.ingest_frame(&[TYPE_REPAIR, 0, 0]).is_empty());
        assert!(dec.ingest_frame(&[TYPE_SOURCE, 0, 1]).is_empty());

        assert_eq!(recovered.len(), 48);
        for (seq, expected) in originals {
            assert_eq!(recovered.get(&seq), Some(&expected));
        }
    }

    #[test]
    fn rref_eliminates_non_leading_existing_pivots_and_recovers_packet_1() {
        let mut dec = SlidingFecDecoder::new();
        let pkt1_payload = b"recovered-via-rref-elimination!".to_vec();
        let pkt1_sym = encode_symbol(&pkt1_payload);
        let mut worklist = VecDeque::new();

        // R1: 1*P5 + 2*P7 = rhs1 (pivot 5). Here rhs1 is zero for simplicity since
        // R2 adds 5*(1*P5 + 2*P7) = 5*P5 + 10*P7.
        let r1 = EquationRow {
            terms: vec![(5, 1), (7, 2)],
            rhs: vec![0u8; pkt1_sym.len()],
        };
        let mut r2_rhs = vec![0u8; pkt1_sym.len()];
        add_mul(&mut r2_rhs, &pkt1_sym, 3);
        let r2 = EquationRow {
            terms: vec![(1, 3), (5, 5), (7, gmul(5, 2))],
            rhs: r2_rhs,
        };

        dec.reduce_and_insert(r1, &mut worklist);
        assert!(worklist.is_empty());
        dec.reduce_and_insert(r2, &mut worklist);

        assert_eq!(
            worklist.pop_front(),
            Some((1, pkt1_payload)),
            "RREF must eliminate existing non-leading pivot 5 (and 7) to solve packet 1 immediately"
        );
    }

    #[test]
    fn simd_gf256_add_mul_matches_scalar_across_all_256_coeffs_and_alignments() {
        let lengths = [0usize, 1, 15, 16, 31, 32, 63, 64, 1200, 1373];
        let max_len = 1373 + 8;
        let mut src_storage = vec![0u8; max_len];
        for (i, b) in src_storage.iter_mut().enumerate() {
            // Cycle through all 256 byte values with non-trivial bit patterns.
            *b = ((i.wrapping_mul(73).wrapping_add(i >> 2).wrapping_add(19)) & 0xff) as u8;
        }
        // Guarantee all 256 byte values appear in the 1200/1373 slices.
        for v in 0usize..256 {
            src_storage[8 + v] = v as u8;
        }

        for coeff in 0u16..=255 {
            let c = coeff as u8;
            for &len in &lengths {
                for dst_off in 0..4usize {
                    let src_off = (dst_off * 3 + (c as usize)) % 4;
                    let mut dst_simd = vec![0u8; dst_off + len + 4];
                    for (i, b) in dst_simd.iter_mut().enumerate() {
                        *b = ((i.wrapping_mul(41).wrapping_add(c as usize * 7)) & 0xff) as u8;
                    }
                    let mut dst_scalar = dst_simd.clone();
                    let src_slice = &src_storage[src_off..src_off + len];

                    gf256_add_mul_slice(&mut dst_simd[dst_off..dst_off + len], src_slice, c);
                    for i in 0..len {
                        dst_scalar[dst_off + i] ^= gmul(c, src_slice[i]);
                    }
                    assert_eq!(
                        dst_simd, dst_scalar,
                        "gf256_add_mul_slice mismatch for coeff={c:#04x}, len={len}, dst_off={dst_off}, src_off={src_off}"
                    );
                }
            }
        }

        // Also test gf256_xor_slice across alignments and lengths.
        for &len in &lengths {
            for off in 0..4usize {
                let mut a = vec![0xA5u8; off + len + 4];
                let mut b = a.clone();
                let s = &src_storage[off..off + len];
                gf256_xor_slice(&mut a[off..off + len], s);
                for i in 0..len {
                    b[off + i] ^= s[i];
                }
                assert_eq!(a, b, "gf256_xor_slice mismatch at len={len}, off={off}");
            }
        }

        // Verify observed_loss_rate returns 1.0 (not 0.0) under 100% loss in the sample window.
        let mut dec = SlidingFecDecoder::new();
        let mut f0 = vec![TYPE_SOURCE, 0, 0, 0, 0, 0x42];
        let _ = dec.ingest_frame(&f0);
        // Jump to seq 120 so aged sample window [25..105] has seen == 0 (100% loss).
        f0[1..5].copy_from_slice(&120u32.to_be_bytes());
        let _ = dec.ingest_frame(&f0);
        assert!(
            (dec.observed_loss_rate() - 1.0).abs() < 1e-6,
            "100% loss in aged sample window must report 1.0, got {}",
            dec.observed_loss_rate()
        );
    }

    #[test]
    fn interleaved_unprotected_stream_and_protected_datagram_preserves_fec_recovery() {
        let mut enc = SlidingFecEncoder::new(true, 8);
        let mut dec = SlidingFecDecoder::new();

        // Interleave protected UDP datagrams (`encode_source`) with clean-link unprotected
        // stream frames (`encode_source_unprotected`). Drop the first UDP datagram (seq 0)
        // and verify FEC credit + contiguous ring symbols are preserved so repair frames
        // still emit and recover the dropped UDP datagram!
        let dropped_udp = b"udp-datagram-0-must-recover".to_vec();
        let mut emitted_repairs = 0usize;
        let mut recovered_payloads: Vec<Vec<u8>> = Vec::new();

        for i in 0..16usize {
            if i % 2 == 0 {
                let payload = if i == 0 {
                    dropped_udp.clone()
                } else {
                    format!("udp-datagram-{i}").into_bytes()
                };
                let (src, repairs) = enc.encode_source(&payload);
                if i != 0 {
                    for (_, p) in dec.ingest_frame(&src) {
                        recovered_payloads.push(p);
                    }
                }
                for r in repairs {
                    emitted_repairs += 1;
                    for (_, p) in dec.ingest_frame(&r) {
                        recovered_payloads.push(p);
                    }
                }
            } else {
                let stream_payload = format!("stream-chunk-{i}").into_bytes();
                let (src, repairs) = enc.encode_source_unprotected(&stream_payload);
                for (_, p) in dec.ingest_frame(&src) {
                    recovered_payloads.push(p);
                }
                for r in repairs {
                    emitted_repairs += 1;
                    for (_, p) in dec.ingest_frame(&r) {
                        recovered_payloads.push(p);
                    }
                }
            }
        }

        assert!(
            emitted_repairs >= 1,
            "interleaved unprotected stream frames must not zero out UDP datagram FEC credit"
        );
        assert!(
            recovered_payloads.iter().any(|p| p == &dropped_udp),
            "FEC repair must recover dropped UDP datagram across interleaved unprotected stream frames"
        );

        // Also verify 1 dropped UDP datagram followed by 7 unprotected stream frames flushes
        // a repair at window_size (8) and then resumes the zero-copy fast path (0 repairs).
        let single_udp = b"lone-udp-before-stream-burst".to_vec();
        let (_, r0) = enc.encode_source(&single_udp);
        assert!(r0.is_empty());
        let mut recovered2 = Vec::new();
        for j in 0..7usize {
            let (s_src, s_rep) = enc.encode_source_unprotected(format!("burst-{j}").as_bytes());
            for (_, p) in dec.ingest_frame(&s_src) {
                recovered2.push(p);
            }
            for r in s_rep {
                for (_, p) in dec.ingest_frame(&r) {
                    recovered2.push(p);
                }
            }
        }
        assert!(
            recovered2.iter().any(|p| p == &single_udp),
            "window-boundary flush must recover single dropped UDP datagram followed by unprotected stream burst"
        );
        let (_, fast_rep) = enc.encode_source_unprotected(b"pure-stream-fast-path");
        assert!(fast_rep.is_empty());
        assert_eq!(enc.contiguous_ring_len, 0);
    }
}
