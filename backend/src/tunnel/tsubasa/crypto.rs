use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::ops::{BitAnd, BitOr, BitOrAssign};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use aes_gcm::aead::{Aead, AeadInPlace, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::sync::Semaphore;
use x25519_dalek::{PublicKey, StaticSecret};

pub const VERSION: u8 = 2;
pub const PSK_SIZE: usize = 32;
pub const HEADER_SIZE: usize = 12;
pub const SHORT_HEADER_SIZE: usize = 8;
pub const TAG_SIZE: usize = 16;
pub const NONCE_SIZE: usize = 12;
pub const HS_PAD_TO: usize = 128;
pub const HS_MAX: usize = 280;
pub const MAX_SKEW_SECS: i64 = 120;
pub const MAX_PATHS: usize = 16;
pub const REPLAY_WINDOW_BITS: u64 = 8128;

pub const TYPE_DATA: u8 = 0x01;
pub const TYPE_KEM: u8 = 0x0E;
pub const TYPE_STREAM: u8 = 0x0F;

pub const MLKEM768_EK_LEN: usize = 1184;
pub const MLKEM768_CT_LEN: usize = 1088;

const ARGON2_SALT: &[u8] = b"tsubasa-psk-v1\0\0";
const ARGON2_T: u32 = 3;
const ARGON2_M_KIB: u32 = 65536;
const ARGON2_P: u32 = 4;
const PSK_CACHE_CAP: usize = 32;
const REPLAY_TTL_SECS: i64 = 2 * MAX_SKEW_SECS;
const MAX_REPLAY_MAP_ENTRIES: usize = 65536;
const REPLAY_WORDS: usize = (REPLAY_WINDOW_BITS as usize) / 64; // 127

const NUM_MASK_56: u64 = (1u64 << 56) - 1;
const LOW24_MASK: u64 = (1u64 << 24) - 1;
const LOW24_WIN: u64 = 1u64 << 24;
const LOW24_HALF: u64 = 1u64 << 23;

const FIELD_VERSIONS: u8 = 1;
const FIELD_CAPS: u8 = 2;
const FIELD_PATH: u8 = 3;
const FIELD_HERE: u8 = 4;
const FIELD_SPARE: u8 = 6;

const HYBRID_MIN_PAD: usize = 16;
const HYBRID_INIT_MIN_SEALED: usize = 8 + HYBRID_MIN_PAD + TAG_SIZE; // 40
const HYBRID_REPLY_MIN_SEALED: usize = 8 + 4 + HYBRID_MIN_PAD + TAG_SIZE; // 44

const KEM_PIECE_LEN: usize = 89;
const KEM_SYMBOL_LEN: usize = KEM_PIECE_LEN + 2; // 91: u16 length(89) || piece[89]
const KEM_KIND_EK_SOURCE: u8 = 1;
const KEM_KIND_EK_REPAIR: u8 = 2;
const KEM_KIND_CT_SOURCE: u8 = 3;
const KEM_KIND_CT_REPAIR: u8 = 4;
const KEM_EK_K: usize = MLKEM768_EK_LEN.div_ceil(KEM_PIECE_LEN); // 14
const KEM_CT_K: usize = MLKEM768_CT_LEN.div_ceil(KEM_PIECE_LEN); // 13
const KEM_EXTRA_REPAIRS_MAX: usize = 4;
const KEM_HEADER_LEN: usize = 9; // type + kind + n + idx + seed(4) + data_len

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Caps(pub u64);

impl Caps {
    pub const CAP_PQ: Self = Self(1 << 0);
    pub const CAP_STREAM: Self = Self(1 << 3);
    pub const CAP_DATAGRAM: Self = Self(1 << 4);
    pub const CAP_310: Self = Self((1 << 7) | (1 << 8));
    pub const CAP_BACK: Self = Self(1 << 12);
    pub const CAP_312: Self = Self(1 << 15);
    pub const CAP_TWO_KEYS: Self = Self(1 << 16);
    pub const CAP_ALONG: Self = Self(1 << 17);
    pub const CAP_WAITS: Self = Self(1 << 18);
    pub const CAP_DATAGRAM_PACKET: Self = Self(1 << 19);
    pub const CAP_PROBED: Self = Self(1 << 21);
    pub const CAP_ELSEWHERE: Self = Self(1 << 22);

    pub const fn bits(self) -> u64 {
        self.0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

impl BitOr for Caps {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for Caps {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for Caps {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("authentication failed")]
    Auth,
    #[error("replayed packet or handshake")]
    Replay,
    #[error("timestamp outside allowed skew")]
    Skew,
    #[error("malformed packet")]
    Malformed,
    #[error("unsupported version")]
    UnsupportedVersion,
    #[error("invalid path id")]
    InvalidPath,
    #[error("frame type forbidden in phase 0")]
    Phase0Forbidden,
    #[error("phase 0 keys destroyed")]
    Phase0Destroyed,
    #[error("session not upgraded")]
    NotUpgraded,
    #[error("key derivation failed")]
    Kdf,
    #[error("kem error: {0}")]
    Kem(String),
}

#[derive(Debug, Clone)]
pub struct PeerKeyEntry {
    pub binding_id: String,
    pub psk: [u8; PSK_SIZE],
}

impl Drop for PeerKeyEntry {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.psk);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathJoin {
    pub sid: u32,
    pub path: u8,
    pub back: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridInit {
    pub x25519: [u8; 32],
    pub kem_key: Vec<u8>,
    pub nonce: [u8; NONCE_SIZE],
    pub sealed: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridReply {
    pub x25519: [u8; 32],
    pub kem_cipher: Vec<u8>,
    pub nonce: [u8; NONCE_SIZE],
    pub sealed: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketMeta {
    pub sid: u32,
    pub path: u8,
    pub num: u64,
    pub counter: u64,
    pub upgraded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyMeta {
    pub here: bool,
    pub spare_ports: Vec<u16>,
}

pub struct KemShared(pub [u8; 32]);

impl std::ops::Deref for KemShared {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for KemShared {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

pub enum KemStep {
    NeedMore,
    Reply {
        frames: Vec<Vec<u8>>,
        shared: KemShared,
        transcript: Vec<u8>,
    },
    Ready {
        shared: KemShared,
        transcript: Vec<u8>,
    },
}

pub fn unix_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[inline(never)]
fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, uniquely borrowed mutable byte.
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    rand::rng().fill_bytes(&mut out);
    out
}

fn gen_nonzero_u32() -> u32 {
    loop {
        let mut b = [0u8; 4];
        rand::rng().fill_bytes(&mut b);
        let v = u32::from_be_bytes(b);
        if v != 0 {
            return v;
        }
    }
}

fn uniform_hs_len(min_len: usize) -> usize {
    let lo = HS_PAD_TO.max(min_len).min(HS_MAX);
    if lo >= HS_MAX {
        return HS_MAX;
    }
    let span = (HS_MAX - lo + 1) as u64;
    let mut b = [0u8; 8];
    rand::rng().fill_bytes(&mut b);
    lo + (u64::from_le_bytes(b) % span) as usize
}

// ---------------------------------------------------------------------------
// PSK derivation & LRU cache
// ---------------------------------------------------------------------------

struct PskLruCache {
    entries: VecDeque<([u8; 32], [u8; PSK_SIZE])>,
}

impl PskLruCache {
    fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(PSK_CACHE_CAP),
        }
    }

    fn get(&mut self, key: &[u8; 32]) -> Option<[u8; PSK_SIZE]> {
        let pos = self.entries.iter().position(|(k, _)| k == key)?;
        let item = self.entries.remove(pos)?;
        let val = item.1;
        self.entries.push_back(item);
        Some(val)
    }

    fn insert(&mut self, key: [u8; 32], val: [u8; PSK_SIZE]) {
        if let Some(pos) = self.entries.iter().position(|(k, _)| k == &key) {
            if let Some((mut old_k, mut old_v)) = self.entries.remove(pos) {
                zeroize_bytes(&mut old_k);
                zeroize_bytes(&mut old_v);
            }
        } else if self.entries.len() >= PSK_CACHE_CAP {
            if let Some((mut ev_k, mut ev_v)) = self.entries.pop_front() {
                zeroize_bytes(&mut ev_k);
                zeroize_bytes(&mut ev_v);
            }
        }
        self.entries.push_back((key, val));
    }
}

impl Drop for PskLruCache {
    fn drop(&mut self) {
        for (k, v) in &mut self.entries {
            zeroize_bytes(k);
            zeroize_bytes(v);
        }
    }
}

fn psk_cache() -> &'static Mutex<PskLruCache> {
    static CACHE: OnceLock<Mutex<PskLruCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(PskLruCache::new()))
}

fn argon2_semaphore() -> &'static Semaphore {
    static SEM: OnceLock<Semaphore> = OnceLock::new();
    SEM.get_or_init(|| Semaphore::new(2))
}

#[cfg(test)]
fn cache_compute_counts() -> &'static Mutex<HashMap<[u8; 32], u64>> {
    static COUNTS: OnceLock<Mutex<HashMap<[u8; 32], u64>>> = OnceLock::new();
    COUNTS.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(test)]
pub(crate) fn cache_compute_count_for(password: &str) -> u64 {
    let key: [u8; 32] = Sha256::digest(password.as_bytes()).into();
    cache_compute_counts()
        .lock()
        .unwrap()
        .get(&key)
        .copied()
        .unwrap_or(0)
}

pub fn derive_base_psk_sync(password: &str) -> [u8; PSK_SIZE] {
    let params = Params::new(ARGON2_M_KIB, ARGON2_T, ARGON2_P, Some(PSK_SIZE))
        .expect("static Argon2id parameters are valid");
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; PSK_SIZE];
    argon2
        .hash_password_into(password.as_bytes(), ARGON2_SALT, &mut out)
        .expect("Argon2id output buffer matches configured length");
    out
}

pub async fn derive_base_psk_cached(password: &str) -> Result<[u8; PSK_SIZE], String> {
    let key: [u8; 32] = Sha256::digest(password.as_bytes()).into();
    if let Some(hit) = psk_cache().lock().unwrap().get(&key) {
        return Ok(hit);
    }
    let _permit = argon2_semaphore()
        .acquire()
        .await
        .map_err(|_| "argon2 semaphore closed".to_string())?;
    if let Some(hit) = psk_cache().lock().unwrap().get(&key) {
        return Ok(hit);
    }
    let pw = password.to_owned();
    let derived = tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        {
            *cache_compute_counts().lock().unwrap().entry(key).or_insert(0) += 1;
        }
        derive_base_psk_sync(&pw)
    })
    .await
    .map_err(|e| format!("argon2 task failed: {e}"))?;
    psk_cache().lock().unwrap().insert(key, derived);
    Ok(derived)
}

pub fn derive_binding_psk(base_psk: &[u8; PSK_SIZE], binding_uuid: &str) -> [u8; PSK_SIZE] {
    let mut info = Vec::with_capacity(27 + binding_uuid.len());
    info.extend_from_slice(b"veilink-tsubasa-binding-v1|");
    info.extend_from_slice(binding_uuid.as_bytes());
    hkdf_expand_32(base_psk, &info).expect("32-byte HKDF expand cannot fail")
}

// ---------------------------------------------------------------------------
// HKDF & AEAD helpers
// ---------------------------------------------------------------------------

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    prk.into()
}

fn hkdf_expand_32(prk: &[u8; 32], info: &[u8]) -> Result<[u8; 32], CryptoError> {
    let hk = Hkdf::<Sha256>::from_prk(prk).map_err(|_| CryptoError::Kdf)?;
    let mut out = [0u8; 32];
    hk.expand(info, &mut out).map_err(|_| CryptoError::Kdf)?;
    Ok(out)
}

fn handshake_key(psk: &[u8; PSK_SIZE], bind: &[u8]) -> Result<[u8; 32], CryptoError> {
    let mut info = Vec::with_capacity(21 + bind.len());
    info.extend_from_slice(b"tsubasa-handshake-v1|");
    info.extend_from_slice(bind);
    hkdf_expand_32(psk, &info)
}

fn hybrid_init_key(psk: &[u8; PSK_SIZE], eph_c: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
    let mut bind = Vec::with_capacity(23 + eph_c.len());
    bind.extend_from_slice(b"tsubasa-hybrid-v1|init|");
    bind.extend_from_slice(eph_c);
    handshake_key(psk, &bind)
}

fn hybrid_reply_key(
    psk: &[u8; PSK_SIZE],
    eph_c: &[u8; 32],
    eph_s: &[u8; 32],
) -> Result<[u8; 32], CryptoError> {
    let mut bind = Vec::with_capacity(24 + eph_c.len() + eph_s.len());
    bind.extend_from_slice(b"tsubasa-hybrid-v1|reply|");
    bind.extend_from_slice(eph_c);
    bind.extend_from_slice(eph_s);
    handshake_key(psk, &bind)
}

fn aead_seal(
    key: &[u8; 32],
    nonce: &[u8; NONCE_SIZE],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::Kdf)?;
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Auth)
}

fn aead_open(
    key: &[u8; 32],
    nonce: &[u8; NONCE_SIZE],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if ciphertext.len() < TAG_SIZE {
        return Err(CryptoError::Auth);
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::Kdf)?;
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Auth)
}

fn x25519_dh(sk: &StaticSecret, peer_bytes: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
    let shared = sk.diffie_hellman(&PublicKey::from(*peer_bytes)).to_bytes();
    if bool::from(shared.ct_eq(&[0u8; 32])) {
        return Err(CryptoError::Auth);
    }
    Ok(shared)
}

fn make_nonce(counter: u64) -> [u8; NONCE_SIZE] {
    let mut nonce = [0u8; NONCE_SIZE];
    nonce[4..12].copy_from_slice(&counter.to_be_bytes());
    nonce
}

fn pack_counter(phase: u8, path: u8, num: u64) -> u64 {
    ((u64::from(phase & 1)) << 63) | ((u64::from(path & 0x7f)) << 56) | (num & NUM_MASK_56)
}

fn skew_ok(ts_u64: u64, now_secs: i64) -> bool {
    let Ok(ts) = i64::try_from(ts_u64) else {
        return false;
    };
    match ts.checked_sub(now_secs) {
        Some(diff) => diff.checked_abs().is_some_and(|d| d <= MAX_SKEW_SECS),
        None => false,
    }
}

// ---------------------------------------------------------------------------
// TLV fields
// ---------------------------------------------------------------------------

#[derive(Default)]
struct DecodedFields {
    versions: Vec<u8>,
    caps: Caps,
    path_join: Option<PathJoin>,
    here: bool,
    spare_ports: Vec<u16>,
}

fn encode_fields(
    versions: &[u8],
    caps: Caps,
    path_join: Option<&PathJoin>,
    here: Option<bool>,
    spare_ports: &[u16],
) -> Result<Vec<u8>, CryptoError> {
    if versions.len() > u8::MAX as usize {
        return Err(CryptoError::Malformed);
    }
    let mut out = Vec::with_capacity(32 + spare_ports.len() * 2);
    out.push(FIELD_VERSIONS);
    out.push(versions.len() as u8);
    out.extend_from_slice(versions);

    out.push(FIELD_CAPS);
    out.push(8);
    out.extend_from_slice(&caps.bits().to_le_bytes());

    if let Some(pj) = path_join {
        if pj.path as usize >= MAX_PATHS {
            return Err(CryptoError::InvalidPath);
        }
        out.push(FIELD_PATH);
        if pj.back {
            out.push(6);
            out.extend_from_slice(&pj.sid.to_be_bytes());
            out.push(pj.path);
            out.push(1);
        } else {
            out.push(5);
            out.extend_from_slice(&pj.sid.to_be_bytes());
            out.push(pj.path);
        }
    }

    if let Some(h) = here {
        out.push(FIELD_HERE);
        out.push(1);
        out.push(u8::from(h));
    }

    if !spare_ports.is_empty() {
        let count = spare_ports.len().min(127);
        out.push(FIELD_SPARE);
        out.push((count * 2) as u8);
        for &port in &spare_ports[..count] {
            out.extend_from_slice(&port.to_be_bytes());
        }
    }

    out.push(0x00);
    Ok(out)
}

fn decode_fields(buf: &[u8]) -> Result<DecodedFields, CryptoError> {
    let mut out = DecodedFields::default();
    let mut pos = 0usize;
    while pos < buf.len() {
        let typ = buf[pos];
        pos += 1;
        if typ == 0x00 {
            break;
        }
        if pos >= buf.len() {
            return Err(CryptoError::Malformed);
        }
        let len = buf[pos] as usize;
        pos += 1;
        if pos + len > buf.len() {
            return Err(CryptoError::Malformed);
        }
        let val = &buf[pos..pos + len];
        pos += len;
        match typ {
            FIELD_VERSIONS => {
                out.versions = val.to_vec();
            }
            FIELD_CAPS => {
                if len != 8 {
                    return Err(CryptoError::Malformed);
                }
                let arr: [u8; 8] = val.try_into().map_err(|_| CryptoError::Malformed)?;
                out.caps = Caps(u64::from_le_bytes(arr));
            }
            FIELD_PATH => {
                if len != 5 && len != 6 {
                    return Err(CryptoError::Malformed);
                }
                let sid_arr: [u8; 4] = val[..4].try_into().map_err(|_| CryptoError::Malformed)?;
                let path = val[4];
                if path as usize >= MAX_PATHS {
                    return Err(CryptoError::InvalidPath);
                }
                let back = len == 6 && val[5] != 0;
                out.path_join = Some(PathJoin {
                    sid: u32::from_be_bytes(sid_arr),
                    path,
                    back,
                });
            }
            FIELD_HERE => {
                if len != 1 {
                    return Err(CryptoError::Malformed);
                }
                out.here = val[0] != 0;
            }
            FIELD_SPARE => {
                if !len.is_multiple_of(2) {
                    return Err(CryptoError::Malformed);
                }
                out.spare_ports.reserve(len / 2);
                for &chunk in val.as_chunks::<2>().0 {
                    out.spare_ports.push(u16::from_be_bytes(chunk));
                }
            }
            _ => {
                // Unknown TLV field types are skipped cleanly.
            }
        }
    }
    Ok(out)
}

fn init_supports_v2(versions: &[u8]) -> bool {
    if versions.len() == 2 {
        versions[0] <= VERSION && VERSION <= versions[1]
    } else {
        versions.contains(&VERSION)
    }
}

// ---------------------------------------------------------------------------
// Replay cache for handshake ephC
// ---------------------------------------------------------------------------

struct EphReplayCache {
    seen: HashMap<[u8; 32], i64>,
    fifo: VecDeque<([u8; 32], i64)>,
    ops_since_compact: usize,
}

impl EphReplayCache {
    fn new() -> Self {
        Self {
            seen: HashMap::new(),
            fifo: VecDeque::new(),
            ops_since_compact: 0,
        }
    }

    fn evict_expired_front(&mut self, now_secs: i64) {
        while let Some(&(key, ts)) = self.fifo.front() {
            if now_secs.saturating_sub(ts) <= REPLAY_TTL_SECS {
                break;
            }
            self.fifo.pop_front();
            if self.seen.get(&key) == Some(&ts) {
                self.seen.remove(&key);
            }
        }
    }

    fn check_and_insert(&mut self, eph_c: [u8; 32], now_secs: i64) -> bool {
        self.evict_expired_front(now_secs);
        self.ops_since_compact = self.ops_since_compact.wrapping_add(1);
        if self.ops_since_compact >= 4096 {
            self.ops_since_compact = 0;
            if self.fifo.len() > self.seen.len().saturating_mul(2) + 1024 {
                self.seen
                    .retain(|_, &mut ts| now_secs.saturating_sub(ts) <= REPLAY_TTL_SECS);
                self.fifo
                    .retain(|(k, ts)| self.seen.get(k) == Some(ts));
            }
        }

        if let Some(&seen_at) = self.seen.get(&eph_c) {
            if now_secs.saturating_sub(seen_at) <= REPLAY_TTL_SECS {
                return false;
            }
            self.seen.remove(&eph_c);
        }

        while self.seen.len() >= MAX_REPLAY_MAP_ENTRIES {
            if let Some((oldest_key, oldest_ts)) = self.fifo.pop_front() {
                if self.seen.get(&oldest_key) == Some(&oldest_ts) {
                    self.seen.remove(&oldest_key);
                    break;
                }
            } else {
                if let Some(any_key) = self.seen.keys().next().copied() {
                    self.seen.remove(&any_key);
                }
                break;
            }
        }

        self.seen.insert(eph_c, now_secs);
        self.fifo.push_back((eph_c, now_secs));
        true
    }
}

// ---------------------------------------------------------------------------
// Counter reconstruction & 8128-bit sliding replay window
// ---------------------------------------------------------------------------

pub fn reconstruct_num24(expected: u64, low24: u64) -> u64 {
    let expected = expected & NUM_MASK_56;
    let mut candidate = ((expected & !LOW24_MASK) | (low24 & LOW24_MASK)) as i64;
    let exp = expected as i64;
    let win = LOW24_WIN as i64;
    let half = LOW24_HALF as i64;
    if candidate <= exp - half && candidate + win <= NUM_MASK_56 as i64 {
        candidate += win;
    } else if candidate > exp + half && candidate >= win {
        candidate -= win;
    }
    (candidate as u64) & NUM_MASK_56
}

struct ReplayWindow {
    initialized: bool,
    max_num: u64,
    words: [u64; REPLAY_WORDS],
}

impl ReplayWindow {
    fn new() -> Self {
        Self {
            initialized: false,
            max_num: 0,
            words: [0u64; REPLAY_WORDS],
        }
    }

    fn next_expected(&self) -> u64 {
        if !self.initialized {
            0
        } else {
            (self.max_num + 1) & NUM_MASK_56
        }
    }

    fn check(&self, num: u64) -> bool {
        if !self.initialized || num > self.max_num {
            return true;
        }
        let diff = self.max_num - num;
        if diff >= REPLAY_WINDOW_BITS {
            return false;
        }
        let word = (diff / 64) as usize;
        let bit = diff % 64;
        (self.words[word] >> bit) & 1 == 0
    }

    fn accept(&mut self, num: u64) {
        if !self.initialized {
            self.initialized = true;
            self.max_num = num;
            self.words = [0u64; REPLAY_WORDS];
            self.words[0] = 1;
            return;
        }
        if num > self.max_num {
            let delta = num - self.max_num;
            if delta >= REPLAY_WINDOW_BITS {
                self.words = [0u64; REPLAY_WORDS];
            } else {
                let word_shift = (delta / 64) as usize;
                let bit_shift = (delta % 64) as u32;
                if bit_shift == 0 {
                    for i in (word_shift..REPLAY_WORDS).rev() {
                        self.words[i] = self.words[i - word_shift];
                    }
                    for i in 0..word_shift {
                        self.words[i] = 0;
                    }
                } else {
                    for i in (word_shift + 1..REPLAY_WORDS).rev() {
                        self.words[i] = (self.words[i - word_shift] << bit_shift)
                            | (self.words[i - word_shift - 1] >> (64 - bit_shift));
                    }
                    self.words[word_shift] = self.words[0] << bit_shift;
                    for i in 0..word_shift {
                        self.words[i] = 0;
                    }
                }
            }
            self.words[0] |= 1;
            self.max_num = num;
        } else {
            let diff = self.max_num - num;
            if diff < REPLAY_WINDOW_BITS {
                let word = (diff / 64) as usize;
                let bit = diff % 64;
                self.words[word] |= 1u64 << bit;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

struct PhaseState {
    tx_cipher: Aes256Gcm,
    rx_cipher: Aes256Gcm,
    tx_seq: [AtomicU64; MAX_PATHS],
    rx_win: [parking_lot::Mutex<ReplayWindow>; MAX_PATHS],
}

impl PhaseState {
    fn new(tx_key: &[u8; 32], rx_key: &[u8; 32]) -> Result<Box<Self>, CryptoError> {
        let tx_cipher = Aes256Gcm::new_from_slice(tx_key).map_err(|_| CryptoError::Kdf)?;
        let rx_cipher = Aes256Gcm::new_from_slice(rx_key).map_err(|_| CryptoError::Kdf)?;
        Ok(Box::new(Self {
            tx_cipher,
            rx_cipher,
            tx_seq: std::array::from_fn(|_| AtomicU64::new(0)),
            rx_win: std::array::from_fn(|_| parking_lot::Mutex::new(ReplayWindow::new())),
        }))
    }
}

pub struct Session {
    sid: u32,
    is_client: bool,
    caps: Caps,
    chain: [u8; 32],
    phase: [Option<Box<PhaseState>>; 2],
}

impl Drop for Session {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.chain);
        self.phase[0] = None;
        self.phase[1] = None;
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("sid", &self.sid)
            .field("is_client", &self.is_client)
            .field("caps", &self.caps)
            .field("upgraded", &self.upgraded())
            .field("has_phase0", &self.phase[0].is_some())
            .finish()
    }
}

impl Session {
    fn derive_new(
        sid: u32,
        is_client: bool,
        psk: &[u8; PSK_SIZE],
        dh: &[u8; 32],
        eph_c: &[u8; 32],
        eph_s: &[u8; 32],
        caps: Caps,
    ) -> Result<Self, CryptoError> {
        let mut prk = hkdf_extract(psk, dh);
        let mut transcript = Vec::with_capacity(65);
        transcript.extend_from_slice(eph_c);
        transcript.extend_from_slice(eph_s);
        transcript.push(VERSION);

        let mut info_c2s = Vec::with_capacity(19 + transcript.len());
        info_c2s.extend_from_slice(b"tsubasa key c2s v0|");
        info_c2s.extend_from_slice(&transcript);
        let mut c2s = hkdf_expand_32(&prk, &info_c2s)?;

        let mut info_s2c = Vec::with_capacity(19 + transcript.len());
        info_s2c.extend_from_slice(b"tsubasa key s2c v0|");
        info_s2c.extend_from_slice(&transcript);
        let mut s2c = hkdf_expand_32(&prk, &info_s2c)?;

        let mut info_chain = Vec::with_capacity(17 + transcript.len() + 8);
        info_chain.extend_from_slice(b"tsubasa chain v1|");
        info_chain.extend_from_slice(&transcript);
        info_chain.extend_from_slice(&caps.bits().to_le_bytes());
        let chain = hkdf_expand_32(&prk, &info_chain)?;
        zeroize_bytes(&mut prk);

        let (tx_key, rx_key) = if is_client { (&c2s, &s2c) } else { (&s2c, &c2s) };
        let phase0_res = PhaseState::new(tx_key, rx_key);
        zeroize_bytes(&mut c2s);
        zeroize_bytes(&mut s2c);
        let phase0 = phase0_res?;
        Ok(Self {
            sid,
            is_client,
            caps,
            chain,
            phase: [Some(phase0), None],
        })
    }

    pub fn id(&self) -> u32 {
        self.sid
    }

    pub fn caps(&self) -> Caps {
        self.caps
    }

    pub fn has(&self, cap: Caps) -> bool {
        self.caps.contains(cap)
    }

    pub fn header_len(&self) -> usize {
        if self.has(Caps::CAP_312) {
            SHORT_HEADER_SIZE
        } else {
            HEADER_SIZE
        }
    }

    pub fn upgraded(&self) -> bool {
        self.phase[1].is_some()
    }

    pub fn has_phase0(&self) -> bool {
        self.phase[0].is_some()
    }

    pub fn admit_frame_type(upgraded: bool, frame_type: u8) -> bool {
        upgraded || frame_type == TYPE_KEM
    }

    pub fn upgrade(&mut self, shared: &[u8], transcript: &[u8]) -> Result<(), CryptoError> {
        let mut prk = hkdf_extract(&self.chain, shared);
        let h: [u8; 32] = Sha256::digest(transcript).into();

        let mut info_c2s = Vec::with_capacity(22 + h.len());
        info_c2s.extend_from_slice(b"tsubasa key c2s pq v1|");
        info_c2s.extend_from_slice(&h);
        let mut c2s = hkdf_expand_32(&prk, &info_c2s)?;

        let mut info_s2c = Vec::with_capacity(22 + h.len());
        info_s2c.extend_from_slice(b"tsubasa key s2c pq v1|");
        info_s2c.extend_from_slice(&h);
        let mut s2c = hkdf_expand_32(&prk, &info_s2c)?;

        let mut info_chain = Vec::with_capacity(20 + h.len());
        info_chain.extend_from_slice(b"tsubasa chain pq v1|");
        info_chain.extend_from_slice(&h);
        let new_chain = hkdf_expand_32(&prk, &info_chain)?;
        zeroize_bytes(&mut prk);
        zeroize_bytes(&mut self.chain);
        self.chain = new_chain;

        let (tx_key, rx_key) = if self.is_client {
            (&c2s, &s2c)
        } else {
            (&s2c, &c2s)
        };
        let phase1_res = PhaseState::new(tx_key, rx_key);
        zeroize_bytes(&mut c2s);
        zeroize_bytes(&mut s2c);
        self.phase[1] = Some(phase1_res?);
        Ok(())
    }

    pub fn destroy_phase0(&mut self) {
        self.phase[0] = None;
    }

    pub fn seal_path(&self, path: u8, initial: bool, frame: &[u8]) -> (Vec<u8>, u64) {
        self.seal_path_into(path, initial, frame, 0)
    }

    /// Seals `frame` into a single pre-sized `Vec<u8>` with `prefix_space` zeroed leading bytes
    /// reserved for in-place outer wire wrapping (`QuicDataShaper::wrap_in_place` or
    /// `ShortObfuscator::wrap_in_place`), eliminating intermediate `ct` and `wire` allocations.
    pub fn seal_path_into(
        &self,
        path: u8,
        initial: bool,
        frame: &[u8],
        prefix_space: usize,
    ) -> (Vec<u8>, u64) {
        let p = path as usize;
        assert!(p < MAX_PATHS, "tsubasa path index out of range");
        let phase_idx = if initial || self.phase[1].is_none() {
            0usize
        } else {
            1usize
        };
        let state = self.phase[phase_idx]
            .as_deref()
            .expect("requested key phase is unavailable");
        let num = (state.tx_seq[p].fetch_add(1, Ordering::Relaxed) + 1) & NUM_MASK_56;
        self.seal_with_state(state, phase_idx as u8, path, num, frame, prefix_space)
    }

    #[cfg(test)]
    pub(crate) fn seal_path_num(
        &self,
        path: u8,
        initial: bool,
        num: u64,
        frame: &[u8],
    ) -> (Vec<u8>, u64) {
        let p = path as usize;
        assert!(p < MAX_PATHS, "tsubasa path index out of range");
        let phase_idx = if initial || self.phase[1].is_none() {
            0usize
        } else {
            1usize
        };
        let state = self.phase[phase_idx]
            .as_deref()
            .expect("requested key phase is unavailable");
        self.seal_with_state(state, phase_idx as u8, path, num & NUM_MASK_56, frame, 0)
    }

    fn seal_with_state(
        &self,
        state: &PhaseState,
        phase: u8,
        path: u8,
        num: u64,
        frame: &[u8],
        prefix_space: usize,
    ) -> (Vec<u8>, u64) {
        let counter = pack_counter(phase, path, num);
        let nonce = make_nonce(counter);
        let short = self.has(Caps::CAP_312);
        let hdr_len = if short { SHORT_HEADER_SIZE } else { HEADER_SIZE };
        let total = prefix_space + hdr_len + frame.len() + TAG_SIZE;
        let mut wire = Vec::with_capacity(total);
        if prefix_space > 0 {
            wire.resize(prefix_space, 0);
        }
        wire.extend_from_slice(&self.sid.to_be_bytes());
        if short {
            wire.push((counter >> 56) as u8);
            wire.push((counter >> 16) as u8);
            wire.push((counter >> 8) as u8);
            wire.push(counter as u8);
        } else {
            wire.extend_from_slice(&counter.to_be_bytes());
        }
        let body_off = prefix_space + hdr_len;
        wire.extend_from_slice(frame);
        let (head, body) = wire.split_at_mut(body_off);
        let aad = &head[prefix_space..body_off];
        let tag = state
            .tx_cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), aad, body)
            .expect("AES-256-GCM encryption cannot fail for valid UDP frame");
        wire.extend_from_slice(tag.as_slice());
        (wire, counter)
    }

    pub fn open_packet(&self, wire: &[u8]) -> Result<(Vec<u8>, PacketMeta), CryptoError> {
        let hdr_len = self.header_len();
        if wire.len() < hdr_len + TAG_SIZE {
            return Err(CryptoError::Malformed);
        }
        self.open_packet_parts(&wire[..hdr_len], &wire[hdr_len..])
    }

    pub fn open_packet_parts(
        &self,
        hdr: &[u8],
        ct_and_tag: &[u8],
    ) -> Result<(Vec<u8>, PacketMeta), CryptoError> {
        let short = self.has(Caps::CAP_312);
        let hdr_len = if short { SHORT_HEADER_SIZE } else { HEADER_SIZE };
        if hdr.len() != hdr_len || ct_and_tag.len() < TAG_SIZE {
            return Err(CryptoError::Malformed);
        }
        let sid = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        if sid != self.sid {
            return Err(CryptoError::Auth);
        }
        let tag_byte = hdr[4];
        let phase = (tag_byte >> 7) & 1;
        let path = tag_byte & 0x7f;
        let p = path as usize;
        if p >= MAX_PATHS {
            return Err(CryptoError::InvalidPath);
        }
        let phase_state = match self.phase[phase as usize].as_deref() {
            Some(s) => s,
            None if phase == 0 => return Err(CryptoError::Phase0Destroyed),
            None => return Err(CryptoError::NotUpgraded),
        };

        let num = {
            let win = phase_state.rx_win[p].lock();
            let n = if short {
                let low24 =
                    (u64::from(hdr[5]) << 16) | (u64::from(hdr[6]) << 8) | u64::from(hdr[7]);
                reconstruct_num24(win.next_expected(), low24)
            } else {
                let ctr_arr: [u8; 8] = hdr[4..12].try_into().map_err(|_| CryptoError::Malformed)?;
                u64::from_be_bytes(ctr_arr) & NUM_MASK_56
            };
            // Pre-check replay window before spending CPU on AEAD open.
            if !win.check(n) {
                return Err(CryptoError::Replay);
            }
            n
        };

        let counter = pack_counter(phase, path, num);
        let nonce = make_nonce(counter);
        let plain = phase_state
            .rx_cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: ct_and_tag,
                    aad: hdr,
                },
            )
            .map_err(|_| CryptoError::Auth)?;

        {
            let mut win = phase_state.rx_win[p].lock();
            if !win.check(num) {
                return Err(CryptoError::Replay);
            }
            win.accept(num);
        }

        let upgraded = phase == 1;
        if !upgraded && (plain.is_empty() || !Self::admit_frame_type(false, plain[0] & 0x3F)) {
            return Err(CryptoError::Phase0Forbidden);
        }

        Ok((
            plain,
            PacketMeta {
                sid,
                path,
                num,
                counter,
                upgraded,
            },
        ))
    }
}

// ---------------------------------------------------------------------------
// Standard 2-step handshake
// ---------------------------------------------------------------------------

pub struct Initiator {
    psk: [u8; PSK_SIZE],
    caps: Caps,
    eph_sk: StaticSecret,
    eph_pk: [u8; 32],
}

impl Drop for Initiator {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.psk);
    }
}

impl Initiator {
    pub fn start(psk: [u8; PSK_SIZE], caps: Caps) -> Result<(Self, Vec<u8>), CryptoError> {
        Self::start_at(psk, caps, unix_now_secs())
    }

    pub fn start_at(
        psk: [u8; PSK_SIZE],
        caps: Caps,
        now_secs: i64,
    ) -> Result<(Self, Vec<u8>), CryptoError> {
        let eph_sk = StaticSecret::from(rand_bytes::<32>());
        let eph_pk = PublicKey::from(&eph_sk).to_bytes();
        let nonce = rand_bytes::<NONCE_SIZE>();
        let fields = encode_fields(&[VERSION, VERSION], caps, None, None, &[])?;
        let min_total = 4 + 32 + NONCE_SIZE + 8 + fields.len() + TAG_SIZE;
        if min_total > HS_MAX {
            return Err(CryptoError::Malformed);
        }
        let target_total = uniform_hs_len(min_total);
        let pt_len = target_total - (4 + 32 + NONCE_SIZE + TAG_SIZE);
        let mut pt = vec![0u8; pt_len];
        pt[..8].copy_from_slice(&(now_secs as u64).to_be_bytes());
        pt[8..8 + fields.len()].copy_from_slice(&fields);

        let mut key = handshake_key(&psk, &eph_pk)?;
        let ct_res = aead_seal(&key, &nonce, &pt, &eph_pk);
        zeroize_bytes(&mut key);
        let ct = ct_res?;

        let mut msg = Vec::with_capacity(target_total);
        msg.extend_from_slice(&0u32.to_be_bytes());
        msg.extend_from_slice(&eph_pk);
        msg.extend_from_slice(&nonce);
        msg.extend_from_slice(&ct);
        Ok((
            Self {
                psk,
                caps,
                eph_sk,
                eph_pk,
            },
            msg,
        ))
    }

    pub fn finish(&self, resp: &[u8]) -> Result<Session, CryptoError> {
        self.finish_at(resp, unix_now_secs())
    }

    pub fn finish_at(&self, resp: &[u8], now_secs: i64) -> Result<Session, CryptoError> {
        if !(HS_PAD_TO..=HS_MAX).contains(&resp.len())
            || resp.len() < 32 + NONCE_SIZE + 8 + 4 + TAG_SIZE
        {
            return Err(CryptoError::Auth);
        }
        let eph_s: [u8; 32] = resp[..32].try_into().map_err(|_| CryptoError::Auth)?;
        let nonce: [u8; NONCE_SIZE] = resp[32..32 + NONCE_SIZE]
            .try_into()
            .map_err(|_| CryptoError::Auth)?;
        let ct = &resp[32 + NONCE_SIZE..];

        let mut bind = [0u8; 64];
        bind[..32].copy_from_slice(&self.eph_pk);
        bind[32..].copy_from_slice(&eph_s);
        let mut key = handshake_key(&self.psk, &bind)?;
        let pt_res = aead_open(&key, &nonce, ct, &eph_s);
        zeroize_bytes(&mut key);
        let pt = pt_res?;
        if pt.len() < 12 {
            return Err(CryptoError::Auth);
        }
        let ts = u64::from_be_bytes(pt[..8].try_into().map_err(|_| CryptoError::Auth)?);
        if !skew_ok(ts, now_secs) {
            return Err(CryptoError::Auth);
        }
        let sid = u32::from_be_bytes(pt[8..12].try_into().map_err(|_| CryptoError::Auth)?);
        if sid == 0 {
            return Err(CryptoError::Auth);
        }
        let fields = decode_fields(&pt[12..]).map_err(|_| CryptoError::Auth)?;
        if !fields.versions.contains(&VERSION) {
            return Err(CryptoError::Auth);
        }
        let negotiated = self.caps & fields.caps;
        let mut dh = x25519_dh(&self.eph_sk, &eph_s)?;
        let session_res =
            Session::derive_new(sid, true, &self.psk, &dh, &self.eph_pk, &eph_s, negotiated);
        zeroize_bytes(&mut dh);
        session_res
    }
}

pub struct MultiResponder {
    entries: Vec<PeerKeyEntry>,
    caps: Caps,
    replay: Mutex<EphReplayCache>,
}

impl MultiResponder {
    pub fn new(entries: Vec<PeerKeyEntry>, caps: Caps) -> Self {
        Self {
            entries,
            caps,
            replay: Mutex::new(EphReplayCache::new()),
        }
    }

    pub fn respond(&self, init: &[u8]) -> Result<(String, Session, Vec<u8>), CryptoError> {
        self.respond_at(init, unix_now_secs())
    }

    pub fn respond_at(
        &self,
        init: &[u8],
        now_secs: i64,
    ) -> Result<(String, Session, Vec<u8>), CryptoError> {
        if !(HS_PAD_TO..=HS_MAX).contains(&init.len())
            || init.len() < 4 + 32 + NONCE_SIZE + 8 + TAG_SIZE
        {
            return Err(CryptoError::Auth);
        }
        if init[..4] != [0, 0, 0, 0] {
            return Err(CryptoError::Auth);
        }
        let eph_c: [u8; 32] = init[4..36].try_into().map_err(|_| CryptoError::Auth)?;
        let nonce: [u8; NONCE_SIZE] = init[36..36 + NONCE_SIZE]
            .try_into()
            .map_err(|_| CryptoError::Auth)?;
        let ct = &init[36 + NONCE_SIZE..];

        let mut matched: Option<(&PeerKeyEntry, Vec<u8>)> = None;
        for entry in &self.entries {
            let Ok(mut key) = handshake_key(&entry.psk, &eph_c) else {
                continue;
            };
            let res = aead_open(&key, &nonce, ct, &eph_c);
            zeroize_bytes(&mut key);
            if let Ok(pt) = res {
                matched = Some((entry, pt));
                break;
            }
        }
        let (entry, pt) = matched.ok_or(CryptoError::Auth)?;
        if pt.len() < 8 {
            return Err(CryptoError::Auth);
        }
        let ts = u64::from_be_bytes(pt[..8].try_into().map_err(|_| CryptoError::Auth)?);
        if !skew_ok(ts, now_secs) {
            return Err(CryptoError::Auth);
        }
        let fields = decode_fields(&pt[8..]).map_err(|_| CryptoError::Auth)?;
        if !init_supports_v2(&fields.versions) {
            return Err(CryptoError::Auth);
        }

        let eph_s_sk = StaticSecret::from(rand_bytes::<32>());
        let eph_s = PublicKey::from(&eph_s_sk).to_bytes();
        let mut dh = x25519_dh(&eph_s_sk, &eph_c)?;

        if !self.replay.lock().unwrap().check_and_insert(eph_c, now_secs) {
            zeroize_bytes(&mut dh);
            return Err(CryptoError::Auth);
        }

        let sid = gen_nonzero_u32();
        let negotiated = self.caps & fields.caps;
        let resp_fields = encode_fields(&[VERSION], negotiated, None, None, &[])?;
        let min_total = 32 + NONCE_SIZE + 8 + 4 + resp_fields.len() + TAG_SIZE;
        if min_total > HS_MAX {
            zeroize_bytes(&mut dh);
            return Err(CryptoError::Malformed);
        }
        let target_total = uniform_hs_len(min_total);
        let resp_pt_len = target_total - (32 + NONCE_SIZE + TAG_SIZE);
        let mut resp_pt = vec![0u8; resp_pt_len];
        resp_pt[..8].copy_from_slice(&(now_secs as u64).to_be_bytes());
        resp_pt[8..12].copy_from_slice(&sid.to_be_bytes());
        resp_pt[12..12 + resp_fields.len()].copy_from_slice(&resp_fields);

        let mut bind = [0u8; 64];
        bind[..32].copy_from_slice(&eph_c);
        bind[32..].copy_from_slice(&eph_s);
        let mut resp_key = match handshake_key(&entry.psk, &bind) {
            Ok(k) => k,
            Err(e) => {
                zeroize_bytes(&mut dh);
                return Err(e);
            }
        };
        let resp_nonce = rand_bytes::<NONCE_SIZE>();
        let resp_ct_res = aead_seal(&resp_key, &resp_nonce, &resp_pt, &eph_s);
        zeroize_bytes(&mut resp_key);
        let resp_ct = match resp_ct_res {
            Ok(ct) => ct,
            Err(e) => {
                zeroize_bytes(&mut dh);
                return Err(e);
            }
        };

        let mut resp = Vec::with_capacity(target_total);
        resp.extend_from_slice(&eph_s);
        resp.extend_from_slice(&resp_nonce);
        resp.extend_from_slice(&resp_ct);

        let session_res =
            Session::derive_new(sid, false, &entry.psk, &dh, &eph_c, &eph_s, negotiated);
        zeroize_bytes(&mut dh);
        let session = session_res?;
        Ok((entry.binding_id.clone(), session, resp))
    }
}

// ---------------------------------------------------------------------------
// 1-RTT Hybrid PQ handshake
// ---------------------------------------------------------------------------

pub struct HybridInitiator {
    psk: [u8; PSK_SIZE],
    caps: Caps,
    eph_sk: StaticSecret,
    eph_pk: [u8; 32],
    kem_dk: Box<DecapsulationKey<MlKem768>>,
    kem_ek: Vec<u8>,
}

impl Drop for HybridInitiator {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.psk);
    }
}

impl HybridInitiator {
    pub fn new(
        psk: [u8; PSK_SIZE],
        caps: Caps,
        path_join: Option<PathJoin>,
    ) -> Result<(Self, HybridInit), CryptoError> {
        Self::new_at(psk, caps, path_join, unix_now_secs())
    }

    pub fn new_with_sealed_len(
        psk: [u8; PSK_SIZE],
        caps: Caps,
        path_join: Option<PathJoin>,
        sealed_len: usize,
    ) -> Result<(Self, HybridInit), CryptoError> {
        Self::new_at_with_sealed_len(psk, caps, path_join, unix_now_secs(), Some(sealed_len))
    }

    pub fn new_at(
        psk: [u8; PSK_SIZE],
        caps: Caps,
        path_join: Option<PathJoin>,
        now_secs: i64,
    ) -> Result<(Self, HybridInit), CryptoError> {
        Self::new_at_with_sealed_len(psk, caps, path_join, now_secs, None)
    }

    fn new_at_with_sealed_len(
        psk: [u8; PSK_SIZE],
        caps: Caps,
        path_join: Option<PathJoin>,
        now_secs: i64,
        sealed_len: Option<usize>,
    ) -> Result<(Self, HybridInit), CryptoError> {
        if let Some(pj) = path_join.as_ref() {
            if pj.path as usize >= MAX_PATHS {
                return Err(CryptoError::InvalidPath);
            }
        }
        let caps = caps | Caps::CAP_PQ;
        let eph_sk = StaticSecret::from(rand_bytes::<32>());
        let eph_pk = PublicKey::from(&eph_sk).to_bytes();
        let mut kem_seed = rand_bytes::<64>();
        let kem_dk = Box::new(DecapsulationKey::<MlKem768>::from_seed(kem_seed.into()));
        zeroize_bytes(&mut kem_seed);
        let kem_ek = kem_dk.encapsulation_key().to_bytes().as_slice().to_vec();

        let fields = encode_fields(&[VERSION, VERSION], caps, path_join.as_ref(), None, &[])?;
        let base_pt_len = 8 + fields.len() + HYBRID_MIN_PAD;
        let pt_len = match sealed_len {
            Some(target_sealed) => {
                let target_pt = target_sealed
                    .checked_sub(TAG_SIZE)
                    .ok_or(CryptoError::Malformed)?;
                if target_pt < base_pt_len {
                    return Err(CryptoError::Malformed);
                }
                target_pt
            }
            None => base_pt_len,
        };
        let mut pt = vec![0u8; pt_len];
        pt[..8].copy_from_slice(&(now_secs as u64).to_be_bytes());
        pt[8..8 + fields.len()].copy_from_slice(&fields);

        let nonce = rand_bytes::<NONCE_SIZE>();
        let mut aad = Vec::with_capacity(32 + kem_ek.len());
        aad.extend_from_slice(&eph_pk);
        aad.extend_from_slice(&kem_ek);

        let mut key = hybrid_init_key(&psk, &eph_pk)?;
        let sealed_res = aead_seal(&key, &nonce, &pt, &aad);
        zeroize_bytes(&mut key);
        let sealed = sealed_res?;
        debug_assert!(sealed.len() >= HYBRID_INIT_MIN_SEALED);

        let init = HybridInit {
            x25519: eph_pk,
            kem_key: kem_ek.clone(),
            nonce,
            sealed,
        };
        Ok((
            Self {
                psk,
                caps,
                eph_sk,
                eph_pk,
                kem_dk,
                kem_ek,
            },
            init,
        ))
    }

    pub fn finish(&self, reply: &HybridReply) -> Result<Session, CryptoError> {
        Ok(self.finish_with_meta(reply)?.0)
    }

    pub fn finish_with_meta(
        &self,
        reply: &HybridReply,
    ) -> Result<(Session, ReplyMeta), CryptoError> {
        self.finish_with_meta_at(reply, unix_now_secs())
    }

    pub fn finish_with_meta_at(
        &self,
        reply: &HybridReply,
        now_secs: i64,
    ) -> Result<(Session, ReplyMeta), CryptoError> {
        if reply.kem_cipher.len() != MLKEM768_CT_LEN
            || reply.sealed.len() < HYBRID_REPLY_MIN_SEALED
        {
            return Err(CryptoError::Auth);
        }
        let mut aad = Vec::with_capacity(32 + reply.kem_cipher.len());
        aad.extend_from_slice(&reply.x25519);
        aad.extend_from_slice(&reply.kem_cipher);

        let mut key = hybrid_reply_key(&self.psk, &self.eph_pk, &reply.x25519)?;
        let pt_res = aead_open(&key, &reply.nonce, &reply.sealed, &aad);
        zeroize_bytes(&mut key);
        let pt = pt_res?;
        if pt.len() < 12 {
            return Err(CryptoError::Auth);
        }
        let ts = u64::from_be_bytes(pt[..8].try_into().map_err(|_| CryptoError::Auth)?);
        if !skew_ok(ts, now_secs) {
            return Err(CryptoError::Auth);
        }
        let sid = u32::from_be_bytes(pt[8..12].try_into().map_err(|_| CryptoError::Auth)?);
        if sid == 0 {
            return Err(CryptoError::Auth);
        }
        let fields = decode_fields(&pt[12..]).map_err(|_| CryptoError::Auth)?;
        if !fields.versions.contains(&VERSION) {
            return Err(CryptoError::Auth);
        }

        let mut dh = x25519_dh(&self.eph_sk, &reply.x25519)?;
        let kem_shared = match self.kem_dk.decapsulate_slice(&reply.kem_cipher) {
            Ok(s) => s,
            Err(_) => {
                zeroize_bytes(&mut dh);
                return Err(CryptoError::Auth);
            }
        };

        let negotiated = (self.caps & fields.caps) | Caps::CAP_PQ;
        let session_res = Session::derive_new(
            sid,
            true,
            &self.psk,
            &dh,
            &self.eph_pk,
            &reply.x25519,
            negotiated,
        );
        zeroize_bytes(&mut dh);
        let mut session = session_res?;
        let mut transcript = Vec::with_capacity(18 + self.kem_ek.len() + reply.kem_cipher.len());
        transcript.extend_from_slice(b"tsubasa-hybrid-v1|");
        transcript.extend_from_slice(&self.kem_ek);
        transcript.extend_from_slice(&reply.kem_cipher);
        session.upgrade(kem_shared.as_slice(), &transcript)?;
        session.destroy_phase0();

        Ok((
            session,
            ReplyMeta {
                here: fields.here,
                spare_ports: fields.spare_ports,
            },
        ))
    }
}

pub struct HybridMultiResponder {
    entries: Vec<PeerKeyEntry>,
    caps: Caps,
    replay: Mutex<EphReplayCache>,
}

impl HybridMultiResponder {
    pub fn new(entries: Vec<PeerKeyEntry>, caps: Caps) -> Self {
        Self {
            entries,
            caps: caps | Caps::CAP_PQ,
            replay: Mutex::new(EphReplayCache::new()),
        }
    }

    pub fn respond(
        &self,
        init: &HybridInit,
    ) -> Result<(String, Session, Option<PathJoin>, HybridReply), CryptoError> {
        self.respond_at(init, unix_now_secs(), &[], |_, _| false)
    }

    pub fn respond_at(
        &self,
        init: &HybridInit,
        now_secs: i64,
        spare_ports: &[u16],
        path_exists: impl Fn(&str, u32) -> bool,
    ) -> Result<(String, Session, Option<PathJoin>, HybridReply), CryptoError> {
        self.respond_at_with_sealed_len(init, now_secs, spare_ports, None, path_exists)
    }

    pub fn respond_at_with_sealed_len(
        &self,
        init: &HybridInit,
        now_secs: i64,
        spare_ports: &[u16],
        reply_sealed_len: Option<usize>,
        path_exists: impl Fn(&str, u32) -> bool,
    ) -> Result<(String, Session, Option<PathJoin>, HybridReply), CryptoError> {
        if init.kem_key.len() != MLKEM768_EK_LEN || init.sealed.len() < HYBRID_INIT_MIN_SEALED {
            return Err(CryptoError::Auth);
        }
        if let Some(target_sealed) = reply_sealed_len {
            if target_sealed < HYBRID_REPLY_MIN_SEALED {
                return Err(CryptoError::Malformed);
            }
        }
        let mut aad = Vec::with_capacity(32 + init.kem_key.len());
        aad.extend_from_slice(&init.x25519);
        aad.extend_from_slice(&init.kem_key);

        let mut matched: Option<(&PeerKeyEntry, Vec<u8>)> = None;
        for entry in &self.entries {
            let Ok(mut key) = hybrid_init_key(&entry.psk, &init.x25519) else {
                continue;
            };
            let res = aead_open(&key, &init.nonce, &init.sealed, &aad);
            zeroize_bytes(&mut key);
            if let Ok(pt) = res {
                matched = Some((entry, pt));
                break;
            }
        }
        let (entry, pt) = matched.ok_or(CryptoError::Auth)?;
        if pt.len() < 8 {
            return Err(CryptoError::Auth);
        }
        let ts = u64::from_be_bytes(pt[..8].try_into().map_err(|_| CryptoError::Auth)?);
        if !skew_ok(ts, now_secs) {
            return Err(CryptoError::Auth);
        }
        let fields = decode_fields(&pt[8..]).map_err(|_| CryptoError::Auth)?;
        if !init_supports_v2(&fields.versions) {
            return Err(CryptoError::Auth);
        }

        let ek_arr: &[u8; MLKEM768_EK_LEN] = init
            .kem_key
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::Auth)?;
        let client_ek =
            EncapsulationKey::<MlKem768>::new(ek_arr.into()).map_err(|_| CryptoError::Auth)?;
        let eph_s_sk = StaticSecret::from(rand_bytes::<32>());
        let eph_s = PublicKey::from(&eph_s_sk).to_bytes();
        let mut dh = x25519_dh(&eph_s_sk, &init.x25519)?;

        if !self
            .replay
            .lock()
            .unwrap()
            .check_and_insert(init.x25519, now_secs)
        {
            zeroize_bytes(&mut dh);
            return Err(CryptoError::Auth);
        }

        let (ct, kem_shared) = client_ek.encapsulate();
        let kem_cipher = ct.as_slice().to_vec();

        let (sid, here_opt) = match fields.path_join.as_ref() {
            Some(pj) if pj.sid != 0 && path_exists(&entry.binding_id, pj.sid) => {
                (pj.sid, Some(true))
            }
            Some(_) => (gen_nonzero_u32(), Some(false)),
            None => (gen_nonzero_u32(), None),
        };

        let negotiated = (self.caps & fields.caps) | Caps::CAP_PQ;
        let mut reply_fields =
            match encode_fields(&[VERSION], negotiated, None, here_opt, spare_ports) {
                Ok(f) => f,
                Err(e) => {
                    zeroize_bytes(&mut dh);
                    return Err(e);
                }
            };
        let reply_pt_len = match reply_sealed_len {
            Some(target_sealed) => {
                let target_pt = target_sealed - TAG_SIZE;
                if 12 + reply_fields.len() > target_pt && !spare_ports.is_empty() {
                    // PROTOCOL.md §3.3: leave `spare` out where there is no room for it.
                    if let Ok(trimmed) = encode_fields(&[VERSION], negotiated, None, here_opt, &[])
                    {
                        reply_fields = trimmed;
                    }
                }
                if 12 + reply_fields.len() > target_pt {
                    zeroize_bytes(&mut dh);
                    return Err(CryptoError::Malformed);
                }
                target_pt
            }
            None => 12 + reply_fields.len() + HYBRID_MIN_PAD,
        };
        let mut reply_pt = vec![0u8; reply_pt_len];
        reply_pt[..8].copy_from_slice(&(now_secs as u64).to_be_bytes());
        reply_pt[8..12].copy_from_slice(&sid.to_be_bytes());
        reply_pt[12..12 + reply_fields.len()].copy_from_slice(&reply_fields);

        let reply_nonce = rand_bytes::<NONCE_SIZE>();
        let mut reply_aad = Vec::with_capacity(32 + kem_cipher.len());
        reply_aad.extend_from_slice(&eph_s);
        reply_aad.extend_from_slice(&kem_cipher);
        let mut reply_key = match hybrid_reply_key(&entry.psk, &init.x25519, &eph_s) {
            Ok(k) => k,
            Err(e) => {
                zeroize_bytes(&mut dh);
                return Err(e);
            }
        };
        let sealed_res = aead_seal(&reply_key, &reply_nonce, &reply_pt, &reply_aad);
        zeroize_bytes(&mut reply_key);
        let sealed = match sealed_res {
            Ok(s) => s,
            Err(e) => {
                zeroize_bytes(&mut dh);
                return Err(e);
            }
        };
        debug_assert!(sealed.len() >= HYBRID_REPLY_MIN_SEALED);

        let session_res = Session::derive_new(
            sid,
            false,
            &entry.psk,
            &dh,
            &init.x25519,
            &eph_s,
            negotiated,
        );
        zeroize_bytes(&mut dh);
        let mut session = session_res?;
        let mut transcript = Vec::with_capacity(18 + init.kem_key.len() + kem_cipher.len());
        transcript.extend_from_slice(b"tsubasa-hybrid-v1|");
        transcript.extend_from_slice(&init.kem_key);
        transcript.extend_from_slice(&kem_cipher);
        session.upgrade(kem_shared.as_slice(), &transcript)?;
        session.destroy_phase0();

        let reply = HybridReply {
            x25519: eph_s,
            kem_cipher,
            nonce: reply_nonce,
            sealed,
        };
        Ok((entry.binding_id.clone(), session, fields.path_join, reply))
    }
}

// ---------------------------------------------------------------------------
// PROTOCOL.md §6 + §5.5 GF(256) coding for TYPE_KEM (0x0E) 1-flight upgrade
// ---------------------------------------------------------------------------

const fn build_gf_tables() -> ([u8; 512], [u8; 256]) {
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

const GF_TABLES: ([u8; 512], [u8; 256]) = build_gf_tables();

#[inline]
fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF_TABLES.0[GF_TABLES.1[a as usize] as usize + GF_TABLES.1[b as usize] as usize]
    }
}

#[inline]
fn gf_inv(a: u8) -> u8 {
    debug_assert_ne!(a, 0);
    GF_TABLES.0[255 - GF_TABLES.1[a as usize] as usize]
}

fn kem_repair_coeffs(seed: u32, k: usize) -> Vec<u8> {
    // PROTOCOL.md §5.5: xorshift64 from (seed << 1) | 1, low byte (0 mapped to 1).
    let mut s = (u64::from(seed) << 1) | 1;
    let mut coeffs = Vec::with_capacity(k);
    for _ in 0..k {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        let c = (s & 0xff) as u8;
        coeffs.push(if c == 0 { 1 } else { c });
    }
    coeffs
}

fn pad_kem_frame_to_handshake_range(mut frame: Vec<u8>) -> Vec<u8> {
    let min_pkt = SHORT_HEADER_SIZE + frame.len() + TAG_SIZE;
    let target_pkt = uniform_hs_len(min_pkt);
    let target_frame_len = target_pkt - (SHORT_HEADER_SIZE + TAG_SIZE);
    frame.resize(target_frame_len, 0);
    frame
}

fn row_is_independent(basis: &mut [Option<Vec<u8>>], mut row: Vec<u8>) -> bool {
    let k = basis.len();
    for p in 0..k {
        let factor = row[p];
        if factor == 0 {
            continue;
        }
        if let Some(ref prow) = basis[p] {
            for j in 0..k {
                row[j] ^= gf_mul(factor, prow[j]);
            }
        }
    }
    let Some(col) = (0..k).find(|&c| row[c] != 0) else {
        return false;
    };
    let inv = gf_inv(row[col]);
    for cell in row.iter_mut().take(k) {
        *cell = gf_mul(*cell, inv);
    }
    for slot in basis.iter_mut().flatten() {
        let f = slot[col];
        if f != 0 {
            for (dst, &r) in slot.iter_mut().zip(row.iter()).take(k) {
                *dst ^= gf_mul(f, r);
            }
        }
    }
    basis[col] = Some(row);
    true
}

fn encode_kem_frames(source_kind: u8, repair_kind: u8, payload: &[u8], k: usize) -> Vec<Vec<u8>> {
    let mut padded = vec![0u8; k * KEM_PIECE_LEN];
    padded[..payload.len()].copy_from_slice(payload);

    let extra_repairs = (rand_bytes::<1>()[0] as usize) % (KEM_EXTRA_REPAIRS_MAX + 1);
    let num_repairs = k + extra_repairs;
    let mut frames = Vec::with_capacity(k + num_repairs);

    // Source frames: kind = 1 (EK) or 3 (CT), index = 0..k, seed = 0, length = 89.
    for idx in 0..k {
        let mut frame = Vec::with_capacity(HS_MAX - SHORT_HEADER_SIZE - TAG_SIZE);
        frame.push(TYPE_KEM);
        frame.push(source_kind);
        frame.push(k as u8);
        frame.push(idx as u8);
        frame.extend_from_slice(&0u32.to_be_bytes());
        frame.push(KEM_PIECE_LEN as u8);
        let start = idx * KEM_PIECE_LEN;
        frame.extend_from_slice(&padded[start..start + KEM_PIECE_LEN]);
        frames.push(pad_kem_frame_to_handshake_range(frame));
    }

    // Build 91-byte symbols `u16_be(89) || source[89]` per PROTOCOL.md §5.5 / §6.
    let mut symbols = Vec::with_capacity(k);
    for j in 0..k {
        let mut sym = [0u8; KEM_SYMBOL_LEN];
        sym[..2].copy_from_slice(&(KEM_PIECE_LEN as u16).to_be_bytes());
        sym[2..].copy_from_slice(&padded[j * KEM_PIECE_LEN..(j + 1) * KEM_PIECE_LEN]);
        symbols.push(sym);
    }

    // Repair frames: kind = 2 (EK) or 4 (CT), length = 91, seed drawn afresh per repair
    // (ensuring the first `k` repairs span full rank `k` over GF(256)).
    let mut repair_basis: Vec<Option<Vec<u8>>> = vec![None; k];
    let mut used_seeds: Vec<u32> = Vec::with_capacity(num_repairs);
    for r_idx in 0..num_repairs {
        let (seed, coeffs) = loop {
            let cand = gen_nonzero_u32();
            if used_seeds.contains(&cand) {
                continue;
            }
            let c = kem_repair_coeffs(cand, k);
            if r_idx >= k || row_is_independent(&mut repair_basis, c.clone()) {
                used_seeds.push(cand);
                break (cand, c);
            }
        };
        let mut coded = [0u8; KEM_SYMBOL_LEN];
        for (j, &coeff) in coeffs.iter().enumerate() {
            for (dst, &s) in coded.iter_mut().zip(symbols[j].iter()) {
                *dst ^= gf_mul(coeff, s);
            }
        }
        let mut frame = Vec::with_capacity(HS_MAX - SHORT_HEADER_SIZE - TAG_SIZE);
        frame.push(TYPE_KEM);
        frame.push(repair_kind);
        frame.push(k as u8);
        frame.push(r_idx as u8);
        frame.extend_from_slice(&seed.to_be_bytes());
        frame.push(KEM_SYMBOL_LEN as u8);
        frame.extend_from_slice(&coded);
        frames.push(pad_kem_frame_to_handshake_range(frame));
    }

    frames
}

struct KemCollector {
    source_kind: u8,
    repair_kind: u8,
    expected_k: usize,
    total_len: usize,
    pivots: Vec<Option<(Vec<u8>, [u8; KEM_SYMBOL_LEN])>>,
    rank: usize,
}

impl KemCollector {
    fn new(source_kind: u8, repair_kind: u8, expected_k: usize, total_len: usize) -> Self {
        Self {
            source_kind,
            repair_kind,
            expected_k,
            total_len,
            pivots: vec![None; expected_k],
            rank: 0,
        }
    }

    fn ingest(&mut self, frame: &[u8]) -> Result<Option<Vec<u8>>, CryptoError> {
        if frame.len() < KEM_HEADER_LEN + KEM_PIECE_LEN
            || frame.len() > HS_MAX
            || (frame[0] & 0x3f) != TYPE_KEM
        {
            return Err(CryptoError::Malformed);
        }
        let kind = frame[1];
        let k = frame[2] as usize;
        let idx = frame[3] as usize;
        let seed = u32::from_be_bytes([frame[4], frame[5], frame[6], frame[7]]);
        let data_len = frame[8] as usize;
        if k != self.expected_k || KEM_HEADER_LEN + data_len > frame.len() {
            return Err(CryptoError::Malformed);
        }

        let (mut row, mut sym) = if kind == self.source_kind {
            if idx >= k || data_len != KEM_PIECE_LEN {
                return Err(CryptoError::Malformed);
            }
            let mut r = vec![0u8; k];
            r[idx] = 1;
            let mut s = [0u8; KEM_SYMBOL_LEN];
            s[..2].copy_from_slice(&(KEM_PIECE_LEN as u16).to_be_bytes());
            s[2..].copy_from_slice(&frame[KEM_HEADER_LEN..KEM_HEADER_LEN + KEM_PIECE_LEN]);
            (r, s)
        } else if kind == self.repair_kind {
            if data_len != KEM_SYMBOL_LEN {
                return Err(CryptoError::Malformed);
            }
            let r = kem_repair_coeffs(seed, k);
            let mut s = [0u8; KEM_SYMBOL_LEN];
            s.copy_from_slice(&frame[KEM_HEADER_LEN..KEM_HEADER_LEN + KEM_SYMBOL_LEN]);
            (r, s)
        } else {
            return Err(CryptoError::Malformed);
        };

        // Incremental RREF Gaussian elimination over GF(256) (eliminating all existing pivots
        // regardless of whether their column index is below or above the new pivot column).
        for p in 0..k {
            let factor = row[p];
            if factor == 0 {
                continue;
            }
            if let Some((ref prow, ref psym)) = self.pivots[p] {
                for j in 0..k {
                    row[j] ^= gf_mul(factor, prow[j]);
                }
                for (d, &s) in sym.iter_mut().zip(psym.iter()) {
                    *d ^= gf_mul(factor, s);
                }
            }
        }
        let Some(col) = (0..k).find(|&c| row[c] != 0) else {
            return Ok(None);
        };
        let inv = gf_inv(row[col]);
        for cell in row.iter_mut().take(k) {
            *cell = gf_mul(*cell, inv);
        }
        for b in sym.iter_mut() {
            *b = gf_mul(*b, inv);
        }
        for slot in self.pivots.iter_mut().flatten() {
            let f = slot.0[col];
            if f != 0 {
                for (dst, &r) in slot.0.iter_mut().zip(row.iter()).take(k) {
                    *dst ^= gf_mul(f, r);
                }
                for (d, &s) in slot.1.iter_mut().zip(sym.iter()) {
                    *d ^= gf_mul(f, s);
                }
            }
        }
        self.pivots[col] = Some((row, sym));
        self.rank += 1;

        if self.rank < k {
            return Ok(None);
        }

        let mut out = Vec::with_capacity(k * KEM_PIECE_LEN);
        for slot in &self.pivots {
            let Some((_, ref s)) = slot else {
                return Err(CryptoError::Kem("incomplete KEM basis".to_string()));
            };
            let sym_len = u16::from_be_bytes([s[0], s[1]]) as usize;
            if sym_len != KEM_PIECE_LEN {
                return Err(CryptoError::Kem("corrupted KEM symbol length".to_string()));
            }
            out.extend_from_slice(&s[2..2 + KEM_PIECE_LEN]);
        }
        out.truncate(self.total_len);
        Ok(Some(out))
    }
}

enum KemRole {
    Initiator {
        dk: Box<DecapsulationKey<MlKem768>>,
        ek: Vec<u8>,
    },
    Responder,
}

pub struct KemUpgradeExchange {
    role: KemRole,
    collector: KemCollector,
    done: bool,
}

impl KemUpgradeExchange {
    pub fn new_initiator() -> (Self, Vec<Vec<u8>>) {
        let mut kem_seed = rand_bytes::<64>();
        let dk = Box::new(DecapsulationKey::<MlKem768>::from_seed(kem_seed.into()));
        zeroize_bytes(&mut kem_seed);
        let ek = dk.encapsulation_key().to_bytes().as_slice().to_vec();
        let frames = encode_kem_frames(KEM_KIND_EK_SOURCE, KEM_KIND_EK_REPAIR, &ek, KEM_EK_K);
        (
            Self {
                role: KemRole::Initiator { dk, ek },
                collector: KemCollector::new(
                    KEM_KIND_CT_SOURCE,
                    KEM_KIND_CT_REPAIR,
                    KEM_CT_K,
                    MLKEM768_CT_LEN,
                ),
                done: false,
            },
            frames,
        )
    }

    pub fn new_responder() -> Self {
        Self {
            role: KemRole::Responder,
            collector: KemCollector::new(
                KEM_KIND_EK_SOURCE,
                KEM_KIND_EK_REPAIR,
                KEM_EK_K,
                MLKEM768_EK_LEN,
            ),
            done: false,
        }
    }

    pub fn ingest(&mut self, frame: &[u8]) -> Result<KemStep, CryptoError> {
        if self.done {
            return Ok(KemStep::NeedMore);
        }
        let Some(assembled) = self.collector.ingest(frame)? else {
            return Ok(KemStep::NeedMore);
        };
        self.done = true;
        match &self.role {
            KemRole::Responder => {
                let ek_arr: &[u8; MLKEM768_EK_LEN] = assembled
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::Kem("invalid ek length".to_string()))?;
                let ek = EncapsulationKey::<MlKem768>::new(ek_arr.into())
                    .map_err(|_| CryptoError::Kem("invalid ML-KEM-768 ek".to_string()))?;
                let (ct, ss) = ek.encapsulate();
                let ct_bytes = ct.as_slice().to_vec();
                let frames =
                    encode_kem_frames(KEM_KIND_CT_SOURCE, KEM_KIND_CT_REPAIR, &ct_bytes, KEM_CT_K);
                let mut transcript = Vec::with_capacity(assembled.len() + ct_bytes.len());
                transcript.extend_from_slice(&assembled);
                transcript.extend_from_slice(&ct_bytes);
                let mut shared = [0u8; 32];
                shared.copy_from_slice(ss.as_slice());
                Ok(KemStep::Reply {
                    frames,
                    shared: KemShared(shared),
                    transcript,
                })
            }
            KemRole::Initiator { dk, ek } => {
                let ss = dk
                    .decapsulate_slice(&assembled)
                    .map_err(|_| CryptoError::Kem("ML-KEM-768 decapsulation failed".to_string()))?;
                let mut transcript = Vec::with_capacity(ek.len() + assembled.len());
                transcript.extend_from_slice(ek);
                transcript.extend_from_slice(&assembled);
                let mut shared = [0u8; 32];
                shared.copy_from_slice(ss.as_slice());
                Ok(KemStep::Ready {
                    shared: KemShared(shared),
                    transcript,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2id_matches_upstream_vector() {
        assert_eq!(
            hex::encode(derive_base_psk_sync("correct horse battery staple")),
            "8399691072253d01966fddf6e7a364238da74e0d49f9415531ba12dea590ef75"
        );
        assert_eq!(
            hex::encode(derive_base_psk_sync("")),
            "907a115508b7acec14018bb840ec9cde066b1182a99971c0a05e1c9f3f6e713b"
        );
    }

    #[tokio::test]
    async fn binding_psk_isolation_and_lru_cache() {
        let pw = "veilink-cache-test-password";
        let before = cache_compute_count_for(pw);
        let base1 = derive_base_psk_cached(pw).await.expect("first derive");
        let after_first = cache_compute_count_for(pw);
        let base2 = derive_base_psk_cached(pw).await.expect("cached derive");
        let after_second = cache_compute_count_for(pw);

        assert_eq!(base1, base2);
        assert_eq!(after_first, before + 1);
        assert_eq!(after_second, after_first);

        let psk_a = derive_binding_psk(&base1, "11111111-1111-1111-1111-111111111111");
        let psk_b = derive_binding_psk(&base1, "22222222-2222-2222-2222-222222222222");
        assert_ne!(psk_a, psk_b);
        assert_eq!(
            psk_a,
            derive_binding_psk(&base1, "11111111-1111-1111-1111-111111111111")
        );
    }

    #[test]
    fn standard_handshake_kem_upgrade_and_phase0_gate() {
        let base = [0x42u8; PSK_SIZE];
        let psk_a = derive_binding_psk(&base, "bind-a");
        let psk_b = derive_binding_psk(&base, "bind-b");
        let psk_c = derive_binding_psk(&base, "bind-c");
        let wrong_psk = [0x99u8; PSK_SIZE];
        let caps = Caps::CAP_PQ | Caps::CAP_STREAM | Caps::CAP_DATAGRAM | Caps::CAP_312;

        let responder = MultiResponder::new(
            vec![
                PeerKeyEntry {
                    binding_id: "bind-a".to_string(),
                    psk: psk_a,
                },
                PeerKeyEntry {
                    binding_id: "bind-b".to_string(),
                    psk: psk_b,
                },
                PeerKeyEntry {
                    binding_id: "bind-c".to_string(),
                    psk: psk_c,
                },
            ],
            caps,
        );

        let (init, init_msg) = Initiator::start(psk_b, caps).expect("init");
        assert!((HS_PAD_TO..=HS_MAX).contains(&init_msg.len()));
        assert_eq!(&init_msg[..4], &[0, 0, 0, 0]);

        let (matched_id, mut srv, resp_msg) = responder.respond(&init_msg).expect("respond");
        assert_eq!(matched_id, "bind-b");
        assert!((HS_PAD_TO..=HS_MAX).contains(&resp_msg.len()));
        assert_ne!(srv.id(), 0);

        // Replayed ephC must be rejected.
        assert_eq!(responder.respond(&init_msg).unwrap_err(), CryptoError::Auth);

        // Timestamp outside |ts - now| > 120s must be rejected.
        let now = unix_now_secs();
        let (_stale_init, stale_msg) =
            Initiator::start_at(psk_b, caps, now - MAX_SKEW_SECS - 5).expect("stale init");
        assert_eq!(responder.respond_at(&stale_msg, now).unwrap_err(), CryptoError::Auth);

        // Wrong PSK must be rejected.
        let (_bad_init, bad_msg) = Initiator::start(wrong_psk, caps).expect("bad init");
        assert_eq!(responder.respond(&bad_msg).unwrap_err(), CryptoError::Auth);

        let mut cli = init.finish(&resp_msg).expect("finish");
        assert_eq!(cli.id(), srv.id());
        assert!(!cli.upgraded());
        assert!(!srv.upgraded());

        // Phase 0 gate must reject non-KEM frames such as TypeStream (0x0F) and TypeData (0x01).
        assert!(Session::admit_frame_type(false, TYPE_KEM));
        assert!(!Session::admit_frame_type(false, TYPE_STREAM));
        assert!(!Session::admit_frame_type(false, TYPE_DATA));
        assert!(Session::admit_frame_type(true, TYPE_STREAM));
        assert!(Session::admit_frame_type(true, TYPE_DATA));

        let (bad_stream_pkt, _) = cli.seal_path(0, true, &[TYPE_STREAM, 1, 2, 3]);
        assert_eq!(
            srv.open_packet(&bad_stream_pkt).unwrap_err(),
            CryptoError::Phase0Forbidden
        );
        let (bad_data_pkt, _) = cli.seal_path(0, true, &[TYPE_DATA, 4, 5, 6]);
        assert_eq!(
            srv.open_packet(&bad_data_pkt).unwrap_err(),
            CryptoError::Phase0Forbidden
        );

        // KEM upgrade over Phase 0 dropping 3 pieces in each direction.
        let (mut kem_cli, ek_frames) = KemUpgradeExchange::new_initiator();
        let mut kem_srv = KemUpgradeExchange::new_responder();
        let mut srv_reply_frames = None;
        for (i, frame) in ek_frames.iter().enumerate() {
            if matches!(i, 1 | 5 | 9) {
                continue;
            }
            let (wire, _) = cli.seal_path(0, true, frame);
            let (plain, meta) = srv.open_packet(&wire).expect("open kem ek");
            assert!(!meta.upgraded);
            match kem_srv.ingest(&plain).expect("srv ingest") {
                KemStep::NeedMore => {}
                KemStep::Reply {
                    frames,
                    shared,
                    transcript,
                } => {
                    srv.upgrade(&shared, &transcript).expect("srv upgrade");
                    srv_reply_frames = Some(frames);
                }
                KemStep::Ready { .. } => panic!("responder should emit Reply"),
            }
        }
        let ct_frames = srv_reply_frames.expect("responder should complete with 3 drops");
        for (i, frame) in ct_frames.iter().enumerate() {
            if matches!(i, 0 | 4 | 11) {
                continue;
            }
            let (wire, _) = srv.seal_path(0, true, frame);
            let (plain, meta) = cli.open_packet(&wire).expect("open kem ct");
            assert!(!meta.upgraded);
            match kem_cli.ingest(&plain).expect("cli ingest") {
                KemStep::NeedMore => {}
                KemStep::Ready { shared, transcript } => {
                    cli.upgrade(&shared, &transcript).expect("cli upgrade");
                }
                KemStep::Reply { .. } => panic!("initiator should emit Ready"),
            }
        }

        assert!(cli.upgraded());
        assert!(srv.upgraded());

        // Phase 1 packets set bit 63 and allow TypeStream / TypeData.
        let (stream_pkt, counter) = cli.seal_path(2, false, &[TYPE_STREAM, 0xaa, 0xbb]);
        assert_ne!(counter & (1u64 << 63), 0);
        let (plain, meta) = srv.open_packet(&stream_pkt).expect("open phase 1 stream");
        assert!(meta.upgraded);
        assert_eq!(meta.path, 2);
        assert_eq!(plain, vec![TYPE_STREAM, 0xaa, 0xbb]);

        // Phase 0 non-KEM frames remain rejected even after upgrade.
        let (late_bad_p0, _) = cli.seal_path(0, true, &[TYPE_STREAM, 9, 9]);
        assert_eq!(
            srv.open_packet(&late_bad_p0).unwrap_err(),
            CryptoError::Phase0Forbidden
        );
    }

    #[test]
    fn hybrid_1rtt_handshake_destroys_phase0() {
        let base = [0x11u8; PSK_SIZE];
        let psk_a = derive_binding_psk(&base, "hy-a");
        let psk_b = derive_binding_psk(&base, "hy-b");
        let caps = Caps::CAP_STREAM | Caps::CAP_DATAGRAM | Caps::CAP_312 | Caps::CAP_BACK;

        let responder = HybridMultiResponder::new(
            vec![
                PeerKeyEntry {
                    binding_id: "hy-a".to_string(),
                    psk: psk_a,
                },
                PeerKeyEntry {
                    binding_id: "hy-b".to_string(),
                    psk: psk_b,
                },
            ],
            caps,
        );

        let (init, hi) = HybridInitiator::new(psk_a, caps, None).expect("hybrid init");
        assert_eq!(hi.kem_key.len(), MLKEM768_EK_LEN);
        assert!(hi.sealed.len() >= 40);

        let (binding_id, srv, path_join, reply) = responder.respond(&hi).expect("hybrid reply");
        assert_eq!(binding_id, "hy-a");
        assert!(path_join.is_none());
        assert_eq!(reply.kem_cipher.len(), MLKEM768_CT_LEN);
        assert!(reply.sealed.len() >= 44);
        assert!(srv.upgraded());
        assert!(!srv.has_phase0());

        let cli = init.finish(&reply).expect("hybrid finish");
        assert_eq!(cli.id(), srv.id());
        assert!(cli.upgraded());
        assert!(!cli.has_phase0());

        let (pkt, counter) = cli.seal_path(1, false, &[TYPE_STREAM, 1, 2, 3, 4]);
        assert_ne!(counter & (1u64 << 63), 0);
        let (plain, meta) = srv.open_packet(&pkt).expect("open hybrid pkt");
        assert!(meta.upgraded);
        assert_eq!(plain, vec![TYPE_STREAM, 1, 2, 3, 4]);

        // PathJoin preserves existing session ID and signals `here = true`.
        let join = PathJoin {
            sid: srv.id(),
            path: 3,
            back: true,
        };
        let (join_init, join_hi) =
            HybridInitiator::new(psk_a, caps, Some(join.clone())).expect("path join init");
        let now = unix_now_secs();
        let (j_bind, j_srv, parsed_join, j_reply) = responder
            .respond_at(&join_hi, now, &[4444, 4445], |b, sid| {
                b == "hy-a" && sid == srv.id()
            })
            .expect("path join reply");
        assert_eq!(j_bind, "hy-a");
        assert_eq!(parsed_join, Some(join));
        assert_eq!(j_srv.id(), srv.id());
        let (_j_cli, meta) = join_init.finish_with_meta(&j_reply).expect("path join finish");
        assert!(meta.here);
        assert_eq!(meta.spare_ports, vec![4444, 4445]);
    }

    #[test]
    fn short_header_counter_recovery_and_8128_replay_window() {
        let base = [0x77u8; PSK_SIZE];
        let psk = derive_binding_psk(&base, "cap312");
        let caps = Caps::CAP_PQ | Caps::CAP_STREAM | Caps::CAP_312;

        let responder = HybridMultiResponder::new(
            vec![PeerKeyEntry {
                binding_id: "cap312".to_string(),
                psk,
            }],
            caps,
        );
        let (init, hi) = HybridInitiator::new(psk, caps, None).expect("init");
        let (_, srv, _, reply) = responder.respond(&hi).expect("reply");
        let cli = init.finish(&reply).expect("finish");

        // Forged packet with counter = 1_000_000 fails AEAD and does NOT advance replay window.
        let (mut forged, _) = cli.seal_path_num(0, false, 1_000_000, &[TYPE_DATA, 0xde]);
        let last = forged.len() - 1;
        forged[last] ^= 0x01;
        assert_eq!(srv.open_packet(&forged).unwrap_err(), CryptoError::Auth);

        let (pkt1, _) = cli.seal_path_num(0, false, 1, &[TYPE_DATA, 1]);
        assert_eq!(srv.open_packet(&pkt1).expect("pkt 1").1.num, 1);

        // Duplicate counter returns Replay.
        assert_eq!(srv.open_packet(&pkt1).unwrap_err(), CryptoError::Replay);

        // Packets reordered 500 positions deep (<= 8128) all open.
        let (pkt502, _) = cli.seal_path_num(0, false, 502, &[TYPE_DATA, 2]);
        assert_eq!(srv.open_packet(&pkt502).expect("pkt 502").1.num, 502);
        for num in (2..=501).rev() {
            let (pkt, _) = cli.seal_path_num(0, false, num, &[TYPE_DATA, (num & 0xff) as u8]);
            let (_, meta) = srv.open_packet(&pkt).expect("reordered pkt");
            assert_eq!(meta.num, num);
        }

        // Exact window boundary: advance to 10_000; 10_000 - 8127 opens, 10_000 - 8128 rejected.
        let (pkt_hi, _) = cli.seal_path_num(0, false, 10_000, &[TYPE_DATA, 3]);
        assert_eq!(srv.open_packet(&pkt_hi).expect("pkt 10000").1.num, 10_000);
        let (pkt_edge_ok, _) = cli.seal_path_num(0, false, 10_000 - 8127, &[TYPE_DATA, 4]);
        assert_eq!(
            srv.open_packet(&pkt_edge_ok).expect("edge ok").1.num,
            10_000 - 8127
        );
        let (pkt_edge_old, _) = cli.seal_path_num(0, false, 10_000 - 8128, &[TYPE_DATA, 5]);
        assert_eq!(
            srv.open_packet(&pkt_edge_old).unwrap_err(),
            CryptoError::Replay
        );

        // Cap312 24-bit wrap across 1 << 24 boundary reconstructs full 56-bit packet number.
        let wrap_base = (1u64 << 24) - 2;
        assert_eq!(reconstruct_num24(wrap_base, 3), (1u64 << 24) + 3);
        assert_eq!(reconstruct_num24((1u64 << 24) + 3, wrap_base), wrap_base);

        let (pkt_pre, _) = cli.seal_path_num(1, false, wrap_base, &[TYPE_DATA, 0x10]);
        let (pkt_post, _) = cli.seal_path_num(1, false, (1u64 << 24) + 3, &[TYPE_DATA, 0x11]);
        let (pkt_late, _) = cli.seal_path_num(1, false, (1u64 << 24) - 1, &[TYPE_DATA, 0x12]);

        assert_eq!(srv.open_packet(&pkt_pre).expect("pre wrap").1.num, wrap_base);
        assert_eq!(
            srv.open_packet(&pkt_post).expect("post wrap").1.num,
            (1u64 << 24) + 3
        );
        assert_eq!(
            srv.open_packet(&pkt_late).expect("late pre wrap").1.num,
            (1u64 << 24) - 1
        );
    }

    #[test]
    fn path_join_rejects_out_of_range_path_ids() {
        let psk = [0x33u8; PSK_SIZE];
        let caps = Caps::CAP_PQ | Caps::CAP_STREAM | Caps::CAP_312;

        // Initiator rejects path >= MAX_PATHS (16).
        for bad_path in [MAX_PATHS as u8, 255] {
            let res = HybridInitiator::new(
                psk,
                caps,
                Some(PathJoin {
                    sid: 42,
                    path: bad_path,
                    back: false,
                }),
            );
            assert!(matches!(res, Err(CryptoError::InvalidPath)));

            // Raw TLV encoder rejects invalid path.
            assert_eq!(
                encode_fields(
                    &[VERSION, VERSION],
                    caps,
                    Some(&PathJoin {
                        sid: 42,
                        path: bad_path,
                        back: true,
                    }),
                    None,
                    &[],
                )
                .unwrap_err(),
                CryptoError::InvalidPath
            );

            // Raw TLV decoder rejects invalid path bytes.
            let mut raw = vec![
                FIELD_VERSIONS,
                2,
                VERSION,
                VERSION,
                FIELD_CAPS,
                8,
            ];
            raw.extend_from_slice(&caps.bits().to_le_bytes());
            raw.extend_from_slice(&[FIELD_PATH, 5]);
            raw.extend_from_slice(&42u32.to_be_bytes());
            raw.push(bad_path);
            raw.push(0x00);
            assert!(matches!(
                decode_fields(&raw),
                Err(CryptoError::InvalidPath)
            ));

            // Responder rejects forged/peer HybridInit containing path >= MAX_PATHS with Auth.
            let now = unix_now_secs();
            let eph_sk = StaticSecret::from(rand_bytes::<32>());
            let eph_pk = PublicKey::from(&eph_sk).to_bytes();
            let mut kem_seed = rand_bytes::<64>();
            let kem_dk = DecapsulationKey::<MlKem768>::from_seed(kem_seed.into());
            zeroize_bytes(&mut kem_seed);
            let kem_ek = kem_dk.encapsulation_key().to_bytes().as_slice().to_vec();

            let mut pt = vec![0u8; 8 + raw.len() + HYBRID_MIN_PAD];
            pt[..8].copy_from_slice(&(now as u64).to_be_bytes());
            pt[8..8 + raw.len()].copy_from_slice(&raw);
            let nonce = rand_bytes::<NONCE_SIZE>();
            let mut aad = Vec::with_capacity(32 + kem_ek.len());
            aad.extend_from_slice(&eph_pk);
            aad.extend_from_slice(&kem_ek);
            let mut key = hybrid_init_key(&psk, &eph_pk).expect("init key");
            let sealed = aead_seal(&key, &nonce, &pt, &aad).expect("seal");
            zeroize_bytes(&mut key);

            let responder = HybridMultiResponder::new(
                vec![PeerKeyEntry {
                    binding_id: "b".to_string(),
                    psk,
                }],
                caps,
            );
            let hi = HybridInit {
                x25519: eph_pk,
                kem_key: kem_ek,
                nonce,
                sealed,
            };
            assert_eq!(responder.respond_at(&hi, now, &[], |_, _| false).unwrap_err(), CryptoError::Auth);
        }
    }

    #[test]
    fn zeroize_helper_and_phase0_destruction_enforced() {
        // Confirm `zeroize` feature wired Drop into Aes256Gcm and StaticSecret.
        assert!(std::mem::needs_drop::<Aes256Gcm>());
        assert!(std::mem::needs_drop::<StaticSecret>());
        assert!(std::mem::needs_drop::<KemShared>());

        let mut buf32 = [0xA5u8; 32];
        zeroize_bytes(&mut buf32);
        assert_eq!(buf32, [0u8; 32]);

        let mut buf64 = [0x5Au8; 64];
        zeroize_bytes(&mut buf64);
        assert_eq!(buf64, [0u8; 64]);

        // Phase 0 destruction drops PhaseState and blocks all Phase 0 packets; upgrade rotates chain.
        let psk = [0x22u8; PSK_SIZE];
        let caps = Caps::CAP_PQ | Caps::CAP_STREAM | Caps::CAP_312;
        let responder = MultiResponder::new(
            vec![PeerKeyEntry {
                binding_id: "z".to_string(),
                psk,
            }],
            caps,
        );
        let (init, init_msg) = Initiator::start(psk, caps).expect("init");
        let (_, mut srv, resp_msg) = responder.respond(&init_msg).expect("respond");
        let cli = init.finish(&resp_msg).expect("finish");
        let (p0_pkt, _) = cli.seal_path(0, true, &[TYPE_KEM, 1, 2, 3]);
        let initial_chain = srv.chain;
        assert!(srv.has_phase0());

        srv.upgrade(&[0x77u8; 32], b"transcript").expect("upgrade");
        assert_ne!(srv.chain, initial_chain);
        assert_ne!(srv.chain, [0u8; 32]);

        srv.destroy_phase0();
        assert!(!srv.has_phase0());
        assert_eq!(
            srv.open_packet(&p0_pkt).unwrap_err(),
            CryptoError::Phase0Destroyed
        );
    }

    #[test]
    fn reconstruct_num24_masks_high_counter_bits() {
        // Passing a full 64-bit packed counter (phase=1 in bit 63, path=5 in bits 56..62)
        // must mask off the top 8 bits before signed wraparound reconstruction.
        let packed_expected = (1u64 << 63) | (5u64 << 56) | 0x0012_3456;
        assert_eq!(
            reconstruct_num24(packed_expected, 0x12_3457),
            0x0012_3457,
            "high phase/path bits in expected must never corrupt 56-bit packet number reconstruction"
        );
        let packed_near_wrap = (1u64 << 63) | 0x00FF_FFFE;
        assert_eq!(reconstruct_num24(packed_near_wrap, 0x00_0001), 0x0100_0001);
    }

    #[test]
    fn kem_frames_align_with_protocol_v2_kinds_symbols_and_128_280_wire_padding() {
        use std::collections::HashSet;

        let (mut kem_cli, ek_frames) = KemUpgradeExchange::new_initiator();
        assert!(
            (2 * KEM_EK_K..=2 * KEM_EK_K + 4).contains(&ek_frames.len()),
            "unexpected EK flight count {}",
            ek_frames.len()
        );

        let mut ek_wire_lens = HashSet::new();
        for (i, f) in ek_frames.iter().enumerate() {
            assert_eq!(f[0], TYPE_KEM);
            let inner_pkt_len = SHORT_HEADER_SIZE + f.len() + TAG_SIZE;
            assert!(
                (HS_PAD_TO..=HS_MAX).contains(&inner_pkt_len),
                "EK frame {i} inner packet len {inner_pkt_len} outside 128..=280"
            );
            ek_wire_lens.insert(inner_pkt_len);
            assert_eq!(f[2] as usize, KEM_EK_K);
            if i < KEM_EK_K {
                assert_eq!(f[1], 1, "EK source frame must use kind=1");
                assert_eq!(f[3] as usize, i);
                assert_eq!(f[8] as usize, KEM_PIECE_LEN);
                assert!(f[KEM_HEADER_LEN + KEM_PIECE_LEN..].iter().all(|&b| b == 0));
            } else {
                assert_eq!(f[1], 2, "EK repair frame must use kind=2");
                assert_eq!(f[8] as usize, KEM_PIECE_LEN + 2);
                assert!(f[KEM_HEADER_LEN + KEM_PIECE_LEN + 2..].iter().all(|&b| b == 0));
            }
        }
        assert!(
            ek_wire_lens.len() >= 4,
            "KEM packet lengths must be randomized across 128..=280, got {ek_wire_lens:?}"
        );

        // Decode EK using ONLY repair frames (drop all 14 kind=1 source frames!).
        let mut kem_srv = KemUpgradeExchange::new_responder();
        let mut reply_step = None;
        for f in ek_frames.iter().skip(KEM_EK_K) {
            match kem_srv.ingest(f).expect("ingest EK repair") {
                KemStep::NeedMore => {}
                step @ KemStep::Reply { .. } => {
                    reply_step = Some(step);
                    break;
                }
                KemStep::Ready { .. } => panic!("unexpected Ready from responder"),
            }
        }
        let Some(KemStep::Reply {
            frames: ct_frames,
            shared: srv_shared,
            transcript: srv_tr,
        }) = reply_step
        else {
            panic!("responder failed to reconstruct EK from kind=2 repair frames");
        };
        assert!(
            (2 * KEM_CT_K..=2 * KEM_CT_K + 4).contains(&ct_frames.len()),
            "unexpected CT flight count {}",
            ct_frames.len()
        );
        for (i, f) in ct_frames.iter().enumerate() {
            let inner_pkt_len = SHORT_HEADER_SIZE + f.len() + TAG_SIZE;
            assert!((HS_PAD_TO..=HS_MAX).contains(&inner_pkt_len));
            if i < KEM_CT_K {
                assert_eq!(f[1], 3, "CT source frame must use kind=3");
                assert_eq!(f[8] as usize, KEM_PIECE_LEN);
            } else {
                assert_eq!(f[1], 4, "CT repair frame must use kind=4");
                assert_eq!(f[8] as usize, KEM_PIECE_LEN + 2);
            }
        }

        // Drop 10 of 13 CT source frames and recover via kind=4 repairs.
        let mut cli_ready = None;
        for (i, f) in ct_frames.iter().enumerate() {
            if (0..10).contains(&i) {
                continue;
            }
            match kem_cli.ingest(f).expect("ingest CT") {
                KemStep::NeedMore => {}
                step @ KemStep::Ready { .. } => {
                    cli_ready = Some(step);
                    break;
                }
                KemStep::Reply { .. } => panic!("unexpected Reply from initiator"),
            }
        }
        let Some(KemStep::Ready {
            shared: cli_shared,
            transcript: cli_tr,
        }) = cli_ready
        else {
            panic!("initiator failed to reconstruct CT from mixed kind=3/4 frames");
        };
        assert_eq!(&*cli_shared, &*srv_shared);
        assert_eq!(cli_tr, srv_tr);

        // Verify HybridMultiResponder::respond_at_with_sealed_len pads reply inside AEAD.
        let psk = [0x66u8; PSK_SIZE];
        let caps = Caps::CAP_PQ | Caps::CAP_STREAM | Caps::CAP_312 | Caps::CAP_ELSEWHERE;
        let responder = HybridMultiResponder::new(
            vec![PeerKeyEntry {
                binding_id: "pad-test".to_string(),
                psk,
            }],
            caps,
        );
        let (hi_state, hi_msg) = HybridInitiator::new(psk, caps, None).expect("hi");
        let (_, srv_s, _, padded_reply) = responder
            .respond_at_with_sealed_len(&hi_msg, unix_now_secs(), &[9001, 9002], Some(1153), |_, _| false)
            .expect("respond padded");
        assert_eq!(padded_reply.sealed.len(), 1153);
        let (cli_s, meta) = hi_state.finish_with_meta(&padded_reply).expect("finish padded");
        assert_eq!(cli_s.id(), srv_s.id());
        assert_eq!(meta.spare_ports, vec![9001, 9002]);
    }
}
