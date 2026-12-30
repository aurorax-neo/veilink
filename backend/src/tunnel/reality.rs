use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{EncapsulationKey, MlKem768};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use parking_lot::Mutex;
use rand::RngCore;
use ring::aead::{
    Aad as RingAad, LessSafeKey, Nonce as RingNonce, Tag as RingTag, UnboundKey, AES_128_GCM,
    AES_256_GCM, CHACHA20_POLY1305,
};
use sha2::{Digest, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use x25519_dalek::{PublicKey, StaticSecret};

use super::reality_hello::{
    build_client_hello, build_client_hello_with_cert_compression, patch_session_id,
    rebuild_client_hello_for_hrr, BuiltClientHello, CertCompressionMode, FingerprintProfile,
};
use super::BoxStream;

type HmacSha512 = Hmac<Sha512>;
type HmacSha256 = Hmac<Sha256>;
type HmacSha384 = Hmac<Sha384>;

const MAX_TLS_CIPHERTEXT_LEN: usize = 16384 + 256;
const MAX_HANDSHAKE_BUFFER: usize = 65536;
/// Xray-core REALITY certificate ML-DSA-65 extension OID `{0, 0}` (`06 01 00`).
const OID_MLDSA65_REALITY: [u8; 3] = [0x06, 0x01, 0x00];
const OID_MLDSA65_LEGACY: [u8; 11] =
    [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];

#[derive(Clone, Debug)]
pub struct RealityClientConfig {
    pub server_name: String,
    pub public_key: [u8; 32],
    pub short_id: Vec<u8>,
    pub fingerprint: String,
    pub alpn: Vec<String>,
    pub mldsa65_verify: String,
    pub spider_x: String,
    pub spider_y: Vec<u64>,
}

#[derive(Clone)]
pub struct RealityServerConfig {
    pub private_key: [u8; 32],
    pub short_ids: Vec<(Vec<u8>, usize)>,
    pub server_names: Vec<String>,
    pub dest: String,
    pub max_time_diff_ms: u64,
    pub mldsa65_seed: String,
    pub replay_cache: Arc<RealityReplayCache>,
}

impl RealityServerConfig {
    pub fn post_handshake_lens_fresh(&self, key: &RealityMirrorKey, max_age: Duration) -> bool {
        self.replay_cache.post_handshake_lens_fresh(key, max_age)
    }
}

struct ReplayCacheInner {
    seen: HashMap<[u8; 32], Instant>,
    order: VecDeque<([u8; 32], Instant)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RealityMirrorKey {
    pub dest: String,
    pub sni: String,
    pub alpn: String,
    pub has_pq: bool,
    pub psk_dhe_ke: bool,
}

impl RealityMirrorKey {
    pub fn new(dest: &str, sni: &str, alpn: &[String], has_pq: bool, psk_dhe_ke: bool) -> Self {
        Self {
            dest: dest.trim().to_string(),
            sni: sni.trim().to_ascii_lowercase(),
            alpn: alpn.join(","),
            has_pq,
            psk_dhe_ke,
        }
    }
}

pub struct RealityReplayCache {
    inner: Mutex<ReplayCacheInner>,
    dest_flights: Mutex<HashMap<RealityMirrorKey, (MirroredDestFlight, Instant)>>,
    post_handshake_lens: Mutex<HashMap<RealityMirrorKey, (Vec<usize>, Instant)>>,
}

impl Default for RealityReplayCache {
    fn default() -> Self {
        Self::new()
    }
}

impl RealityReplayCache {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(ReplayCacheInner {
                seen: HashMap::new(),
                order: VecDeque::new(),
            }),
            dest_flights: Mutex::new(HashMap::new()),
            post_handshake_lens: Mutex::new(HashMap::new()),
        }
    }

    fn get_mirrored_flight(
        &self,
        key: &RealityMirrorKey,
        offered_ciphers: &[u16],
    ) -> Option<MirroredDestFlight> {
        let now = Instant::now();
        let mut g = self.dest_flights.lock();
        if let Some((f, ts)) = g.get(key) {
            if now.saturating_duration_since(*ts) < Duration::from_secs(300)
                && offered_ciphers.contains(&f.cipher.id())
            {
                return Some(f.clone());
            }
        }
        if g.len() > 64 {
            g.retain(|_, (_, ts)| now.saturating_duration_since(*ts) < Duration::from_secs(300));
        }
        None
    }

    fn put_mirrored_flight(&self, key: RealityMirrorKey, flight: MirroredDestFlight) {
        self.dest_flights
            .lock()
            .insert(key, (flight, Instant::now()));
    }

    fn get_post_handshake_lens_at(
        &self,
        key: &RealityMirrorKey,
        now: Instant,
    ) -> Option<Vec<usize>> {
        let mut g = self.post_handshake_lens.lock();
        if let Some((lens, ts)) = g.get(key) {
            if now.saturating_duration_since(*ts) < Duration::from_secs(1800) {
                return Some(lens.clone());
            }
        }
        if g.len() > 64 {
            g.retain(|_, (_, ts)| now.saturating_duration_since(*ts) < Duration::from_secs(1800));
        }
        None
    }

    pub fn get_post_handshake_lens(&self, key: &RealityMirrorKey) -> Option<Vec<usize>> {
        self.get_post_handshake_lens_at(key, Instant::now())
    }

    fn post_handshake_lens_fresh_at(
        &self,
        key: &RealityMirrorKey,
        max_age: Duration,
        now: Instant,
    ) -> bool {
        let g = self.post_handshake_lens.lock();
        g.get(key)
            .is_some_and(|(_, ts)| now.saturating_duration_since(*ts) < max_age)
    }

    pub fn post_handshake_lens_fresh(&self, key: &RealityMirrorKey, max_age: Duration) -> bool {
        self.post_handshake_lens_fresh_at(key, max_age, Instant::now())
    }

    pub fn put_post_handshake_lens(&self, key: RealityMirrorKey, lens: Vec<usize>) {
        self.post_handshake_lens
            .lock()
            .insert(key, (lens, Instant::now()));
    }

    pub fn check_and_insert(&self, sid: [u8; 32], ttl: Duration) -> bool {
        let now = Instant::now();
        let mut guard = self.inner.lock();
        while let Some(&(front_sid, front_exp)) = guard.order.front() {
            if front_exp > now && guard.seen.len() < 16384 {
                break;
            }
            guard.order.pop_front();
            if guard.seen.get(&front_sid) == Some(&front_exp) {
                guard.seen.remove(&front_sid);
            }
        }
        if let Some(&exp) = guard.seen.get(&sid) {
            if exp > now {
                return false;
            }
        }
        let exp = now + ttl;
        guard.seen.insert(sid, exp);
        guard.order.push_back((sid, exp));
        if guard.order.len() > 32768 {
            let seen_ref = &guard.seen;
            let mut filtered = VecDeque::with_capacity(seen_ref.len());
            for &(k, e) in &guard.order {
                if seen_ref.get(&k) == Some(&e) {
                    filtered.push_back((k, e));
                }
            }
            guard.order = filtered;
        }
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tls13Cipher {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Tls13Cipher {
    fn from_id(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    fn id(self) -> u16 {
        match self {
            Self::Aes128GcmSha256 => 0x1301,
            Self::Aes256GcmSha384 => 0x1302,
            Self::ChaCha20Poly1305Sha256 => 0x1303,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 => 32,
            Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn hash_len(self) -> usize {
        match self {
            Self::Aes256GcmSha384 => 48,
            _ => 32,
        }
    }

    fn empty_hash(self) -> Vec<u8> {
        match self {
            Self::Aes256GcmSha384 => Sha384::digest([]).to_vec(),
            _ => Sha256::digest([]).to_vec(),
        }
    }
}

struct CipherKey {
    key: LessSafeKey,
}

impl CipherKey {
    fn new(cipher: Tls13Cipher, key: &[u8]) -> io::Result<Self> {
        let alg = match cipher {
            Tls13Cipher::Aes128GcmSha256 => &AES_128_GCM,
            Tls13Cipher::Aes256GcmSha384 => &AES_256_GCM,
            Tls13Cipher::ChaCha20Poly1305Sha256 => &CHACHA20_POLY1305,
        };
        let unbound = UnboundKey::new(alg, key)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "AEAD key length"))?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
        })
    }

    fn seal_in_place(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut [u8]) -> io::Result<[u8; 16]> {
        let tag = self
            .key
            .seal_in_place_separate_tag(
                RingNonce::assume_unique_for_key(*nonce),
                RingAad::from(aad),
                buf,
            )
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "AEAD encrypt"))?;
        let mut out = [0u8; 16];
        out.copy_from_slice(tag.as_ref());
        Ok(out)
    }

    fn open_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag_bytes: &[u8; 16],
    ) -> io::Result<()> {
        self.key
            .open_in_place_separate_tag(
                RingNonce::assume_unique_for_key(*nonce),
                RingAad::from(aad),
                RingTag::from(*tag_bytes),
                buf,
                0..,
            )
            .map(|_| ())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "AEAD decrypt"))
    }
}

struct TrafficCipher {
    key: CipherKey,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficCipher {
    fn from_traffic_secret(cipher: Tls13Cipher, secret: &[u8]) -> io::Result<Self> {
        let key_bytes = hkdf_expand_label(cipher, secret, b"key", b"", cipher.key_len());
        let iv_vec = hkdf_expand_label(cipher, secret, b"iv", b"", 12);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec);
        let key = CipherKey::new(cipher, &key_bytes)?;
        Ok(Self { key, iv, seq: 0 })
    }

    fn next_nonce(&mut self) -> io::Result<[u8; 12]> {
        if self.seq == u64::MAX {
            return Err(io::Error::other("TLS record sequence overflow"));
        }
        let mut nonce = self.iv;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        self.seq += 1;
        Ok(nonce)
    }

    fn seal_record(&mut self, inner_content_type: u8, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let mut record = Vec::with_capacity(5 + plaintext.len() + 17);
        self.seal_record_into(&mut record, inner_content_type, plaintext)?;
        Ok(record)
    }

    fn seal_record_into(
        &mut self,
        out: &mut Vec<u8>,
        inner_content_type: u8,
        plaintext: &[u8],
    ) -> io::Result<()> {
        self.seal_record_padded_into(out, inner_content_type, plaintext, 0)
    }

    fn seal_record_padded_into(
        &mut self,
        out: &mut Vec<u8>,
        inner_content_type: u8,
        plaintext: &[u8],
        zero_pad_len: usize,
    ) -> io::Result<()> {
        let encrypted_len = plaintext
            .len()
            .saturating_add(1)
            .saturating_add(zero_pad_len)
            .saturating_add(16);
        if encrypted_len > MAX_TLS_CIPHERTEXT_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TLS plaintext too large",
            ));
        }
        let aad = [
            0x17u8,
            0x03,
            0x03,
            ((encrypted_len >> 8) & 0xff) as u8,
            (encrypted_len & 0xff) as u8,
        ];
        out.reserve(5 + encrypted_len);
        out.extend_from_slice(&aad);
        let body_start = out.len();
        out.extend_from_slice(plaintext);
        out.push(inner_content_type);
        if zero_pad_len > 0 {
            out.resize(out.len() + zero_pad_len, 0);
        }
        let nonce = self.next_nonce()?;
        let tag = self.key.seal_in_place(&nonce, &aad, &mut out[body_start..])?;
        out.extend_from_slice(&tag);
        Ok(())
    }

    fn open_record(&mut self, header: &[u8; 5], ciphertext: &[u8]) -> io::Result<(u8, Vec<u8>)> {
        let mut buf = ciphertext.to_vec();
        let (content_type, plain_len) = self.open_record_in_place(header, &mut buf)?;
        buf.truncate(plain_len);
        Ok((content_type, buf))
    }

    fn open_record_in_place(
        &mut self,
        header: &[u8; 5],
        ciphertext: &mut [u8],
    ) -> io::Result<(u8, usize)> {
        if ciphertext.len() < 17 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS record ciphertext too short",
            ));
        }
        let body_len = ciphertext.len() - 16;
        let (body, tag_slice) = ciphertext.split_at_mut(body_len);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(tag_slice);
        let nonce = self.next_nonce()?;
        self.key.open_in_place(&nonce, header, body, &tag)?;
        let mut end = body_len;
        while end > 0 && body[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS inner plaintext missing content type",
            ));
        }
        let content_type = body[end - 1];
        Ok((content_type, end - 1))
    }
}

fn hkdf_extract(cipher: Tls13Cipher, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    match cipher {
        Tls13Cipher::Aes256GcmSha384 => {
            let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
            prk.to_vec()
        }
        _ => {
            let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
            prk.to_vec()
        }
    }
}

fn hkdf_expand_label(
    cipher: Tls13Cipher,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Vec<u8> {
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    let mut out = vec![0u8; len];
    match cipher {
        Tls13Cipher::Aes256GcmSha384 => {
            let hk = Hkdf::<Sha384>::from_prk(secret).expect("valid PRK len");
            hk.expand(&info, &mut out).expect("valid HKDF expand len");
        }
        _ => {
            let hk = Hkdf::<Sha256>::from_prk(secret).expect("valid PRK len");
            hk.expand(&info, &mut out).expect("valid HKDF expand len");
        }
    }
    out
}

fn derive_secret(cipher: Tls13Cipher, secret: &[u8], label: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
    hkdf_expand_label(cipher, secret, label, transcript_hash, cipher.hash_len())
}

struct Transcript {
    sha256: Sha256,
    sha384: Sha384,
    cipher: Option<Tls13Cipher>,
}

impl Transcript {
    fn new() -> Self {
        Self {
            sha256: Sha256::new(),
            sha384: Sha384::new(),
            cipher: None,
        }
    }

    fn set_cipher(&mut self, c: Tls13Cipher) {
        self.cipher = Some(c);
    }

    fn update(&mut self, data: &[u8]) {
        self.sha256.update(data);
        self.sha384.update(data);
    }

    fn current_hash(&self) -> Vec<u8> {
        match self.cipher.unwrap_or(Tls13Cipher::Aes128GcmSha256) {
            Tls13Cipher::Aes256GcmSha384 => self.sha384.clone().finalize().to_vec(),
            _ => self.sha256.clone().finalize().to_vec(),
        }
    }
}

struct KeySchedule {
    cipher: Tls13Cipher,
    handshake_secret: Vec<u8>,
    client_handshake_traffic_secret: Vec<u8>,
    server_handshake_traffic_secret: Vec<u8>,
}

impl KeySchedule {
    fn compute(cipher: Tls13Cipher, shared_secret: &[u8], hello_hash: &[u8]) -> Self {
        let zero = vec![0u8; cipher.hash_len()];
        let early_secret = hkdf_extract(cipher, &zero, &zero);
        let derived_0 = derive_secret(cipher, &early_secret, b"derived", &cipher.empty_hash());
        let handshake_secret = hkdf_extract(cipher, &derived_0, shared_secret);
        let c_hs = derive_secret(cipher, &handshake_secret, b"c hs traffic", hello_hash);
        let s_hs = derive_secret(cipher, &handshake_secret, b"s hs traffic", hello_hash);
        Self {
            cipher,
            handshake_secret,
            client_handshake_traffic_secret: c_hs,
            server_handshake_traffic_secret: s_hs,
        }
    }

    fn compute_app_secrets(&self, server_finished_hash: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let zero = vec![0u8; self.cipher.hash_len()];
        let derived_1 = derive_secret(
            self.cipher,
            &self.handshake_secret,
            b"derived",
            &self.cipher.empty_hash(),
        );
        let master_secret = hkdf_extract(self.cipher, &derived_1, &zero);
        let c_ap = derive_secret(
            self.cipher,
            &master_secret,
            b"c ap traffic",
            server_finished_hash,
        );
        let s_ap = derive_secret(
            self.cipher,
            &master_secret,
            b"s ap traffic",
            server_finished_hash,
        );
        (c_ap, s_ap)
    }
}

fn compute_finished_verify_data(
    cipher: Tls13Cipher,
    base_key: &[u8],
    transcript_hash: &[u8],
) -> Vec<u8> {
    let finished_key = hkdf_expand_label(cipher, base_key, b"finished", b"", cipher.hash_len());
    match cipher {
        Tls13Cipher::Aes256GcmSha384 => {
            let mut mac = <HmacSha384 as Mac>::new_from_slice(&finished_key).expect("HMAC key");
            mac.update(transcript_hash);
            mac.finalize().into_bytes().to_vec()
        }
        _ => {
            let mut mac = <HmacSha256 as Mac>::new_from_slice(&finished_key).expect("HMAC key");
            mac.update(transcript_hash);
            mac.finalize().into_bytes().to_vec()
        }
    }
}

fn derive_reality_auth_key(shared: &[u8; 32], salt20: &[u8]) -> io::Result<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt20), shared);
    let mut auth_key = [0u8; 32];
    hk.expand(b"REALITY", &mut auth_key)
        .map_err(|_| io::Error::other("HKDF expand failed"))?;
    Ok(auth_key)
}

fn encrypt_reality_session_id(
    auth_key: &[u8; 32],
    nonce12: &[u8],
    plaintext16: &[u8; 16],
    aad: &[u8],
) -> io::Result<[u8; 32]> {
    let unbound = UnboundKey::new(&AES_256_GCM, auth_key)
        .map_err(|_| io::Error::other("AES-GCM key failed"))?;
    let cipher = LessSafeKey::new(unbound);
    let mut n = [0u8; 12];
    n.copy_from_slice(&nonce12[..12]);
    let mut buf = *plaintext16;
    let tag = cipher
        .seal_in_place_separate_tag(
            RingNonce::assume_unique_for_key(n),
            RingAad::from(aad),
            &mut buf,
        )
        .map_err(|_| io::Error::other("AES-GCM encrypt failed"))?;
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&buf);
    out[16..].copy_from_slice(tag.as_ref());
    Ok(out)
}

fn decrypt_reality_session_id(
    auth_key: &[u8; 32],
    nonce12: &[u8],
    ciphertext32: &[u8; 32],
    aad: &[u8],
) -> io::Result<[u8; 16]> {
    let unbound = UnboundKey::new(&AES_256_GCM, auth_key)
        .map_err(|_| io::Error::other("AES-GCM key failed"))?;
    let cipher = LessSafeKey::new(unbound);
    let mut n = [0u8; 12];
    n.copy_from_slice(&nonce12[..12]);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&ciphertext32[16..]);
    let mut buf = [0u8; 16];
    buf.copy_from_slice(&ciphertext32[..16]);
    if cipher
        .open_in_place_separate_tag(
            RingNonce::assume_unique_for_key(n),
            RingAad::from(aad),
            RingTag::from(tag),
            &mut buf,
            0..,
        )
        .is_ok()
    {
        return Ok(buf);
    }
    buf.copy_from_slice(&ciphertext32[..16]);
    cipher
        .open_in_place_separate_tag(
            RingNonce::assume_unique_for_key(n),
            RingAad::empty(),
            RingTag::from(tag),
            &mut buf,
            0..,
        )
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "invalid reality session_id"))?;
    Ok(buf)
}

async fn read_tls_record<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> io::Result<([u8; 5], Vec<u8>)> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).await?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > MAX_TLS_CIPHERTEXT_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("TLS record length {} exceeds limit", len),
        ));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    Ok((header, body))
}

#[allow(clippy::enum_variant_names)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum ServerHsStage {
    ExpectEncryptedExtensions,
    ExpectCertOrCertReq,
    ExpectCert,
    ExpectCertVerify,
    ExpectFinished,
}

async fn read_exact_buffered<S: AsyncRead + Unpin>(
    stream: &mut S,
    pre_buf: &mut Vec<u8>,
    pre_pos: &mut usize,
    out: &mut [u8],
) -> io::Result<()> {
    let avail = pre_buf.len().saturating_sub(*pre_pos);
    let from_pre = avail.min(out.len());
    if from_pre > 0 {
        out[..from_pre].copy_from_slice(&pre_buf[*pre_pos..*pre_pos + from_pre]);
        *pre_pos += from_pre;
        if *pre_pos >= pre_buf.len() {
            pre_buf.clear();
            *pre_pos = 0;
        }
    }
    if from_pre < out.len() {
        stream.read_exact(&mut out[from_pre..]).await?;
    }
    Ok(())
}

async fn read_tls_record_buffered<S: AsyncRead + Unpin>(
    stream: &mut S,
    pre_buf: &mut Vec<u8>,
    pre_pos: &mut usize,
) -> io::Result<([u8; 5], Vec<u8>)> {
    let mut header = [0u8; 5];
    read_exact_buffered(stream, pre_buf, pre_pos, &mut header).await?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > MAX_TLS_CIPHERTEXT_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("TLS record length {} exceeds limit", len),
        ));
    }
    let mut body = vec![0u8; len];
    read_exact_buffered(stream, pre_buf, pre_pos, &mut body).await?;
    Ok((header, body))
}

async fn read_server_hello_skipping_ccs<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> io::Result<([u8; 5], Vec<u8>)> {
    for _ in 0..5 {
        let (hdr, body) = read_tls_record(stream).await?;
        if hdr[0] == 0x14 {
            continue;
        }
        if hdr[0] != 0x16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("expected ServerHello handshake record, got 0x{:02x}", hdr[0]),
            ));
        }
        return Ok((hdr, body));
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "excessive ChangeCipherSpec records before ServerHello",
    ))
}

struct NegotiatedClientHelloFlight {
    cipher: Tls13Cipher,
    keys: KeySchedule,
    s_hs_cipher: TrafficCipher,
    c_hs_cipher: TrafficCipher,
    ccs_sent: bool,
    active_ch_hs: Vec<u8>,
    sh_body: Vec<u8>,
}

async fn client_negotiate_server_hello<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    hello: &mut BuiltClientHello,
    eph_secret: &StaticSecret,
    eph_public: &PublicKey,
    transcript: &mut Transcript,
) -> io::Result<NegotiatedClientHelloFlight> {
    let (_sh_hdr, mut sh_body) = read_server_hello_skipping_ccs(stream).await?;
    let mut sh = parse_server_hello(&sh_body)?;
    let cipher = Tls13Cipher::from_id(sh.cipher_suite).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported cipher suite 0x{:04x}", sh.cipher_suite),
        )
    })?;

    let mut ccs_sent = false;
    let mut active_ch_hs = hello.record[5..].to_vec();

    if sh.is_hrr {
        // RFC 8446 Section 4.4.1: replace ClientHello1 in transcript with message_hash
        transcript.set_cipher(cipher);
        let ch1_hash = transcript.current_hash();
        *transcript = Transcript::new();
        transcript.set_cipher(cipher);
        transcript.update(&[0xfe, 0x00, 0x00, ch1_hash.len() as u8]);
        transcript.update(&ch1_hash);
        transcript.update(&sh_body);

        let new_ks_bytes: Vec<u8> = match sh.key_share_group {
            0x0017 => {
                if hello.p256_sk.is_none() {
                    let mut p256_seed = [0u8; 32];
                    let sk = loop {
                        rand::rng().fill_bytes(&mut p256_seed);
                        if let Ok(k) = p256::SecretKey::from_slice(&p256_seed) {
                            break k;
                        }
                    };
                    hello.p256_sk = Some(sk);
                }
                hello
                    .p256_sk
                    .as_ref()
                    .unwrap()
                    .public_key()
                    .to_encoded_point(false)
                    .as_bytes()
                    .to_vec()
            }
            0x001d => eph_public.as_bytes().to_vec(),
            0x11ec => {
                use ml_kem::{Kem, KeyExport};
                let (dk, ek) = MlKem768::generate_keypair();
                let mut share = Vec::with_capacity(1216);
                share.extend_from_slice(ek.to_bytes().as_slice());
                share.extend_from_slice(eph_public.as_bytes());
                hello.mlkem_dk = Some(Box::new(dk));
                share
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported HelloRetryRequest key_share group 0x{:04x}", other),
                ));
            }
        };

        let ch2_record = rebuild_client_hello_for_hrr(
            &hello.record,
            sh.key_share_group,
            &new_ks_bytes,
            sh.cookie.as_deref(),
        )
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "failed to rebuild ClientHello2 for HelloRetryRequest",
            )
        })?;

        let ccs_record: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
        let mut hrr_flight = Vec::with_capacity(ccs_record.len() + ch2_record.len());
        hrr_flight.extend_from_slice(&ccs_record);
        hrr_flight.extend_from_slice(&ch2_record);
        stream.write_all(&hrr_flight).await?;
        stream.flush().await?;
        ccs_sent = true;

        active_ch_hs = ch2_record[5..].to_vec();
        transcript.update(&active_ch_hs);

        let (_sh2_hdr, sh2_body) = read_server_hello_skipping_ccs(stream).await?;
        let sh2 = parse_server_hello(&sh2_body)?;
        if sh2.is_hrr {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "server sent duplicate HelloRetryRequest",
            ));
        }
        if sh2.cipher_suite != sh.cipher_suite {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ServerHello cipher_suite changed after HelloRetryRequest",
            ));
        }
        sh_body = sh2_body;
        sh = sh2;
        transcript.update(&sh_body);
    } else {
        transcript.set_cipher(cipher);
        transcript.update(&sh_body);
    }

    let hs_shared_bytes: Vec<u8> = match sh.key_share_group {
        0x11ec if sh.key_share_bytes.len() == 1120 => {
            let Some(ref mlkem_dk) = hello.mlkem_dk else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Server selected X25519MLKEM768 without client PQ share",
                ));
            };
            let mlkem_ss = mlkem_dk
                .decapsulate_slice(&sh.key_share_bytes[..1088])
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "X25519MLKEM768 decapsulation failed",
                    )
                })?;
            let mut srv_pub_arr = [0u8; 32];
            srv_pub_arr.copy_from_slice(&sh.key_share_bytes[1088..1120]);
            let x_ss = eph_secret.diffie_hellman(&PublicKey::from(srv_pub_arr));
            if x_ss.as_bytes().iter().all(|&b| b == 0) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "X25519MLKEM768 low-order point",
                ));
            }
            let mut combined = Vec::with_capacity(64);
            combined.extend_from_slice(mlkem_ss.as_slice());
            combined.extend_from_slice(x_ss.as_bytes());
            combined
        }
        0x001d if sh.key_share_bytes.len() == 32 => {
            let mut srv_pub_arr = [0u8; 32];
            srv_pub_arr.copy_from_slice(&sh.key_share_bytes);
            let x_ss = eph_secret.diffie_hellman(&PublicKey::from(srv_pub_arr));
            if x_ss.as_bytes().iter().all(|&b| b == 0) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "X25519 low-order point",
                ));
            }
            x_ss.as_bytes().to_vec()
        }
        0x0017 => {
            let Some(ref p256_sk) = hello.p256_sk else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Server selected secp256r1 without client P-256 share",
                ));
            };
            let peer_pk = p256::PublicKey::from_sec1_bytes(&sh.key_share_bytes).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid secp256r1 key share")
            })?;
            let shared =
                p256::ecdh::diffie_hellman(p256_sk.to_nonzero_scalar(), peer_pk.as_affine());
            shared.raw_secret_bytes().to_vec()
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported server key_share group",
            ));
        }
    };

    let hello_hash = transcript.current_hash();
    let keys = KeySchedule::compute(cipher, &hs_shared_bytes, &hello_hash);
    let s_hs_cipher =
        TrafficCipher::from_traffic_secret(cipher, &keys.server_handshake_traffic_secret)?;
    let c_hs_cipher =
        TrafficCipher::from_traffic_secret(cipher, &keys.client_handshake_traffic_secret)?;

    Ok(NegotiatedClientHelloFlight {
        cipher,
        keys,
        s_hs_cipher,
        c_hs_cipher,
        ccs_sent,
        active_ch_hs,
        sh_body,
    })
}

fn construct_tls13_server_verify_message(transcript_hash: &[u8]) -> Vec<u8> {
    let mut verify_input = Vec::with_capacity(64 + 33 + 1 + transcript_hash.len());
    verify_input.extend_from_slice(&[0x20u8; 64]);
    verify_input.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    verify_input.push(0x00);
    verify_input.extend_from_slice(transcript_hash);
    verify_input
}

fn extract_cert_chain_and_ocsp(cert_msg_body: &[u8]) -> io::Result<(Vec<Vec<u8>>, Vec<u8>)> {
    if cert_msg_body.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS Certificate message too short",
        ));
    }
    let ctx_len = cert_msg_body[0] as usize;
    if cert_msg_body.len() < 1 + ctx_len + 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS Certificate list header truncated",
        ));
    }
    let list_pos = 1 + ctx_len;
    let list_len = ((cert_msg_body[list_pos] as usize) << 16)
        | ((cert_msg_body[list_pos + 1] as usize) << 8)
        | (cert_msg_body[list_pos + 2] as usize);
    let mut pos = list_pos + 3;
    if pos + list_len > cert_msg_body.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS Certificate list truncated",
        ));
    }
    let end = pos + list_len;
    let mut certs = Vec::new();
    let mut ocsp_resp = Vec::new();

    while pos + 3 <= end {
        let clen = ((cert_msg_body[pos] as usize) << 16)
            | ((cert_msg_body[pos + 1] as usize) << 8)
            | (cert_msg_body[pos + 2] as usize);
        pos += 3;
        if clen == 0 || pos + clen + 2 > end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS CertificateEntry truncated",
            ));
        }
        let is_end_entity = certs.is_empty();
        certs.push(cert_msg_body[pos..pos + clen].to_vec());
        pos += clen;

        let elen = u16::from_be_bytes([cert_msg_body[pos], cert_msg_body[pos + 1]]) as usize;
        pos += 2;
        if pos + elen > end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS CertificateEntry extensions truncated",
            ));
        }
        if is_end_entity && elen >= 4 {
            let mut epos = pos;
            let eend = pos + elen;
            while epos + 4 <= eend {
                let et = u16::from_be_bytes([cert_msg_body[epos], cert_msg_body[epos + 1]]);
                let el =
                    u16::from_be_bytes([cert_msg_body[epos + 2], cert_msg_body[epos + 3]]) as usize;
                epos += 4;
                if epos + el > eend {
                    break;
                }
                let edata = &cert_msg_body[epos..epos + el];
                epos += el;
                if et == 0x0005 && edata.len() >= 4 && edata[0] == 0x01 {
                    let olen = ((edata[1] as usize) << 16)
                        | ((edata[2] as usize) << 8)
                        | (edata[3] as usize);
                    if 4 + olen <= edata.len() {
                        ocsp_resp = edata[4..4 + olen].to_vec();
                    }
                }
            }
        }
        pos += elen;
    }

    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "server presented empty X.509 certificate chain",
        ));
    }
    Ok((certs, ocsp_resp))
}

pub const MAX_DECOMPRESSED_CERT_BYTES: usize = 131_072;

pub(crate) fn decode_compressed_certificate_body(body: &[u8]) -> Result<Vec<u8>, String> {
    use std::io::Read as _;

    if body.len() < 8 {
        return Err(
            "TLS CompressedCertificate body shorter than 8-byte RFC 8879 header".to_string(),
        );
    }
    let algorithm = u16::from_be_bytes([body[0], body[1]]);
    if algorithm != 0x0002 {
        return Err(format!(
            "unsupported TLS CompressedCertificate algorithm 0x{:04x} (expected Brotli 0x0002)",
            algorithm
        ));
    }
    let uncompressed_length =
        ((body[2] as usize) << 16) | ((body[3] as usize) << 8) | (body[4] as usize);
    if !(1..=MAX_DECOMPRESSED_CERT_BYTES).contains(&uncompressed_length) {
        return Err(format!(
            "invalid TLS CompressedCertificate uncompressed_length {} (must be in 1..={})",
            uncompressed_length, MAX_DECOMPRESSED_CERT_BYTES
        ));
    }
    let compressed_len =
        ((body[5] as usize) << 16) | ((body[6] as usize) << 8) | (body[7] as usize);
    if compressed_len == 0 || compressed_len != body.len() - 8 {
        return Err(format!(
            "TLS CompressedCertificate compressed_len {} does not match payload len {}",
            compressed_len,
            body.len() - 8
        ));
    }
    let compressed_slice = &body[8..];
    let decompressor = brotli_decompressor::Decompressor::new(compressed_slice, 4096);
    let mut bounded = decompressor.take((MAX_DECOMPRESSED_CERT_BYTES + 1) as u64);
    let mut decompressed = Vec::with_capacity(uncompressed_length.min(16384));
    bounded
        .read_to_end(&mut decompressed)
        .map_err(|e| format!("Brotli CompressedCertificate decompression failed: {e}"))?;
    if decompressed.len() != uncompressed_length {
        return Err(format!(
            "Brotli CompressedCertificate decompressed length {} != declared uncompressed_length {}",
            decompressed.len(),
            uncompressed_length
        ));
    }
    Ok(decompressed)
}

pub struct BrowserTlsClientConfig {
    pub server_name: String,
    pub fingerprint: String,
    pub alpn: Vec<String>,
    pub verifier: Arc<dyn rustls::client::danger::ServerCertVerifier>,
}

pub async fn browser_tls_connect<S>(
    stream: S,
    cfg: &BrowserTlsClientConfig,
) -> io::Result<BoxStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    Ok(Box::new(browser_tls_connect_stream(stream, cfg).await?))
}

pub async fn browser_tls_connect_stream<S>(
    mut stream: S,
    cfg: &BrowserTlsClientConfig,
) -> io::Result<RealityTlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let raw_name = cfg.server_name.trim();
    let unbracketed = raw_name
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_name);
    let pki_name_str = if unbracketed.is_empty() {
        "localhost"
    } else {
        unbracketed
    };
    let pki_server_name = rustls_pki_types::ServerName::try_from(pki_name_str.to_string())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server_name"))?;

    let mut rng_bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut rng_bytes);
    let eph_secret = StaticSecret::from(rng_bytes);
    let eph_public = PublicKey::from(&eph_secret);

    let mut client_random = [0u8; 32];
    rand::rng().fill_bytes(&mut client_random);
    let mut session_id = [0u8; 32];
    rand::rng().fill_bytes(&mut session_id);

    let fp_str = if cfg.fingerprint.trim().is_empty() {
        "chrome"
    } else {
        cfg.fingerprint.trim()
    };
    let profile = FingerprintProfile::parse(fp_str);
    let default_alpn = ["h2", "http/1.1"];
    let custom_alpn: Vec<&str> = cfg.alpn.iter().map(|s| s.as_str()).collect();
    let alpn_refs: &[&str] = if custom_alpn.is_empty() {
        &default_alpn
    } else {
        custom_alpn.as_slice()
    };

    // Advertise `0x001b` (`compress_certificate`) normalized to Brotli-only `[0x02, 0x00, 0x02]`
    // for browser profiles that support Brotli (`0x0002`: Chrome, Edge, Firefox), and omit
    // `0x001b` for Zlib-only profiles (Safari / iOS) so servers send uncompressed `0x0b`.
    let offered_cert_compression = CertCompressionMode::BrotliOnly.advertises_brotli_for(profile);
    let mut hello = build_client_hello_with_cert_compression(
        profile,
        unbracketed,
        &client_random,
        &session_id,
        eph_public.as_bytes(),
        alpn_refs,
        true,
        CertCompressionMode::BrotliOnly,
    );
    let offered_alps_0x44cd = client_hello_hs_contains_ext(&hello.record[5..], 0x44cd);

    let mut transcript = Transcript::new();
    transcript.update(&hello.record[5..]);

    stream.write_all(&hello.record).await?;
    stream.flush().await?;

    let NegotiatedClientHelloFlight {
        cipher,
        keys,
        mut s_hs_cipher,
        mut c_hs_cipher,
        ccs_sent,
        ..
    } = client_negotiate_server_hello(
        &mut stream,
        &mut hello,
        &eph_secret,
        &eph_public,
        &mut transcript,
    )
    .await?;

    let mut hs_buf: Vec<u8> = Vec::new();
    let mut negotiated_alpn: Option<String> = None;
    let mut peer_negotiated_alps = false;
    let mut cert_req_context: Option<Vec<u8>> = None;
    let mut server_end_entity_der: Option<Vec<u8>> = None;
    let mut hs_stage = ServerHsStage::ExpectEncryptedExtensions;
    let mut server_finished_ok = false;

    while !server_finished_ok {
        let (hdr, body) = read_tls_record(&mut stream).await?;
        match hdr[0] {
            0x14 => continue,
            0x17 => {
                let (inner_ct, plain) = s_hs_cipher.open_record(&hdr, &body)?;
                if inner_ct == 0x15 {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "TLS server sent alert during handshake",
                    ));
                }
                if inner_ct != 0x16 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected inner content type during TLS handshake",
                    ));
                }
                hs_buf.extend_from_slice(&plain);
                if hs_buf.len() > MAX_HANDSHAKE_BUFFER {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TLS handshake buffer exceeded",
                    ));
                }
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected TLS record type 0x{:02x}", other),
                ));
            }
        }

        while hs_buf.len() >= 4 {
            let msg_type = hs_buf[0];
            let msg_len =
                ((hs_buf[1] as usize) << 16) | ((hs_buf[2] as usize) << 8) | (hs_buf[3] as usize);
            if hs_buf.len() < 4 + msg_len {
                break;
            }
            let full_msg: Vec<u8> = hs_buf.drain(..4 + msg_len).collect();
            let msg_body = &full_msg[4..];

            match (hs_stage, msg_type) {
                (ServerHsStage::ExpectEncryptedExtensions, 0x08) => {
                    let (alpn, saw_alps) =
                        parse_server_encrypted_extensions(msg_body, offered_alps_0x44cd)?;
                    if let Some(ref proto) = alpn {
                        if !alpn_refs.is_empty() && !alpn_refs.contains(&proto.as_str()) {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "server selected unoffered ALPN protocol",
                            ));
                        }
                    }
                    if saw_alps && alpn.as_deref() != Some("h2") {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "server sent application_settings (0x44cd) without negotiating ALPS-enabled h2 ALPN: UNSUPPORTED_EXTENSION",
                        ));
                    }
                    negotiated_alpn = alpn;
                    peer_negotiated_alps = saw_alps;
                    transcript.update(&full_msg);
                    hs_stage = ServerHsStage::ExpectCertOrCertReq;
                }
                (ServerHsStage::ExpectCertOrCertReq, 0x0d) => {
                    if msg_body.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "malformed TLS CertificateRequest",
                        ));
                    }
                    let ctx_len = msg_body[0] as usize;
                    if 1 + ctx_len > msg_body.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "truncated TLS CertificateRequest context",
                        ));
                    }
                    cert_req_context = Some(msg_body[1..1 + ctx_len].to_vec());
                    transcript.update(&full_msg);
                    hs_stage = ServerHsStage::ExpectCert;
                }
                (ServerHsStage::ExpectCertOrCertReq | ServerHsStage::ExpectCert, 0x0b | 0x19) => {
                    let decompressed_cert_body;
                    let cert_body: &[u8] = if msg_type == 0x19 {
                        if !offered_cert_compression {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unsolicited TLS 1.3 CompressedCertificate (0x001b not offered)",
                            ));
                        }
                        decompressed_cert_body =
                            decode_compressed_certificate_body(msg_body).map_err(|e| {
                                io::Error::new(io::ErrorKind::InvalidData, e)
                            })?;
                        &decompressed_cert_body
                    } else {
                        msg_body
                    };
                    let (cert_ders, ocsp_resp) = extract_cert_chain_and_ocsp(cert_body)?;
                    let end_entity =
                        rustls_pki_types::CertificateDer::from(cert_ders[0].as_slice());
                    let intermediates: Vec<rustls_pki_types::CertificateDer<'_>> = cert_ders[1..]
                        .iter()
                        .map(|d| rustls_pki_types::CertificateDer::from(d.as_slice()))
                        .collect();
                    cfg.verifier
                        .verify_server_cert(
                            &end_entity,
                            &intermediates,
                            &pki_server_name,
                            &ocsp_resp,
                            rustls_pki_types::UnixTime::now(),
                        )
                        .map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("X.509 server certificate verification failed: {e}"),
                            )
                        })?;
                    server_end_entity_der = Some(cert_ders.into_iter().next().unwrap());
                    // RFC 8879 §4: transcript hash MUST cover the wire handshake message
                    // (`[0x19, len24, body...]`), never a synthesized `0x0b` message.
                    transcript.update(&full_msg);
                    hs_stage = ServerHsStage::ExpectCertVerify;
                }
                (ServerHsStage::ExpectCertVerify, 0x0f) => {
                    let Some(ref ee_der) = server_end_entity_der else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "CertificateVerify before Certificate",
                        ));
                    };
                    if msg_body.len() < 4 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "CertificateVerify message too short",
                        ));
                    }
                    let sig_len = u16::from_be_bytes([msg_body[2], msg_body[3]]) as usize;
                    if 4 + sig_len != msg_body.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "CertificateVerify signature length mismatch",
                        ));
                    }
                    let verify_msg =
                        construct_tls13_server_verify_message(&transcript.current_hash());
                    let mut dss_reader =
                        rustls::internal::msgs::codec::Reader::init(msg_body);
                    let dss = <rustls::DigitallySignedStruct as rustls::internal::msgs::codec::Codec>::read(&mut dss_reader)
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "malformed CertificateVerify DigitallySignedStruct",
                            )
                        })?;
                    cfg.verifier
                        .verify_tls13_signature(
                            &verify_msg,
                            &rustls_pki_types::CertificateDer::from(ee_der.as_slice()),
                            &dss,
                        )
                        .map_err(|e| {
                            io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("TLS 1.3 CertificateVerify signature invalid: {e}"),
                            )
                        })?;
                    transcript.update(&full_msg);
                    hs_stage = ServerHsStage::ExpectFinished;
                }
                (ServerHsStage::ExpectFinished, 0x14) => {
                    let expected_verify = compute_finished_verify_data(
                        cipher,
                        &keys.server_handshake_traffic_secret,
                        &transcript.current_hash(),
                    );
                    if msg_body.ct_eq(&expected_verify).unwrap_u8() != 1 {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "Server Finished verify_data mismatch",
                        ));
                    }
                    if !hs_buf.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected trailing handshake bytes after Server Finished",
                        ));
                    }
                    transcript.update(&full_msg);
                    server_finished_ok = true;
                    break;
                }
                (_, other) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "unexpected or out-of-order TLS 1.3 server handshake message 0x{:02x}",
                            other
                        ),
                    ));
                }
            }
        }
    }

    let server_finished_hash = transcript.current_hash();
    let (c_ap_secret, s_ap_secret) = keys.compute_app_secrets(&server_finished_hash);

    let mut flight = Vec::with_capacity(160);
    if !ccs_sent {
        flight.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    }
    if peer_negotiated_alps {
        transcript.update(&CLIENT_ALPS_EE);
        c_hs_cipher.seal_record_into(&mut flight, 0x16, &CLIENT_ALPS_EE)?;
    }
    if let Some(ctx) = cert_req_context {
        let body_len = 1 + ctx.len() + 3;
        let mut empty_cert = Vec::with_capacity(4 + body_len);
        empty_cert.push(0x0b);
        empty_cert.push(((body_len >> 16) & 0xff) as u8);
        empty_cert.push(((body_len >> 8) & 0xff) as u8);
        empty_cert.push((body_len & 0xff) as u8);
        empty_cert.push(ctx.len() as u8);
        empty_cert.extend_from_slice(&ctx);
        empty_cert.extend_from_slice(&[0x00, 0x00, 0x00]);
        transcript.update(&empty_cert);
        c_hs_cipher.seal_record_into(&mut flight, 0x16, &empty_cert)?;
    }

    let client_fin_hash = transcript.current_hash();
    let client_verify = compute_finished_verify_data(
        cipher,
        &keys.client_handshake_traffic_secret,
        &client_fin_hash,
    );
    let mut fin_msg = Vec::with_capacity(4 + client_verify.len());
    fin_msg.push(0x14);
    let vlen = client_verify.len();
    fin_msg.push(((vlen >> 16) & 0xff) as u8);
    fin_msg.push(((vlen >> 8) & 0xff) as u8);
    fin_msg.push((vlen & 0xff) as u8);
    fin_msg.extend_from_slice(&client_verify);
    c_hs_cipher.seal_record_into(&mut flight, 0x16, &fin_msg)?;

    stream.write_all(&flight).await?;
    stream.flush().await?;

    let write_cipher = TrafficCipher::from_traffic_secret(cipher, &c_ap_secret)?;
    let read_cipher = TrafficCipher::from_traffic_secret(cipher, &s_ap_secret)?;

    Ok(RealityTlsStream::new_with_role(
        stream,
        read_cipher,
        write_cipher,
        true,
        negotiated_alpn.map(|s| s.into_bytes()),
    ))
}

#[derive(Debug)]
struct NoopDestProbeVerifier;

impl rustls::client::danger::ServerCertVerifier for NoopDestProbeVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

/// Actively probes `cfg.dest` across configured SNIs and ALPN variants (`["h2", "http/1.1"]`,
/// `["http/1.1"]`, `[]`) to measure exact post-handshake TLS 1.3 record sizes (e.g. `dest`'s
/// `NewSessionTicket` count and byte sizes), caching them in `cfg.replay_cache` keyed by
/// `(dest, sni, alpn, has_pq)`. Mirrors upstream `XTLS/REALITY` `DetectPostHandshakeRecordsLens`.
pub async fn detect_dest_post_handshake_lens(cfg: &RealityServerConfig) -> io::Result<()> {
    let dest_trimmed = cfg.dest.trim();
    if dest_trimmed.is_empty() {
        return Ok(());
    }
    let snis: Vec<String> = if cfg.server_names.is_empty() {
        vec![String::new()]
    } else {
        cfg.server_names.clone()
    };
    let alpn_profiles: [Vec<String>; 3] = [
        vec!["h2".to_string(), "http/1.1".to_string()],
        vec!["http/1.1".to_string()],
        Vec::new(),
    ];
    let verifier: Arc<dyn rustls::client::danger::ServerCertVerifier> =
        Arc::new(NoopDestProbeVerifier);
    let mut recorded_any = false;
    let mut last_err: Option<io::Error> = None;

    for sni in &snis {
        for alpn_vec in &alpn_profiles {
            for (fp_name, psk_dhe_ke) in [("chrome", true), ("firefox", false)] {
                let key_pq = RealityMirrorKey::new(dest_trimmed, sni, alpn_vec, true, psk_dhe_ke);
                let key_classic =
                    RealityMirrorKey::new(dest_trimmed, sni, alpn_vec, false, psk_dhe_ke);
                if cfg.post_handshake_lens_fresh(&key_pq, Duration::from_secs(480))
                    && cfg.post_handshake_lens_fresh(&key_classic, Duration::from_secs(480))
                {
                    recorded_any = true;
                    continue;
                }
                let tcp = match tokio::time::timeout(
                    Duration::from_millis(2500),
                    TcpStream::connect(dest_trimmed),
                )
                .await
                {
                    Ok(Ok(s)) => {
                        let _ = s.set_nodelay(true);
                        s
                    }
                    Ok(Err(e)) => {
                        last_err = Some(e);
                        continue;
                    }
                    Err(_) => {
                        last_err = Some(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "dest post-handshake probe connect timeout",
                        ));
                        continue;
                    }
                };
                let probe_cfg = BrowserTlsClientConfig {
                    server_name: sni.clone(),
                    fingerprint: fp_name.to_string(),
                    alpn: alpn_vec.clone(),
                    verifier: verifier.clone(),
                };
                let tls = match tokio::time::timeout(
                    Duration::from_secs(5),
                    browser_tls_connect_stream(tcp, &probe_cfg),
                )
                .await
                {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        last_err = Some(e);
                        continue;
                    }
                    Err(_) => {
                        last_err = Some(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "dest post-handshake probe TLS timeout",
                        ));
                        continue;
                    }
                };

                let mut raw_tcp = tls.inner;
                let mut nst_ct_lens = Vec::new();
                while nst_ct_lens.len() < 16 {
                    let wait = if nst_ct_lens.is_empty() {
                        Duration::from_millis(250)
                    } else {
                        Duration::from_millis(80)
                    };
                    match tokio::time::timeout(wait, read_tls_record(&mut raw_tcp)).await {
                        Ok(Ok((hdr, body)))
                            if hdr[0] == 0x17
                                && hdr[1] == 0x03
                                && hdr[2] == 0x03
                                && (17..=MAX_TLS_CIPHERTEXT_LEN).contains(&body.len()) =>
                        {
                            nst_ct_lens.push(body.len());
                        }
                        _ => break,
                    }
                }
                let _ = raw_tcp.shutdown().await;

                cfg.replay_cache
                    .put_post_handshake_lens(key_pq, nst_ct_lens.clone());
                cfg.replay_cache
                    .put_post_handshake_lens(key_classic, nst_ct_lens);
                recorded_any = true;
            }
        }
    }

    if !recorded_any {
        if let Some(e) = last_err {
            return Err(e);
        }
    }
    Ok(())
}

pub async fn reality_connect<S>(inner: S, cfg: &RealityClientConfig) -> io::Result<BoxStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    Ok(Box::new(reality_connect_stream(inner, cfg).await?))
}

pub async fn reality_connect_stream<S>(
    mut inner: S,
    cfg: &RealityClientConfig,
) -> io::Result<RealityTlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut rng_bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut rng_bytes);
    let eph_secret = StaticSecret::from(rng_bytes);
    let eph_public = PublicKey::from(&eph_secret);

    let mut client_random = [0u8; 32];
    rand::rng().fill_bytes(&mut client_random);

    let server_pub = PublicKey::from(cfg.public_key);
    let shared = eph_secret.diffie_hellman(&server_pub);
    if shared.as_bytes().iter().all(|&b| b == 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "REALITY X25519 low-order point",
        ));
    }
    let auth_key = derive_reality_auth_key(shared.as_bytes(), &client_random[..20])?;

    let mut sid_plain = [0u8; 16];
    // Xray-core protocol version marker [26, 11, 9, 0]
    sid_plain[0] = 26;
    sid_plain[1] = 11;
    sid_plain[2] = 9;
    sid_plain[3] = 0;
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    sid_plain[4..8].copy_from_slice(&now_secs.to_be_bytes());
    let copy_len = cfg.short_id.len().min(8);
    sid_plain[8..8 + copy_len].copy_from_slice(&cfg.short_id[..copy_len]);

    let profile = FingerprintProfile::parse(&cfg.fingerprint);
    let alpn_refs: Vec<&str> = cfg.alpn.iter().map(|s| s.as_str()).collect();
    let zero_sid = [0u8; 32];
    let mut hello = build_client_hello(
        profile,
        &cfg.server_name,
        &client_random,
        &zero_sid,
        eph_public.as_bytes(),
        &alpn_refs,
    );
    let aad = &hello.record[5..];
    let encrypted_sid =
        encrypt_reality_session_id(&auth_key, &client_random[20..32], &sid_plain, aad)?;
    patch_session_id(&mut hello, &encrypted_sid);
    let offered_alps_0x44cd = client_hello_hs_contains_ext(&hello.record[5..], 0x44cd);

    let mut transcript = Transcript::new();
    transcript.update(&hello.record[5..]);

    inner.write_all(&hello.record).await?;
    inner.flush().await?;

    let NegotiatedClientHelloFlight {
        cipher,
        keys,
        mut s_hs_cipher,
        mut c_hs_cipher,
        ccs_sent,
        active_ch_hs,
        sh_body,
    } = client_negotiate_server_hello(
        &mut inner,
        &mut hello,
        &eph_secret,
        &eph_public,
        &mut transcript,
    )
    .await?;

    let mut hs_buf: Vec<u8> = Vec::new();
    let mut verified_ed25519_pub: Option<[u8; 32]> = None;
    let mut fallback_cert_chain: Vec<Vec<u8>> = Vec::new();
    let mut reality_auth_err: Option<io::Error> = None;
    let mut negotiated_alpn: Option<String> = None;
    let mut peer_negotiated_alps = false;
    let mut hs_stage = ServerHsStage::ExpectEncryptedExtensions;
    let mut server_finished_ok = false;

    while !server_finished_ok {
        let (hdr, body) = read_tls_record(&mut inner).await?;
        match hdr[0] {
            0x14 => continue,
            0x17 => {
                let (inner_ct, plain) = s_hs_cipher.open_record(&hdr, &body)?;
                if inner_ct == 0x15 {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "REALITY server sent alert",
                    ));
                }
                if inner_ct != 0x16 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected inner content type during handshake",
                    ));
                }
                hs_buf.extend_from_slice(&plain);
                if hs_buf.len() > MAX_HANDSHAKE_BUFFER {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "handshake buffer exceeded",
                    ));
                }
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected TLS record type 0x{:02x}", other),
                ));
            }
        }

        while hs_buf.len() >= 4 {
            let msg_type = hs_buf[0];
            let msg_len =
                ((hs_buf[1] as usize) << 16) | ((hs_buf[2] as usize) << 8) | (hs_buf[3] as usize);
            if hs_buf.len() < 4 + msg_len {
                break;
            }
            let full_msg: Vec<u8> = hs_buf.drain(..4 + msg_len).collect();
            let msg_body = &full_msg[4..];

            match (hs_stage, msg_type) {
                (ServerHsStage::ExpectEncryptedExtensions, 0x08) => {
                    let (alpn, saw_alps) =
                        parse_server_encrypted_extensions(msg_body, offered_alps_0x44cd)?;
                    negotiated_alpn = alpn;
                    peer_negotiated_alps = saw_alps;
                    transcript.update(&full_msg);
                    hs_stage = ServerHsStage::ExpectCertOrCertReq;
                }
                (ServerHsStage::ExpectCertOrCertReq, 0x0d) => {
                    transcript.update(&full_msg);
                    hs_stage = ServerHsStage::ExpectCert;
                }
                (ServerHsStage::ExpectCertOrCertReq | ServerHsStage::ExpectCert, 0x0b) => {
                    match verify_reality_certificate(
                        msg_body,
                        &auth_key,
                        &cfg.mldsa65_verify,
                        &active_ch_hs,
                        &sh_body,
                    ) {
                        Ok(ed_pub) => {
                            verified_ed25519_pub = Some(ed_pub);
                        }
                        Err(err) => {
                            if !cfg.spider_x.trim().is_empty() {
                                fallback_cert_chain = extract_cert_chain_ders(msg_body);
                            }
                            if fallback_cert_chain.is_empty() {
                                return Err(err);
                            }
                            reality_auth_err = Some(err);
                        }
                    }
                    transcript.update(&full_msg);
                    hs_stage = ServerHsStage::ExpectCertVerify;
                }
                (ServerHsStage::ExpectCertVerify, 0x0f) => {
                    if let Some(ed_pub) = verified_ed25519_pub {
                        let th = transcript.current_hash();
                        verify_server_cert_verify(msg_body, &ed_pub, &th)?;
                    } else if reality_auth_err.is_none() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "CertificateVerify before Certificate",
                        ));
                    }
                    transcript.update(&full_msg);
                    hs_stage = ServerHsStage::ExpectFinished;
                }
                (ServerHsStage::ExpectFinished, 0x14) => {
                    let expected_verify = compute_finished_verify_data(
                        cipher,
                        &keys.server_handshake_traffic_secret,
                        &transcript.current_hash(),
                    );
                    if msg_body.ct_eq(&expected_verify).unwrap_u8() != 1 {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "Server Finished verify_data mismatch",
                        ));
                    }
                    if !hs_buf.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected trailing handshake bytes after Server Finished",
                        ));
                    }
                    transcript.update(&full_msg);
                    server_finished_ok = true;
                    break;
                }
                (_, other) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "unexpected or out-of-order REALITY server handshake message 0x{:02x}",
                            other
                        ),
                    ));
                }
            }
        }
    }

    let server_finished_hash = transcript.current_hash();
    let (c_ap_secret, s_ap_secret) = keys.compute_app_secrets(&server_finished_hash);

    let mut flight = Vec::with_capacity(128);
    if !ccs_sent {
        flight.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    }
    if peer_negotiated_alps {
        transcript.update(&CLIENT_ALPS_EE);
        c_hs_cipher.seal_record_into(&mut flight, 0x16, &CLIENT_ALPS_EE)?;
    }
    let client_fin_hash = transcript.current_hash();
    let client_verify = compute_finished_verify_data(
        cipher,
        &keys.client_handshake_traffic_secret,
        &client_fin_hash,
    );
    let mut fin_msg = Vec::with_capacity(4 + client_verify.len());
    fin_msg.push(0x14);
    let vlen = client_verify.len();
    fin_msg.push(((vlen >> 16) & 0xff) as u8);
    fin_msg.push(((vlen >> 8) & 0xff) as u8);
    fin_msg.push((vlen & 0xff) as u8);
    fin_msg.extend_from_slice(&client_verify);
    c_hs_cipher.seal_record_into(&mut flight, 0x16, &fin_msg)?;
    inner.write_all(&flight).await?;
    inner.flush().await?;

    let write_cipher = TrafficCipher::from_traffic_secret(cipher, &c_ap_secret)?;
    let read_cipher = TrafficCipher::from_traffic_secret(cipher, &s_ap_secret)?;

    let mut tls_stream = RealityTlsStream::new_with_role(
        inner,
        read_cipher,
        write_cipher,
        true,
        negotiated_alpn.as_ref().map(|s| s.as_bytes().to_vec()),
    );

    if let Some(auth_err) = reality_auth_err {
        // Fallback server presented a non-REALITY X.509 certificate: perform SpiderX/SpiderY
        // HTTP camouflage crawl before closing cleanly, matching Xray REALITY client behavior.
        let _ = tokio::time::timeout(
            Duration::from_secs(3),
            run_spider_camouflage(
                &mut tls_stream,
                cfg,
                &fallback_cert_chain,
                negotiated_alpn.as_deref(),
            ),
        )
        .await;
        let _ = tls_stream.shutdown().await;
        return Err(auth_err);
    }

    Ok(tls_stream)
}

const CLIENT_ALPS_EE: [u8; 10] = [0x08, 0x00, 0x00, 0x06, 0x00, 0x04, 0x44, 0xcd, 0x00, 0x00];

fn client_hello_hs_contains_ext(ch_hs: &[u8], target_ext: u16) -> bool {
    if ch_hs.len() < 43 || ch_hs[0] != 0x01 {
        return false;
    }
    let hs_len =
        ((ch_hs[1] as usize) << 16) | ((ch_hs[2] as usize) << 8) | (ch_hs[3] as usize);
    if 4 + hs_len > ch_hs.len() {
        return false;
    }
    let end = 4 + hs_len;
    let mut pos = 38usize;
    let Some(&sid_len) = ch_hs.get(pos) else {
        return false;
    };
    pos += 1 + (sid_len as usize);
    if pos + 2 > end {
        return false;
    }
    let cs_len = u16::from_be_bytes([ch_hs[pos], ch_hs[pos + 1]]) as usize;
    pos += 2 + cs_len;
    let Some(&comp_len) = ch_hs.get(pos) else {
        return false;
    };
    pos += 1 + (comp_len as usize);
    if pos + 2 > end {
        return false;
    }
    let exts_len = u16::from_be_bytes([ch_hs[pos], ch_hs[pos + 1]]) as usize;
    pos += 2;
    if pos + exts_len > end {
        return false;
    }
    let exts_end = pos + exts_len;
    while pos + 4 <= exts_end {
        let et = u16::from_be_bytes([ch_hs[pos], ch_hs[pos + 1]]);
        let el = u16::from_be_bytes([ch_hs[pos + 2], ch_hs[pos + 3]]) as usize;
        pos += 4;
        if pos + el > exts_end {
            return false;
        }
        if et == target_ext {
            return true;
        }
        pos += el;
    }
    false
}

fn parse_server_encrypted_extensions(
    body: &[u8],
    offered_alps_0x44cd: bool,
) -> io::Result<(Option<String>, bool)> {
    if body.len() < 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS EncryptedExtensions too short",
        ));
    }
    let exts_len = u16::from_be_bytes([body[0], body[1]]) as usize;
    if 2 + exts_len != body.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS EncryptedExtensions length mismatch",
        ));
    }
    let mut pos = 2usize;
    let mut got_alpn: Option<String> = None;
    let mut saw_alps = false;
    while pos < body.len() {
        if pos + 4 > body.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated TLS EncryptedExtensions entry",
            ));
        }
        let et = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let el = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + el > body.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS EncryptedExtensions entry exceeds bounds",
            ));
        }
        let edata = &body[pos..pos + el];
        pos += el;
        match et {
            0x0010 => {
                if got_alpn.is_some() || el < 4 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed or duplicate ALPN in EncryptedExtensions",
                    ));
                }
                let list_len = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                let proto_len = edata[2] as usize;
                if 2 + list_len != el || proto_len == 0 || 1 + proto_len != list_len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid ALPN ProtocolNameList in EncryptedExtensions",
                    ));
                }
                let proto = std::str::from_utf8(&edata[3..3 + proto_len])
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "non-UTF8 ALPN in EncryptedExtensions",
                        )
                    })?
                    .to_string();
                got_alpn = Some(proto);
            }
            0x44cd => {
                if saw_alps {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "duplicate application_settings (0x44cd) in EncryptedExtensions: UNSUPPORTED_EXTENSION",
                    ));
                }
                if !offered_alps_0x44cd {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unsolicited application_settings (0x44cd) in EncryptedExtensions: UNSUPPORTED_EXTENSION",
                    ));
                }
                saw_alps = true;
            }
            _ => {}
        }
    }
    Ok((got_alpn, saw_alps))
}

async fn run_spider_camouflage<S: AsyncRead + AsyncWrite + Unpin>(
    tls_stream: &mut RealityTlsStream<S>,
    cfg: &RealityClientConfig,
    cert_chain: &[Vec<u8>],
    negotiated_alpn: Option<&str>,
) -> io::Result<()> {
    if cert_chain.is_empty() {
        return Ok(());
    }
    let path = if cfg.spider_x.trim().starts_with('/') {
        cfg.spider_x.trim()
    } else {
        "/"
    };
    let host = if cfg.server_name.trim().is_empty() {
        "localhost"
    } else {
        cfg.server_name.trim()
    };
    if let Some(&initial_ms) = cfg.spider_y.first() {
        if initial_ms > 0 {
            tokio::time::sleep(Duration::from_millis(initial_ms.min(1000))).await;
        }
    }
    if negotiated_alpn == Some("h2") {
        let uri = format!("https://{}{}", host, path);
        if let Ok((mut sender, h2_conn)) = h2::client::handshake(&mut *tls_stream).await {
            let req_opt = http::Request::builder()
                .method("GET")
                .uri(&uri)
                .header("user-agent", super::xhttp::DEFAULT_USER_AGENT)
                .header(
                    "accept",
                    "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                )
                .body(())
                .ok();
            let crawl = async {
                if let Some(req) = req_opt {
                    if let Ok((resp_fut, _)) = sender.send_request(req, true) {
                        if let Ok(resp) = resp_fut.await {
                            let mut body = resp.into_body();
                            let mut total = 0usize;
                            while total < 32768 {
                                match body.data().await {
                                    Some(Ok(chunk)) if !chunk.is_empty() => {
                                        let _ = body.flow_control().release_capacity(chunk.len());
                                        total += chunk.len();
                                    }
                                    _ => break,
                                }
                            }
                        }
                    }
                }
            };
            tokio::select! {
                _ = h2_conn => {}
                _ = crawl => {}
            }
        }
    } else {
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nConnection: close\r\n\r\n",
            path,
            host,
            super::xhttp::DEFAULT_USER_AGENT
        );
        tls_stream.write_all(req.as_bytes()).await?;
        tls_stream.flush().await?;
        let mut buf = [0u8; 4096];
        let mut total = 0usize;
        while total < 32768 {
            let n = tls_stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            total += n;
        }
    }
    if let Some(&after_ms) = cfg.spider_y.get(1) {
        if after_ms > 0 {
            tokio::time::sleep(Duration::from_millis(after_ms.min(1000))).await;
        }
    }
    Ok(())
}

pub async fn reality_accept(
    inner: TcpStream,
    cfg: &RealityServerConfig,
) -> io::Result<Option<BoxStream>> {
    Ok(reality_accept_stream(inner, cfg)
        .await?
        .map(|s| Box::new(s) as BoxStream))
}

fn cached_temp_ed25519_key() -> &'static SigningKey {
    static KEY: std::sync::OnceLock<SigningKey> = std::sync::OnceLock::new();
    KEY.get_or_init(|| {
        let mut ed_seed = [0u8; 32];
        rand::rng().fill_bytes(&mut ed_seed);
        SigningKey::from_bytes(&ed_seed)
    })
}

enum InitialReadOutcome {
    CompleteRecord { raw: Vec<u8>, need_total: usize },
    UnauthenticatedRaw,
}

pub async fn reality_accept_stream(
    mut inner: TcpStream,
    cfg: &RealityServerConfig,
) -> io::Result<Option<RealityTlsStream<TcpStream>>> {
    let dest_trimmed = cfg.dest.trim().to_string();
    // Open TCP connection to `cfg.dest` immediately upon accept (before waiting for ClientHello)
    // so silent / slowloris / partial-record active probers delegate timing and banners directly
    // to `dest` without any deterministic 10.0s Veilink cutoff.
    let mut dest_conn: Option<TcpStream> = if dest_trimmed.is_empty() {
        None
    } else {
        match tokio::time::timeout(
            Duration::from_millis(2500),
            TcpStream::connect(&dest_trimmed),
        )
        .await
        {
            Ok(Ok(s)) => {
                let _ = s.set_nodelay(true);
                Some(s)
            }
            _ => None,
        }
    };

    let outcome = if dest_conn.is_some() {
        let mut raw = Vec::with_capacity(1856);
        let mut tmp = [0u8; 2048];
        let mut dest_tmp = [0u8; 2048];
        loop {
            let max_read = if raw.len() >= 5 {
                let rec_len = u16::from_be_bytes([raw[3], raw[4]]) as usize;
                if raw[0] != 0x16 || !(44..=MAX_TLS_CIPHERTEXT_LEN).contains(&rec_len) {
                    if let Some(ds) = dest_conn.take() {
                        fallback_spliced_conn(inner, ds, Vec::new());
                    }
                    return Ok(None);
                }
                let need_total = 5 + rec_len;
                if raw.len() >= need_total {
                    break InitialReadOutcome::CompleteRecord { raw, need_total };
                }
                (need_total - raw.len()).min(tmp.len())
            } else {
                tmp.len()
            };

            let ds_ref = dest_conn.as_mut().expect("dest_conn checked is_some");
            tokio::select! {
                biased;
                res = inner.read(&mut tmp[..max_read]) => {
                    match res {
                        Ok(0) => {
                            if let Some(mut ds) = dest_conn.take() {
                                tokio::spawn(async move {
                                    let _ = ds.shutdown().await;
                                    let _ = tokio::io::copy(&mut ds, &mut inner).await;
                                    let _ = inner.shutdown().await;
                                });
                            }
                            return Ok(None);
                        }
                        Ok(n) => {
                            if ds_ref.write_all(&tmp[..n]).await.is_err()
                                || ds_ref.flush().await.is_err()
                            {
                                let _ = inner.shutdown().await;
                                return Ok(None);
                            }
                            raw.extend_from_slice(&tmp[..n]);
                            if raw[0] != 0x16 {
                                if let Some(ds) = dest_conn.take() {
                                    fallback_spliced_conn(inner, ds, Vec::new());
                                }
                                return Ok(None);
                            }
                        }
                        Err(_) => {
                            return Ok(None);
                        }
                    }
                }
                dres = ds_ref.read(&mut dest_tmp) => {
                    match dres {
                        Ok(0) => {
                            let _ = inner.shutdown().await;
                            return Ok(None);
                        }
                        Ok(m) => {
                            if let Some(ds) = dest_conn.take() {
                                fallback_spliced_conn(inner, ds, dest_tmp[..m].to_vec());
                            }
                            return Ok(None);
                        }
                        Err(_) => {
                            let _ = inner.shutdown().await;
                            return Ok(None);
                        }
                    }
                }
            }
        }
    } else {
        // Only when `dest` is unconfigured or its initial TCP dial failed do we apply a generous
        // 120s safety ceiling so half-open sockets cannot leak indefinitely.
        let read_without_dest = async {
            let mut raw = Vec::with_capacity(1856);
            let mut tmp = [0u8; 2048];
            while raw.len() < 5 {
                match inner.read(&mut tmp).await {
                    Ok(0) => return Ok::<_, io::Error>(InitialReadOutcome::UnauthenticatedRaw),
                    Ok(n) => {
                        raw.extend_from_slice(&tmp[..n]);
                        if raw[0] != 0x16 {
                            return Ok(InitialReadOutcome::UnauthenticatedRaw);
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
            let rec_len = u16::from_be_bytes([raw[3], raw[4]]) as usize;
            if raw[0] != 0x16 || !(44..=MAX_TLS_CIPHERTEXT_LEN).contains(&rec_len) {
                return Ok(InitialReadOutcome::UnauthenticatedRaw);
            }
            let need_total = 5 + rec_len;
            while raw.len() < need_total {
                let rem = (need_total - raw.len()).min(tmp.len());
                match inner.read(&mut tmp[..rem]).await {
                    Ok(0) => return Ok(InitialReadOutcome::UnauthenticatedRaw),
                    Ok(n) => raw.extend_from_slice(&tmp[..n]),
                    Err(e) => return Err(e),
                }
            }
            Ok(InitialReadOutcome::CompleteRecord { raw, need_total })
        };
        match tokio::time::timeout(Duration::from_secs(120), read_without_dest).await {
            Ok(Ok(o)) => o,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                let _ = inner.shutdown().await;
                return Ok(None);
            }
        }
    };

    let (raw_record, need_total) = match outcome {
        InitialReadOutcome::CompleteRecord { raw, need_total } => (raw, need_total),
        InitialReadOutcome::UnauthenticatedRaw => {
            let _ = inner.shutdown().await;
            return Ok(None);
        }
    };
    let hs_msg = raw_record[5..need_total].to_vec();
    let extra_client_bytes = raw_record[need_total..].to_vec();

    let fallback_or_close = |mut client: TcpStream, maybe_dest: Option<TcpStream>| {
        if let Some(ds) = maybe_dest {
            fallback_spliced_conn(client, ds, Vec::new());
        } else {
            tokio::spawn(async move {
                let _ = client.shutdown().await;
            });
        }
    };

    let ch = match parse_client_hello(&hs_msg) {
        Ok(c) => c,
        Err(_) => {
            fallback_or_close(inner, dest_conn);
            return Ok(None);
        }
    };

    if !cfg.server_names.is_empty()
        && !cfg
            .server_names
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&ch.sni))
    {
        fallback_or_close(inner, dest_conn);
        return Ok(None);
    }

    let srv_static = StaticSecret::from(cfg.private_key);
    let cli_pub = PublicKey::from(ch.x25519_pub);
    let shared = srv_static.diffie_hellman(&cli_pub);
    if shared.as_bytes().iter().all(|&b| b == 0) {
        fallback_or_close(inner, dest_conn);
        return Ok(None);
    }

    let auth_key = match derive_reality_auth_key(shared.as_bytes(), &ch.client_random[..20]) {
        Ok(k) => k,
        Err(_) => {
            fallback_or_close(inner, dest_conn);
            return Ok(None);
        }
    };

    let mut aad = hs_msg.clone();
    aad[ch.sid_offset..ch.sid_offset + 32].fill(0);
    let sid_plain = match decrypt_reality_session_id(
        &auth_key,
        &ch.client_random[20..32],
        &ch.session_id,
        &aad,
    ) {
        Ok(p) => p,
        Err(_) => {
            fallback_or_close(inner, dest_conn);
            return Ok(None);
        }
    };

    if !validate_reality_sid(
        &sid_plain,
        &ch.session_id,
        &cfg.short_ids,
        cfg.max_time_diff_ms,
        &cfg.replay_cache,
    ) {
        fallback_or_close(inner, dest_conn);
        return Ok(None);
    }

    // ClientHello is now cryptographically authenticated as a legitimate REALITY client.
    // Apply a 15s deadline ONLY to the remaining authenticated TLS handshake steps.
    tokio::time::timeout(
        Duration::from_secs(15),
        complete_authenticated_reality_handshake(
            inner,
            dest_conn,
            &dest_trimmed,
            cfg,
            hs_msg,
            extra_client_bytes,
            ch,
            cli_pub,
            auth_key,
        ),
    )
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "authenticated REALITY handshake timed out",
        )
    })?
}

#[allow(clippy::too_many_arguments)]
async fn complete_authenticated_reality_handshake(
    mut inner: TcpStream,
    dest_conn: Option<TcpStream>,
    dest_trimmed: &str,
    cfg: &RealityServerConfig,
    hs_msg: Vec<u8>,
    mut pre_read_buf: Vec<u8>,
    ch: ParsedClientHello,
    cli_pub: PublicKey,
    auth_key: [u8; 32],
) -> io::Result<Option<RealityTlsStream<TcpStream>>> {
    let has_pq_offer = ch.mlkem768_share.is_some();
    let mirror_key = RealityMirrorKey::new(
        dest_trimmed,
        &ch.sni,
        &ch.alpn,
        has_pq_offer,
        ch.psk_dhe_ke,
    );
    let mirrored = if dest_trimmed.is_empty() {
        drop(dest_conn);
        None
    } else if let Some(cached) =
        cfg.replay_cache
            .get_mirrored_flight(&mirror_key, &ch.cipher_suites)
    {
        drop(dest_conn);
        Some(cached)
    } else {
        // `dest_conn` already received the live-teed ClientHello bytes during `reality_accept_stream`.
        let m = mirror_dest_server_flight_after_hello(dest_conn, &ch.cipher_suites).await;
        if let Some(ref f) = m {
            cfg.replay_cache
                .put_mirrored_flight(mirror_key.clone(), f.clone());
        }
        m
    };

    let cipher = mirrored
        .as_ref()
        .map(|m| m.cipher)
        .or_else(|| {
            ch.cipher_suites
                .iter()
                .filter_map(|&id| Tls13Cipher::from_id(id))
                .next()
        })
        .unwrap_or(Tls13Cipher::Aes128GcmSha256);

    let mut srv_eph_bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut srv_eph_bytes);
    let srv_eph_secret = StaticSecret::from(srv_eph_bytes);
    let srv_eph_pub = PublicKey::from(&srv_eph_secret);

    let want_pq = match mirrored.as_ref().map(|m| m.selected_group) {
        Some(0x11ec) => ch.mlkem768_share.is_some(),
        Some(0x001d) => false,
        _ => ch.mlkem768_share.is_some(),
    };

    let (selected_group, srv_ks_bytes, hs_shared_bytes) = if want_pq {
        let (ref ek_bytes, ref pq_x_pub) = ch.mlkem768_share.unwrap();
        let ek = EncapsulationKey::<MlKem768>::new(ek_bytes.into()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid client ML-KEM-768 encapsulation key",
            )
        })?;
        let (ct, mlkem_ss) = ek.encapsulate();
        let x_ss = srv_eph_secret.diffie_hellman(&PublicKey::from(*pq_x_pub));
        if x_ss.as_bytes().iter().all(|&b| b == 0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "REALITY handshake X25519 low-order point",
            ));
        }
        let mut ks = Vec::with_capacity(1120);
        ks.extend_from_slice(ct.as_slice());
        ks.extend_from_slice(srv_eph_pub.as_bytes());
        let mut ss = Vec::with_capacity(64);
        ss.extend_from_slice(mlkem_ss.as_slice());
        ss.extend_from_slice(x_ss.as_bytes());
        (0x11ecu16, ks, ss)
    } else {
        let hs_shared = srv_eph_secret.diffie_hellman(&cli_pub);
        if hs_shared.as_bytes().iter().all(|&b| b == 0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "REALITY handshake X25519 low-order point",
            ));
        }
        (
            0x001du16,
            srv_eph_pub.as_bytes().to_vec(),
            hs_shared.as_bytes().to_vec(),
        )
    };

    let mut server_random = [0u8; 32];
    rand::rng().fill_bytes(&mut server_random);

    let sh_ext_order = mirrored
        .as_ref()
        .map(|m| m.ext_order.as_slice())
        .unwrap_or(&[0x002b, 0x0033]);
    let sh_msg = build_server_hello_ordered_group(
        &server_random,
        &ch.session_id,
        cipher.id(),
        selected_group,
        &srv_ks_bytes,
        sh_ext_order,
    );
    let mut transcript = Transcript::new();
    transcript.set_cipher(cipher);
    transcript.update(&hs_msg);
    transcript.update(&sh_msg);

    let hello_hash = transcript.current_hash();
    let keys = KeySchedule::compute(cipher, &hs_shared_bytes, &hello_hash);
    let mut s_hs_cipher =
        TrafficCipher::from_traffic_secret(cipher, &keys.server_handshake_traffic_secret)?;
    let mut c_hs_cipher =
        TrafficCipher::from_traffic_secret(cipher, &keys.client_handshake_traffic_secret)?;

    let mut sh_record = Vec::with_capacity(5 + sh_msg.len());
    sh_record.extend_from_slice(&[0x16, 0x03, 0x03]);
    sh_record.extend_from_slice(&(sh_msg.len() as u16).to_be_bytes());
    sh_record.extend_from_slice(&sh_msg);

    let ccs_record: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];

    let selected_alpn = ch
        .alpn
        .iter()
        .find(|a| a.as_str() == "h2" || a.as_str() == "http/1.1")
        .map(|s| s.as_bytes().to_vec());
    let ee_msg = build_encrypted_extensions(&ch.alpn);
    transcript.update(&ee_msg);

    let ed_signing = cached_temp_ed25519_key();
    let ed_pub = ed_signing.verifying_key().to_bytes();

    let mut mac = <HmacSha512 as Mac>::new_from_slice(&auth_key)
        .map_err(|_| io::Error::other("HMAC key"))?;
    mac.update(&ed_pub);
    let hmac_bytes = mac.clone().finalize().into_bytes();
    let mut hmac_sig = [0u8; 64];
    hmac_sig.copy_from_slice(&hmac_bytes);

    let mldsa_sig = if !cfg.mldsa65_seed.trim().is_empty() {
        mac.update(&hs_msg);
        mac.update(&sh_msg);
        let transcript_mac = mac.finalize().into_bytes();
        let sig = crate::model::sign_mldsa65(&cfg.mldsa65_seed, transcript_mac.as_slice())
            .map_err(io::Error::other)?;
        Some(sig)
    } else {
        None
    };

    let cert_der = build_reality_cert_der(&ed_pub, &hmac_sig, mldsa_sig.as_deref());
    let cert_msg = build_certificate_msg(&cert_der);
    transcript.update(&cert_msg);

    let cv_hash = transcript.current_hash();
    let cv_msg = build_certificate_verify_msg(ed_signing, &cv_hash);
    transcript.update(&cv_msg);

    let fin_verify = compute_finished_verify_data(
        cipher,
        &keys.server_handshake_traffic_secret,
        &transcript.current_hash(),
    );
    let mut fin_msg = Vec::with_capacity(4 + fin_verify.len());
    fin_msg.push(0x14);
    let vlen = fin_verify.len();
    fin_msg.push(((vlen >> 16) & 0xff) as u8);
    fin_msg.push(((vlen >> 8) & 0xff) as u8);
    fin_msg.push((vlen & 0xff) as u8);
    fin_msg.extend_from_slice(&fin_verify);
    transcript.update(&fin_msg);

    let server_finished_hash = transcript.current_hash();
    let (c_ap_secret, s_ap_secret) = keys.compute_app_secrets(&server_finished_hash);

    let mut hs_plain =
        Vec::with_capacity(ee_msg.len() + cert_msg.len() + cv_msg.len() + fin_msg.len());
    hs_plain.extend_from_slice(&ee_msg);
    hs_plain.extend_from_slice(&cert_msg);
    hs_plain.extend_from_slice(&cv_msg);
    hs_plain.extend_from_slice(&fin_msg);

    let enc_hs_records = seal_mirrored_server_handshake(
        &mut s_hs_cipher,
        &hs_plain,
        mirrored.as_ref().map(|m| m.enc_record_lens.as_slice()),
    )?;

    let mut flight =
        Vec::with_capacity(sh_record.len() + ccs_record.len() + enc_hs_records.len());
    flight.extend_from_slice(&sh_record);
    flight.extend_from_slice(&ccs_record);
    flight.extend_from_slice(&enc_hs_records);
    inner.write_all(&flight).await?;
    inner.flush().await?;

    let expected_client_fin = compute_finished_verify_data(
        cipher,
        &keys.client_handshake_traffic_secret,
        &server_finished_hash,
    );

    let mut pre_read_pos = 0usize;
    loop {
        let (rhdr, rbody) =
            read_tls_record_buffered(&mut inner, &mut pre_read_buf, &mut pre_read_pos).await?;
        if rhdr[0] == 0x14 {
            continue;
        }
        if rhdr[0] != 0x17 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected encrypted client Finished",
            ));
        }
        let (ct, plain) = c_hs_cipher.open_record(&rhdr, &rbody)?;
        if ct != 0x16 || plain.len() < 4 || plain[0] != 0x14 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid client Finished message",
            ));
        }
        let flen = ((plain[1] as usize) << 16) | ((plain[2] as usize) << 8) | (plain[3] as usize);
        if plain.len() != 4 + flen {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed client Finished length",
            ));
        }
        if plain[4..4 + flen].ct_eq(&expected_client_fin).unwrap_u8() != 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "client Finished mismatch",
            ));
        }
        break;
    }

    let mut write_cipher = TrafficCipher::from_traffic_secret(cipher, &s_ap_secret)?;
    let read_cipher = TrafficCipher::from_traffic_secret(cipher, &c_ap_secret)?;

    if let Some(nst_ct_lens) = cfg.replay_cache.get_post_handshake_lens(&mirror_key) {
        if !nst_ct_lens.is_empty() {
            let mut nst_flight = Vec::with_capacity(nst_ct_lens.iter().map(|&l| 5 + l).sum());
            for ct_len in nst_ct_lens {
                append_nst_record_with_ciphertext_len(&mut write_cipher, &mut nst_flight, ct_len)?;
            }
            if !nst_flight.is_empty() {
                let _ = inner.write_all(&nst_flight).await;
                let _ = inner.flush().await;
            }
        }
    } else if ch.psk_dhe_ke {
        let mut nst_flight = Vec::with_capacity(512);
        for _ in 0..2 {
            let nst_msg = build_new_session_ticket_msg();
            if let Ok(nst_rec) = write_cipher.seal_record(0x16, &nst_msg) {
                nst_flight.extend_from_slice(&nst_rec);
            }
        }
        if !nst_flight.is_empty() {
            let _ = inner.write_all(&nst_flight).await;
            let _ = inner.flush().await;
        }
    }

    let mut tls_stream = RealityTlsStream::new_with_role(
        inner,
        read_cipher,
        write_cipher,
        false,
        selected_alpn,
    );
    if pre_read_pos < pre_read_buf.len() {
        tls_stream
            .read_raw_buf
            .extend_from_slice(&pre_read_buf[pre_read_pos..]);
    }
    Ok(Some(tls_stream))
}

fn append_nst_record_with_ciphertext_len(
    write_cipher: &mut TrafficCipher,
    out: &mut Vec<u8>,
    target_ct_len: usize,
) -> io::Result<()> {
    // Match upstream `XTLS/REALITY` (`reality_tls.go:404-413`) by sealing a 0-byte inner `0x17`
    // (ApplicationData) padded record: exact `17 + max_plain_cap` wire ciphertext length, legal
    // even for `!psk_dhe_ke` (Firefox 148), and silently skipped by TLS 1.3 receivers without
    // yielding any spurious application byte.
    let clamped_ct = target_ct_len.clamp(17, MAX_TLS_CIPHERTEXT_LEN);
    let max_plain_cap = clamped_ct - 17;
    write_cipher.seal_record_padded_into(out, 0x17, &[], max_plain_cap)
}

fn build_new_session_ticket_msg() -> Vec<u8> {
    let mut b = [0u8; 1];
    rand::rng().fill_bytes(&mut b);
    let ticket_len = 168 + (b[0] as usize % 64);
    build_new_session_ticket_msg_with_ticket_len(ticket_len)
}

fn build_new_session_ticket_msg_with_ticket_len(ticket_len: usize) -> Vec<u8> {
    let mut rand_hdr = [0u8; 12];
    rand::rng().fill_bytes(&mut rand_hdr);
    let mut ticket = vec![0u8; ticket_len];
    rand::rng().fill_bytes(&mut ticket);
    let body_len = 4 + 4 + 1 + 8 + 2 + ticket_len + 2;
    let mut msg = Vec::with_capacity(4 + body_len);
    msg.push(0x04); // NewSessionTicket
    msg.push(((body_len >> 16) & 0xff) as u8);
    msg.push(((body_len >> 8) & 0xff) as u8);
    msg.push((body_len & 0xff) as u8);
    msg.extend_from_slice(&86400u32.to_be_bytes()); // ticket_lifetime (24h)
    msg.extend_from_slice(&rand_hdr[0..4]); // ticket_age_add
    msg.push(8); // ticket_nonce len
    msg.extend_from_slice(&rand_hdr[4..12]);
    msg.extend_from_slice(&(ticket_len as u16).to_be_bytes());
    msg.extend_from_slice(&ticket);
    msg.extend_from_slice(&[0x00, 0x00]); // extensions len = 0
    msg
}

fn validate_reality_sid(
    sid_plain: &[u8; 16],
    encrypted_sid: &[u8; 32],
    short_ids: &[(Vec<u8>, usize)],
    max_time_diff_ms: u64,
    replay_cache: &RealityReplayCache,
) -> bool {
    let ts = u32::from_be_bytes([sid_plain[4], sid_plain[5], sid_plain[6], sid_plain[7]]) as i64;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    if max_time_diff_ms > 0 {
        let max_diff_sec = (max_time_diff_ms / 1000).max(1) as i64;
        if (now - ts).abs() > max_diff_sec {
            return false;
        }
    }
    let sid_bytes = &sid_plain[8..16];
    if !short_ids.is_empty() {
        let mut matched = false;
        for (allowed, n) in short_ids {
            let len = (*n).min(8).min(allowed.len());
            if sid_bytes[..len] == allowed[..len] && sid_bytes[len..].iter().all(|&b| b == 0) {
                matched = true;
                break;
            }
        }
        if !matched {
            return false;
        }
    }
    let window_sec = if max_time_diff_ms > 0 {
        (max_time_diff_ms / 1000).max(1)
    } else {
        180
    };
    let ttl = Duration::from_secs(window_sec * 2 + 30);
    replay_cache.check_and_insert(*encrypted_sid, ttl)
}

/// Unbounded bidirectional fallback splice (no 300s artificial cutoff!) with proper TCP half-close
/// (`SHUT_WR` / `CloseWrite`) propagation via `tokio::io::copy_bidirectional`.
fn fallback_spliced_conn(
    mut client: TcpStream,
    mut remote: TcpStream,
    pending_to_client: Vec<u8>,
) {
    tokio::spawn(async move {
        if !pending_to_client.is_empty()
            && (client.write_all(&pending_to_client).await.is_err()
                || client.flush().await.is_err())
        {
            let _ = remote.shutdown().await;
            return;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
        let _ = remote.shutdown().await;
        let _ = client.shutdown().await;
    });
}

const TLS13_HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

#[derive(Clone)]
struct MirroredDestFlight {
    cipher: Tls13Cipher,
    selected_group: u16,
    ext_order: Vec<u16>,
    enc_record_lens: Vec<usize>,
}

async fn mirror_dest_server_flight_after_hello(
    dest_conn: Option<TcpStream>,
    offered_ciphers: &[u16],
) -> Option<MirroredDestFlight> {
    let mut remote = dest_conn?;
    let _ = remote.flush().await;

    let (sh_hdr, sh_body) = loop {
        let (hdr, body) =
            tokio::time::timeout(Duration::from_millis(2500), read_tls_record(&mut remote))
                .await
                .ok()?
                .ok()?;
        if hdr[0] == 0x14 {
            continue;
        }
        break (hdr, body);
    };
    if sh_hdr[0] != 0x16 {
        return None;
    }
    let (cipher_id, selected_group, ext_order) = parse_dest_server_hello(&sh_body)?;
    if !offered_ciphers.contains(&cipher_id) {
        return None;
    }
    let cipher = Tls13Cipher::from_id(cipher_id)?;

    let mut enc_record_lens = Vec::with_capacity(4);
    let mut total_ct = 0usize;
    while enc_record_lens.len() < 8 && total_ct < 32768 {
        // Never use a 60ms inter-record timeout before seeing a realistic certificate flight
        // (`total_ct >= 512`), preventing truncation when `dest` sends EE and Certificate in
        // separate TCP windows across high-RTT paths.
        let wait = if enc_record_lens.is_empty() || total_ct < 512 {
            Duration::from_millis(1500)
        } else if enc_record_lens.len() >= 4 {
            Duration::from_millis(50)
        } else {
            Duration::from_millis(250)
        };
        let Ok(Ok((hdr, body))) = tokio::time::timeout(wait, read_tls_record(&mut remote)).await
        else {
            break;
        };
        match hdr[0] {
            0x14 => continue,
            0x17 => {
                if (18..=MAX_TLS_CIPHERTEXT_LEN).contains(&body.len()) {
                    total_ct += body.len();
                    enc_record_lens.push(body.len());
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
    let _ = remote.shutdown().await;
    Some(MirroredDestFlight {
        cipher,
        selected_group,
        ext_order,
        enc_record_lens,
    })
}

fn parse_dest_server_hello(record_body: &[u8]) -> Option<(u16, u16, Vec<u16>)> {
    if record_body.len() < 42 || record_body[0] != 0x02 {
        return None;
    }
    let hs_len = ((record_body[1] as usize) << 16)
        | ((record_body[2] as usize) << 8)
        | (record_body[3] as usize);
    if record_body.len() < 4 + hs_len {
        return None;
    }
    let body = &record_body[4..4 + hs_len];
    if body.len() < 35 || body[2..34] == TLS13_HRR_RANDOM {
        return None;
    }
    let mut pos = 34usize;
    let sid_len = body[pos] as usize;
    pos += 1 + sid_len;
    if pos + 5 > body.len() {
        return None;
    }
    let cipher_suite = u16::from_be_bytes([body[pos], body[pos + 1]]);
    pos += 3;
    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + exts_len > body.len() {
        return None;
    }
    let exts_end = pos + exts_len;
    let mut selected_version = 0u16;
    let mut selected_group = 0u16;
    let mut ext_order = Vec::with_capacity(2);
    while pos + 4 <= exts_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > exts_end {
            return None;
        }
        let ext_body = &body[pos..pos + ext_len];
        pos += ext_len;
        match ext_type {
            0x002b if ext_body.len() == 2 => {
                selected_version = u16::from_be_bytes([ext_body[0], ext_body[1]]);
                ext_order.push(0x002b);
            }
            0x0033 if ext_body.len() >= 4 => {
                let group = u16::from_be_bytes([ext_body[0], ext_body[1]]);
                if group == 0x001d || group == 0x11ec {
                    selected_group = group;
                }
                ext_order.push(0x0033);
            }
            _ => {}
        }
    }
    if selected_version != 0x0304 || selected_group == 0 {
        return None;
    }
    Some((cipher_suite, selected_group, ext_order))
}

fn seal_mirrored_server_handshake(
    cipher: &mut TrafficCipher,
    hs_plain: &[u8],
    mirrored_ct_lens: Option<&[usize]>,
) -> io::Result<Vec<u8>> {
    if let Some(lens) = mirrored_ct_lens {
        if !lens.is_empty()
            && lens.len() <= hs_plain.len()
            && lens.iter().all(|&l| (18..=MAX_TLS_CIPHERTEXT_LEN).contains(&l))
        {
            let mut caps: Vec<usize> = lens.iter().map(|&l| l - 17).collect();
            let cap_sum: usize = caps.iter().sum();
            if cap_sum < hs_plain.len() && caps.len() >= 2 {
                // If an ML-DSA-65 signature expanded our Certificate past a Brotli-compressed
                // `dest`'s Certificate record, expand the largest record slot (Certificate) so
                // `dest`'s multi-record flight shape (`[EE, Cert, CV, Fin]`) stays intact.
                if let Some((max_idx, _)) = caps.iter().enumerate().max_by_key(|(_, &c)| c) {
                    let deficit = hs_plain.len() - cap_sum;
                    caps[max_idx] = (caps[max_idx] + deficit).min(16384);
                }
            }
            let new_sum: usize = caps.iter().sum();
            if new_sum >= hs_plain.len() {
                let mut out = Vec::with_capacity(caps.iter().map(|&c| 5 + 17 + c).sum());
                let mut offset = 0usize;
                for (i, &cap) in caps.iter().enumerate() {
                    let rem = hs_plain.len() - offset;
                    let records_after = caps.len() - 1 - i;
                    let take = if records_after == 0 {
                        rem
                    } else {
                        (rem - records_after).min(cap)
                    };
                    let zero_pad = cap - take;
                    cipher.seal_record_padded_into(
                        &mut out,
                        0x16,
                        &hs_plain[offset..offset + take],
                        zero_pad,
                    )?;
                    offset += take;
                }
                return Ok(out);
            }
        }
    }

    let mut pad_len = 0usize;
    let natural_ct = hs_plain.len() + 17;
    if natural_ct < 2048 {
        let mut rnd = [0u8; 2];
        rand::rng().fill_bytes(&mut rnd);
        let target_ct = 2176 + (u16::from_be_bytes(rnd) as usize % 512);
        pad_len = target_ct.saturating_sub(natural_ct);
    }
    let mut out = Vec::with_capacity(5 + natural_ct + pad_len);
    cipher.seal_record_padded_into(&mut out, 0x16, hs_plain, pad_len)?;
    Ok(out)
}

struct ParsedClientHello {
    client_random: [u8; 32],
    session_id: [u8; 32],
    sid_offset: usize,
    cipher_suites: Vec<u16>,
    sni: String,
    alpn: Vec<String>,
    x25519_pub: [u8; 32],
    mlkem768_share: Option<([u8; 1184], [u8; 32])>,
    psk_dhe_ke: bool,
}

fn parse_client_hello(hs_msg: &[u8]) -> io::Result<ParsedClientHello> {
    if hs_msg.len() < 42 || hs_msg[0] != 0x01 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not ClientHello"));
    }
    let body_len = ((hs_msg[1] as usize) << 16) | ((hs_msg[2] as usize) << 8) | (hs_msg[3] as usize);
    if hs_msg.len() < 4 + body_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated ClientHello",
        ));
    }
    let mut pos = 6usize;
    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&hs_msg[pos..pos + 32]);
    pos += 32;
    let sid_len = hs_msg[pos] as usize;
    pos += 1;
    if sid_len != 32 || pos + 32 > hs_msg.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ClientHello session_id not 32 bytes",
        ));
    }
    let sid_offset = pos;
    let mut session_id = [0u8; 32];
    session_id.copy_from_slice(&hs_msg[pos..pos + 32]);
    pos += 32;

    if pos + 2 > hs_msg.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "no cipher suites"));
    }
    let cs_len = u16::from_be_bytes([hs_msg[pos], hs_msg[pos + 1]]) as usize;
    pos += 2;
    if pos + cs_len > hs_msg.len() || !cs_len.is_multiple_of(2) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid cipher suites",
        ));
    }
    let mut cipher_suites = Vec::with_capacity(cs_len / 2);
    for chunk in hs_msg[pos..pos + cs_len].as_chunks::<2>().0 {
        cipher_suites.push(u16::from_be_bytes(*chunk));
    }
    pos += cs_len;

    if pos >= hs_msg.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "no compression"));
    }
    let comp_len = hs_msg[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > hs_msg.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "no extensions"));
    }
    let exts_len = u16::from_be_bytes([hs_msg[pos], hs_msg[pos + 1]]) as usize;
    pos += 2;
    if pos + exts_len > hs_msg.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated extensions",
        ));
    }
    let exts_end = pos + exts_len;
    let mut sni = String::new();
    let mut alpn = Vec::new();
    let mut x25519_pub: Option<[u8; 32]> = None;
    let mut mlkem768_share: Option<([u8; 1184], [u8; 32])> = None;
    let mut psk_dhe_ke = false;

    while pos + 4 <= exts_end {
        let ext_type = u16::from_be_bytes([hs_msg[pos], hs_msg[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs_msg[pos + 2], hs_msg[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > exts_end {
            break;
        }
        let ext_data = &hs_msg[pos..pos + ext_len];
        pos += ext_len;

        match ext_type {
            0x0000 => {
                if ext_data.len() >= 5 && ext_data[2] == 0 {
                    let name_len = u16::from_be_bytes([ext_data[3], ext_data[4]]) as usize;
                    if 5 + name_len <= ext_data.len() {
                        if let Ok(s) = std::str::from_utf8(&ext_data[5..5 + name_len]) {
                            sni = s.to_string();
                        }
                    }
                }
            }
            0x0010 => {
                if ext_data.len() >= 2 {
                    let mut apos = 2usize;
                    while apos < ext_data.len() {
                        let plen = ext_data[apos] as usize;
                        apos += 1;
                        if apos + plen <= ext_data.len() {
                            if let Ok(p) = std::str::from_utf8(&ext_data[apos..apos + plen]) {
                                alpn.push(p.to_string());
                            }
                        }
                        apos += plen;
                    }
                }
            }
            0x002d => {
                if !ext_data.is_empty() {
                    let mlen = (ext_data[0] as usize).min(ext_data.len().saturating_sub(1));
                    if ext_data[1..1 + mlen].contains(&0x01) {
                        psk_dhe_ke = true;
                    }
                }
            }
            0x0033 if ext_data.len() >= 2 => {
                let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                let mut kpos = 2usize;
                let kend = (2 + list_len).min(ext_data.len());
                while kpos + 4 <= kend {
                    let group = u16::from_be_bytes([ext_data[kpos], ext_data[kpos + 1]]);
                    let klen =
                        u16::from_be_bytes([ext_data[kpos + 2], ext_data[kpos + 3]]) as usize;
                    kpos += 4;
                    if kpos + klen > kend {
                        break;
                    }
                    if group == 0x001d && klen == 32 {
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(&ext_data[kpos..kpos + 32]);
                        x25519_pub = Some(pk);
                    } else if group == 0x11ec && klen == 1216 {
                        let mut ek = [0u8; 1184];
                        let mut pk = [0u8; 32];
                        ek.copy_from_slice(&ext_data[kpos..kpos + 1184]);
                        pk.copy_from_slice(&ext_data[kpos + 1184..kpos + 1216]);
                        mlkem768_share = Some((ek, pk));
                    }
                    kpos += klen;
                }
            }
            _ => {}
        }
    }

    let x25519_pub = x25519_pub
        .or_else(|| mlkem768_share.as_ref().map(|(_, pk)| *pk))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing X25519 key_share"))?;

    Ok(ParsedClientHello {
        client_random,
        session_id,
        sid_offset,
        cipher_suites,
        sni,
        alpn,
        x25519_pub,
        mlkem768_share,
        psk_dhe_ke,
    })
}

struct ParsedServerHello {
    is_hrr: bool,
    cipher_suite: u16,
    key_share_group: u16,
    key_share_bytes: Vec<u8>,
    cookie: Option<Vec<u8>>,
}

fn parse_server_hello(record_body: &[u8]) -> io::Result<ParsedServerHello> {
    if record_body.len() < 42 || record_body[0] != 0x02 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a ServerHello message",
        ));
    }
    let hs_len =
        ((record_body[1] as usize) << 16) | ((record_body[2] as usize) << 8) | (record_body[3] as usize);
    if record_body.len() < 4 + hs_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ServerHello truncated",
        ));
    }
    let body = &record_body[4..4 + hs_len];
    if body.len() < 35 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "short ServerHello"));
    }
    let is_hrr = body[2..34] == TLS13_HRR_RANDOM;
    let mut pos = 34usize;
    let sid_len = body[pos] as usize;
    pos += 1 + sid_len;
    if pos + 3 > body.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ServerHello missing cipher",
        ));
    }
    let cipher_suite = u16::from_be_bytes([body[pos], body[pos + 1]]);
    pos += 3;
    if pos + 2 > body.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ServerHello missing extensions",
        ));
    }
    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + exts_len > body.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ServerHello extensions truncated",
        ));
    }
    let exts_end = pos + exts_len;
    let mut selected_version = 0u16;
    let mut key_share_group = 0u16;
    let mut key_share_bytes = Vec::new();
    let mut cookie = None;
    while pos + 4 <= exts_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > exts_end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ServerHello ext truncated",
            ));
        }
        let ext_body = &body[pos..pos + ext_len];
        pos += ext_len;
        match ext_type {
            0x002b if ext_body.len() == 2 => {
                selected_version = u16::from_be_bytes([ext_body[0], ext_body[1]]);
            }
            0x002c if ext_body.len() >= 2 => {
                let clen = u16::from_be_bytes([ext_body[0], ext_body[1]]) as usize;
                if 2 + clen == ext_body.len() {
                    cookie = Some(ext_body[2..].to_vec());
                }
            }
            0x0033 => {
                if is_hrr && ext_body.len() == 2 {
                    key_share_group = u16::from_be_bytes([ext_body[0], ext_body[1]]);
                } else if !is_hrr && ext_body.len() >= 4 {
                    key_share_group = u16::from_be_bytes([ext_body[0], ext_body[1]]);
                    let klen = u16::from_be_bytes([ext_body[2], ext_body[3]]) as usize;
                    if 4 + klen == ext_body.len() {
                        key_share_bytes = ext_body[4..4 + klen].to_vec();
                    }
                }
            }
            _ => {}
        }
    }
    if selected_version != 0x0304 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Server did not negotiate TLS 1.3",
        ));
    }
    Ok(ParsedServerHello {
        is_hrr,
        cipher_suite,
        key_share_group,
        key_share_bytes,
        cookie,
    })
}

#[cfg(test)]
fn build_server_hello_ordered(
    server_random: &[u8; 32],
    session_id: &[u8; 32],
    cipher_suite: u16,
    srv_x25519_pub: &[u8; 32],
    ext_order: &[u16],
) -> Vec<u8> {
    build_server_hello_ordered_group(
        server_random,
        session_id,
        cipher_suite,
        0x001d,
        srv_x25519_pub,
        ext_order,
    )
}

fn build_server_hello_ordered_group(
    server_random: &[u8; 32],
    session_id: &[u8; 32],
    cipher_suite: u16,
    group_id: u16,
    srv_key_share: &[u8],
    ext_order: &[u16],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(96 + srv_key_share.len());
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(server_random);
    body.push(32);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&cipher_suite.to_be_bytes());
    body.push(0x00);

    let ks_ext_len = (4 + srv_key_share.len()) as u16;
    let ks_len = srv_key_share.len() as u16;
    let mut exts = Vec::with_capacity(16 + srv_key_share.len());
    let mut wrote_vers = false;
    let mut wrote_ks = false;
    for &ext_id in ext_order {
        if ext_id == 0x002b && !wrote_vers {
            exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
            wrote_vers = true;
        } else if ext_id == 0x0033 && !wrote_ks {
            exts.extend_from_slice(&0x0033u16.to_be_bytes());
            exts.extend_from_slice(&ks_ext_len.to_be_bytes());
            exts.extend_from_slice(&group_id.to_be_bytes());
            exts.extend_from_slice(&ks_len.to_be_bytes());
            exts.extend_from_slice(srv_key_share);
            wrote_ks = true;
        }
    }
    if !wrote_vers {
        exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    }
    if !wrote_ks {
        exts.extend_from_slice(&0x0033u16.to_be_bytes());
        exts.extend_from_slice(&ks_ext_len.to_be_bytes());
        exts.extend_from_slice(&group_id.to_be_bytes());
        exts.extend_from_slice(&ks_len.to_be_bytes());
        exts.extend_from_slice(srv_key_share);
    }

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut msg = Vec::with_capacity(4 + body.len());
    msg.push(0x02);
    let len = body.len();
    msg.push(((len >> 16) & 0xff) as u8);
    msg.push(((len >> 8) & 0xff) as u8);
    msg.push((len & 0xff) as u8);
    msg.extend_from_slice(&body);
    msg
}

fn build_encrypted_extensions(client_alpn: &[String]) -> Vec<u8> {
    let selected = client_alpn
        .iter()
        .find(|a| a.as_str() == "h2" || a.as_str() == "http/1.1");
    let mut exts = Vec::new();
    if let Some(proto) = selected {
        let pb = proto.as_bytes();
        let list_len = 1 + pb.len();
        let ext_len = 2 + list_len;
        exts.extend_from_slice(&0x0010u16.to_be_bytes());
        exts.extend_from_slice(&(ext_len as u16).to_be_bytes());
        exts.extend_from_slice(&(list_len as u16).to_be_bytes());
        exts.push(pb.len() as u8);
        exts.extend_from_slice(pb);
    }
    let body_len = 2 + exts.len();
    let mut msg = Vec::with_capacity(4 + body_len);
    msg.push(0x08);
    msg.push(((body_len >> 16) & 0xff) as u8);
    msg.push(((body_len >> 8) & 0xff) as u8);
    msg.push((body_len & 0xff) as u8);
    msg.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    msg.extend_from_slice(&exts);
    msg
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + content.len());
    out.push(tag);
    let len = content.len();
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let b1 = input[1];
    let (hdr_len, len) = if b1 < 128 {
        (2usize, b1 as usize)
    } else if b1 == 0x81 {
        if input.len() < 3 {
            return None;
        }
        (3usize, input[2] as usize)
    } else if b1 == 0x82 {
        if input.len() < 4 {
            return None;
        }
        (4usize, ((input[2] as usize) << 8) | (input[3] as usize))
    } else if b1 == 0x83 {
        if input.len() < 5 {
            return None;
        }
        (
            5usize,
            ((input[2] as usize) << 16) | ((input[3] as usize) << 8) | (input[4] as usize),
        )
    } else {
        return None;
    };
    if input.len() < hdr_len + len {
        return None;
    }
    Some((tag, &input[hdr_len..hdr_len + len], &input[hdr_len + len..]))
}

fn build_reality_cert_der(
    ed_pub: &[u8; 32],
    hmac_sig: &[u8; 64],
    mldsa_sig: Option<&[u8]>,
) -> Vec<u8> {
    let mut tbs_items = Vec::new();
    // version v3: [0] EXPLICIT INTEGER 2
    tbs_items.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02]);
    // serialNumber: INTEGER 1
    tbs_items.extend_from_slice(&[0x02, 0x01, 0x01]);
    // signature: AlgorithmIdentifier Ed25519 (1.3.101.112)
    tbs_items.extend_from_slice(&[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]);
    // issuer: SEQUENCE {}
    tbs_items.extend_from_slice(&[0x30, 0x00]);
    // validity: SEQUENCE { UTCTime, UTCTime }
    tbs_items.extend_from_slice(&[
        0x30, 0x1e, 0x17, 0x0d, b'2', b'4', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0',
        b'0', b'Z', 0x17, 0x0d, b'3', b'4', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0',
        b'0', b'Z',
    ]);
    // subject: SEQUENCE {}
    tbs_items.extend_from_slice(&[0x30, 0x00]);
    // subjectPublicKeyInfo: SEQUENCE { alg Ed25519, BIT STRING (0x00 + ed_pub) }
    tbs_items.extend_from_slice(&[
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ]);
    tbs_items.extend_from_slice(ed_pub);

    if let Some(msig) = mldsa_sig {
        let mut ext_entry = Vec::new();
        ext_entry.extend_from_slice(&OID_MLDSA65_REALITY);
        ext_entry.extend_from_slice(&der_tlv(0x04, msig));
        let ext_seq = der_tlv(0x30, &ext_entry);
        let exts_seq = der_tlv(0x30, &ext_seq);
        let exts_explicit = der_tlv(0xa3, &exts_seq);
        tbs_items.extend_from_slice(&exts_explicit);
    }

    let tbs = der_tlv(0x30, &tbs_items);
    let mut cert_items = Vec::with_capacity(tbs.len() + 80);
    cert_items.extend_from_slice(&tbs);
    cert_items.extend_from_slice(&[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]);
    cert_items.extend_from_slice(&[0x03, 0x41, 0x00]);
    cert_items.extend_from_slice(hmac_sig);

    der_tlv(0x30, &cert_items)
}

fn build_certificate_msg(cert_der: &[u8]) -> Vec<u8> {
    let entry_len = 3 + cert_der.len() + 2;
    let body_len = 1 + 3 + entry_len;
    let mut msg = Vec::with_capacity(4 + body_len);
    msg.push(0x0b);
    msg.push(((body_len >> 16) & 0xff) as u8);
    msg.push(((body_len >> 8) & 0xff) as u8);
    msg.push((body_len & 0xff) as u8);
    msg.push(0x00);
    msg.push(((entry_len >> 16) & 0xff) as u8);
    msg.push(((entry_len >> 8) & 0xff) as u8);
    msg.push((entry_len & 0xff) as u8);
    let clen = cert_der.len();
    msg.push(((clen >> 16) & 0xff) as u8);
    msg.push(((clen >> 8) & 0xff) as u8);
    msg.push((clen & 0xff) as u8);
    msg.extend_from_slice(cert_der);
    msg.extend_from_slice(&[0x00, 0x00]);
    msg
}

fn build_certificate_verify_msg(ed_signing: &SigningKey, transcript_hash: &[u8]) -> Vec<u8> {
    let mut verify_input = Vec::with_capacity(64 + 33 + 1 + transcript_hash.len());
    verify_input.extend_from_slice(&[0x20u8; 64]);
    verify_input.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    verify_input.push(0x00);
    verify_input.extend_from_slice(transcript_hash);
    let sig = ed_signing.sign(&verify_input).to_bytes();

    let body_len = 4 + sig.len();
    let mut msg = Vec::with_capacity(4 + body_len);
    msg.push(0x0f);
    msg.push(((body_len >> 16) & 0xff) as u8);
    msg.push(((body_len >> 8) & 0xff) as u8);
    msg.push((body_len & 0xff) as u8);
    msg.extend_from_slice(&0x0807u16.to_be_bytes());
    msg.extend_from_slice(&(sig.len() as u16).to_be_bytes());
    msg.extend_from_slice(&sig);
    msg
}

fn extract_cert_chain_ders(cert_msg_body: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    if cert_msg_body.len() < 4 {
        return out;
    }
    let ctx_len = cert_msg_body[0] as usize;
    if cert_msg_body.len() < 1 + ctx_len + 3 {
        return out;
    }
    let list_pos = 1 + ctx_len;
    let list_len = ((cert_msg_body[list_pos] as usize) << 16)
        | ((cert_msg_body[list_pos + 1] as usize) << 8)
        | (cert_msg_body[list_pos + 2] as usize);
    let mut pos = list_pos + 3;
    let end = (pos + list_len).min(cert_msg_body.len());
    while pos + 3 <= end {
        let clen = ((cert_msg_body[pos] as usize) << 16)
            | ((cert_msg_body[pos + 1] as usize) << 8)
            | (cert_msg_body[pos + 2] as usize);
        pos += 3;
        if pos + clen + 2 > end {
            break;
        }
        out.push(cert_msg_body[pos..pos + clen].to_vec());
        pos += clen;
        let elen = u16::from_be_bytes([cert_msg_body[pos], cert_msg_body[pos + 1]]) as usize;
        pos += 2 + elen;
    }
    out
}

fn verify_reality_certificate(
    cert_msg_body: &[u8],
    auth_key: &[u8; 32],
    mldsa65_verify: &str,
    client_hello_hs: &[u8],
    server_hello_hs: &[u8],
) -> io::Result<[u8; 32]> {
    if cert_msg_body.len() < 4 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Cert msg short"));
    }
    let ctx_len = cert_msg_body[0] as usize;
    if cert_msg_body.len() < 1 + ctx_len + 3 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Cert list short"));
    }
    let pos = 1 + ctx_len + 3;
    if cert_msg_body.len() < pos + 3 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "No cert entry"));
    }
    let cert_len = ((cert_msg_body[pos] as usize) << 16)
        | ((cert_msg_body[pos + 1] as usize) << 8)
        | (cert_msg_body[pos + 2] as usize);
    if cert_msg_body.len() < pos + 3 + cert_len {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Cert truncated"));
    }
    let cert_der = &cert_msg_body[pos + 3..pos + 3 + cert_len];

    let spki_prefix: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    let pub_pos = cert_der
        .windows(spki_prefix.len())
        .position(|w| w == spki_prefix)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "REALITY cert not Ed25519",
            )
        })?;
    let key_start = pub_pos + spki_prefix.len();
    if cert_der.len() < key_start + 32 || cert_der.len() < 67 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Cert key short"));
    }
    let mut ed_pub = [0u8; 32];
    ed_pub.copy_from_slice(&cert_der[key_start..key_start + 32]);

    let sig_hdr_pos = cert_der.len() - 67;
    if cert_der[sig_hdr_pos..sig_hdr_pos + 3] != [0x03, 0x41, 0x00] {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "REALITY cert signature BIT STRING mismatch",
        ));
    }
    let cert_sig = &cert_der[sig_hdr_pos + 3..];

    let mut mac = <HmacSha512 as Mac>::new_from_slice(auth_key)
        .map_err(|_| io::Error::other("HMAC key"))?;
    mac.update(&ed_pub);
    let expected_sig = mac.clone().finalize().into_bytes();

    if cert_sig.ct_eq(expected_sig.as_slice()).unwrap_u8() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "REALITY certificate HMAC-SHA512 mismatch",
        ));
    }

    if !mldsa65_verify.trim().is_empty() {
        let mldsa_sig = extract_mldsa_ext_from_cert(cert_der).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "REALITY certificate missing ML-DSA-65 extension",
            )
        })?;
        mac.update(client_hello_hs);
        mac.update(server_hello_hs);
        let transcript_mac = mac.finalize().into_bytes();
        if !crate::model::verify_mldsa65(mldsa65_verify, transcript_mac.as_slice(), mldsa_sig) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "REALITY certificate ML-DSA-65 signature invalid",
            ));
        }
    }

    Ok(ed_pub)
}

/// Parses X.509 `Certificate -> TBSCertificate -> [3] EXPLICIT (0xa3) -> Extensions[0].extnValue`
/// regardless of OID (supporting Xray `{0, 0}` `[0x06, 0x01, 0x00]` as well as NIST ML-DSA-65 OID).
fn extract_mldsa_ext_from_cert(cert_der: &[u8]) -> Option<&[u8]> {
    if let Some((0x30, cert_body, _)) = read_der_tlv(cert_der) {
        if let Some((0x30, mut tbs_rem, _)) = read_der_tlv(cert_body) {
            while !tbs_rem.is_empty() {
                let (tag, val, next) = read_der_tlv(tbs_rem)?;
                tbs_rem = next;
                if tag == 0xa3 {
                    let (0x30, exts_body, _) = read_der_tlv(val)? else {
                        return None;
                    };
                    let (0x30, mut ext0, _) = read_der_tlv(exts_body)? else {
                        return None;
                    };
                    // extnID OBJECT IDENTIFIER (0x06)
                    let (0x06, _oid, after_oid) = read_der_tlv(ext0)? else {
                        return None;
                    };
                    ext0 = after_oid;
                    // Optional critical BOOLEAN (0x01)
                    if ext0.first().copied() == Some(0x01) {
                        let (_, _, after_crit) = read_der_tlv(ext0)?;
                        ext0 = after_crit;
                    }
                    // extnValue OCTET STRING (0x04)
                    let (0x04, octets, _) = read_der_tlv(ext0)? else {
                        return None;
                    };
                    return Some(octets);
                }
            }
        }
    }

    // Fallback scan for legacy OID if non-standard wrapper
    let oid_pos = cert_der
        .windows(OID_MLDSA65_LEGACY.len())
        .position(|w| w == OID_MLDSA65_LEGACY)?;
    let (0x04, octets, _) = read_der_tlv(&cert_der[oid_pos + OID_MLDSA65_LEGACY.len()..])? else {
        return None;
    };
    Some(octets)
}

fn verify_server_cert_verify(
    cv_body: &[u8],
    ed_pub: &[u8; 32],
    transcript_hash: &[u8],
) -> io::Result<()> {
    if cv_body.len() < 4 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "CV short"));
    }
    let sig_scheme = u16::from_be_bytes([cv_body[0], cv_body[1]]);
    let sig_len = u16::from_be_bytes([cv_body[2], cv_body[3]]) as usize;
    if sig_scheme != 0x0807 || sig_len != 64 || cv_body.len() < 4 + sig_len {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Invalid Ed25519 CertificateVerify",
        ));
    }
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&cv_body[4..68]);
    let signature = Signature::from_bytes(&sig_bytes);
    let vk = VerifyingKey::from_bytes(ed_pub)
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "invalid Ed25519 pubkey"))?;

    let mut verify_input = Vec::with_capacity(64 + 33 + 1 + transcript_hash.len());
    verify_input.extend_from_slice(&[0x20u8; 64]);
    verify_input.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    verify_input.push(0x00);
    verify_input.extend_from_slice(transcript_hash);

    vk.verify(&verify_input, &signature).map_err(|_| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Ed25519 CertificateVerify signature invalid",
        )
    })
}

pub struct RealityTlsStream<S> {
    inner: S,
    read_cipher: TrafficCipher,
    write_cipher: TrafficCipher,
    read_raw_buf: Vec<u8>,
    read_raw_pos: usize,
    read_plain_buf: Vec<u8>,
    read_plain_pos: usize,
    write_cipher_buf: Vec<u8>,
    write_cipher_pos: usize,
    pending_write_len: usize,
    write_raw_passthrough: bool,
    read_raw_passthrough: bool,
    yield_per_record: bool,
    is_client: bool,
    negotiated_alpn: Option<Vec<u8>>,
    sent_close_notify: bool,
    eof: bool,
}

impl<S> RealityTlsStream<S> {
    #[cfg(test)]
    pub(crate) fn into_inner(self) -> S {
        self.inner
    }

    fn new_with_role(
        inner: S,
        read_cipher: TrafficCipher,
        write_cipher: TrafficCipher,
        is_client: bool,
        negotiated_alpn: Option<Vec<u8>>,
    ) -> Self {
        Self {
            inner,
            read_cipher,
            write_cipher,
            read_raw_buf: Vec::with_capacity(65664),
            read_raw_pos: 0,
            read_plain_buf: Vec::with_capacity(32768),
            read_plain_pos: 0,
            write_cipher_buf: Vec::with_capacity(65536 + 128),
            write_cipher_pos: 0,
            pending_write_len: 0,
            write_raw_passthrough: false,
            read_raw_passthrough: false,
            yield_per_record: false,
            is_client,
            negotiated_alpn,
            sent_close_notify: false,
            eof: false,
        }
    }

    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.negotiated_alpn.as_deref()
    }

    pub fn enable_raw_write(&mut self) {
        self.write_raw_passthrough = true;
    }

    pub fn enable_raw_read(&mut self) {
        self.read_raw_passthrough = true;
    }

    pub fn set_yield_per_record(&mut self, enable: bool) {
        self.yield_per_record = enable;
    }

    fn poll_flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.write_cipher_pos < self.write_cipher_buf.len() {
            let remaining = &self.write_cipher_buf[self.write_cipher_pos..];
            match Pin::new(&mut self.inner).poll_write(cx, remaining) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    self.write_cipher_pos += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.write_cipher_buf.clear();
        self.write_cipher_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for RealityTlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut produced = false;
        loop {
            if this.read_plain_pos < this.read_plain_buf.len() {
                let avail = &this.read_plain_buf[this.read_plain_pos..];
                let to_copy = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..to_copy]);
                this.read_plain_pos += to_copy;
                if this.read_plain_pos >= this.read_plain_buf.len() {
                    this.read_plain_buf.clear();
                    this.read_plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.read_raw_passthrough {
                if this.read_raw_pos < this.read_raw_buf.len() {
                    let avail = &this.read_raw_buf[this.read_raw_pos..];
                    let to_copy = avail.len().min(buf.remaining());
                    buf.put_slice(&avail[..to_copy]);
                    this.read_raw_pos += to_copy;
                    if this.read_raw_pos >= this.read_raw_buf.len() {
                        this.read_raw_buf.clear();
                        this.read_raw_pos = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }

            let raw_avail = this.read_raw_buf.len() - this.read_raw_pos;
            if raw_avail >= 5 {
                let base = this.read_raw_pos;
                let rlen =
                    u16::from_be_bytes([this.read_raw_buf[base + 3], this.read_raw_buf[base + 4]])
                        as usize;
                if rlen > MAX_TLS_CIPHERTEXT_LEN {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TLS record length overflow",
                    )));
                }
                if raw_avail >= 5 + rlen {
                    let mut header = [0u8; 5];
                    header.copy_from_slice(&this.read_raw_buf[base..base + 5]);
                    let rec_start = base + 5;
                    let rec_end = rec_start + rlen;
                    this.read_raw_pos = rec_end;
                    match header[0] {
                        0x14 => {
                            if this.read_raw_pos == this.read_raw_buf.len() {
                                this.read_raw_buf.clear();
                                this.read_raw_pos = 0;
                            }
                            continue;
                        }
                        0x17 => {
                            let (inner_ct, plain_len) = this.read_cipher.open_record_in_place(
                                &header,
                                &mut this.read_raw_buf[rec_start..rec_end],
                            )?;
                            match inner_ct {
                                0x17 => {
                                    if plain_len > 0 {
                                        let plain_slice =
                                            &this.read_raw_buf[rec_start..rec_start + plain_len];
                                        let direct = plain_slice.len().min(buf.remaining());
                                        if direct > 0 {
                                            buf.put_slice(&plain_slice[..direct]);
                                            produced = true;
                                        }
                                        if direct < plain_slice.len() {
                                            this.read_plain_buf.clear();
                                            this.read_plain_buf
                                                .extend_from_slice(&plain_slice[direct..]);
                                            this.read_plain_pos = 0;
                                        }
                                    }
                                    if this.read_raw_pos == this.read_raw_buf.len() {
                                        this.read_raw_buf.clear();
                                        this.read_raw_pos = 0;
                                        if this.read_raw_buf.capacity() > 256 * 1024 {
                                            this.read_raw_buf.shrink_to(65536);
                                        }
                                    }
                                    // When XTLS Vision is actively filtering (`yield_per_record`),
                                    // yield after each record so Vision 0x02 can switch to raw TCP.
                                    // Otherwise keep filling `buf` up to 64 KiB in a single poll.
                                    if produced && (this.yield_per_record || buf.remaining() == 0) {
                                        return Poll::Ready(Ok(()));
                                    }
                                    continue;
                                }
                                0x15 => {
                                    let plain =
                                        &this.read_raw_buf[rec_start..rec_start + plain_len];
                                    if plain.len() >= 2 && plain[1] == 0 {
                                        this.eof = true;
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::ConnectionReset,
                                        "TLS fatal alert",
                                    )));
                                }
                                0x16 => {
                                    if this.read_raw_pos == this.read_raw_buf.len() {
                                        this.read_raw_buf.clear();
                                        this.read_raw_pos = 0;
                                    }
                                    continue;
                                }
                                _ => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "Unexpected TLS inner content type",
                                    )));
                                }
                            }
                        }
                        0x15 => {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        _ => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "Unexpected outer TLS record",
                            )));
                        }
                    }
                }
            }

            if produced {
                return Poll::Ready(Ok(()));
            }

            if this.read_raw_pos > 0 {
                this.read_raw_buf.copy_within(this.read_raw_pos.., 0);
                let rem = this.read_raw_buf.len() - this.read_raw_pos;
                this.read_raw_buf.truncate(rem);
                this.read_raw_pos = 0;
                if this.read_raw_buf.capacity() > 256 * 1024 && rem < 16384 {
                    this.read_raw_buf.shrink_to(65664);
                }
            }

            if this.read_raw_buf.capacity() - this.read_raw_buf.len() < 32832 {
                this.read_raw_buf.reserve(65664);
            }
            match tokio_util::io::poll_read_buf(
                Pin::new(&mut this.inner),
                cx,
                &mut this.read_raw_buf,
            ) {
                Poll::Ready(Ok(0)) => {
                    this.eof = true;
                    if this.read_raw_pos == this.read_raw_buf.len() {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "TLS record truncated on EOF",
                    )));
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RealityTlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_cipher_pos < this.write_cipher_buf.len() {
            match this.poll_flush_write_buf(cx) {
                Poll::Ready(Ok(())) => {
                    if this.pending_write_len > 0 {
                        let written = std::mem::replace(&mut this.pending_write_len, 0);
                        return Poll::Ready(Ok(written));
                    }
                }
                Poll::Ready(Err(e)) => {
                    this.pending_write_len = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.write_raw_passthrough {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        let batch_len = buf.len().min(65536);
        this.write_cipher_buf.clear();
        this.write_cipher_pos = 0;
        this.pending_write_len = batch_len;
        for chunk in buf[..batch_len].chunks(16384) {
            if let Err(e) = this
                .write_cipher
                .seal_record_into(&mut this.write_cipher_buf, 0x17, chunk)
            {
                this.pending_write_len = 0;
                return Poll::Ready(Err(e));
            }
        }
        match this.poll_flush_write_buf(cx) {
            Poll::Ready(Ok(())) => {
                let written = std::mem::replace(&mut this.pending_write_len, 0);
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Err(e)) => {
                this.pending_write_len = 0;
                Poll::Ready(Err(e))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_write_buf(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => {
                this.pending_write_len = 0;
                return Poll::Ready(Err(e));
            }
            Poll::Pending => return Poll::Pending,
        }
        this.pending_write_len = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.is_client && !this.write_raw_passthrough && !this.sent_close_notify {
            match this.poll_flush_write_buf(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => {
                    this.pending_write_len = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
            this.pending_write_len = 0;
            this.sent_close_notify = true;
            if let Ok(alert_rec) = this.write_cipher.seal_record(0x15, &[0x01, 0x00]) {
                this.write_cipher_buf = alert_rec;
                this.write_cipher_pos = 0;
            }
        }
        match this.poll_flush_write_buf(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => {
                this.pending_write_len = 0;
                return Poll::Ready(Err(e));
            }
            Poll::Pending => return Poll::Pending,
        }
        this.pending_write_len = 0;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

pub struct RealityReadHalf<R> {
    inner: R,
    read_cipher: TrafficCipher,
    read_raw_buf: Vec<u8>,
    read_raw_pos: usize,
    read_plain_buf: Vec<u8>,
    read_plain_pos: usize,
    read_raw_passthrough: bool,
    yield_per_record: bool,
    eof: bool,
}

pub struct RealityWriteHalf<W> {
    inner: W,
    write_cipher: TrafficCipher,
    write_cipher_buf: Vec<u8>,
    write_cipher_pos: usize,
    pending_write_len: usize,
    write_raw_passthrough: bool,
    is_client: bool,
    sent_close_notify: bool,
}

impl RealityTlsStream<TcpStream> {
    pub fn into_split_tcp(
        self,
    ) -> (
        RealityReadHalf<tokio::net::tcp::OwnedReadHalf>,
        RealityWriteHalf<tokio::net::tcp::OwnedWriteHalf>,
    ) {
        let (r, w) = self.inner.into_split();
        (
            RealityReadHalf {
                inner: r,
                read_cipher: self.read_cipher,
                read_raw_buf: self.read_raw_buf,
                read_raw_pos: self.read_raw_pos,
                read_plain_buf: self.read_plain_buf,
                read_plain_pos: self.read_plain_pos,
                read_raw_passthrough: self.read_raw_passthrough,
                yield_per_record: self.yield_per_record,
                eof: self.eof,
            },
            RealityWriteHalf {
                inner: w,
                write_cipher: self.write_cipher,
                write_cipher_buf: self.write_cipher_buf,
                write_cipher_pos: self.write_cipher_pos,
                pending_write_len: self.pending_write_len,
                write_raw_passthrough: self.write_raw_passthrough,
                is_client: self.is_client,
                sent_close_notify: self.sent_close_notify,
            },
        )
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for RealityReadHalf<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        let mut produced = false;
        loop {
            if this.read_plain_pos < this.read_plain_buf.len() {
                let avail = &this.read_plain_buf[this.read_plain_pos..];
                let to_copy = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..to_copy]);
                this.read_plain_pos += to_copy;
                if this.read_plain_pos >= this.read_plain_buf.len() {
                    this.read_plain_buf.clear();
                    this.read_plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.read_raw_passthrough {
                if this.read_raw_pos < this.read_raw_buf.len() {
                    let avail = &this.read_raw_buf[this.read_raw_pos..];
                    let to_copy = avail.len().min(buf.remaining());
                    buf.put_slice(&avail[..to_copy]);
                    this.read_raw_pos += to_copy;
                    if this.read_raw_pos >= this.read_raw_buf.len() {
                        this.read_raw_buf.clear();
                        this.read_raw_pos = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                if produced {
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            let raw_avail = this.read_raw_buf.len() - this.read_raw_pos;
            if raw_avail >= 5 {
                let base = this.read_raw_pos;
                let rlen =
                    u16::from_be_bytes([this.read_raw_buf[base + 3], this.read_raw_buf[base + 4]])
                        as usize;
                if rlen > MAX_TLS_CIPHERTEXT_LEN {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TLS record length overflow",
                    )));
                }
                if raw_avail >= 5 + rlen {
                    let mut header = [0u8; 5];
                    header.copy_from_slice(&this.read_raw_buf[base..base + 5]);
                    let rec_start = base + 5;
                    let rec_end = rec_start + rlen;
                    this.read_raw_pos = rec_end;
                    match header[0] {
                        0x14 => {
                            if this.read_raw_pos == this.read_raw_buf.len() {
                                this.read_raw_buf.clear();
                                this.read_raw_pos = 0;
                            }
                            continue;
                        }
                        0x17 => {
                            let (inner_ct, plain_len) = this.read_cipher.open_record_in_place(
                                &header,
                                &mut this.read_raw_buf[rec_start..rec_end],
                            )?;
                            match inner_ct {
                                0x17 => {
                                    if plain_len > 0 {
                                        let plain_slice =
                                            &this.read_raw_buf[rec_start..rec_start + plain_len];
                                        let direct = plain_slice.len().min(buf.remaining());
                                        if direct > 0 {
                                            buf.put_slice(&plain_slice[..direct]);
                                            produced = true;
                                        }
                                        if direct < plain_slice.len() {
                                            this.read_plain_buf.clear();
                                            this.read_plain_buf
                                                .extend_from_slice(&plain_slice[direct..]);
                                            this.read_plain_pos = 0;
                                        }
                                    }
                                    if this.read_raw_pos == this.read_raw_buf.len() {
                                        this.read_raw_buf.clear();
                                        this.read_raw_pos = 0;
                                        if this.read_raw_buf.capacity() > 256 * 1024 {
                                            this.read_raw_buf.shrink_to(65664);
                                        }
                                    }
                                    if produced && (this.yield_per_record || buf.remaining() == 0) {
                                        return Poll::Ready(Ok(()));
                                    }
                                    continue;
                                }
                                0x15 => {
                                    let plain =
                                        &this.read_raw_buf[rec_start..rec_start + plain_len];
                                    if plain.len() >= 2 && plain[1] == 0 {
                                        this.eof = true;
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::ConnectionReset,
                                        "TLS fatal alert",
                                    )));
                                }
                                0x16 => {
                                    if this.read_raw_pos == this.read_raw_buf.len() {
                                        this.read_raw_buf.clear();
                                        this.read_raw_pos = 0;
                                    }
                                    continue;
                                }
                                _ => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "Unexpected TLS inner content type",
                                    )));
                                }
                            }
                        }
                        0x15 => {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        _ => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "Unexpected outer TLS record",
                            )));
                        }
                    }
                }
            }
            if produced {
                return Poll::Ready(Ok(()));
            }
            if this.read_raw_pos > 0 {
                this.read_raw_buf.copy_within(this.read_raw_pos.., 0);
                let rem = this.read_raw_buf.len() - this.read_raw_pos;
                this.read_raw_buf.truncate(rem);
                this.read_raw_pos = 0;
                if this.read_raw_buf.capacity() > 256 * 1024 && rem < 16384 {
                    this.read_raw_buf.shrink_to(65664);
                }
            }
            if this.read_raw_buf.capacity() - this.read_raw_buf.len() < 32832 {
                this.read_raw_buf.reserve(65664);
            }
            match tokio_util::io::poll_read_buf(
                Pin::new(&mut this.inner),
                cx,
                &mut this.read_raw_buf,
            ) {
                Poll::Ready(Ok(0)) => {
                    this.eof = true;
                    if this.read_raw_pos == this.read_raw_buf.len() {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "TLS record truncated on EOF",
                    )));
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<W: AsyncWrite + Unpin> RealityWriteHalf<W> {
    fn poll_flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_cipher_pos < self.write_cipher_buf.len() {
            let remaining = &self.write_cipher_buf[self.write_cipher_pos..];
            match Pin::new(&mut self.inner).poll_write(cx, remaining) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    self.write_cipher_pos += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.write_cipher_buf.clear();
        self.write_cipher_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for RealityWriteHalf<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_cipher_pos < this.write_cipher_buf.len() {
            match this.poll_flush_write_buf(cx) {
                Poll::Ready(Ok(())) => {
                    if this.pending_write_len > 0 {
                        let written = std::mem::replace(&mut this.pending_write_len, 0);
                        return Poll::Ready(Ok(written));
                    }
                }
                Poll::Ready(Err(e)) => {
                    this.pending_write_len = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.write_raw_passthrough {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        let batch_len = buf.len().min(65536);
        this.write_cipher_buf.clear();
        this.write_cipher_pos = 0;
        this.pending_write_len = batch_len;
        for chunk in buf[..batch_len].chunks(16384) {
            if let Err(e) = this
                .write_cipher
                .seal_record_into(&mut this.write_cipher_buf, 0x17, chunk)
            {
                this.pending_write_len = 0;
                return Poll::Ready(Err(e));
            }
        }
        match this.poll_flush_write_buf(cx) {
            Poll::Ready(Ok(())) => {
                let written = std::mem::replace(&mut this.pending_write_len, 0);
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Err(e)) => {
                this.pending_write_len = 0;
                Poll::Ready(Err(e))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_write_buf(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => {
                this.pending_write_len = 0;
                return Poll::Ready(Err(e));
            }
            Poll::Pending => return Poll::Pending,
        }
        this.pending_write_len = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.is_client && !this.write_raw_passthrough && !this.sent_close_notify {
            match this.poll_flush_write_buf(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => {
                    this.pending_write_len = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
            this.pending_write_len = 0;
            this.sent_close_notify = true;
            if let Ok(alert_rec) = this.write_cipher.seal_record(0x15, &[0x01, 0x00]) {
                this.write_cipher_buf = alert_rec;
                this.write_cipher_pos = 0;
            }
        }
        match this.poll_flush_write_buf(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => {
                this.pending_write_len = 0;
                return Poll::Ready(Err(e));
            }
            Poll::Pending => return Poll::Pending,
        }
        this.pending_write_len = 0;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::reality_hello::build_client_hello_with_options;

    #[test]
    fn replay_cache_rejects_duplicates_and_evicts_fifo_at_capacity() {
        let cache = RealityReplayCache::new();
        let mut first = [0u8; 32];
        first[0] = 1;
        assert!(cache.check_and_insert(first, Duration::from_secs(60)));
        assert!(!cache.check_and_insert(first, Duration::from_secs(60)));

        for i in 1..16384u32 {
            let mut sid = [0u8; 32];
            sid[..4].copy_from_slice(&i.to_be_bytes());
            assert!(cache.check_and_insert(sid, Duration::from_secs(60)));
        }
        let mut extra = [0xffu8; 32];
        extra[0] = 0xfe;
        assert!(cache.check_and_insert(extra, Duration::from_secs(60)));
        assert!(cache.check_and_insert(first, Duration::from_secs(60)));
    }

    #[test]
    fn validate_sid_zero_max_time_diff_disables_clock_skew_while_blocking_replay() {
        let cache = RealityReplayCache::new();
        let short_ids = vec![(vec![0x01, 0x02, 0x03, 0x04, 0, 0, 0, 0], 4usize)];
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;
        let skewed_ts = now.wrapping_sub(3600);
        let mut sid_plain = [0u8; 16];
        sid_plain[0..4].copy_from_slice(&[26, 11, 9, 0]);
        sid_plain[4..8].copy_from_slice(&skewed_ts.to_be_bytes());
        sid_plain[8..12].copy_from_slice(&[0x01, 0x02, 0x03, 0x04]);

        let enc_sid_1 = [0x11u8; 32];
        assert!(!validate_reality_sid(
            &sid_plain,
            &enc_sid_1,
            &short_ids,
            180_000,
            &cache
        ));
        assert!(validate_reality_sid(
            &sid_plain,
            &enc_sid_1,
            &short_ids,
            0,
            &cache
        ));
        assert!(!validate_reality_sid(
            &sid_plain,
            &enc_sid_1,
            &short_ids,
            0,
            &cache
        ));
    }

    #[test]
    fn chrome_client_hello_includes_pq_key_share_alpn_and_padding_rules() {
        let random = [0x42u8; 32];
        let sid = [0x24u8; 32];
        let x25519_pub = [0x33u8; 32];

        // 1. Default Chrome includes X25519MLKEM768 (0x11ec) 1216-byte hybrid PQ share
        let pq_hello = build_client_hello(
            FingerprintProfile::Chrome,
            "www.cloudflare.com",
            &random,
            &sid,
            &x25519_pub,
            &["h2", "http/1.1"],
        );
        let parsed_pq = parse_client_hello(&pq_hello.record[5..]).expect("valid PQ ClientHello");
        assert_eq!(
            parsed_pq.alpn,
            vec!["h2".to_string(), "http/1.1".to_string()]
        );
        assert!(
            parsed_pq.mlkem768_share.is_some(),
            "Chrome ClientHello must include X25519MLKEM768 (0x11ec) share"
        );
        assert!(parsed_pq.psk_dhe_ke);

        // 2. Classic (<512B unpadded) Chrome places 0x0015 padding immediately before trailing GREASE,
        // while >=512B unpadded Chrome omits 0x0015 per BoringSSL BoringPaddingStyle.
        let mut saw_padded = false;
        for _ in 0..128 {
            let classic_hello = build_client_hello_with_options(
                FingerprintProfile::Chrome,
                "a.co",
                &random,
                &sid,
                &x25519_pub,
                &["h2", "http/1.1"],
                false,
            );
            let hs = &classic_hello.record[5..];
            let parsed = parse_raw_client_hello_for_test(&classic_hello.record);
            let ext_types: Vec<u16> = parsed.exts.iter().map(|(id, _)| *id).collect();
            assert!(ext_types.contains(&0x0010), "ALPN extension must be present");
            let last_ext = *ext_types.last().unwrap();
            assert_eq!(last_ext & 0x0f0f, 0x0a0a, "final extension must be GREASE");
            if let Some(pad_idx) = ext_types.iter().position(|&t| t == 0x0015) {
                assert_eq!(hs.len(), 512, "padded Chrome ClientHello handshake must be 512 bytes");
                assert_eq!(
                    pad_idx + 2,
                    ext_types.len(),
                    "Chrome padding extension (0x0015) must immediately precede trailing GREASE"
                );
                saw_padded = true;
                break;
            } else {
                assert!(hs.len() >= 512);
            }
        }
        assert!(
            saw_padded,
            "expected <512B classic Chrome ClientHello variant to include 0x0015 padding"
        );
    }

    #[tokio::test]
    async fn reality_accept_mirrors_dest_server_hello_and_splices_unauthorized_probes() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let dest_hits = Arc::new(AtomicUsize::new(0));
        let dest_hits_srv = dest_hits.clone();
        let dest_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_addr = dest_ln.local_addr().unwrap();

        let dest_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = dest_ln.accept().await {
                dest_hits_srv.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut hdr = [0u8; 5];
                    if s.read_exact(&mut hdr).await.is_err() {
                        return;
                    }
                    if hdr[0] != 0x16 {
                        let mut rest = [0u8; 256];
                        let _ = tokio::time::timeout(Duration::from_millis(50), s.read(&mut rest))
                            .await;
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\ncover-site").await;
                        let _ = s.shutdown().await;
                        return;
                    }
                    let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                    let mut ch_hs = vec![0u8; rec_len];
                    if s.read_exact(&mut ch_hs).await.is_err() {
                        return;
                    }
                    let sid_len = ch_hs.get(38).copied().unwrap_or(0) as usize;
                    let mut sid = [0u8; 32];
                    if sid_len == 32 && ch_hs.len() >= 39 + 32 {
                        sid.copy_from_slice(&ch_hs[39..71]);
                    }
                    let sh = build_server_hello_ordered(
                        &[0x55u8; 32],
                        &sid,
                        0x1302,
                        &[0x77u8; 32],
                        &[0x0033, 0x002b],
                    );
                    let mut flight = Vec::new();
                    flight.extend_from_slice(&[0x16, 0x03, 0x03]);
                    flight.extend_from_slice(&(sh.len() as u16).to_be_bytes());
                    flight.extend_from_slice(&sh);
                    flight.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
                    for rec_len in [48usize, 3210, 96] {
                        flight.extend_from_slice(&[0x17, 0x03, 0x03]);
                        flight.extend_from_slice(&(rec_len as u16).to_be_bytes());
                        flight.extend_from_slice(&vec![0xaa; rec_len]);
                    }
                    let _ = s.write_all(&flight).await;
                    let _ = s.flush().await;
                    let mut sink = [0u8; 64];
                    let _ = s.read(&mut sink).await;
                });
            }
        });

        let (mldsa_seed, mldsa_verify) = super::super::generate_mldsa65().unwrap();
        let srv_priv_bytes = [0x21u8; 32];
        let srv_static = StaticSecret::from(srv_priv_bytes);
        let srv_pub_bytes = *PublicKey::from(&srv_static).as_bytes();

        let srv_cfg = Arc::new(RealityServerConfig {
            private_key: srv_priv_bytes,
            short_ids: vec![(vec![0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0], 4)],
            server_names: vec!["www.microsoft.com".to_string()],
            dest: dest_addr.to_string(),
            max_time_diff_ms: 180_000,
            mldsa65_seed: mldsa_seed,
            replay_cache: Arc::new(RealityReplayCache::new()),
        });

        let srv_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_ln.local_addr().unwrap();
        let srv_cfg_loop = srv_cfg.clone();
        let srv_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = srv_ln.accept().await {
                let c = srv_cfg_loop.clone();
                tokio::spawn(async move {
                    if let Ok(Some(mut tls)) = reality_accept(tcp, &c).await {
                        let mut buf = [0u8; 4];
                        if tls.read_exact(&mut buf).await.is_ok() && &buf == b"ping" {
                            let _ = tls.write_all(b"pong").await;
                            let _ = tls.flush().await;
                        }
                    }
                });
            }
        });

        let cli_cfg = RealityClientConfig {
            server_name: "www.microsoft.com".to_string(),
            public_key: srv_pub_bytes,
            short_id: vec![0xde, 0xad, 0xbe, 0xef],
            fingerprint: "chrome".to_string(),
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            mldsa65_verify: mldsa_verify,
            spider_x: "/".to_string(),
            spider_y: vec![5, 10],
        };
        let tcp_auth = TcpStream::connect(srv_addr).await.unwrap();
        let mut tls_auth = reality_connect(tcp_auth, &cli_cfg).await.unwrap();
        assert_eq!(
            dest_hits.load(Ordering::SeqCst),
            1,
            "REALITY server must dial dest during authorized handshake mirroring"
        );
        tls_auth.write_all(b"ping").await.unwrap();
        tls_auth.flush().await.unwrap();
        let mut reply = [0u8; 4];
        tls_auth.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");

        let mut tcp_probe = TcpStream::connect(srv_addr).await.unwrap();
        tcp_probe
            .write_all(b"GET / HTTP/1.1\r\nHost: www.microsoft.com\r\n\r\n")
            .await
            .unwrap();
        let mut probe_resp = Vec::new();
        tcp_probe.read_to_end(&mut probe_resp).await.unwrap();
        assert!(
            String::from_utf8_lossy(&probe_resp).contains("cover-site"),
            "unauthorized probe must transparently receive real dest response"
        );
        assert_eq!(dest_hits.load(Ordering::SeqCst), 2);

        srv_task.abort();
        dest_task.abort();
    }

    struct RawParsedHello {
        ciphers: Vec<u16>,
        exts: Vec<(u16, Vec<u8>)>,
    }

    fn parse_raw_client_hello_for_test(record: &[u8]) -> RawParsedHello {
        assert!(record.len() > 49);
        assert_eq!(&record[..3], &[0x16, 0x03, 0x01]);
        let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
        assert_eq!(record.len(), 5 + rec_len);
        let hs = &record[5..];
        assert_eq!(hs[0], 0x01);
        let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
        assert_eq!(hs.len(), 4 + hs_len);
        let mut pos = 4;
        assert_eq!(&hs[pos..pos + 2], &[0x03, 0x03]);
        pos += 2 + 32;
        let sid_len = hs[pos] as usize;
        pos += 1 + sid_len;
        let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
        pos += 2;
        let mut ciphers = Vec::with_capacity(cs_len / 2);
        for &chunk in hs[pos..pos + cs_len].as_chunks::<2>().0 {
            ciphers.push(u16::from_be_bytes(chunk));
        }
        pos += cs_len;
        let comp_len = hs[pos] as usize;
        pos += 1 + comp_len;
        let exts_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
        pos += 2;
        assert_eq!(pos + exts_len, hs.len());
        let mut exts = Vec::new();
        while pos < hs.len() {
            let et = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
            let el = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
            pos += 4;
            exts.push((et, hs[pos..pos + el].to_vec()));
            pos += el;
        }
        RawParsedHello { ciphers, exts }
    }

    fn decode_u16_list_with_u16_len(data: &[u8]) -> Vec<u16> {
        let len = u16::from_be_bytes([data[0], data[1]]) as usize;
        assert_eq!(2 + len, data.len());
        data[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_be_bytes(c))
            .collect()
    }

    fn decode_u16_list_with_u8_len(data: &[u8]) -> Vec<u16> {
        let len = data[0] as usize;
        assert_eq!(1 + len, data.len());
        data[1..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_be_bytes(c))
            .collect()
    }

    fn decode_key_shares(data: &[u8]) -> Vec<(u16, usize)> {
        let len = u16::from_be_bytes([data[0], data[1]]) as usize;
        assert_eq!(2 + len, data.len());
        let mut pos = 2;
        let mut out = Vec::new();
        while pos < data.len() {
            let g = u16::from_be_bytes([data[pos], data[pos + 1]]);
            let kl = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
            pos += 4 + kl;
            out.push((g, kl));
        }
        assert_eq!(pos, data.len());
        out
    }

    #[test]
    fn chrome_hello_excludes_ed25519_and_uses_alps_44cd() {
        let random = [0x11u8; 32];
        let sid = [0x22u8; 32];
        let x25519_pub = [0x33u8; 32];

        for profile in [FingerprintProfile::Chrome, FingerprintProfile::Edge] {
            for enable_pq in [true, false] {
                let hello = build_client_hello_with_options(
                    profile,
                    "www.cloudflare.com",
                    &random,
                    &sid,
                    &x25519_pub,
                    &["h2", "http/1.1"],
                    enable_pq,
                );
                let parsed = parse_raw_client_hello_for_test(&hello.record);
                assert_eq!(parsed.ciphers[0] & 0x0f0f, 0x0a0a);
                assert_eq!(
                    &parsed.ciphers[1..],
                    &[
                        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
                        0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
                    ]
                );

                let first_ext = parsed.exts.first().unwrap().0;
                let last_ext = parsed.exts.last().unwrap().0;
                assert_eq!(first_ext & 0x0f0f, 0x0a0a, "first ext must be GREASE");
                assert_eq!(last_ext & 0x0f0f, 0x0a0a, "last ext must be GREASE");
                assert_ne!(first_ext, last_ext, "leading and trailing GREASE must differ");

                let sig_ext = &parsed
                    .exts
                    .iter()
                    .find(|(id, _)| *id == 0x000d)
                    .expect("signature_algorithms present")
                    .1;
                let sig_algs = decode_u16_list_with_u16_len(sig_ext);
                assert!(
                    !sig_algs.contains(&0x0807),
                    "Chrome/Edge must never advertise Ed25519 (0x0807) in signature_algorithms"
                );
                assert_eq!(
                    sig_algs,
                    vec![0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]
                );

                assert!(
                    !parsed.exts.iter().any(|(id, _)| *id == 0x4469),
                    "legacy ALPS 0x4469 must not be emitted"
                );
                let alps = &parsed
                    .exts
                    .iter()
                    .find(|(id, _)| *id == 0x44cd)
                    .expect("Chrome 133+ ALPS 0x44cd must be present when h2 is in ALPN")
                    .1;
                assert_eq!(alps.as_slice(), &[0x00, 0x03, 0x02, b'h', b'2']);

                let ks_ext = &parsed
                    .exts
                    .iter()
                    .find(|(id, _)| *id == 0x0033)
                    .expect("key_share present")
                    .1;
                let shares = decode_key_shares(ks_ext);
                assert_eq!(shares[0].0 & 0x0f0f, 0x0a0a);
                assert_eq!(shares[0].1, 1);
                if enable_pq {
                    assert_eq!(shares[1], (0x11ec, 1216));
                    assert_eq!(shares[2], (0x001d, 32));
                } else {
                    assert_eq!(shares[1], (0x001d, 32));
                }

                let ech_ext = &parsed
                    .exts
                    .iter()
                    .find(|(id, _)| *id == 0xfe0d)
                    .expect("ECH GREASE present")
                    .1;
                assert!(ech_ext.len() > 42);
                let enc_payload_len =
                    u16::from_be_bytes([ech_ext[40], ech_ext[41]]) as usize;
                assert!(
                    [144, 176, 208, 240].contains(&enc_payload_len),
                    "BoringGREASEECH payload len {} must be in [144, 176, 208, 240]",
                    enc_payload_len
                );
            }
        }
    }

    #[test]
    fn safari_hello_offers_mlkem768_first_and_modern_versions() {
        let random = [0x44u8; 32];
        let sid = [0x55u8; 32];
        let x25519_pub = [0x66u8; 32];

        for profile in [FingerprintProfile::Safari, FingerprintProfile::Ios] {
            let hello = build_client_hello(
                profile,
                "www.apple.com",
                &random,
                &sid,
                &x25519_pub,
                &["h2", "http/1.1"],
            );
            let parsed = parse_raw_client_hello_for_test(&hello.record);
            assert_eq!(parsed.ciphers[0] & 0x0f0f, 0x0a0a);
            assert_eq!(
                &parsed.ciphers[1..],
                &[
                    0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8,
                    0xc00a, 0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008,
                    0xc012, 0x000a,
                ]
            );

            let groups_ext = &parsed
                .exts
                .iter()
                .find(|(id, _)| *id == 0x000a)
                .expect("supported_groups present")
                .1;
            let groups = decode_u16_list_with_u16_len(groups_ext);
            assert_eq!(groups[0] & 0x0f0f, 0x0a0a);
            assert_eq!(
                &groups[1..],
                &[0x11ec, 0x001d, 0x0017, 0x0018, 0x0019],
                "Safari/iOS 26.3 must offer X25519MLKEM768 (0x11ec) before X25519 (0x001d)"
            );

            let ks_ext = &parsed
                .exts
                .iter()
                .find(|(id, _)| *id == 0x0033)
                .expect("key_share present")
                .1;
            let shares = decode_key_shares(ks_ext);
            assert_eq!(shares[0].0 & 0x0f0f, 0x0a0a);
            assert_eq!(shares[1], (0x11ec, 1216));
            assert_eq!(shares[2], (0x001d, 32));

            let vers_ext = &parsed
                .exts
                .iter()
                .find(|(id, _)| *id == 0x002b)
                .expect("supported_versions present")
                .1;
            let versions = decode_u16_list_with_u8_len(vers_ext);
            assert_eq!(versions[0] & 0x0f0f, 0x0a0a);
            assert_eq!(&versions[1..], &[0x0304, 0x0303]);
            assert!(!versions.contains(&0x0302) && !versions.contains(&0x0301));

            let sig_ext = &parsed
                .exts
                .iter()
                .find(|(id, _)| *id == 0x000d)
                .expect("signature_algorithms present")
                .1;
            let sig_algs = decode_u16_list_with_u16_len(sig_ext);
            assert!(!sig_algs.contains(&0x0807));
            assert_eq!(
                sig_algs,
                vec![
                    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601,
                    0x0201
                ]
            );
        }
    }

    #[test]
    fn firefox_hello_matches_148_extensions_and_ech() {
        let random = [0x77u8; 32];
        let sid = [0x88u8; 32];
        let x25519_pub = [0x99u8; 32];

        let hello = build_client_hello(
            FingerprintProfile::Firefox,
            "www.mozilla.org",
            &random,
            &sid,
            &x25519_pub,
            &["h2", "http/1.1"],
        );
        let parsed = parse_raw_client_hello_for_test(&hello.record);
        let ext_ids: Vec<u16> = parsed.exts.iter().map(|(id, _)| *id).collect();
        assert_eq!(
            ext_ids,
            vec![
                0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0010, 0x0005, 0x0022, 0x0012, 0x0033,
                0x002b, 0x000d, 0x001c, 0x001b, 0xfe0d,
            ],
            "Firefox 148 extension list and order must match uTLS HelloFirefox_148"
        );

        let sig_ext = &parsed
            .exts
            .iter()
            .find(|(id, _)| *id == 0x000d)
            .unwrap()
            .1;
        let sig_algs = decode_u16_list_with_u16_len(sig_ext);
        assert_eq!(
            sig_algs,
            vec![
                0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203,
                0x0201,
            ]
        );

        let ks_ext = &parsed
            .exts
            .iter()
            .find(|(id, _)| *id == 0x0033)
            .unwrap()
            .1;
        let shares = decode_key_shares(ks_ext);
        assert_eq!(shares, vec![(0x11ec, 1216), (0x001d, 32), (0x0017, 65)]);

        let ech_ext = &parsed
            .exts
            .iter()
            .find(|(id, _)| *id == 0xfe0d)
            .unwrap()
            .1;
        assert_eq!(ech_ext[0], 0x00);
        let kdf_id = u16::from_be_bytes([ech_ext[1], ech_ext[2]]);
        let aead_id = u16::from_be_bytes([ech_ext[3], ech_ext[4]]);
        assert_eq!(kdf_id, 0x0001);
        assert!(
            aead_id == 0x0001 || aead_id == 0x0003,
            "Firefox ECH GREASE AEAD must be AES-128-GCM (0x0001) or ChaCha20-Poly1305 (0x0003)"
        );
        let enc_len = u16::from_be_bytes([ech_ext[6], ech_ext[7]]) as usize;
        assert_eq!(enc_len, 32);
        let payload_len = u16::from_be_bytes([ech_ext[40], ech_ext[41]]) as usize;
        assert_eq!(payload_len, 239, "Firefox 148 ECH GREASE wire payload must be 239 bytes");
        assert_eq!(ech_ext.len(), 42 + 239);
    }

    #[tokio::test]
    async fn reality_server_silent_and_partial_prober_delegates_to_dest_not_10s_cutoff() {
        use tokio::net::TcpListener;
        use tokio::sync::mpsc;

        let dest_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_addr = dest_ln.local_addr().unwrap();
        let (partial_tx, mut partial_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (silent_tx, mut silent_rx) = mpsc::unbounded_channel::<()>();

        let dest_task = tokio::spawn(async move {
            // Connection 1: partial TLS record prober sends 10 bytes and stalls
            let (mut s1, _) = dest_ln.accept().await.unwrap();
            let mut got = vec![0u8; 10];
            s1.read_exact(&mut got).await.unwrap();
            let _ = partial_tx.send(got);
            tokio::time::sleep(Duration::from_millis(80)).await;
            s1.write_all(b"dest-partial-alert").await.unwrap();
            s1.shutdown().await.unwrap();

            // Connection 2: silent 0-byte prober connects and sends nothing
            let (mut s2, _) = dest_ln.accept().await.unwrap();
            let _ = silent_tx.send(());
            tokio::time::sleep(Duration::from_millis(80)).await;
            s2.shutdown().await.unwrap();
        });

        let srv_priv_bytes = [0x31u8; 32];
        let srv_cfg = Arc::new(RealityServerConfig {
            private_key: srv_priv_bytes,
            short_ids: vec![(vec![0x01, 0x02, 0x03, 0x04, 0, 0, 0, 0], 4)],
            server_names: vec!["www.microsoft.com".to_string()],
            dest: dest_addr.to_string(),
            max_time_diff_ms: 180_000,
            mldsa65_seed: String::new(),
            replay_cache: Arc::new(RealityReplayCache::new()),
        });

        let srv_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_ln.local_addr().unwrap();
        let srv_cfg_loop = srv_cfg.clone();
        let srv_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = srv_ln.accept().await {
                let c = srv_cfg_loop.clone();
                tokio::spawn(async move {
                    let _ = reality_accept_stream(tcp, &c).await;
                });
            }
        });

        // 1. Partial TLS record prober: sends 10 bytes claiming a 512-byte ClientHello, then stalls
        let partial_probe = [0x16u8, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03];
        let mut c1 = TcpStream::connect(srv_addr).await.unwrap();
        c1.write_all(&partial_probe).await.unwrap();
        c1.flush().await.unwrap();

        let forwarded = tokio::time::timeout(Duration::from_millis(500), partial_rx.recv())
            .await
            .expect("dest must receive partial TLS record bytes immediately without waiting for full record")
            .unwrap();
        assert_eq!(forwarded.as_slice(), &partial_probe);

        let mut c1_resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), c1.read_to_end(&mut c1_resp))
            .await
            .expect("dest close must propagate immediately without 10s cutoff")
            .unwrap();
        assert_eq!(c1_resp.as_slice(), b"dest-partial-alert");

        // 2. Silent 0-byte prober: sends 0 bytes; dest must be dialed immediately on accept
        let mut c2 = TcpStream::connect(srv_addr).await.unwrap();
        tokio::time::timeout(Duration::from_millis(500), silent_rx.recv())
            .await
            .expect("dest must be dialed immediately upon TCP accept even for 0-byte silent prober")
            .unwrap();
        let mut c2_resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), c2.read_to_end(&mut c2_resp))
            .await
            .expect("dest EOF must propagate cleanly to silent prober")
            .unwrap();
        assert!(c2_resp.is_empty());

        srv_task.abort();
        dest_task.abort();
    }

    #[tokio::test]
    async fn reality_client_shutdown_suppresses_close_notify() {
        use tokio::net::TcpListener;

        let srv_priv_bytes = [0x41u8; 32];
        let srv_static = StaticSecret::from(srv_priv_bytes);
        let srv_pub_bytes = *PublicKey::from(&srv_static).as_bytes();
        let srv_cfg = Arc::new(RealityServerConfig {
            private_key: srv_priv_bytes,
            short_ids: vec![(vec![0xaa, 0xbb, 0xcc, 0xdd, 0, 0, 0, 0], 4)],
            server_names: vec!["www.cloudflare.com".to_string()],
            dest: String::new(),
            max_time_diff_ms: 180_000,
            mldsa65_seed: String::new(),
            replay_cache: Arc::new(RealityReplayCache::new()),
        });
        let cli_cfg = RealityClientConfig {
            server_name: "www.cloudflare.com".to_string(),
            public_key: srv_pub_bytes,
            short_id: vec![0xaa, 0xbb, 0xcc, 0xdd],
            fingerprint: "chrome".to_string(),
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            mldsa65_verify: String::new(),
            spider_x: String::new(),
            spider_y: Vec::new(),
        };

        // Check both unsplit RealityTlsStream::shutdown and split RealityWriteHalf::shutdown
        for use_split in [false, true] {
            let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = ln.local_addr().unwrap();
            let srv_cfg_clone = srv_cfg.clone();
            let srv_fut = tokio::spawn(async move {
                let (tcp, _) = ln.accept().await.unwrap();
                let mut srv_tls = reality_accept_stream(tcp, &srv_cfg_clone)
                    .await
                    .unwrap()
                    .unwrap();
                let mut msg = [0u8; 5];
                srv_tls.read_exact(&mut msg).await.unwrap();
                assert_eq!(&msg, b"hello");
                srv_tls.enable_raw_read();
                let mut trailing_raw = Vec::new();
                srv_tls.read_to_end(&mut trailing_raw).await.unwrap();
                trailing_raw
            });

            let tcp_cli = TcpStream::connect(addr).await.unwrap();
            let mut cli_tls = reality_connect_stream(tcp_cli, &cli_cfg).await.unwrap();
            let trailing_raw = if use_split {
                let (r_keepalive, mut w) = cli_tls.into_split_tcp();
                w.write_all(b"hello").await.unwrap();
                w.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
                w.shutdown().await.unwrap();
                let res = srv_fut.await.unwrap();
                drop((r_keepalive, w));
                res
            } else {
                cli_tls.write_all(b"hello").await.unwrap();
                cli_tls.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
                cli_tls.shutdown().await.unwrap();
                let res = srv_fut.await.unwrap();
                drop(cli_tls);
                res
            };

            assert!(
                trailing_raw.is_empty(),
                "client shutdown (split={}) must suppress 24B close_notify alert, got {} bytes",
                use_split,
                trailing_raw.len()
            );
        }
    }

    fn build_rcgen_rustls_fixture(
        domain: &str,
        provider: Arc<rustls::crypto::CryptoProvider>,
        send_tickets: usize,
    ) -> (
        Arc<rustls::ServerConfig>,
        Arc<dyn rustls::client::danger::ServerCertVerifier>,
        Arc<dyn rustls::client::danger::ServerCertVerifier>,
    ) {
        use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

        let certified = rcgen::generate_simple_self_signed(vec![domain.to_string()]).unwrap();
        let cert_der = CertificateDer::from(certified.cert.der().to_vec());
        let key_der =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));

        let mut srv_cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        srv_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        srv_cfg.send_tls13_tickets = send_tickets;

        let mut trusted_roots = rustls::RootCertStore::empty();
        trusted_roots.add(cert_der).unwrap();
        let trusted_verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(trusted_roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .unwrap();

        let other = rcgen::generate_simple_self_signed(vec!["untrusted.example".to_string()]).unwrap();
        let mut untrusted_roots = rustls::RootCertStore::empty();
        untrusted_roots
            .add(CertificateDer::from(other.cert.der().to_vec()))
            .unwrap();
        let untrusted_verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(untrusted_roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .unwrap();

        (Arc::new(srv_cfg), trusted_verifier, untrusted_verifier)
    }

    #[tokio::test]
    async fn browser_tls_connect_stream_verifies_rustls_server_and_rejects_wrong_cert() {
        use tokio::net::TcpListener;

        let domain = "edge.veilink.test";
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let (srv_cfg, trusted_verifier, untrusted_verifier) =
            build_rcgen_rustls_fixture(domain, provider, 2);

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(srv_cfg);
        let srv_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = ln.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acc.accept(tcp).await {
                        let mut buf = [0u8; 16];
                        if tls.read_exact(&mut buf).await.is_ok() && &buf == b"browser-tls-ping" {
                            let _ = tls.write_all(b"browser-tls-pong").await;
                            let _ = tls.flush().await;
                        }
                    }
                });
            }
        });

        for fp in ["chrome", "firefox", "safari"] {
            let cli_cfg = BrowserTlsClientConfig {
                server_name: domain.to_string(),
                fingerprint: fp.to_string(),
                alpn: vec!["h2".to_string(), "http/1.1".to_string()],
                verifier: trusted_verifier.clone(),
            };
            let tcp = TcpStream::connect(addr).await.unwrap();
            let cli_tls = browser_tls_connect_stream(tcp, &cli_cfg)
                .await
                .unwrap_or_else(|e| panic!("browser_tls_connect_stream ({fp}) failed: {e}"));
            assert_eq!(cli_tls.alpn_protocol(), Some(&b"h2"[..]));

            let (mut r, mut w) = cli_tls.into_split_tcp();
            w.write_all(b"browser-tls-ping").await.unwrap();
            w.flush().await.unwrap();
            let mut reply = [0u8; 16];
            r.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"browser-tls-pong");
            w.shutdown().await.unwrap();
        }

        // Untrusted root store MUST fail handshake with certificate verification error
        let bad_ca_cfg = BrowserTlsClientConfig {
            server_name: domain.to_string(),
            fingerprint: "chrome".to_string(),
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            verifier: untrusted_verifier,
        };
        let tcp_bad = TcpStream::connect(addr).await.unwrap();
        assert!(
            browser_tls_connect_stream(tcp_bad, &bad_ca_cfg).await.is_err(),
            "untrusted server certificate must fail browser_tls_connect_stream"
        );

        // Wrong server_name MUST fail SAN verification
        let bad_name_cfg = BrowserTlsClientConfig {
            server_name: "wrong-host.veilink.test".to_string(),
            fingerprint: "chrome".to_string(),
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            verifier: trusted_verifier,
        };
        let tcp_bad_name = TcpStream::connect(addr).await.unwrap();
        assert!(
            browser_tls_connect_stream(tcp_bad_name, &bad_name_cfg)
                .await
                .is_err(),
            "mismatched server_name must fail X.509 hostname verification"
        );

        srv_task.abort();
    }

    #[tokio::test]
    async fn browser_tls_connect_stream_handles_hello_retry_request_p256() {
        use tokio::net::TcpListener;

        let domain = "p256-only.veilink.test";
        let mut p256_provider = rustls::crypto::ring::default_provider();
        // Force server to ONLY support secp256r1 (0x0017) so Chrome's X25519MLKEM768+X25519
        // ClientHello1 triggers a genuine RFC 8446 HelloRetryRequest from rustls!
        p256_provider.kx_groups = vec![rustls::crypto::ring::kx_group::SECP256R1];
        let (srv_cfg, trusted_verifier, _) =
            build_rcgen_rustls_fixture(domain, Arc::new(p256_provider), 1);

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(srv_cfg);
        let srv_task = tokio::spawn(async move {
            let (tcp, _) = ln.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut buf = [0u8; 8];
            tls.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hrr-ping");
            tls.write_all(b"hrr-pong").await.unwrap();
            tls.flush().await.unwrap();
        });

        let cli_cfg = BrowserTlsClientConfig {
            server_name: domain.to_string(),
            fingerprint: "chrome".to_string(),
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            verifier: trusted_verifier,
        };
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut cli_tls = browser_tls_connect_stream(tcp, &cli_cfg)
            .await
            .expect("Chrome ClientHello must complete HRR -> P-256 ClientHello2 handshake");
        assert_eq!(cli_tls.alpn_protocol(), Some(&b"h2"[..]));
        cli_tls.write_all(b"hrr-ping").await.unwrap();
        cli_tls.flush().await.unwrap();
        let mut resp = [0u8; 8];
        cli_tls.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"hrr-pong");

        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn reality_server_mimics_dest_post_handshake_nst_sizes_and_mirror_key() {
        use tokio::net::TcpListener;

        let domain = "cover.veilink.test";
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        // Compare 1-ticket vs 3-ticket TLS 1.3 cover dests: rustls coalesces NSTs into a single
        // outer 0x17 record whose wire size scales with ticket count, which passive DPI observes.
        let (dest1_cfg, _, _) = build_rcgen_rustls_fixture(domain, provider.clone(), 1);
        let dest1_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest1_addr = dest1_ln.local_addr().unwrap();
        let dest1_acc = tokio_rustls::TlsAcceptor::from(dest1_cfg);
        let dest1_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = dest1_ln.accept().await {
                let acc = dest1_acc.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acc.accept(tcp).await {
                        let mut sink = [0u8; 64];
                        let _ = tls.read(&mut sink).await;
                    }
                });
            }
        });

        let (dest_tls_cfg, _, _) = build_rcgen_rustls_fixture(domain, provider, 3);
        let dest_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_addr = dest_ln.local_addr().unwrap();
        let dest_acc = tokio_rustls::TlsAcceptor::from(dest_tls_cfg);
        let dest_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = dest_ln.accept().await {
                let acc = dest_acc.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acc.accept(tcp).await {
                        let mut sink = [0u8; 64];
                        let _ = tls.read(&mut sink).await;
                    }
                });
            }
        });

        let srv_priv_bytes = [0x52u8; 32];
        let srv1_cfg = RealityServerConfig {
            private_key: srv_priv_bytes,
            short_ids: vec![(vec![0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0], 4)],
            server_names: vec![domain.to_string()],
            dest: dest1_addr.to_string(),
            max_time_diff_ms: 180_000,
            mldsa65_seed: String::new(),
            replay_cache: Arc::new(RealityReplayCache::new()),
        };
        detect_dest_post_handshake_lens(&srv1_cfg).await.unwrap();
        let key1_h2 = RealityMirrorKey::new(
            &dest1_addr.to_string(),
            domain,
            &["h2".to_string(), "http/1.1".to_string()],
            true,
            true,
        );
        let detected1 = srv1_cfg
            .replay_cache
            .get_post_handshake_lens(&key1_h2)
            .unwrap();
        assert_eq!(detected1.len(), 1);

        let srv_cfg = RealityServerConfig {
            private_key: srv_priv_bytes,
            short_ids: vec![(vec![0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0], 4)],
            server_names: vec![domain.to_string()],
            dest: dest_addr.to_string(),
            max_time_diff_ms: 180_000,
            mldsa65_seed: String::new(),
            replay_cache: Arc::new(RealityReplayCache::new()),
        };

        detect_dest_post_handshake_lens(&srv_cfg)
            .await
            .expect("post-handshake NST detector must succeed against TLS 1.3 cover dest");

        let key_h2 = RealityMirrorKey::new(
            &dest_addr.to_string(),
            domain,
            &["h2".to_string(), "http/1.1".to_string()],
            true,
            true,
        );
        let detected = srv_cfg
            .replay_cache
            .get_post_handshake_lens(&key_h2)
            .expect("NST record lengths must be cached under (dest, sni, alpn, has_pq, psk_dhe_ke)");
        assert_eq!(detected.len(), 1);
        assert!(
            detected[0] > detected1[0] * 2,
            "3-ticket coalesced post-handshake record ({}) must exceed 2x 1-ticket record ({})",
            detected[0],
            detected1[0]
        );
        // Firefox 148 (!psk_dhe_ke) probe against TLS-only rustls dest must record 0 NSTs
        let key_ff = RealityMirrorKey::new(
            &dest_addr.to_string(),
            domain,
            &["h2".to_string(), "http/1.1".to_string()],
            true,
            false,
        );
        let detected_ff = srv_cfg
            .replay_cache
            .get_post_handshake_lens(&key_ff)
            .expect("Firefox (!psk_dhe_ke) probe must also be cached");
        assert!(
            detected_ff.is_empty(),
            "TLS 1.3 server must emit 0 NSTs when !psk_dhe_ke (Firefox 148)"
        );
        dest1_task.abort();

        let other_sni_key = RealityMirrorKey::new(
            &dest_addr.to_string(),
            "different-sni.veilink.test",
            &["h2".to_string(), "http/1.1".to_string()],
            true,
            true,
        );
        assert!(
            srv_cfg
                .replay_cache
                .get_post_handshake_lens(&other_sni_key)
                .is_none(),
            "cache key must isolate distinct SNIs"
        );

        // Verify reality_accept_stream emits exact cached post-handshake NST record sizes on wire
        let custom_lens = vec![191usize, 317usize];
        srv_cfg
            .replay_cache
            .put_post_handshake_lens(key_h2.clone(), custom_lens.clone());
        let srv_static = StaticSecret::from(srv_priv_bytes);
        let srv_pub = *PublicKey::from(&srv_static).as_bytes();
        let srv_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_ln.local_addr().unwrap();
        let srv_cfg_arc = Arc::new(srv_cfg);
        let srv_fut = tokio::spawn(async move {
            let (tcp, _) = srv_ln.accept().await.unwrap();
            let mut s = reality_accept_stream(tcp, &srv_cfg_arc)
                .await
                .unwrap()
                .unwrap();
            let _ = s.shutdown().await;
        });

        let cli_cfg = RealityClientConfig {
            server_name: domain.to_string(),
            public_key: srv_pub,
            short_id: vec![0x11, 0x22, 0x33, 0x44],
            fingerprint: "chrome".to_string(),
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            mldsa65_verify: String::new(),
            spider_x: String::new(),
            spider_y: Vec::new(),
        };
        let tcp_cli = TcpStream::connect(srv_addr).await.unwrap();
        let cli_tls = reality_connect_stream(tcp_cli, &cli_cfg).await.unwrap();
        let mut raw_cli = cli_tls.inner;
        let mut wire_nst_lens = Vec::new();
        for _ in 0..2 {
            let (hdr, body) = read_tls_record(&mut raw_cli).await.unwrap();
            assert_eq!(hdr[0], 0x17);
            wire_nst_lens.push(body.len());
        }
        assert_eq!(
            wire_nst_lens, custom_lens,
            "REALITY server must emit exact cached post-handshake NST ciphertext sizes"
        );
        srv_fut.await.unwrap();

        dest_task.abort();
    }

    #[tokio::test]
    async fn post_handshake_small_mimicry_record_never_injects_spurious_zero_byte() {
        use tokio::net::TcpListener;

        let domain = "h2settings.veilink.test";
        let srv_priv_bytes = [0x63u8; 32];
        let srv_static = StaticSecret::from(srv_priv_bytes);
        let srv_pub = *PublicKey::from(&srv_static).as_bytes();
        let cache = Arc::new(RealityReplayCache::new());

        // 30B ciphertext (< 43B, typical H2 SETTINGS frame) previously injected a spurious 0x00 byte!
        let custom_lens = vec![191usize, 30usize];
        for psk_dhe_ke in [true, false] {
            let key = RealityMirrorKey::new(
                "127.0.0.1:9",
                domain,
                &["h2".to_string(), "http/1.1".to_string()],
                true,
                psk_dhe_ke,
            );
            cache.put_post_handshake_lens(key, custom_lens.clone());
        }

        let srv_cfg = Arc::new(RealityServerConfig {
            private_key: srv_priv_bytes,
            short_ids: vec![(vec![0x99, 0x88, 0x77, 0x66, 0, 0, 0, 0], 4)],
            server_names: vec![domain.to_string()],
            dest: "127.0.0.1:9".to_string(),
            max_time_diff_ms: 180_000,
            mldsa65_seed: String::new(),
            replay_cache: cache,
        });

        for fp in ["chrome", "firefox"] {
            let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = ln.local_addr().unwrap();
            let sc = srv_cfg.clone();
            let srv_fut = tokio::spawn(async move {
                let (tcp, _) = ln.accept().await.unwrap();
                let mut s = reality_accept_stream(tcp, &sc).await.unwrap().unwrap();
                s.write_all(b"exact-payload").await.unwrap();
                s.flush().await.unwrap();
                let mut ack = [0u8; 2];
                s.read_exact(&mut ack).await.unwrap();
            });

            let cli_cfg = RealityClientConfig {
                server_name: domain.to_string(),
                public_key: srv_pub,
                short_id: vec![0x99, 0x88, 0x77, 0x66],
                fingerprint: fp.to_string(),
                alpn: vec!["h2".to_string(), "http/1.1".to_string()],
                mldsa65_verify: String::new(),
                spider_x: String::new(),
                spider_y: Vec::new(),
            };
            let tcp = TcpStream::connect(addr).await.unwrap();
            let mut cli = reality_connect_stream(tcp, &cli_cfg).await.unwrap();
            let mut got = [0u8; 13];
            cli.read_exact(&mut got).await.unwrap();
            assert_eq!(
                &got,
                b"exact-payload",
                "small post-handshake mimicry record ({fp}) must never inject leading 0x00"
            );
            cli.write_all(b"ok").await.unwrap();
            cli.flush().await.unwrap();
            srv_fut.await.unwrap();
        }
    }

    #[tokio::test]
    async fn tls13_clients_reject_out_of_order_handshake_and_trailing_bytes_after_finished() {
        use tokio::net::TcpListener;

        let verifier: Arc<dyn rustls::client::danger::ServerCertVerifier> =
            Arc::new(NoopDestProbeVerifier);
        let certified =
            rcgen::generate_simple_self_signed(vec!["strict.veilink.test".to_string()]).unwrap();
        let cert_der = certified.cert.der().to_vec();
        let ed_signing = cached_temp_ed25519_key();

        // Case 1: Unknown handshake message (0x99) injected before EncryptedExtensions must fail
        // Case 2: Trailing bytes after Server Finished inside same 0x17 record must fail
        for inject_trailing_after_fin in [false, true] {
            let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = ln.local_addr().unwrap();
            let cert_clone = cert_der.clone();
            let srv_fut = tokio::spawn(async move {
                let (mut tcp, _) = ln.accept().await.unwrap();
                let (_hdr, ch_hs) = read_tls_record(&mut tcp).await.unwrap();
                let ch = parse_client_hello(&ch_hs).unwrap();
                let srv_secret = StaticSecret::from([0x71u8; 32]);
                let srv_pub = PublicKey::from(&srv_secret);
                let shared = srv_secret.diffie_hellman(&PublicKey::from(ch.x25519_pub));
                let sh_msg = build_server_hello_ordered_group(
                    &[0x44u8; 32],
                    &ch.session_id,
                    0x1301,
                    0x001d,
                    srv_pub.as_bytes(),
                    &[0x002b, 0x0033],
                );
                let cipher = Tls13Cipher::Aes128GcmSha256;
                let mut transcript = Transcript::new();
                transcript.set_cipher(cipher);
                transcript.update(&ch_hs);
                transcript.update(&sh_msg);
                let keys =
                    KeySchedule::compute(cipher, shared.as_bytes(), &transcript.current_hash());
                let mut s_hs = TrafficCipher::from_traffic_secret(
                    cipher,
                    &keys.server_handshake_traffic_secret,
                )
                .unwrap();

                let mut sh_rec = Vec::new();
                sh_rec.extend_from_slice(&[0x16, 0x03, 0x03]);
                sh_rec.extend_from_slice(&(sh_msg.len() as u16).to_be_bytes());
                sh_rec.extend_from_slice(&sh_msg);

                let mut plain = Vec::new();
                if !inject_trailing_after_fin {
                    let bogus = [0x99u8, 0x00, 0x00, 0x00];
                    transcript.update(&bogus);
                    plain.extend_from_slice(&bogus);
                }
                let ee = build_encrypted_extensions(&ch.alpn);
                transcript.update(&ee);
                plain.extend_from_slice(&ee);

                let cert_msg = build_certificate_msg(&cert_clone);
                transcript.update(&cert_msg);
                plain.extend_from_slice(&cert_msg);

                let cv_msg = build_certificate_verify_msg(ed_signing, &transcript.current_hash());
                transcript.update(&cv_msg);
                plain.extend_from_slice(&cv_msg);

                let fin_verify = compute_finished_verify_data(
                    cipher,
                    &keys.server_handshake_traffic_secret,
                    &transcript.current_hash(),
                );
                let mut fin_msg = vec![0x14, 0x00, 0x00, fin_verify.len() as u8];
                fin_msg.extend_from_slice(&fin_verify);
                plain.extend_from_slice(&fin_msg);
                if inject_trailing_after_fin {
                    plain.extend_from_slice(&[0xfe, 0xad]);
                }

                let enc = s_hs.seal_record(0x16, &plain).unwrap();
                let _ = tcp.write_all(&sh_rec).await;
                let _ = tcp.write_all(&enc).await;
                let _ = tcp.flush().await;
            });

            let cli_cfg = BrowserTlsClientConfig {
                server_name: "strict.veilink.test".to_string(),
                fingerprint: "chrome".to_string(),
                alpn: vec!["h2".to_string()],
                verifier: verifier.clone(),
            };
            let tcp = TcpStream::connect(addr).await.unwrap();
            let res = browser_tls_connect_stream(tcp, &cli_cfg).await;
            assert!(
                res.is_err(),
                "browser_tls_connect_stream must reject malformed handshake (trailing={inject_trailing_after_fin})"
            );
            let _ = srv_fut.await;
        }
    }

    #[tokio::test]
    async fn reality_coalesced_bytes_after_client_hello_are_preserved() {
        use tokio::net::TcpListener;

        let dest_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_addr = dest_ln.local_addr().unwrap();
        let dest_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = dest_ln.accept().await {
                tokio::spawn(async move {
                    let mut sink = [0u8; 4096];
                    let _ = s.read(&mut sink).await;
                });
            }
        });

        let srv_priv = [0x75u8; 32];
        let srv_static = StaticSecret::from(srv_priv);
        let srv_pub = *PublicKey::from(&srv_static).as_bytes();
        let srv_cfg = Arc::new(RealityServerConfig {
            private_key: srv_priv,
            short_ids: vec![(vec![0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0], 4)],
            server_names: vec!["www.cloudflare.com".to_string()],
            dest: dest_addr.to_string(),
            max_time_diff_ms: 180_000,
            mldsa65_seed: String::new(),
            replay_cache: Arc::new(RealityReplayCache::new()),
        });

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let sc = srv_cfg.clone();
        let srv_fut = tokio::spawn(async move {
            let (tcp, _) = ln.accept().await.unwrap();
            let mut s = reality_accept_stream(tcp, &sc)
                .await
                .expect("coalesced ClientHello + split CCS must succeed")
                .expect("authenticated REALITY client must be accepted");
            let mut msg = [0u8; 9];
            s.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"coalesced");
        });

        // Build a compact (<2048B) non-PQ authenticated REALITY ClientHello + first 3 bytes of CCS
        // in ONE single TCP write so the server's first `read(&mut tmp)` reads `need_total + 3` bytes!
        let eph_secret = StaticSecret::from([0x81u8; 32]);
        let eph_pub = PublicKey::from(&eph_secret);
        let client_random = [0x82u8; 32];
        let shared = eph_secret.diffie_hellman(&PublicKey::from(srv_pub));
        let auth_key = derive_reality_auth_key(shared.as_bytes(), &client_random[..20]).unwrap();
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let mut sid_plain = [0u8; 16];
        sid_plain[..4].copy_from_slice(&[26, 11, 9, 0]);
        sid_plain[4..8].copy_from_slice(&now_secs.to_be_bytes());
        sid_plain[8..12].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);

        let mut hello = build_client_hello_with_options(
            FingerprintProfile::Chrome,
            "www.cloudflare.com",
            &client_random,
            &[0u8; 32],
            eph_pub.as_bytes(),
            &["h2"],
            false,
        );
        let enc_sid = encrypt_reality_session_id(
            &auth_key,
            &client_random[20..32],
            &sid_plain,
            &hello.record[5..],
        )
        .unwrap();
        patch_session_id(&mut hello, &enc_sid);

        let mut tcp = TcpStream::connect(addr).await.unwrap();
        tcp.set_nodelay(true).unwrap();
        let mut first_burst = hello.record.clone();
        // Append first 3 bytes of dummy CCS record [0x14, 0x03, 0x03, 0x00, 0x01, 0x01]
        first_burst.extend_from_slice(&[0x14, 0x03, 0x03]);
        assert!(first_burst.len() < 2048);
        tcp.write_all(&first_burst).await.unwrap();
        tcp.flush().await.unwrap();

        let mut transcript = Transcript::new();
        transcript.update(&hello.record[5..]);
        let (_sh_hdr, sh_body) = read_server_hello_skipping_ccs(&mut tcp).await.unwrap();
        let sh = parse_server_hello(&sh_body).unwrap();
        let cipher = Tls13Cipher::from_id(sh.cipher_suite).unwrap();
        transcript.set_cipher(cipher);
        transcript.update(&sh_body);
        let mut srv_eph = [0u8; 32];
        srv_eph.copy_from_slice(&sh.key_share_bytes);
        let hs_shared = eph_secret.diffie_hellman(&PublicKey::from(srv_eph));
        let keys = KeySchedule::compute(cipher, hs_shared.as_bytes(), &transcript.current_hash());
        let mut s_hs =
            TrafficCipher::from_traffic_secret(cipher, &keys.server_handshake_traffic_secret)
                .unwrap();
        let mut c_hs =
            TrafficCipher::from_traffic_secret(cipher, &keys.client_handshake_traffic_secret)
                .unwrap();

        // Drain server encrypted handshake flight until Server Finished
        let mut hs_buf = Vec::new();
        let mut done = false;
        while !done {
            let (hdr, body) = read_tls_record(&mut tcp).await.unwrap();
            if hdr[0] == 0x14 {
                continue;
            }
            let (_ct, plain) = s_hs.open_record(&hdr, &body).unwrap();
            hs_buf.extend_from_slice(&plain);
            while hs_buf.len() >= 4 {
                let mt = hs_buf[0];
                let ml =
                    ((hs_buf[1] as usize) << 16) | ((hs_buf[2] as usize) << 8) | (hs_buf[3] as usize);
                if hs_buf.len() < 4 + ml {
                    break;
                }
                let msg: Vec<u8> = hs_buf.drain(..4 + ml).collect();
                transcript.update(&msg);
                if mt == 0x14 {
                    done = true;
                }
            }
        }
        let srv_fin_hash = transcript.current_hash();
        let (c_ap, _s_ap) = keys.compute_app_secrets(&srv_fin_hash);
        let cli_verify = compute_finished_verify_data(
            cipher,
            &keys.client_handshake_traffic_secret,
            &srv_fin_hash,
        );
        let mut fin_msg = vec![0x14, 0x00, 0x00, cli_verify.len() as u8];
        fin_msg.extend_from_slice(&cli_verify);
        let fin_rec = c_hs.seal_record(0x16, &fin_msg).unwrap();
        let mut c_app = TrafficCipher::from_traffic_secret(cipher, &c_ap).unwrap();
        let app_rec = c_app.seal_record(0x17, b"coalesced").unwrap();

        // Send remaining 3 bytes of CCS + Client Finished + pipelined App Data in one write
        let mut second_burst = vec![0x00, 0x01, 0x01];
        second_burst.extend_from_slice(&fin_rec);
        second_burst.extend_from_slice(&app_rec);
        tcp.write_all(&second_burst).await.unwrap();
        tcp.flush().await.unwrap();

        srv_fut.await.unwrap();
        dest_task.abort();
    }

    #[tokio::test]
    async fn post_handshake_lens_fresh_and_retention_ttl_eliminate_expiry_gap() {
        use tokio::net::TcpListener;

        tokio::time::timeout(Duration::from_secs(10), async {
            let domain = "ttl.reality.veilink.test";
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let (dest_tls_cfg, _, _) = build_rcgen_rustls_fixture(domain, provider, 3);
            let dest_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let dest_addr = dest_ln.local_addr().unwrap();
            let dest_acc = tokio_rustls::TlsAcceptor::from(dest_tls_cfg);
            let dest_task = tokio::spawn(async move {
                while let Ok((tcp, _)) = dest_ln.accept().await {
                    let acc = dest_acc.clone();
                    tokio::spawn(async move {
                        if let Ok(mut tls) = acc.accept(tcp).await {
                            let mut sink = [0u8; 64];
                            let _ = tls.read(&mut sink).await;
                        }
                    });
                }
            });

            let srv_cfg = RealityServerConfig {
                private_key: [0x71u8; 32],
                short_ids: vec![(vec![0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0], 4)],
                server_names: vec![domain.to_string()],
                dest: dest_addr.to_string(),
                max_time_diff_ms: 180_000,
                mldsa65_seed: String::new(),
                replay_cache: Arc::new(RealityReplayCache::new()),
            };

            let alpn = vec!["h2".to_string(), "http/1.1".to_string()];
            let key_pq = RealityMirrorKey::new(&dest_addr.to_string(), domain, &alpn, true, true);
            let key_classic =
                RealityMirrorKey::new(&dest_addr.to_string(), domain, &alpn, false, true);

            assert!(!srv_cfg.post_handshake_lens_fresh(&key_pq, Duration::from_secs(480)));
            srv_cfg
                .replay_cache
                .put_post_handshake_lens(key_pq.clone(), vec![321]);
            assert!(
                srv_cfg.post_handshake_lens_fresh(&key_pq, Duration::from_secs(480)),
                "newly recorded post-handshake lengths must be fresh within 480s"
            );

            let base_ts = srv_cfg
                .replay_cache
                .post_handshake_lens
                .lock()
                .get(&key_pq)
                .map(|(_, ts)| *ts)
                .unwrap();

            // 480s refresh threshold vs 1800s retention threshold
            assert!(srv_cfg.replay_cache.post_handshake_lens_fresh_at(
                &key_pq,
                Duration::from_secs(480),
                base_ts + Duration::from_secs(479),
            ));
            assert!(
                !srv_cfg.replay_cache.post_handshake_lens_fresh_at(
                    &key_pq,
                    Duration::from_secs(480),
                    base_ts + Duration::from_secs(480),
                ),
                "entry at >= 480s must report not fresh so periodic 300s loop re-probes before expiry"
            );
            assert_eq!(
                srv_cfg
                    .replay_cache
                    .get_post_handshake_lens_at(&key_pq, base_ts + Duration::from_secs(700)),
                Some(vec![321]),
                "entry at 700s (> 600s old TTL, < 1800s retention) must remain valid across refresh intervals"
            );
            assert_eq!(
                srv_cfg
                    .replay_cache
                    .get_post_handshake_lens_at(&key_pq, base_ts + Duration::from_secs(1799)),
                Some(vec![321]),
            );
            assert_eq!(
                srv_cfg
                    .replay_cache
                    .get_post_handshake_lens_at(&key_pq, base_ts + Duration::from_secs(1800)),
                None,
                "entry at >= 1800s must expire"
            );

            // Verify detect_dest_post_handshake_lens re-probes when key_classic is missing OR entry is >= 480s old
            detect_dest_post_handshake_lens(&srv_cfg).await.unwrap();
            let learned_pq = srv_cfg
                .replay_cache
                .get_post_handshake_lens(&key_pq)
                .expect("key_pq must be present after re-probe");
            let learned_classic = srv_cfg
                .replay_cache
                .get_post_handshake_lens(&key_classic)
                .expect("key_classic must be present after re-probe");
            assert_ne!(
                learned_pq,
                vec![321],
                "missing key_classic must force detect_dest_post_handshake_lens to probe and update key_pq"
            );
            assert_eq!(learned_pq, learned_classic);

            if let Some(stale_ts) = Instant::now().checked_sub(Duration::from_secs(500)) {
                {
                    let mut g = srv_cfg.replay_cache.post_handshake_lens.lock();
                    g.insert(key_pq.clone(), (vec![999], stale_ts));
                    g.insert(key_classic.clone(), (vec![999], stale_ts));
                }
                assert_eq!(
                    srv_cfg.replay_cache.get_post_handshake_lens(&key_pq),
                    Some(vec![999]),
                    "500s-old entry must still be retained for live handshakes while refresh runs"
                );
                assert!(!srv_cfg.post_handshake_lens_fresh(&key_pq, Duration::from_secs(480)));
                detect_dest_post_handshake_lens(&srv_cfg).await.unwrap();
                assert_eq!(
                    srv_cfg.replay_cache.get_post_handshake_lens(&key_pq),
                    Some(learned_pq),
                    "500s-old entry (>= 480s) must be re-probed and refreshed instead of skipped"
                );
                assert!(srv_cfg.post_handshake_lens_fresh(&key_pq, Duration::from_secs(480)));
                assert!(srv_cfg.post_handshake_lens_fresh(&key_classic, Duration::from_secs(480)));
            }

            dest_task.abort();
        })
        .await
        .expect("post_handshake_lens_fresh_and_retention_ttl_eliminate_expiry_gap timed out");
    }

    fn brotli_compress_for_test(input: &[u8]) -> Vec<u8> {
        use std::io::Read as _;
        let mut reader = brotli::CompressorReader::new(input, 4096, 6, 22);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        out
    }

    fn build_compressed_certificate_body_for_test(
        alg: u16,
        uncompressed_len: u32,
        declared_compressed_len: u32,
        compressed_bytes: &[u8],
    ) -> Vec<u8> {
        let mut body = Vec::with_capacity(8 + compressed_bytes.len());
        body.extend_from_slice(&alg.to_be_bytes());
        body.push(((uncompressed_len >> 16) & 0xff) as u8);
        body.push(((uncompressed_len >> 8) & 0xff) as u8);
        body.push((uncompressed_len & 0xff) as u8);
        body.push(((declared_compressed_len >> 16) & 0xff) as u8);
        body.push(((declared_compressed_len >> 8) & 0xff) as u8);
        body.push((declared_compressed_len & 0xff) as u8);
        body.extend_from_slice(compressed_bytes);
        body
    }

    fn build_compressed_certificate_hs_msg_for_test(cert_der: &[u8], alg: u16) -> Vec<u8> {
        let raw_cert_msg = build_certificate_msg(cert_der);
        let uncompressed_body = &raw_cert_msg[4..];
        let compressed = brotli_compress_for_test(uncompressed_body);
        let cc_body = build_compressed_certificate_body_for_test(
            alg,
            uncompressed_body.len() as u32,
            compressed.len() as u32,
            &compressed,
        );
        let mut msg = Vec::with_capacity(4 + cc_body.len());
        msg.push(0x19);
        let blen = cc_body.len();
        msg.push(((blen >> 16) & 0xff) as u8);
        msg.push(((blen >> 8) & 0xff) as u8);
        msg.push((blen & 0xff) as u8);
        msg.extend_from_slice(&cc_body);
        msg
    }

    fn build_ecdsa_p256_cert_verify_msg_for_test(
        pkcs8_der: &[u8],
        transcript_hash: &[u8],
    ) -> Vec<u8> {
        let rng = ring::rand::SystemRandom::new();
        let kp = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            pkcs8_der,
            &rng,
        )
        .unwrap();
        let verify_input = construct_tls13_server_verify_message(transcript_hash);
        let sig = kp.sign(&rng, &verify_input).unwrap();
        let sig_bytes = sig.as_ref();
        let body_len = 4 + sig_bytes.len();
        let mut msg = Vec::with_capacity(4 + body_len);
        msg.push(0x0f);
        msg.push(((body_len >> 16) & 0xff) as u8);
        msg.push(((body_len >> 8) & 0xff) as u8);
        msg.push((body_len & 0xff) as u8);
        msg.extend_from_slice(&0x0403u16.to_be_bytes()); // ecdsa_secp256r1_sha256
        msg.extend_from_slice(&(sig_bytes.len() as u16).to_be_bytes());
        msg.extend_from_slice(sig_bytes);
        msg
    }

    #[tokio::test]
    async fn browser_tls_client_advertises_0x001b_and_verifies_brotli_compressed_certificate_0x19() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let domain = "brotli-cert.veilink.test";
            let certified = rcgen::generate_simple_self_signed(vec![domain.to_string()]).unwrap();
            let cert_der = certified.cert.der().to_vec();
            let key_pkcs8 = certified.key_pair.serialize_der();

            let mut trusted_roots = rustls::RootCertStore::empty();
            trusted_roots
                .add(rustls_pki_types::CertificateDer::from(cert_der.clone()))
                .unwrap();
            let trusted_verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(trusted_roots),
                Arc::new(rustls::crypto::ring::default_provider()),
            )
            .build()
            .unwrap();

            let other =
                rcgen::generate_simple_self_signed(vec!["untrusted.veilink.test".to_string()])
                    .unwrap();
            let mut untrusted_roots = rustls::RootCertStore::empty();
            untrusted_roots
                .add(rustls_pki_types::CertificateDer::from(
                    other.cert.der().to_vec(),
                ))
                .unwrap();
            let untrusted_verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(untrusted_roots),
                Arc::new(rustls::crypto::ring::default_provider()),
            )
            .build()
            .unwrap();

            // 1. Chrome & Firefox MUST emit 0x001b = [0x02, 0x00, 0x02] and verify 0x19 CompressedCertificate
            for fp in ["chrome", "firefox"] {
                let (cli_io, mut srv_io) = tokio::io::duplex(64 * 1024);
                let cert_clone = cert_der.clone();
                let key_clone = key_pkcs8.clone();
                let fp_label = fp.to_string();

                let srv_task = tokio::spawn(async move {
                    let (hdr, ch_hs) =
                        tokio::time::timeout(Duration::from_secs(10), read_tls_record(&mut srv_io))
                            .await
                            .unwrap()
                            .unwrap();
                    let mut raw_rec = Vec::with_capacity(5 + ch_hs.len());
                    raw_rec.extend_from_slice(&hdr);
                    raw_rec.extend_from_slice(&ch_hs);
                    let raw_parsed = parse_raw_client_hello_for_test(&raw_rec);
                    let ext_1b = raw_parsed
                        .exts
                        .iter()
                        .find(|(id, _)| *id == 0x001b)
                        .unwrap_or_else(|| {
                            panic!(
                                "browser_tls_connect_stream ({fp_label}) must advertise 0x001b compress_certificate"
                            )
                        });
                    assert_eq!(
                        ext_1b.1.as_slice(),
                        &[0x02, 0x00, 0x02],
                        "browser_tls_connect_stream ({fp_label}) must normalize 0x001b to Brotli-only [0x02, 0x00, 0x02]"
                    );

                    let ch = parse_client_hello(&ch_hs).unwrap();
                    let srv_secret = StaticSecret::from([0x53u8; 32]);
                    let srv_pub = PublicKey::from(&srv_secret);
                    let shared = srv_secret.diffie_hellman(&PublicKey::from(ch.x25519_pub));
                    let sh_msg = build_server_hello_ordered_group(
                        &[0x21u8; 32],
                        &ch.session_id,
                        0x1301,
                        0x001d,
                        srv_pub.as_bytes(),
                        &[0x002b, 0x0033],
                    );

                    let cipher = Tls13Cipher::Aes128GcmSha256;
                    let mut transcript = Transcript::new();
                    transcript.set_cipher(cipher);
                    transcript.update(&ch_hs);
                    transcript.update(&sh_msg);
                    let keys =
                        KeySchedule::compute(cipher, shared.as_bytes(), &transcript.current_hash());
                    let mut s_hs = TrafficCipher::from_traffic_secret(
                        cipher,
                        &keys.server_handshake_traffic_secret,
                    )
                    .unwrap();
                    let mut c_hs = TrafficCipher::from_traffic_secret(
                        cipher,
                        &keys.client_handshake_traffic_secret,
                    )
                    .unwrap();

                    let mut sh_rec = Vec::with_capacity(5 + sh_msg.len());
                    sh_rec.extend_from_slice(&[0x16, 0x03, 0x03]);
                    sh_rec.extend_from_slice(&(sh_msg.len() as u16).to_be_bytes());
                    sh_rec.extend_from_slice(&sh_msg);

                    let mut plain = Vec::new();
                    let ee = build_encrypted_extensions(&[String::from("h2")]);
                    transcript.update(&ee);
                    plain.extend_from_slice(&ee);

                    // RFC 8879 §4: send 0x19 CompressedCertificate and hash wire 0x19 message into transcript
                    let cc_msg = build_compressed_certificate_hs_msg_for_test(&cert_clone, 0x0002);
                    assert_eq!(cc_msg[0], 0x19);
                    transcript.update(&cc_msg);
                    plain.extend_from_slice(&cc_msg);

                    let cv_msg = build_ecdsa_p256_cert_verify_msg_for_test(
                        &key_clone,
                        &transcript.current_hash(),
                    );
                    transcript.update(&cv_msg);
                    plain.extend_from_slice(&cv_msg);

                    let fin_verify = compute_finished_verify_data(
                        cipher,
                        &keys.server_handshake_traffic_secret,
                        &transcript.current_hash(),
                    );
                    let mut fin_msg = vec![0x14, 0x00, 0x00, fin_verify.len() as u8];
                    fin_msg.extend_from_slice(&fin_verify);
                    transcript.update(&fin_msg);
                    plain.extend_from_slice(&fin_msg);

                    let srv_fin_hash = transcript.current_hash();
                    let (c_ap, s_ap) = keys.compute_app_secrets(&srv_fin_hash);

                    let enc_hs = s_hs.seal_record(0x16, &plain).unwrap();
                    tokio::time::timeout(Duration::from_secs(10), srv_io.write_all(&sh_rec))
                        .await
                        .unwrap()
                        .unwrap();
                    tokio::time::timeout(Duration::from_secs(10), srv_io.write_all(&enc_hs))
                        .await
                        .unwrap()
                        .unwrap();
                    tokio::time::timeout(Duration::from_secs(10), srv_io.flush())
                        .await
                        .unwrap()
                        .unwrap();

                    // Read client CCS (if sent) + Client Finished
                    loop {
                        let (rh, rb) = tokio::time::timeout(
                            Duration::from_secs(10),
                            read_tls_record(&mut srv_io),
                        )
                        .await
                        .unwrap()
                        .unwrap();
                        if rh[0] == 0x14 {
                            continue;
                        }
                        assert_eq!(rh[0], 0x17);
                        let (ct, cli_fin_plain) = c_hs.open_record(&rh, &rb).unwrap();
                        assert_eq!(ct, 0x16);
                        assert_eq!(cli_fin_plain[0], 0x14);
                        let expected_cli_fin = compute_finished_verify_data(
                            cipher,
                            &keys.client_handshake_traffic_secret,
                            &srv_fin_hash,
                        );
                        assert_eq!(&cli_fin_plain[4..], expected_cli_fin.as_slice());
                        break;
                    }

                    // Exchange encrypted TLS 1.3 application records
                    let mut c_app = TrafficCipher::from_traffic_secret(cipher, &c_ap).unwrap();
                    let mut s_app = TrafficCipher::from_traffic_secret(cipher, &s_ap).unwrap();
                    let (ah, ab) =
                        tokio::time::timeout(Duration::from_secs(10), read_tls_record(&mut srv_io))
                            .await
                            .unwrap()
                            .unwrap();
                    let (act, app_in) = c_app.open_record(&ah, &ab).unwrap();
                    assert_eq!(act, 0x17);
                    assert_eq!(app_in.as_slice(), b"ping-over-0x19");

                    let app_out = s_app.seal_record(0x17, b"pong-over-0x19").unwrap();
                    tokio::time::timeout(Duration::from_secs(10), srv_io.write_all(&app_out))
                        .await
                        .unwrap()
                        .unwrap();
                    tokio::time::timeout(Duration::from_secs(10), srv_io.flush())
                        .await
                        .unwrap()
                        .unwrap();
                });

                let cli_cfg = BrowserTlsClientConfig {
                    server_name: domain.to_string(),
                    fingerprint: fp.to_string(),
                    alpn: vec!["h2".to_string(), "http/1.1".to_string()],
                    verifier: trusted_verifier.clone(),
                };
                let mut cli_tls = tokio::time::timeout(
                    Duration::from_secs(10),
                    browser_tls_connect_stream(cli_io, &cli_cfg),
                )
                .await
                .unwrap()
                .unwrap_or_else(|e| {
                    panic!("browser_tls_connect_stream ({fp}) with 0x19 CompressedCertificate failed: {e}")
                });
                assert_eq!(cli_tls.alpn_protocol(), Some(&b"h2"[..]));

                tokio::time::timeout(Duration::from_secs(10), cli_tls.write_all(b"ping-over-0x19"))
                    .await
                    .unwrap()
                    .unwrap();
                tokio::time::timeout(Duration::from_secs(10), cli_tls.flush())
                    .await
                    .unwrap()
                    .unwrap();
                let mut reply = [0u8; 14];
                tokio::time::timeout(Duration::from_secs(10), cli_tls.read_exact(&mut reply))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&reply, b"pong-over-0x19");
                tokio::time::timeout(Duration::from_secs(10), srv_task)
                    .await
                    .unwrap()
                    .unwrap();
            }

            // 2. Untrusted root MUST still reject 0x19 CompressedCertificate
            {
                let (cli_io, mut srv_io) = tokio::io::duplex(64 * 1024);
                let cert_clone = cert_der.clone();
                let key_clone = key_pkcs8.clone();
                let srv_task = tokio::spawn(async move {
                    let (_hdr, ch_hs) =
                        tokio::time::timeout(Duration::from_secs(10), read_tls_record(&mut srv_io))
                            .await
                            .unwrap()
                            .unwrap();
                    let ch = parse_client_hello(&ch_hs).unwrap();
                    let srv_secret = StaticSecret::from([0x54u8; 32]);
                    let srv_pub = PublicKey::from(&srv_secret);
                    let shared = srv_secret.diffie_hellman(&PublicKey::from(ch.x25519_pub));
                    let sh_msg = build_server_hello_ordered_group(
                        &[0x22u8; 32],
                        &ch.session_id,
                        0x1301,
                        0x001d,
                        srv_pub.as_bytes(),
                        &[0x002b, 0x0033],
                    );
                    let cipher = Tls13Cipher::Aes128GcmSha256;
                    let mut transcript = Transcript::new();
                    transcript.set_cipher(cipher);
                    transcript.update(&ch_hs);
                    transcript.update(&sh_msg);
                    let keys =
                        KeySchedule::compute(cipher, shared.as_bytes(), &transcript.current_hash());
                    let mut s_hs = TrafficCipher::from_traffic_secret(
                        cipher,
                        &keys.server_handshake_traffic_secret,
                    )
                    .unwrap();
                    let mut sh_rec = Vec::with_capacity(5 + sh_msg.len());
                    sh_rec.extend_from_slice(&[0x16, 0x03, 0x03]);
                    sh_rec.extend_from_slice(&(sh_msg.len() as u16).to_be_bytes());
                    sh_rec.extend_from_slice(&sh_msg);

                    let mut plain = Vec::new();
                    let ee = build_encrypted_extensions(&[String::from("h2")]);
                    transcript.update(&ee);
                    plain.extend_from_slice(&ee);
                    let cc_msg = build_compressed_certificate_hs_msg_for_test(&cert_clone, 0x0002);
                    transcript.update(&cc_msg);
                    plain.extend_from_slice(&cc_msg);
                    let cv_msg = build_ecdsa_p256_cert_verify_msg_for_test(
                        &key_clone,
                        &transcript.current_hash(),
                    );
                    transcript.update(&cv_msg);
                    plain.extend_from_slice(&cv_msg);
                    let fin_verify = compute_finished_verify_data(
                        cipher,
                        &keys.server_handshake_traffic_secret,
                        &transcript.current_hash(),
                    );
                    let mut fin_msg = vec![0x14, 0x00, 0x00, fin_verify.len() as u8];
                    fin_msg.extend_from_slice(&fin_verify);
                    plain.extend_from_slice(&fin_msg);
                    let enc_hs = s_hs.seal_record(0x16, &plain).unwrap();
                    let _ = tokio::time::timeout(Duration::from_secs(10), srv_io.write_all(&sh_rec))
                        .await;
                    let _ = tokio::time::timeout(Duration::from_secs(10), srv_io.write_all(&enc_hs))
                        .await;
                    let _ = tokio::time::timeout(Duration::from_secs(10), srv_io.flush()).await;
                });

                let bad_cfg = BrowserTlsClientConfig {
                    server_name: domain.to_string(),
                    fingerprint: "chrome".to_string(),
                    alpn: vec!["h2".to_string()],
                    verifier: untrusted_verifier,
                };
                let err = tokio::time::timeout(
                    Duration::from_secs(10),
                    browser_tls_connect_stream(cli_io, &bad_cfg),
                )
                .await
                .unwrap()
                .err()
                .expect("untrusted 0x19 CompressedCertificate must fail X.509 verification");
                assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
                let _ = tokio::time::timeout(Duration::from_secs(10), srv_task).await;
            }

            // 3. Safari MUST omit 0x001b (since Safari parrot uses Zlib 0x0001, not Brotli 0x0002)
            {
                let (cli_io, mut srv_io) = tokio::io::duplex(64 * 1024);
                let cert_clone = cert_der.clone();
                let key_clone = key_pkcs8.clone();
                let srv_task = tokio::spawn(async move {
                    let (hdr, ch_hs) =
                        tokio::time::timeout(Duration::from_secs(10), read_tls_record(&mut srv_io))
                            .await
                            .unwrap()
                            .unwrap();
                    let mut raw_rec = Vec::with_capacity(5 + ch_hs.len());
                    raw_rec.extend_from_slice(&hdr);
                    raw_rec.extend_from_slice(&ch_hs);
                    let raw_parsed = parse_raw_client_hello_for_test(&raw_rec);
                    assert!(
                        raw_parsed.exts.iter().all(|(id, _)| *id != 0x001b),
                        "browser_tls_connect_stream (safari) must omit 0x001b so servers send uncompressed 0x0b"
                    );

                    let ch = parse_client_hello(&ch_hs).unwrap();
                    let srv_secret = StaticSecret::from([0x55u8; 32]);
                    let srv_pub = PublicKey::from(&srv_secret);
                    let shared = srv_secret.diffie_hellman(&PublicKey::from(ch.x25519_pub));
                    let sh_msg = build_server_hello_ordered_group(
                        &[0x23u8; 32],
                        &ch.session_id,
                        0x1301,
                        0x001d,
                        srv_pub.as_bytes(),
                        &[0x002b, 0x0033],
                    );
                    let cipher = Tls13Cipher::Aes128GcmSha256;
                    let mut transcript = Transcript::new();
                    transcript.set_cipher(cipher);
                    transcript.update(&ch_hs);
                    transcript.update(&sh_msg);
                    let keys =
                        KeySchedule::compute(cipher, shared.as_bytes(), &transcript.current_hash());
                    let mut s_hs = TrafficCipher::from_traffic_secret(
                        cipher,
                        &keys.server_handshake_traffic_secret,
                    )
                    .unwrap();
                    let mut sh_rec = Vec::with_capacity(5 + sh_msg.len());
                    sh_rec.extend_from_slice(&[0x16, 0x03, 0x03]);
                    sh_rec.extend_from_slice(&(sh_msg.len() as u16).to_be_bytes());
                    sh_rec.extend_from_slice(&sh_msg);

                    let mut plain = Vec::new();
                    let ee = build_encrypted_extensions(&[String::from("h2")]);
                    transcript.update(&ee);
                    plain.extend_from_slice(&ee);
                    let cert_msg = build_certificate_msg(&cert_clone);
                    transcript.update(&cert_msg);
                    plain.extend_from_slice(&cert_msg);
                    let cv_msg = build_ecdsa_p256_cert_verify_msg_for_test(
                        &key_clone,
                        &transcript.current_hash(),
                    );
                    transcript.update(&cv_msg);
                    plain.extend_from_slice(&cv_msg);
                    let fin_verify = compute_finished_verify_data(
                        cipher,
                        &keys.server_handshake_traffic_secret,
                        &transcript.current_hash(),
                    );
                    let mut fin_msg = vec![0x14, 0x00, 0x00, fin_verify.len() as u8];
                    fin_msg.extend_from_slice(&fin_verify);
                    plain.extend_from_slice(&fin_msg);
                    let enc_hs = s_hs.seal_record(0x16, &plain).unwrap();
                    tokio::time::timeout(Duration::from_secs(10), srv_io.write_all(&sh_rec))
                        .await
                        .unwrap()
                        .unwrap();
                    tokio::time::timeout(Duration::from_secs(10), srv_io.write_all(&enc_hs))
                        .await
                        .unwrap()
                        .unwrap();
                    tokio::time::timeout(Duration::from_secs(10), srv_io.flush())
                        .await
                        .unwrap()
                        .unwrap();
                    let mut drain = [0u8; 256];
                    let _ =
                        tokio::time::timeout(Duration::from_secs(10), srv_io.read(&mut drain)).await;
                });

                let safari_cfg = BrowserTlsClientConfig {
                    server_name: domain.to_string(),
                    fingerprint: "safari".to_string(),
                    alpn: vec!["h2".to_string()],
                    verifier: trusted_verifier,
                };
                let _safari_tls = tokio::time::timeout(
                    Duration::from_secs(10),
                    browser_tls_connect_stream(cli_io, &safari_cfg),
                )
                .await
                .unwrap()
                .expect("safari uncompressed 0x0b handshake must succeed");
                tokio::time::timeout(Duration::from_secs(10), srv_task)
                    .await
                    .unwrap()
                    .unwrap();
            }
        })
        .await
        .expect("browser_tls_client_advertises_0x001b_and_verifies_brotli_compressed_certificate_0x19 timed out");
    }

    #[tokio::test]
    async fn decode_compressed_certificate_rejects_oversized_or_mismatched_brotli_bomb() {
        tokio::time::timeout(Duration::from_secs(10), async {
            // Baseline valid Brotli CompressedCertificate body roundtrip
            let valid_plain: Vec<u8> = (0..1024).map(|i| (i % 251) as u8).collect();
            let valid_comp = brotli_compress_for_test(&valid_plain);
            let valid_body = build_compressed_certificate_body_for_test(
                0x0002,
                valid_plain.len() as u32,
                valid_comp.len() as u32,
                &valid_comp,
            );
            let decoded = decode_compressed_certificate_body(&valid_body)
                .expect("valid Brotli CompressedCertificate body must decode");
            assert_eq!(decoded, valid_plain);

            // 1. Unsupported algorithm (alg != 0x0002)
            for bad_alg in [0x0000u16, 0x0001, 0x0003, 0xffff] {
                let bad_body = build_compressed_certificate_body_for_test(
                    bad_alg,
                    valid_plain.len() as u32,
                    valid_comp.len() as u32,
                    &valid_comp,
                );
                assert!(
                    decode_compressed_certificate_body(&bad_body).is_err(),
                    "algorithm 0x{bad_alg:04x} must be rejected"
                );
            }

            // 2. uncompressed_length == 0
            let empty_comp = brotli_compress_for_test(&[]);
            let zero_len_body = build_compressed_certificate_body_for_test(
                0x0002,
                0,
                empty_comp.len() as u32,
                &empty_comp,
            );
            assert!(
                decode_compressed_certificate_body(&zero_len_body).is_err(),
                "uncompressed_length == 0 must be rejected"
            );

            // 3. uncompressed_length > MAX_DECOMPRESSED_CERT_BYTES (131_072)
            for over_len in [(MAX_DECOMPRESSED_CERT_BYTES as u32) + 1, 0x00ff_ffff] {
                let over_hdr_body = build_compressed_certificate_body_for_test(
                    0x0002,
                    over_len,
                    valid_comp.len() as u32,
                    &valid_comp,
                );
                assert!(
                    decode_compressed_certificate_body(&over_hdr_body).is_err(),
                    "uncompressed_length {over_len} > 131_072 must be rejected before allocation"
                );
            }

            // 4. Truncated header (< 8 bytes) or compressed_len mismatch
            assert!(decode_compressed_certificate_body(&[0x00, 0x02, 0x00, 0x01]).is_err());
            let mismatch_len_body = build_compressed_certificate_body_for_test(
                0x0002,
                valid_plain.len() as u32,
                (valid_comp.len() as u32) + 1,
                &valid_comp,
            );
            assert!(
                decode_compressed_certificate_body(&mismatch_len_body).is_err(),
                "compressed_len != body.len() - 8 must be rejected"
            );

            // 5. Under-length mismatch (decompressed shorter than declared uncompressed_length)
            let under_len_body = build_compressed_certificate_body_for_test(
                0x0002,
                (valid_plain.len() as u32) + 64,
                valid_comp.len() as u32,
                &valid_comp,
            );
            assert!(
                decode_compressed_certificate_body(&under_len_body).is_err(),
                "decompressed shorter than uncompressed_length must be rejected"
            );

            // 6. Actual Brotli bomb decompressing past declared uncompressed_length AND past 131_072
            let bomb_plain = vec![0x41u8; 512 * 1024]; // 512 KiB repeats compress to tiny Brotli payload
            let bomb_comp = brotli_compress_for_test(&bomb_plain);
            assert!(bomb_comp.len() < 128);
            for claimed_len in [1024u32, MAX_DECOMPRESSED_CERT_BYTES as u32] {
                let bomb_body = build_compressed_certificate_body_for_test(
                    0x0002,
                    claimed_len,
                    bomb_comp.len() as u32,
                    &bomb_comp,
                );
                assert!(
                    decode_compressed_certificate_body(&bomb_body).is_err(),
                    "512 KiB Brotli bomb claiming uncompressed_length={claimed_len} must be rejected"
                );
            }

            // 7. Unsolicited 0x19 CompressedCertificate when 0x001b was NOT offered (Safari)
            let domain = "safari-unsolicited.veilink.test";
            let certified = rcgen::generate_simple_self_signed(vec![domain.to_string()]).unwrap();
            let cert_der = certified.cert.der().to_vec();
            let key_pkcs8 = certified.key_pair.serialize_der();
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(rustls_pki_types::CertificateDer::from(cert_der.clone()))
                .unwrap();
            let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                Arc::new(rustls::crypto::ring::default_provider()),
            )
            .build()
            .unwrap();

            let (cli_io, mut srv_io) = tokio::io::duplex(64 * 1024);
            let srv_task = tokio::spawn(async move {
                let (_hdr, ch_hs) =
                    tokio::time::timeout(Duration::from_secs(10), read_tls_record(&mut srv_io))
                        .await
                        .unwrap()
                        .unwrap();
                let ch = parse_client_hello(&ch_hs).unwrap();
                let srv_secret = StaticSecret::from([0x66u8; 32]);
                let srv_pub = PublicKey::from(&srv_secret);
                let shared = srv_secret.diffie_hellman(&PublicKey::from(ch.x25519_pub));
                let sh_msg = build_server_hello_ordered_group(
                    &[0x33u8; 32],
                    &ch.session_id,
                    0x1301,
                    0x001d,
                    srv_pub.as_bytes(),
                    &[0x002b, 0x0033],
                );
                let cipher = Tls13Cipher::Aes128GcmSha256;
                let mut transcript = Transcript::new();
                transcript.set_cipher(cipher);
                transcript.update(&ch_hs);
                transcript.update(&sh_msg);
                let keys =
                    KeySchedule::compute(cipher, shared.as_bytes(), &transcript.current_hash());
                let mut s_hs = TrafficCipher::from_traffic_secret(
                    cipher,
                    &keys.server_handshake_traffic_secret,
                )
                .unwrap();
                let mut sh_rec = Vec::with_capacity(5 + sh_msg.len());
                sh_rec.extend_from_slice(&[0x16, 0x03, 0x03]);
                sh_rec.extend_from_slice(&(sh_msg.len() as u16).to_be_bytes());
                sh_rec.extend_from_slice(&sh_msg);

                let mut plain = Vec::new();
                let ee = build_encrypted_extensions(&[String::from("h2")]);
                transcript.update(&ee);
                plain.extend_from_slice(&ee);

                // Illegally send 0x19 CompressedCertificate to Safari client that omitted 0x001b!
                let cc_msg = build_compressed_certificate_hs_msg_for_test(&cert_der, 0x0002);
                transcript.update(&cc_msg);
                plain.extend_from_slice(&cc_msg);
                let cv_msg = build_ecdsa_p256_cert_verify_msg_for_test(
                    &key_pkcs8,
                    &transcript.current_hash(),
                );
                transcript.update(&cv_msg);
                plain.extend_from_slice(&cv_msg);
                let fin_verify = compute_finished_verify_data(
                    cipher,
                    &keys.server_handshake_traffic_secret,
                    &transcript.current_hash(),
                );
                let mut fin_msg = vec![0x14, 0x00, 0x00, fin_verify.len() as u8];
                fin_msg.extend_from_slice(&fin_verify);
                plain.extend_from_slice(&fin_msg);
                let enc_hs = s_hs.seal_record(0x16, &plain).unwrap();
                let _ = tokio::time::timeout(Duration::from_secs(10), srv_io.write_all(&sh_rec))
                    .await;
                let _ = tokio::time::timeout(Duration::from_secs(10), srv_io.write_all(&enc_hs))
                    .await;
                let _ = tokio::time::timeout(Duration::from_secs(10), srv_io.flush()).await;
            });

            let safari_cfg = BrowserTlsClientConfig {
                server_name: domain.to_string(),
                fingerprint: "safari".to_string(),
                alpn: vec!["h2".to_string()],
                verifier,
            };
            let res = tokio::time::timeout(
                Duration::from_secs(10),
                browser_tls_connect_stream(cli_io, &safari_cfg),
            )
            .await
            .unwrap();
            assert!(
                res.is_err(),
                "Safari client omitting 0x001b must reject unsolicited 0x19 CompressedCertificate (RFC 8879 §4)"
            );
            let _ = tokio::time::timeout(Duration::from_secs(10), srv_task).await;
        })
        .await
        .expect("decode_compressed_certificate_rejects_oversized_or_mismatched_brotli_bomb timed out");
    }

    #[tokio::test]
    async fn browser_tls_connect_stream_emits_client_alps_encrypted_extensions_and_rejects_unsolicited_alps() {
        tokio::time::timeout(Duration::from_secs(10), async move {
            let domain = "alps.veilink.test";
            let certified = rcgen::generate_simple_self_signed(vec![domain.to_string()]).unwrap();
            let cert_der = certified.cert.der().to_vec();
            let key_pkcs8 = certified.key_pair.serialize_der();

            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(rustls_pki_types::CertificateDer::from(cert_der.clone()))
                .unwrap();
            let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                Arc::new(rustls::crypto::ring::default_provider()),
            )
            .build()
            .unwrap();

            // 1. Chrome offering h2 (0x44cd in ClientHello) -> server echoes 0x44cd in EncryptedExtensions ->
            //    client MUST emit CLIENT_ALPS_EE before Client Finished, hash CLIENT_ALPS_EE into Client Finished,
            //    and derive 1-RTT app secrets from Hash(CH..ServerFinished)!
            {
                let (cli_io, mut srv_io) = tokio::io::duplex(64 * 1024);
                let cert_clone = cert_der.clone();
                let key_clone = key_pkcs8.clone();

                let srv_task = tokio::spawn(async move {
                    let (hdr, ch_hs) =
                        tokio::time::timeout(Duration::from_secs(10), read_tls_record(&mut srv_io))
                            .await
                            .unwrap()
                            .unwrap();
                    let mut raw_rec = Vec::with_capacity(5 + ch_hs.len());
                    raw_rec.extend_from_slice(&hdr);
                    raw_rec.extend_from_slice(&ch_hs);
                    let raw_parsed = parse_raw_client_hello_for_test(&raw_rec);
                    assert!(
                        raw_parsed.exts.iter().any(|(id, _)| *id == 0x44cd),
                        "Chrome with h2 ALPN must offer 0x44cd ALPS in ClientHello"
                    );

                    let ch = parse_client_hello(&ch_hs).unwrap();
                    let srv_secret = StaticSecret::from([0x61u8; 32]);
                    let srv_pub = PublicKey::from(&srv_secret);
                    let shared = srv_secret.diffie_hellman(&PublicKey::from(ch.x25519_pub));
                    let sh_msg = build_server_hello_ordered_group(
                        &[0x31u8; 32],
                        &ch.session_id,
                        0x1301,
                        0x001d,
                        srv_pub.as_bytes(),
                        &[0x002b, 0x0033],
                    );

                    let cipher = Tls13Cipher::Aes128GcmSha256;
                    let mut transcript = Transcript::new();
                    transcript.set_cipher(cipher);
                    transcript.update(&ch_hs);
                    transcript.update(&sh_msg);
                    let keys =
                        KeySchedule::compute(cipher, shared.as_bytes(), &transcript.current_hash());
                    let mut s_hs = TrafficCipher::from_traffic_secret(
                        cipher,
                        &keys.server_handshake_traffic_secret,
                    )
                    .unwrap();
                    let mut c_hs = TrafficCipher::from_traffic_secret(
                        cipher,
                        &keys.client_handshake_traffic_secret,
                    )
                    .unwrap();

                    let mut sh_rec = Vec::with_capacity(5 + sh_msg.len());
                    sh_rec.extend_from_slice(&[0x16, 0x03, 0x03]);
                    sh_rec.extend_from_slice(&(sh_msg.len() as u16).to_be_bytes());
                    sh_rec.extend_from_slice(&sh_msg);

                    // Build EncryptedExtensions with 0x0010 ("h2") AND 0x44cd (H2 SETTINGS frame payload)
                    let mut ee_exts = Vec::new();
                    ee_exts.extend_from_slice(&0x0010u16.to_be_bytes());
                    ee_exts.extend_from_slice(&5u16.to_be_bytes());
                    ee_exts.extend_from_slice(&[0x00, 0x03, 0x02, b'h', b'2']);
                    let h2_settings_alps = [0x00u8, 0x03, 0x00, 0x00, 0x00, 0x64];
                    ee_exts.extend_from_slice(&0x44cdu16.to_be_bytes());
                    ee_exts.extend_from_slice(&(h2_settings_alps.len() as u16).to_be_bytes());
                    ee_exts.extend_from_slice(&h2_settings_alps);
                    let ee_body_len = 2 + ee_exts.len();
                    let mut ee_msg = Vec::with_capacity(4 + ee_body_len);
                    ee_msg.extend_from_slice(&[
                        0x08,
                        ((ee_body_len >> 16) & 0xff) as u8,
                        ((ee_body_len >> 8) & 0xff) as u8,
                        (ee_body_len & 0xff) as u8,
                    ]);
                    ee_msg.extend_from_slice(&(ee_exts.len() as u16).to_be_bytes());
                    ee_msg.extend_from_slice(&ee_exts);

                    let mut plain = Vec::new();
                    transcript.update(&ee_msg);
                    plain.extend_from_slice(&ee_msg);

                    let cc_msg = build_compressed_certificate_hs_msg_for_test(&cert_clone, 0x0002);
                    transcript.update(&cc_msg);
                    plain.extend_from_slice(&cc_msg);

                    let cv_msg = build_ecdsa_p256_cert_verify_msg_for_test(
                        &key_clone,
                        &transcript.current_hash(),
                    );
                    transcript.update(&cv_msg);
                    plain.extend_from_slice(&cv_msg);

                    let fin_verify = compute_finished_verify_data(
                        cipher,
                        &keys.server_handshake_traffic_secret,
                        &transcript.current_hash(),
                    );
                    let mut fin_msg = vec![0x14, 0x00, 0x00, fin_verify.len() as u8];
                    fin_msg.extend_from_slice(&fin_verify);
                    transcript.update(&fin_msg);
                    plain.extend_from_slice(&fin_msg);

                    // 1-RTT app secrets derived at Server Finished (BEFORE CLIENT_ALPS_EE!)
                    let srv_fin_hash = transcript.current_hash();
                    let (c_ap, s_ap) = keys.compute_app_secrets(&srv_fin_hash);

                    let enc_hs = s_hs.seal_record(0x16, &plain).unwrap();
                    tokio::time::timeout(Duration::from_secs(10), srv_io.write_all(&sh_rec))
                        .await
                        .unwrap()
                        .unwrap();
                    tokio::time::timeout(Duration::from_secs(10), srv_io.write_all(&enc_hs))
                        .await
                        .unwrap()
                        .unwrap();
                    tokio::time::timeout(Duration::from_secs(10), srv_io.flush())
                        .await
                        .unwrap()
                        .unwrap();

                    // Collect client encrypted handshake bytes until we have CLIENT_ALPS_EE (10B) + Client Finished (36B) = 46B
                    let expected_client_alps_ee: [u8; 10] =
                        [0x08, 0x00, 0x00, 0x06, 0x00, 0x04, 0x44, 0xcd, 0x00, 0x00];
                    transcript.update(&expected_client_alps_ee);
                    let expected_cli_fin = compute_finished_verify_data(
                        cipher,
                        &keys.client_handshake_traffic_secret,
                        &transcript.current_hash(),
                    );

                    let mut cli_hs_bytes = Vec::new();
                    while cli_hs_bytes.len() < 10 + 4 + expected_cli_fin.len() {
                        let (rh, rb) = tokio::time::timeout(
                            Duration::from_secs(10),
                            read_tls_record(&mut srv_io),
                        )
                        .await
                        .unwrap()
                        .unwrap();
                        if rh[0] == 0x14 {
                            continue;
                        }
                        assert_eq!(rh[0], 0x17);
                        let (ct, chunk) = c_hs.open_record(&rh, &rb).unwrap();
                        assert_eq!(ct, 0x16);
                        cli_hs_bytes.extend_from_slice(&chunk);
                    }
                    assert_eq!(
                        &cli_hs_bytes[..10],
                        &expected_client_alps_ee,
                        "client must send draft-vvv-tls-alps-01 EncryptedExtensions before Client Finished"
                    );
                    assert_eq!(cli_hs_bytes[10], 0x14);
                    assert_eq!(
                        &cli_hs_bytes[14..],
                        expected_cli_fin.as_slice(),
                        "Client Finished verify_data must cover transcript including CLIENT_ALPS_EE"
                    );

                    let mut c_app = TrafficCipher::from_traffic_secret(cipher, &c_ap).unwrap();
                    let mut s_app = TrafficCipher::from_traffic_secret(cipher, &s_ap).unwrap();
                    let (ah, ab) =
                        tokio::time::timeout(Duration::from_secs(10), read_tls_record(&mut srv_io))
                            .await
                            .unwrap()
                            .unwrap();
                    let (act, app_in) = c_app.open_record(&ah, &ab).unwrap();
                    assert_eq!(act, 0x17);
                    assert_eq!(app_in.as_slice(), b"alps-ping");

                    let app_out = s_app.seal_record(0x17, b"alps-pong").unwrap();
                    tokio::time::timeout(Duration::from_secs(10), srv_io.write_all(&app_out))
                        .await
                        .unwrap()
                        .unwrap();
                    tokio::time::timeout(Duration::from_secs(10), srv_io.flush())
                        .await
                        .unwrap()
                        .unwrap();
                });

                let cli_cfg = BrowserTlsClientConfig {
                    server_name: domain.to_string(),
                    fingerprint: "chrome".to_string(),
                    alpn: vec!["h2".to_string(), "http/1.1".to_string()],
                    verifier: verifier.clone(),
                };
                let mut cli_tls = tokio::time::timeout(
                    Duration::from_secs(10),
                    browser_tls_connect_stream(cli_io, &cli_cfg),
                )
                .await
                .unwrap()
                .expect("browser_tls_connect_stream with server 0x44cd ALPS must succeed");
                assert_eq!(cli_tls.alpn_protocol(), Some(&b"h2"[..]));

                tokio::time::timeout(Duration::from_secs(10), cli_tls.write_all(b"alps-ping"))
                    .await
                    .unwrap()
                    .unwrap();
                tokio::time::timeout(Duration::from_secs(10), cli_tls.flush())
                    .await
                    .unwrap()
                    .unwrap();
                let mut reply = [0u8; 9];
                tokio::time::timeout(Duration::from_secs(10), cli_tls.read_exact(&mut reply))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&reply, b"alps-pong");
                tokio::time::timeout(Duration::from_secs(10), srv_task)
                    .await
                    .unwrap()
                    .unwrap();
            }

            // 2. Unsolicited 0x44cd (Firefox profile does not offer 0x44cd) & duplicate 0x44cd MUST fail!
            for (fp, alpn_list, duplicate_alps) in [
                ("firefox", vec!["h2".to_string()], false),
                ("chrome", vec!["http/1.1".to_string()], false),
                ("chrome", vec!["h2".to_string()], true),
            ] {
                let (cli_io, mut srv_io) = tokio::io::duplex(64 * 1024);
                let cert_clone = cert_der.clone();
                let key_clone = key_pkcs8.clone();
                let sel_proto = alpn_list[0].clone();

                let srv_task = tokio::spawn(async move {
                    let (_hdr, ch_hs) =
                        tokio::time::timeout(Duration::from_secs(10), read_tls_record(&mut srv_io))
                            .await
                            .unwrap()
                            .unwrap();
                    let ch = parse_client_hello(&ch_hs).unwrap();
                    let srv_secret = StaticSecret::from([0x62u8; 32]);
                    let srv_pub = PublicKey::from(&srv_secret);
                    let shared = srv_secret.diffie_hellman(&PublicKey::from(ch.x25519_pub));
                    let sh_msg = build_server_hello_ordered_group(
                        &[0x32u8; 32],
                        &ch.session_id,
                        0x1301,
                        0x001d,
                        srv_pub.as_bytes(),
                        &[0x002b, 0x0033],
                    );
                    let cipher = Tls13Cipher::Aes128GcmSha256;
                    let mut transcript = Transcript::new();
                    transcript.set_cipher(cipher);
                    transcript.update(&ch_hs);
                    transcript.update(&sh_msg);
                    let keys =
                        KeySchedule::compute(cipher, shared.as_bytes(), &transcript.current_hash());
                    let mut s_hs = TrafficCipher::from_traffic_secret(
                        cipher,
                        &keys.server_handshake_traffic_secret,
                    )
                    .unwrap();
                    let mut sh_rec = Vec::with_capacity(5 + sh_msg.len());
                    sh_rec.extend_from_slice(&[0x16, 0x03, 0x03]);
                    sh_rec.extend_from_slice(&(sh_msg.len() as u16).to_be_bytes());
                    sh_rec.extend_from_slice(&sh_msg);

                    let pb = sel_proto.as_bytes();
                    let mut ee_exts = Vec::new();
                    ee_exts.extend_from_slice(&0x0010u16.to_be_bytes());
                    ee_exts.extend_from_slice(&((3 + pb.len()) as u16).to_be_bytes());
                    ee_exts.extend_from_slice(&((1 + pb.len()) as u16).to_be_bytes());
                    ee_exts.push(pb.len() as u8);
                    ee_exts.extend_from_slice(pb);
                    ee_exts.extend_from_slice(&0x44cdu16.to_be_bytes());
                    ee_exts.extend_from_slice(&0u16.to_be_bytes());
                    if duplicate_alps {
                        ee_exts.extend_from_slice(&0x44cdu16.to_be_bytes());
                        ee_exts.extend_from_slice(&0u16.to_be_bytes());
                    }
                    let ee_body_len = 2 + ee_exts.len();
                    let mut ee_msg = vec![
                        0x08,
                        ((ee_body_len >> 16) & 0xff) as u8,
                        ((ee_body_len >> 8) & 0xff) as u8,
                        (ee_body_len & 0xff) as u8,
                    ];
                    ee_msg.extend_from_slice(&(ee_exts.len() as u16).to_be_bytes());
                    ee_msg.extend_from_slice(&ee_exts);

                    let mut plain = Vec::new();
                    transcript.update(&ee_msg);
                    plain.extend_from_slice(&ee_msg);
                    let cc_msg = build_compressed_certificate_hs_msg_for_test(&cert_clone, 0x0002);
                    transcript.update(&cc_msg);
                    plain.extend_from_slice(&cc_msg);
                    let cv_msg = build_ecdsa_p256_cert_verify_msg_for_test(
                        &key_clone,
                        &transcript.current_hash(),
                    );
                    transcript.update(&cv_msg);
                    plain.extend_from_slice(&cv_msg);
                    let fin_verify = compute_finished_verify_data(
                        cipher,
                        &keys.server_handshake_traffic_secret,
                        &transcript.current_hash(),
                    );
                    let mut fin_msg = vec![0x14, 0x00, 0x00, fin_verify.len() as u8];
                    fin_msg.extend_from_slice(&fin_verify);
                    plain.extend_from_slice(&fin_msg);
                    let enc_hs = s_hs.seal_record(0x16, &plain).unwrap();
                    let _ = tokio::time::timeout(Duration::from_secs(10), srv_io.write_all(&sh_rec))
                        .await;
                    let _ = tokio::time::timeout(Duration::from_secs(10), srv_io.write_all(&enc_hs))
                        .await;
                    let _ = tokio::time::timeout(Duration::from_secs(10), srv_io.flush()).await;
                });

                let bad_cfg = BrowserTlsClientConfig {
                    server_name: domain.to_string(),
                    fingerprint: fp.to_string(),
                    alpn: alpn_list,
                    verifier: verifier.clone(),
                };
                let res = tokio::time::timeout(
                    Duration::from_secs(10),
                    browser_tls_connect_stream(cli_io, &bad_cfg),
                )
                .await
                .unwrap();
                assert!(
                    res.is_err(),
                    "browser_tls_connect_stream ({fp}, duplicate={duplicate_alps}) must reject unsolicited/duplicate 0x44cd"
                );
                let _ = tokio::time::timeout(Duration::from_secs(10), srv_task).await;
            }
        })
        .await
        .expect("browser_tls_connect_stream_emits_client_alps_encrypted_extensions_and_rejects_unsolicited_alps timed out");
    }
}
