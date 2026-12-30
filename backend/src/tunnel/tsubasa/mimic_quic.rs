use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use x25519_dalek::{PublicKey, StaticSecret};

use super::crypto::{
    Caps, CryptoError, HybridInit, HybridInitiator, HybridMultiResponder, HybridReply, PathJoin,
    PeerKeyEntry, Session, HEADER_SIZE, MLKEM768_CT_LEN, MLKEM768_EK_LEN, NONCE_SIZE, PSK_SIZE,
    SHORT_HEADER_SIZE, TAG_SIZE,
};

pub const QUIC_VERSION_1: u32 = 1;
pub const QUIC_DATAGRAM_LEN: usize = 1250;
pub const PROBE_MAX_FLOWS: usize = 1024;
pub const PROBE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
pub const PROBE_MAX_HELD_BYTES: usize = 64 * 1024;

const RFC9001_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const ECH_PAYLOAD_LENS: [usize; 4] = [144, 176, 208, 240];
const MAX_REASSEMBLY_BYTES: usize = 8 * 1024;
const ACCEPT_FLIGHT_TTL: Duration = Duration::from_secs(10);
const ACCEPT_RESEND_GAP: Duration = Duration::from_millis(100);
const MAX_PENDING_FLIGHTS: usize = 1024;
const MAX_ISSUED_SCIDS: usize = 4096;
const MAX_PENDING_FLIGHT_DGRAMS: usize = 8;
const MAX_PENDING_FLIGHT_RAW_BYTES: usize = 12 * 1024;
const MAX_PENDING_CLIENT_HS: usize = 4;
const MAX_CANDIDATE_SERVER_HELLOS: usize = 4;
const PROBE_MAX_CIDS: usize = 4;
const PROBE_MIN_INITIAL_DGRAM_LEN: usize = 1200;
const PROBE_MAX_CONSECUTIVE_READ_ERRS: u8 = 16;
const NOT_OURS_TTL: Duration = Duration::from_secs(10);
const MAX_NOT_OURS_DCIDS: usize = 4096;
const FLIGHT_PROFILE_CACHE_TTL: Duration = Duration::from_secs(6 * 3600);
const PN_LEN: usize = 4;
const CLIENT_DCID_LEN: usize = 8;
const SERVER_SCID_LEN: usize = 8;
const HELLO_TAIL_LEN: usize = 64;
const DATA_OVERHEAD_C2S: usize = 9;
const DATA_OVERHEAD_S2C: usize = 1;

const TLS_MSG_CLIENT_HELLO: u8 = 0x01;
const TLS_MSG_SERVER_HELLO: u8 = 0x02;
const TLS_CIPHER_AES_128_GCM_SHA256: u16 = 0x1301;
const TLS_CIPHER_AES_256_GCM_SHA384: u16 = 0x1302;
const TLS_CIPHER_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
const TLS_EXT_SERVER_NAME: u16 = 0x0000;
const TLS_EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const TLS_EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const TLS_EXT_ALPN: u16 = 0x0010;
const TLS_EXT_COMPRESS_CERTIFICATE: u16 = 0x001b;
const TLS_EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const TLS_EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
const TLS_EXT_KEY_SHARE: u16 = 0x0033;
const TLS_EXT_QUIC_TRANSPORT_PARAMS: u16 = 0x0039;
const TLS_EXT_APPLICATION_SETTINGS: u16 = 0x44cd;
const TLS_EXT_TRUST_ANCHORS: u16 = 0xca34;
const TLS_EXT_ECH: u16 = 0xfe0d;
const GROUP_X25519: u16 = 0x001d;
const GROUP_SECP256R1: u16 = 0x0017;
const GROUP_SECP384R1: u16 = 0x0018;
const GROUP_X25519_MLKEM768: u16 = 0x11ec;
const HYBRID_CLIENT_SHARE_LEN: usize = MLKEM768_EK_LEN + 32; // 1216
const HYBRID_SERVER_SHARE_LEN: usize = MLKEM768_CT_LEN + 32; // 1120

// Exact 186-byte Chrome 158 QUIC trust_anchors (0xca34) extension payload from real browser capture.
const CHROME_158_TRUST_ANCHORS: [u8; 186] = [
    0x00, 0xb8,
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x01,
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x06,
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x0d,
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x0e,
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x0f,
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x12,
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x13,
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x14,
    0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07,
    0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x08,
    0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09,
    0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a,
    0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b,
    0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c,
    0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0d,
    0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12,
    0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x13,
    0x04, 0xd6, 0x79, 0x09, 0x01,
    0x04, 0xd6, 0x79, 0x09, 0x04,
    0x04, 0xd6, 0x79, 0x09, 0x05,
    0x04, 0xd6, 0x79, 0x09, 0x06,
    0x04, 0xd6, 0x79, 0x09, 0x07,
    0x04, 0xd6, 0x79, 0x09, 0x08,
    0x04, 0xd6, 0x79, 0x09, 0x0a,
    0x04, 0xd6, 0x79, 0x09, 0x0b,
    0x04, 0xd6, 0x79, 0x09, 0x0c,
    0x04, 0xd6, 0x79, 0x09, 0x0d,
    0x04, 0xd6, 0x79, 0x09, 0x0f,
];

const DEFAULT_CLIENT_CAPS: Caps = Caps::CAP_PQ
    .union(Caps::CAP_STREAM)
    .union(Caps::CAP_DATAGRAM)
    .union(Caps::CAP_310)
    .union(Caps::CAP_TWO_KEYS);

const HANDSHAKE_HP_INFO_PREFIX: &[u8] = b"tsubasa handshake hp|";
const HELLO_TAIL_INFO_PREFIX: &[u8] = b"tsubasa hello tail|";
const DATA_HP_INFO: &[u8] = b"tsubasa quic data hp v1";
const DATA_CID_INFO: &[u8] = b"tsubasa quic data cid v1";

// ---------------------------------------------------------------------------
// Low-level crypto, zeroization, and random helpers
// ---------------------------------------------------------------------------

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

fn rand_u32() -> u32 {
    u32::from_le_bytes(rand_bytes::<4>())
}

fn rand_u64() -> u64 {
    u64::from_le_bytes(rand_bytes::<8>())
}

fn rand_usize(upper_exclusive: usize) -> usize {
    if upper_exclusive <= 1 {
        0
    } else {
        (rand_u64() as usize) % upper_exclusive
    }
}

fn shuffle_slice<T>(slice: &mut [T]) {
    for i in (1..slice.len()).rev() {
        let j = rand_usize(i + 1);
        slice.swap(i, j);
    }
}

fn derive_hello_tail_mask(
    psk: &[u8; PSK_SIZE],
    eph_c: &[u8; 32],
) -> Result<[u8; HELLO_TAIL_LEN], String> {
    let mut info = Vec::with_capacity(HELLO_TAIL_INFO_PREFIX.len() + 32);
    info.extend_from_slice(HELLO_TAIL_INFO_PREFIX);
    info.extend_from_slice(eph_c);
    let mut out = [0u8; HELLO_TAIL_LEN];
    hkdf_expand_sha256(psk, &info, &mut out)?;
    Ok(out)
}

fn rand_x25519_public() -> [u8; 32] {
    let sk = StaticSecret::from(rand_bytes::<32>());
    PublicKey::from(&sk).to_bytes()
}

fn hkdf_expand_sha256(prk: &[u8; PSK_SIZE], info: &[u8], out: &mut [u8]) -> Result<(), String> {
    let hk = Hkdf::<Sha256>::from_prk(prk).map_err(|_| "invalid HKDF PRK length".to_string())?;
    hk.expand(info, out)
        .map_err(|_| "HKDF-Expand failed".to_string())
}

fn hkdf_expand_label(
    secret: &[u8; 32],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), String> {
    let full_label_len = 6usize + label.len();
    if out.len() > u16::MAX as usize
        || full_label_len > u8::MAX as usize
        || context.len() > u8::MAX as usize
    {
        return Err("HKDF label parameter out of range".to_string());
    }
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand_sha256(secret, &info, out)
}

fn derive_handshake_hp_key(
    psk: &[u8; PSK_SIZE],
    eph_c: &[u8; 32],
    eph_s: &[u8; 32],
) -> Result<[u8; 16], String> {
    let mut info = Vec::with_capacity(HANDSHAKE_HP_INFO_PREFIX.len() + 64);
    info.extend_from_slice(HANDSHAKE_HP_INFO_PREFIX);
    info.extend_from_slice(eph_c);
    info.extend_from_slice(eph_s);
    let mut out = [0u8; 16];
    hkdf_expand_sha256(psk, &info, &mut out)?;
    Ok(out)
}

fn aes128_hp_mask(cipher: &Aes128, sample: &[u8]) -> [u8; 16] {
    let mut block = [0u8; 16];
    block.copy_from_slice(&sample[..16]);
    cipher.encrypt_block((&mut block).into());
    block
}

struct QuicPacketKeys {
    aead: Aes128Gcm,
    iv: [u8; 12],
    hp: Aes128,
}

impl Drop for QuicPacketKeys {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.iv);
    }
}

impl QuicPacketKeys {
    fn from_secret(secret: &[u8; 32]) -> Result<Self, String> {
        let mut key = [0u8; 16];
        let mut iv = [0u8; 12];
        let mut hp_key = [0u8; 16];
        let res: Result<_, String> = (|| {
            hkdf_expand_label(secret, b"quic key", b"", &mut key)?;
            hkdf_expand_label(secret, b"quic iv", b"", &mut iv)?;
            hkdf_expand_label(secret, b"quic hp", b"", &mut hp_key)?;
            let aead =
                Aes128Gcm::new_from_slice(&key).map_err(|_| "invalid AES-128 key".to_string())?;
            let hp = Aes128::new_from_slice(&hp_key)
                .map_err(|_| "invalid AES-128 HP key".to_string())?;
            Ok((aead, iv, hp))
        })();
        zeroize_bytes(&mut key);
        zeroize_bytes(&mut hp_key);
        let (aead, iv, hp) = res?;
        Ok(Self { aead, iv, hp })
    }

    fn nonce_for_pn(&self, pn: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        let pn_bytes = pn.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= pn_bytes[i];
        }
        nonce
    }
}

struct QuicInitialKeys {
    client: QuicPacketKeys,
    server: QuicPacketKeys,
}

impl QuicInitialKeys {
    fn derive(client_dcid: &[u8]) -> Result<Self, String> {
        let (prk, _) = Hkdf::<Sha256>::extract(Some(&RFC9001_INITIAL_SALT), client_dcid);
        let mut initial_secret = [0u8; 32];
        initial_secret.copy_from_slice(&prk);
        let mut client_secret = [0u8; 32];
        let mut server_secret = [0u8; 32];
        let res = (|| {
            hkdf_expand_label(&initial_secret, b"client in", b"", &mut client_secret)?;
            hkdf_expand_label(&initial_secret, b"server in", b"", &mut server_secret)?;
            let client = QuicPacketKeys::from_secret(&client_secret)?;
            let server = QuicPacketKeys::from_secret(&server_secret)?;
            Ok(Self { client, server })
        })();
        zeroize_bytes(&mut initial_secret);
        zeroize_bytes(&mut client_secret);
        zeroize_bytes(&mut server_secret);
        res
    }
}

// ---------------------------------------------------------------------------
// QUIC varints, long headers, RFC 9001 Initial seal/open, and frames
// ---------------------------------------------------------------------------

fn varint_len(v: u64) -> usize {
    if v <= 63 {
        1
    } else if v <= 16_383 {
        2
    } else if v <= 1_073_741_823 {
        4
    } else {
        8
    }
}

fn encode_varint(v: u64, out: &mut Vec<u8>) {
    if v <= 63 {
        out.push(v as u8);
    } else if v <= 16_383 {
        out.extend_from_slice(&((0x4000u16 | v as u16).to_be_bytes()));
    } else if v <= 1_073_741_823 {
        out.extend_from_slice(&((0x8000_0000u32 | v as u32).to_be_bytes()));
    } else {
        out.extend_from_slice(&((0xc000_0000_0000_0000u64 | v).to_be_bytes()));
    }
}

fn encode_varint_2b(v: u16, out: &mut Vec<u8>) -> Result<(), String> {
    if v > 16_383 {
        return Err("QUIC 2-byte varint overflow".to_string());
    }
    out.extend_from_slice(&(0x4000u16 | v).to_be_bytes());
    Ok(())
}

fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

struct LongHeaderIds<'a> {
    pkt_type: u8,
    version: u32,
    dcid: &'a [u8],
    scid: &'a [u8],
    after_scid: usize,
}

fn parse_long_header_ids(dgram: &[u8]) -> Option<LongHeaderIds<'_>> {
    if dgram.len() < 7 || (dgram[0] & 0xc0) != 0xc0 {
        return None;
    }
    let pkt_type = (dgram[0] >> 4) & 0x03;
    let version = u32::from_be_bytes([dgram[1], dgram[2], dgram[3], dgram[4]]);
    let dcid_len = dgram[5] as usize;
    if dcid_len > 20 || 6 + dcid_len >= dgram.len() {
        return None;
    }
    let dcid = &dgram[6..6 + dcid_len];
    let scid_len_off = 6 + dcid_len;
    let scid_len = dgram[scid_len_off] as usize;
    let after_scid = scid_len_off + 1 + scid_len;
    if scid_len > 20 || after_scid > dgram.len() {
        return None;
    }
    let scid = &dgram[scid_len_off + 1..after_scid];
    Some(LongHeaderIds {
        pkt_type,
        version,
        dcid,
        scid,
        after_scid,
    })
}

fn decode_pn(largest_pn: Option<u64>, truncated_pn: u64, pn_len: usize) -> u64 {
    let Some(largest) = largest_pn else {
        return truncated_pn;
    };
    let expected_pn = largest.wrapping_add(1);
    let pn_nbits = (pn_len * 8) as u32;
    let pn_win = 1u64 << pn_nbits;
    let pn_hwin = pn_win / 2;
    let pn_mask = pn_win - 1;
    let candidate = (expected_pn & !pn_mask) | truncated_pn;
    if candidate + pn_hwin <= expected_pn && candidate < (1u64 << 62) - pn_win {
        candidate + pn_win
    } else if candidate > expected_pn + pn_hwin && candidate >= pn_win {
        candidate - pn_win
    } else {
        candidate
    }
}

fn initial_header_prefix_len_with_pn(dcid_len: usize, scid_len: usize, pn_len: usize) -> usize {
    // first(1) + version(4) + dcid_len(1) + dcid + scid_len(1) + scid + token_len(1) + len_varint(2) + pn(pn_len)
    1 + 4 + 1 + dcid_len + 1 + scid_len + 1 + 2 + pn_len
}

fn client_initial_pn_len(pn: u64) -> usize {
    if pn == 2 || (256..65536).contains(&pn) {
        2
    } else if pn >= 65536 {
        4
    } else {
        1
    }
}

fn seal_initial_packet_exact(
    keys: &QuicPacketKeys,
    dcid: &[u8],
    scid: &[u8],
    pn: u64,
    pn_len: usize,
    plain: &[u8],
    total_size: usize,
) -> Result<Vec<u8>, String> {
    if dcid.len() > 20 || scid.len() > 20 || !matches!(pn_len, 1 | 2 | 4) {
        return Err("invalid QUIC Initial header parameters".to_string());
    }
    let hdr_len = initial_header_prefix_len_with_pn(dcid.len(), scid.len(), pn_len);
    if hdr_len + plain.len() + TAG_SIZE != total_size || pn_len + plain.len() + TAG_SIZE < 4 + 16 {
        return Err("QUIC Initial payload does not match target datagram size".to_string());
    }

    let length_field = (pn_len + plain.len() + TAG_SIZE) as u16;
    let mut pkt = Vec::with_capacity(total_size);
    pkt.push(0xc0 | ((pn_len - 1) as u8)); // Long header, fixed=1, type=Initial(0), pn_len
    pkt.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    pkt.push(dcid.len() as u8);
    pkt.extend_from_slice(dcid);
    pkt.push(scid.len() as u8);
    pkt.extend_from_slice(scid);
    pkt.push(0x00); // token length = 0
    encode_varint_2b(length_field, &mut pkt)?;
    let pn_off = pkt.len();
    let pn_be = (pn as u32).to_be_bytes();
    pkt.extend_from_slice(&pn_be[4 - pn_len..]);

    let nonce = keys.nonce_for_pn(pn);
    let ct = keys
        .aead
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plain,
                aad: &pkt,
            },
        )
        .map_err(|_| "QUIC Initial AEAD encrypt failed".to_string())?;
    pkt.extend_from_slice(&ct);
    debug_assert_eq!(pkt.len(), total_size);

    // RFC 9001 §5.4.2: HP sample always starts 4 bytes after pn_off regardless of pn_len.
    let mask = aes128_hp_mask(&keys.hp, &pkt[pn_off + 4..pn_off + 20]);
    pkt[0] ^= mask[0] & 0x0f;
    for i in 0..pn_len {
        pkt[pn_off + i] ^= mask[1 + i];
    }
    Ok(pkt)
}

fn seal_initial_packet_sized(
    keys: &QuicPacketKeys,
    dcid: &[u8],
    scid: &[u8],
    pn: u64,
    frames: &[u8],
    target_size: usize,
) -> Result<Vec<u8>, String> {
    let pn_len = if pn < 256 { 1 } else if pn < 65536 { 2 } else { 4 };
    let hdr_len = initial_header_prefix_len_with_pn(dcid.len(), scid.len(), pn_len);
    let payload_budget = target_size
        .checked_sub(hdr_len + TAG_SIZE)
        .ok_or_else(|| "QUIC Initial header exceeds datagram size".to_string())?;
    if frames.len() > payload_budget {
        return Err("QUIC Initial payload exceeds target datagram budget".to_string());
    }
    let mut plain = Vec::with_capacity(payload_budget);
    plain.extend_from_slice(frames);
    plain.resize(payload_budget, 0x00);
    seal_initial_packet_exact(keys, dcid, scid, pn, pn_len, &plain, target_size)
}

fn seal_initial_packet(
    keys: &QuicPacketKeys,
    dcid: &[u8],
    scid: &[u8],
    pn: u64,
    frames: &[u8],
) -> Result<Vec<u8>, String> {
    seal_initial_packet_sized(keys, dcid, scid, pn, frames, QUIC_DATAGRAM_LEN)
}

struct OpenedInitial {
    scid: Vec<u8>,
    pn: u64,
    payload: Vec<u8>,
}

fn open_initial_packet(
    keys: &QuicPacketKeys,
    dgram: &[u8],
    largest_pn: Option<u64>,
) -> Option<OpenedInitial> {
    let hdr = parse_long_header_ids(dgram)?;
    if hdr.pkt_type != 0 || hdr.version != QUIC_VERSION_1 {
        return None;
    }
    let mut pos = hdr.after_scid;
    let (token_len, n) = decode_varint(&dgram[pos..])?;
    pos += n;
    let token_len_usize = usize::try_from(token_len).ok()?;
    pos = pos.checked_add(token_len_usize)?;
    if pos >= dgram.len() {
        return None;
    }
    let (length, n) = decode_varint(&dgram[pos..])?;
    pos += n;
    let length_usize = usize::try_from(length).ok()?;
    let pn_off = pos;
    let pkt_end = pn_off.checked_add(length_usize)?;
    if pkt_end > dgram.len() || pn_off + 4 + 16 > dgram.len() || length_usize < 1 + TAG_SIZE {
        return None;
    }

    let mask = aes128_hp_mask(&keys.hp, &dgram[pn_off + 4..pn_off + 20]);
    let first_byte = dgram[0] ^ (mask[0] & 0x0f);
    if (first_byte & 0x0c) != 0 {
        return None; // reserved bits must be 0
    }
    let pn_len = ((first_byte & 0x03) as usize) + 1;
    if length_usize < pn_len + TAG_SIZE {
        return None;
    }

    let mut aad = Vec::with_capacity(pn_off + pn_len);
    aad.push(first_byte);
    aad.extend_from_slice(&dgram[1..pn_off]);
    let mut truncated_pn = 0u64;
    for i in 0..pn_len {
        let b = dgram[pn_off + i] ^ mask[1 + i];
        aad.push(b);
        truncated_pn = (truncated_pn << 8) | u64::from(b);
    }

    let pn = decode_pn(largest_pn, truncated_pn, pn_len);
    let nonce = keys.nonce_for_pn(pn);
    let payload = keys
        .aead
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &dgram[pn_off + pn_len..pkt_end],
                aad: &aad,
            },
        )
        .ok()?;
    Some(OpenedInitial {
        scid: hdr.scid.to_vec(),
        pn,
        payload,
    })
}

fn encode_crypto_frame(offset: usize, data: &[u8], out: &mut Vec<u8>) {
    out.push(0x06);
    encode_varint(offset as u64, out);
    encode_varint(data.len() as u64, out);
    out.extend_from_slice(data);
}

fn encode_ack_ranges_frame(numbers: &[u64], out: &mut Vec<u8>) {
    if numbers.is_empty() {
        encode_ack_frame(0, out);
        return;
    }
    let mut sorted = numbers.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut runs: Vec<(u64, u64)> = Vec::new(); // (first, last), highest first
    for &pn in sorted.iter().rev() {
        if let Some(last_run) = runs.last_mut() {
            if last_run.0 == pn.saturating_add(1) {
                last_run.0 = pn;
                continue;
            }
        }
        runs.push((pn, pn));
    }
    out.push(0x02);
    encode_varint(runs[0].1, out);
    out.push(0x00); // ack_delay
    encode_varint((runs.len() - 1) as u64, out);
    encode_varint(runs[0].1 - runs[0].0, out);
    for k in 1..runs.len() {
        let gap = runs[k - 1].0 - runs[k].1 - 2;
        encode_varint(gap, out);
        encode_varint(runs[k].1 - runs[k].0, out);
    }
}

fn encode_ack_frame(largest_acked: u64, out: &mut Vec<u8>) {
    out.push(0x02);
    encode_varint(largest_acked, out);
    out.push(0x00); // ack_delay
    out.push(0x00); // ack_range_count
    out.push(0x00); // first_ack_range
}

fn parse_initial_crypto_frames(payload: &[u8]) -> Option<Vec<(usize, &[u8])>> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < payload.len() {
        let ft = payload[pos];
        pos += 1;
        match ft {
            0x00 | 0x01 => {
                // PADDING or PING
            }
            0x02 | 0x03 => {
                // ACK or ACK_ECN
                let (_, n) = decode_varint(&payload[pos..])?;
                pos += n;
                let (_, n) = decode_varint(&payload[pos..])?;
                pos += n;
                let (range_count, n) = decode_varint(&payload[pos..])?;
                pos += n;
                let (_, n) = decode_varint(&payload[pos..])?;
                pos += n;
                for _ in 0..range_count {
                    let (_, n) = decode_varint(&payload[pos..])?;
                    pos += n;
                    let (_, n) = decode_varint(&payload[pos..])?;
                    pos += n;
                }
                if ft == 0x03 {
                    for _ in 0..3 {
                        let (_, n) = decode_varint(&payload[pos..])?;
                        pos += n;
                    }
                }
            }
            0x06 => {
                let (offset, n) = decode_varint(&payload[pos..])?;
                pos += n;
                let (len, n) = decode_varint(&payload[pos..])?;
                pos += n;
                let off = usize::try_from(offset).ok()?;
                let len = usize::try_from(len).ok()?;
                let end = pos.checked_add(len)?;
                if end > payload.len() || off.checked_add(len)? > MAX_REASSEMBLY_BYTES {
                    return None;
                }
                out.push((off, &payload[pos..end]));
                pos = end;
            }
            _ => return None,
        }
    }
    Some(out)
}

struct CryptoReassembler {
    data: Vec<u8>,
    seen: Vec<bool>,
    contig: usize,
}

impl CryptoReassembler {
    fn new() -> Self {
        Self {
            data: Vec::new(),
            seen: Vec::new(),
            contig: 0,
        }
    }

    fn push(&mut self, offset: usize, chunk: &[u8]) -> Result<(), ()> {
        let end = offset.checked_add(chunk.len()).ok_or(())?;
        if end > MAX_REASSEMBLY_BYTES {
            return Err(());
        }
        if end > self.data.len() {
            self.data.resize(end, 0);
            self.seen.resize(end, false);
        }
        for (i, &b) in chunk.iter().enumerate() {
            let idx = offset + i;
            if !self.seen[idx] {
                self.data[idx] = b;
                self.seen[idx] = true;
            }
        }
        while self.contig < self.seen.len() && self.seen[self.contig] {
            self.contig += 1;
        }
        Ok(())
    }

    fn take_tls_message(&self, expected_type: u8) -> Result<Option<Vec<u8>>, ()> {
        if self.contig < 4 {
            return Ok(None);
        }
        if self.data[0] != expected_type {
            return Err(());
        }
        let body_len =
            ((self.data[1] as usize) << 16) | ((self.data[2] as usize) << 8) | (self.data[3] as usize);
        let total = 4usize.checked_add(body_len).ok_or(())?;
        if total > MAX_REASSEMBLY_BYTES {
            return Err(());
        }
        if self.contig < total {
            return Ok(None);
        }
        Ok(Some(self.data[..total].to_vec()))
    }
}

// ---------------------------------------------------------------------------
// Chrome TLS 1.3 ClientHello & ServerHello builders/parsers
// ---------------------------------------------------------------------------

fn push_ext(out: &mut Vec<u8>, ext_type: u16, body: &[u8]) {
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

fn build_chrome_transport_params(client_scid: &[u8]) -> Vec<u8> {
    let mut params: Vec<(u64, Vec<u8>)> = vec![
        (0x01, vec![0x80, 0x00, 0x75, 0x30]), // max_idle_timeout: 30s
        (0x03, vec![0x45, 0xc0]),             // max_udp_payload_size: 1472
        (0x04, vec![0x80, 0xf0, 0x00, 0x00]), // initial_max_data: 15 MiB
        (0x05, vec![0x80, 0x60, 0x00, 0x00]), // initial_max_stream_data_bidi_local: 6 MiB
        (0x06, vec![0x80, 0x60, 0x00, 0x00]), // initial_max_stream_data_bidi_remote: 6 MiB
        (0x07, vec![0x80, 0x60, 0x00, 0x00]), // initial_max_stream_data_uni: 6 MiB
        (0x08, vec![0x40, 0x64]),             // initial_max_streams_bidi: 100
        (0x09, vec![0x40, 0x67]),             // initial_max_streams_uni: 103
        (0x0f, client_scid.to_vec()),         // initial_source_connection_id
        (0x20, vec![0x80, 0x01, 0x00, 0x00]), // max_datagram_frame_size: 65536
        (0x3128, b"ORIG".to_vec()),           // google_connection_options: "ORIG"
    ];

    // RFC 9368 version_information (0x11): chosen v1 + [v1, grease] or [grease, v1].
    let grease_ver = 0x0a0a_0a0au32 | (rand_u32() & 0xf0f0_f0f0);
    let mut vi = Vec::with_capacity(12);
    vi.extend_from_slice(&1u32.to_be_bytes());
    if (rand_u32() & 1) == 0 {
        vi.extend_from_slice(&1u32.to_be_bytes());
        vi.extend_from_slice(&grease_ver.to_be_bytes());
    } else {
        vi.extend_from_slice(&grease_ver.to_be_bytes());
        vi.extend_from_slice(&1u32.to_be_bytes());
    }
    params.push((0x11, vi));

    // RFC 9000 §18.1 reserved GREASE parameter: 31 * N + 27 in 62-bit varint space, 0..=15 random bytes.
    const MAX_GREASE_N: u64 = ((1u64 << 62) - 1 - 27) / 31;
    let grease_n = rand_u64() % (MAX_GREASE_N + 1);
    let grease_id = 31 * grease_n + 27;
    let grease_len = rand_usize(16);
    let mut grease_val = vec![0u8; grease_len];
    rand::rng().fill_bytes(&mut grease_val);
    params.push((grease_id, grease_val));

    shuffle_slice(&mut params);
    let mut out = Vec::with_capacity(96);
    for (id, val) in params {
        encode_varint(id, &mut out);
        encode_varint(val.len() as u64, &mut out);
        out.extend_from_slice(&val);
    }
    out
}

fn build_client_hello(server_name: &str, client_scid: &[u8], init: &HybridInit) -> Result<Vec<u8>, String> {
    if server_name.is_empty() || server_name.len() > 253 {
        return Err("invalid server_name length".to_string());
    }
    if init.kem_key.len() != MLKEM768_EK_LEN {
        return Err("invalid ML-KEM-768 encapsulation key length".to_string());
    }
    if init.nonce.len() + init.sealed.len() > u16::MAX as usize {
        return Err("ECH payload overflow".to_string());
    }

    // Exact 12 Chrome 158 QUIC TLS 1.3 ClientHello extensions, shuffled per connection.
    let mut ext_entries: Vec<(u16, Vec<u8>)> = Vec::with_capacity(12);

    // 1. server_name (0x0000)
    let mut sni = Vec::with_capacity(5 + server_name.len());
    sni.extend_from_slice(&((server_name.len() + 3) as u16).to_be_bytes());
    sni.push(0x00);
    sni.extend_from_slice(&(server_name.len() as u16).to_be_bytes());
    sni.extend_from_slice(server_name.as_bytes());
    ext_entries.push((TLS_EXT_SERVER_NAME, sni));

    // 2. supported_groups (0x000a)
    let mut groups = Vec::with_capacity(10);
    groups.extend_from_slice(&8u16.to_be_bytes());
    for g in [
        GROUP_X25519_MLKEM768,
        GROUP_X25519,
        GROUP_SECP256R1,
        GROUP_SECP384R1,
    ] {
        groups.extend_from_slice(&g.to_be_bytes());
    }
    ext_entries.push((TLS_EXT_SUPPORTED_GROUPS, groups));

    // 3. signature_algorithms (0x000d) — exact 9 Chrome 158 QUIC algorithms
    let sig_algs: [u16; 9] = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
    ];
    let mut sig_buf = Vec::with_capacity(2 + sig_algs.len() * 2);
    sig_buf.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
    for s in sig_algs {
        sig_buf.extend_from_slice(&s.to_be_bytes());
    }
    ext_entries.push((TLS_EXT_SIGNATURE_ALGORITHMS, sig_buf));

    // 4. ALPN (0x0010): "h3"
    ext_entries.push((TLS_EXT_ALPN, vec![0x00, 0x03, 0x02, b'h', b'3']));

    // 5. compress_certificate (0x001b): brotli
    ext_entries.push((TLS_EXT_COMPRESS_CERTIFICATE, vec![0x02, 0x00, 0x02]));

    // 6. supported_versions (0x002b): TLS 1.3
    ext_entries.push((TLS_EXT_SUPPORTED_VERSIONS, vec![0x02, 0x03, 0x04]));

    // 7. psk_key_exchange_modes (0x002d)
    ext_entries.push((TLS_EXT_PSK_KEY_EXCHANGE_MODES, vec![0x01, 0x01]));

    // 8. key_share (0x0033): X25519MLKEM768 (1216B) + standalone X25519 (32B)
    let decoy_x25519 = rand_x25519_public();
    let ks_list_len = (4 + HYBRID_CLIENT_SHARE_LEN) + (4 + 32);
    let mut ks = Vec::with_capacity(2 + ks_list_len);
    ks.extend_from_slice(&(ks_list_len as u16).to_be_bytes());
    ks.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
    ks.extend_from_slice(&(HYBRID_CLIENT_SHARE_LEN as u16).to_be_bytes());
    ks.extend_from_slice(&init.kem_key);
    ks.extend_from_slice(&init.x25519);
    ks.extend_from_slice(&GROUP_X25519.to_be_bytes());
    ks.extend_from_slice(&32u16.to_be_bytes());
    ks.extend_from_slice(&decoy_x25519);
    ext_entries.push((TLS_EXT_KEY_SHARE, ks));

    // 9. quic_transport_parameters (0x0039)
    ext_entries.push((
        TLS_EXT_QUIC_TRANSPORT_PARAMS,
        build_chrome_transport_params(client_scid),
    ));

    // 10. application_settings / ALPS (0x44cd): "h3"
    ext_entries.push((
        TLS_EXT_APPLICATION_SETTINGS,
        vec![0x00, 0x03, 0x02, b'h', b'3'],
    ));

    // 11. trust_anchors (0xca34)
    ext_entries.push((TLS_EXT_TRUST_ANCHORS, CHROME_158_TRUST_ANCHORS.to_vec()));

    // 12. outer encrypted_client_hello (0xfe0d)
    let enc_x25519 = rand_x25519_public();
    let config_id = rand_bytes::<1>()[0];
    let payload_len = init.nonce.len() + init.sealed.len();
    let mut ech = Vec::with_capacity(42 + payload_len);
    ech.push(0x00); // outer
    ech.extend_from_slice(&0x0001u16.to_be_bytes()); // HKDF-SHA256
    ech.extend_from_slice(&0x0001u16.to_be_bytes()); // AES-128-GCM
    ech.push(config_id);
    ech.extend_from_slice(&32u16.to_be_bytes());
    ech.extend_from_slice(&enc_x25519);
    ech.extend_from_slice(&(payload_len as u16).to_be_bytes());
    ech.extend_from_slice(&init.nonce);
    ech.extend_from_slice(&init.sealed);
    ext_entries.push((TLS_EXT_ECH, ech));

    shuffle_slice(&mut ext_entries);
    let mut exts = Vec::with_capacity(1920);
    for (ext_type, ext_body) in ext_entries {
        push_ext(&mut exts, ext_type, &ext_body);
    }

    let mut body = Vec::with_capacity(48 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(&rand_bytes::<32>()); // random
    body.push(0x00); // legacy_session_id (empty in QUIC)
    body.extend_from_slice(&6u16.to_be_bytes());
    for suite in [
        TLS_CIPHER_AES_128_GCM_SHA256,
        TLS_CIPHER_AES_256_GCM_SHA384,
        TLS_CIPHER_CHACHA20_POLY1305_SHA256,
    ] {
        body.extend_from_slice(&suite.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut msg = Vec::with_capacity(4 + body.len());
    let len = body.len();
    msg.push(TLS_MSG_CLIENT_HELLO);
    msg.push(((len >> 16) & 0xff) as u8);
    msg.push(((len >> 8) & 0xff) as u8);
    msg.push((len & 0xff) as u8);
    msg.extend_from_slice(&body);
    Ok(msg)
}

struct ParsedClientHello {
    legacy_session_id: Vec<u8>,
    init: HybridInit,
}

fn parse_client_hello(msg: &[u8]) -> Option<ParsedClientHello> {
    if msg.len() < 4 || msg[0] != TLS_MSG_CLIENT_HELLO {
        return None;
    }
    let body_len = ((msg[1] as usize) << 16) | ((msg[2] as usize) << 8) | (msg[3] as usize);
    if msg.len() != 4 + body_len {
        return None;
    }
    let body = &msg[4..];
    if body.len() < 2 + 32 + 1 {
        return None;
    }
    if body[0] != 0x03 || body[1] != 0x03 {
        return None;
    }
    let mut pos = 34usize;
    let sid_len = body[pos] as usize;
    pos += 1;
    if sid_len > 32 || pos + sid_len + 2 > body.len() {
        return None;
    }
    let legacy_session_id = body[pos..pos + sid_len].to_vec();
    pos += sid_len;

    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if cs_len == 0 || !cs_len.is_multiple_of(2) || pos + cs_len + 1 > body.len() {
        return None;
    }
    pos += cs_len;

    let comp_len = body[pos] as usize;
    pos += 1;
    if pos + comp_len + 2 > body.len() {
        return None;
    }
    pos += comp_len;

    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + exts_len != body.len() {
        return None;
    }
    let exts_end = pos + exts_len;

    let mut hybrid_share: Option<(&[u8], [u8; 32])> = None;
    let mut has_standalone_x25519 = false;
    let mut ech_payload: Option<&[u8]> = None;

    while pos < exts_end {
        if pos + 4 > exts_end {
            return None;
        }
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > exts_end {
            return None;
        }
        let ext = &body[pos..pos + ext_len];
        pos += ext_len;

        match ext_type {
            TLS_EXT_KEY_SHARE => {
                if ext.len() < 2 {
                    return None;
                }
                let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
                if 2 + list_len != ext.len() {
                    return None;
                }
                let mut kp = 2usize;
                while kp < ext.len() {
                    if kp + 4 > ext.len() {
                        return None;
                    }
                    let group = u16::from_be_bytes([ext[kp], ext[kp + 1]]);
                    let klen = u16::from_be_bytes([ext[kp + 2], ext[kp + 3]]) as usize;
                    kp += 4;
                    if kp + klen > ext.len() {
                        return None;
                    }
                    if group == GROUP_X25519_MLKEM768 && klen == HYBRID_CLIENT_SHARE_LEN {
                        let kem_key = &ext[kp..kp + MLKEM768_EK_LEN];
                        let eph_c: [u8; 32] =
                            ext[kp + MLKEM768_EK_LEN..kp + HYBRID_CLIENT_SHARE_LEN]
                                .try_into()
                                .ok()?;
                        hybrid_share = Some((kem_key, eph_c));
                    } else if group == GROUP_X25519 && klen == 32 {
                        has_standalone_x25519 = true;
                    }
                    kp += klen;
                }
            }
            TLS_EXT_ECH => {
                // [0x00, kdf(2)=0x0001, aead(2)=0x0001, config_id(1), enc_len(2)=32, enc(32), payload_len(2), payload...]
                if ext.len() < 42 || ext[0] != 0x00 {
                    return None;
                }
                if ext[1..3] != 0x0001u16.to_be_bytes() || ext[3..5] != 0x0001u16.to_be_bytes() {
                    return None;
                }
                let enc_len = u16::from_be_bytes([ext[6], ext[7]]) as usize;
                if enc_len != 32 {
                    return None;
                }
                let payload_len = u16::from_be_bytes([ext[40], ext[41]]) as usize;
                if 42 + payload_len != ext.len() || !ECH_PAYLOAD_LENS.contains(&payload_len) {
                    return None;
                }
                ech_payload = Some(&ext[42..]);
            }
            _ => {}
        }
    }

    if !has_standalone_x25519 {
        return None;
    }
    let (kem_key, x25519) = hybrid_share?;
    let payload = ech_payload?;
    let nonce: [u8; NONCE_SIZE] = payload[..NONCE_SIZE].try_into().ok()?;
    let sealed = payload[NONCE_SIZE..].to_vec();
    Some(ParsedClientHello {
        legacy_session_id,
        init: HybridInit {
            x25519,
            kem_key: kem_key.to_vec(),
            nonce,
            sealed,
        },
    })
}

fn build_server_hello(legacy_session_id: &[u8], reply: &HybridReply) -> Result<Vec<u8>, String> {
    if reply.kem_cipher.len() != MLKEM768_CT_LEN {
        return Err("invalid ML-KEM-768 ciphertext length".to_string());
    }
    let mut exts = Vec::with_capacity(6 + 8 + HYBRID_SERVER_SHARE_LEN);
    push_ext(&mut exts, TLS_EXT_SUPPORTED_VERSIONS, &[0x03, 0x04]);

    let mut ks = Vec::with_capacity(4 + HYBRID_SERVER_SHARE_LEN);
    ks.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
    ks.extend_from_slice(&(HYBRID_SERVER_SHARE_LEN as u16).to_be_bytes());
    ks.extend_from_slice(&reply.kem_cipher);
    ks.extend_from_slice(&reply.x25519);
    push_ext(&mut exts, TLS_EXT_KEY_SHARE, &ks);

    let mut body = Vec::with_capacity(40 + legacy_session_id.len() + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(&rand_bytes::<32>()); // random
    body.push(legacy_session_id.len() as u8);
    body.extend_from_slice(legacy_session_id);
    body.extend_from_slice(&TLS_CIPHER_AES_128_GCM_SHA256.to_be_bytes());
    body.push(0x00); // legacy_compression_method
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut msg = Vec::with_capacity(4 + body.len());
    let len = body.len();
    msg.push(TLS_MSG_SERVER_HELLO);
    msg.push(((len >> 16) & 0xff) as u8);
    msg.push(((len >> 8) & 0xff) as u8);
    msg.push((len & 0xff) as u8);
    msg.extend_from_slice(&body);
    Ok(msg)
}

struct ParsedServerHello {
    eph_s: [u8; 32],
    kem_cipher: Vec<u8>,
}

fn parse_server_hello(msg: &[u8], expected_sid: &[u8]) -> Option<ParsedServerHello> {
    if msg.len() < 4 || msg[0] != TLS_MSG_SERVER_HELLO {
        return None;
    }
    let body_len = ((msg[1] as usize) << 16) | ((msg[2] as usize) << 8) | (msg[3] as usize);
    if msg.len() != 4 + body_len {
        return None;
    }
    let body = &msg[4..];
    if body.len() < 35 || body[0] != 0x03 || body[1] != 0x03 {
        return None;
    }
    let mut pos = 34usize;
    let sid_len = body[pos] as usize;
    pos += 1;
    if pos + sid_len + 5 > body.len() || &body[pos..pos + sid_len] != expected_sid {
        return None;
    }
    pos += sid_len;
    if body[pos..pos + 2] != TLS_CIPHER_AES_128_GCM_SHA256.to_be_bytes() || body[pos + 2] != 0x00 {
        return None;
    }
    pos += 3;
    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + exts_len != body.len() {
        return None;
    }
    let exts_end = pos + exts_len;
    let mut tls13 = false;
    let mut share: Option<(Vec<u8>, [u8; 32])> = None;

    while pos < exts_end {
        if pos + 4 > exts_end {
            return None;
        }
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > exts_end {
            return None;
        }
        let ext = &body[pos..pos + ext_len];
        pos += ext_len;
        match ext_type {
            TLS_EXT_SUPPORTED_VERSIONS => {
                if ext == [0x03, 0x04] {
                    tls13 = true;
                }
            }
            TLS_EXT_KEY_SHARE if ext.len() == 4 + HYBRID_SERVER_SHARE_LEN => {
                let group = u16::from_be_bytes([ext[0], ext[1]]);
                let klen = u16::from_be_bytes([ext[2], ext[3]]) as usize;
                if group == GROUP_X25519_MLKEM768 && klen == HYBRID_SERVER_SHARE_LEN {
                    let kem_cipher = ext[4..4 + MLKEM768_CT_LEN].to_vec();
                    let eph_s: [u8; 32] = ext[4 + MLKEM768_CT_LEN..].try_into().ok()?;
                    share = Some((kem_cipher, eph_s));
                }
            }
            _ => {}
        }
    }

    if !tls13 {
        return None;
    }
    let (kem_cipher, eph_s) = share?;
    Some(ParsedServerHello { eph_s, kem_cipher })
}

fn crypto_hdr_len(off: usize, len: usize) -> usize {
    1 + varint_len(off as u64) + varint_len(len as u64)
}

fn draw_front() -> usize {
    55 + rand_usize(32)
}

fn share_client_hello_runs(
    n: usize,
    room: usize,
    front: usize,
    first_pn: u64,
) -> Vec<Vec<(usize, usize)>> {
    let mut out: Vec<Vec<(usize, usize)>> = Vec::new();
    let mut at = 0usize;
    let mut end = n;
    let most = crypto_hdr_len(n.saturating_sub(1), n);
    if front > 0 && front < n && n > room.saturating_sub(2 * most) {
        let denom = room.saturating_sub(most).max(1);
        let packets = n.div_ceil(denom);
        let each = (n + most).div_ceil(packets);
        let tail_len = each
            .saturating_sub(most + front)
            .min(n.saturating_sub(front));
        at = front;
        end = n - tail_len;
        out.push(vec![(0, front), (end, n)]);
    }
    while out.is_empty() || at < end {
        let pn = first_pn + out.len() as u64;
        let pn_len = client_initial_pn_len(pn);
        let room_pkt = (room + 1).saturating_sub(pn_len);
        let avail = room_pkt.saturating_sub(crypto_hdr_len(at, end - at));
        let to = end.min(at + avail.max(1));
        out.push(vec![(at, to)]);
        at = to;
    }
    out
}

fn scatter_initial_frames(stream: &[u8], mut runs: Vec<(usize, usize)>, room: usize) -> Result<Vec<u8>, String> {
    let used: usize = runs
        .iter()
        .map(|&(from, to)| crypto_hdr_len(from, to - from) + (to - from))
        .sum();
    if used > room {
        return Err("QUIC Initial CRYPTO runs exceed packet room".to_string());
    }
    let mut left = room - used;
    if left > 0 && !runs.is_empty() {
        let end = runs.last().map_or(0, |r| r.1);
        let from0 = runs.first().map_or(0, |r| r.0);
        let most = crypto_hdr_len(end, end.saturating_sub(from0));
        let cuts = 2 + rand_usize(9);
        for _ in 0..cuts {
            let idx = rand_usize(runs.len());
            let (r_from, r_to) = runs[idx];
            if left < most || r_to - r_from < 2 {
                continue;
            }
            let cut = r_from + 1 + rand_usize(r_to - r_from - 1);
            let old_sz = crypto_hdr_len(r_from, r_to - r_from) + (r_to - r_from);
            let new_sz = crypto_hdr_len(r_from, cut - r_from)
                + (cut - r_from)
                + crypto_hdr_len(cut, r_to - cut)
                + (r_to - cut);
            let extra = new_sz - old_sz;
            if extra > left {
                continue;
            }
            left -= extra;
            runs[idx] = (r_from, cut);
            runs.push((cut, r_to));
        }
    }

    let mut frames: Vec<Vec<u8>> = Vec::with_capacity(runs.len() * 2 + 12);
    for (from, to) in runs {
        let mut cf = Vec::with_capacity(crypto_hdr_len(from, to - from) + (to - from));
        encode_crypto_frame(from, &stream[from..to], &mut cf);
        frames.push(cf);
    }
    if left > 0 {
        let pings = (2 + rand_usize(9)).min(left);
        for _ in 0..pings {
            frames.push(vec![0x01]); // PING
        }
        left -= pings;
        let base_len = frames.len();
        for _ in 0..base_len {
            let pad_n = rand_usize(left + 1);
            frames.push(vec![0x00; pad_n]);
            left -= pad_n;
        }
    }
    frames.push(vec![0x00; left]);
    shuffle_slice(&mut frames);

    let mut out = Vec::with_capacity(room);
    for f in frames {
        out.extend_from_slice(&f);
    }
    debug_assert_eq!(out.len(), room);
    Ok(out)
}

fn split_client_hello_initial_flight(
    keys: &QuicPacketKeys,
    dcid: &[u8],
    scid: &[u8],
    client_hello: &[u8],
    first_pn: u64,
    front: usize,
) -> Result<Vec<Vec<u8>>, String> {
    let hdr_1b = initial_header_prefix_len_with_pn(dcid.len(), scid.len(), 1);
    let room_1b = QUIC_DATAGRAM_LEN
        .checked_sub(hdr_1b + TAG_SIZE)
        .ok_or_else(|| "QUIC Initial header too large".to_string())?;
    let packet_runs = share_client_hello_runs(client_hello.len(), room_1b, front, first_pn);
    let mut out = Vec::with_capacity(packet_runs.len());
    for (i, runs) in packet_runs.into_iter().enumerate() {
        let pn = first_pn + i as u64;
        let pn_len = client_initial_pn_len(pn);
        let room_pkt = (room_1b + 1)
            .checked_sub(pn_len)
            .ok_or_else(|| "invalid PN width".to_string())?;
        let plain = scatter_initial_frames(client_hello, runs, room_pkt)?;
        let pkt = seal_initial_packet_exact(keys, dcid, scid, pn, pn_len, &plain, QUIC_DATAGRAM_LEN)?;
        out.push(pkt);
    }
    Ok(out)
}

fn handshake_header_len(dcid_len: usize, scid_len: usize) -> usize {
    1 + 4 + 1 + dcid_len + 1 + scid_len + 2 + PN_LEN
}

fn seal_handshake_packet_raw(
    hp_key: &[u8; 16],
    dcid: &[u8],
    scid: &[u8],
    pn: u32,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    if dcid.len() > 20 || scid.len() > 20 || payload.len() < 16 {
        return Err("invalid QUIC Handshake packet dimensions".to_string());
    }
    let hdr_len = handshake_header_len(dcid.len(), scid.len());
    let total_len = hdr_len + payload.len();
    let mut pkt = Vec::with_capacity(total_len);
    pkt.push(0xe3); // Long header, fixed=1, type=Handshake(2), reserved=0, pn_len=4(3)
    pkt.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    pkt.push(dcid.len() as u8);
    pkt.extend_from_slice(dcid);
    pkt.push(scid.len() as u8);
    pkt.extend_from_slice(scid);
    encode_varint_2b((PN_LEN + payload.len()) as u16, &mut pkt)?;
    let pn_off = pkt.len();
    pkt.extend_from_slice(&pn.to_be_bytes());
    pkt.extend_from_slice(payload);

    let cipher = Aes128::new_from_slice(hp_key).map_err(|_| "invalid HP key".to_string())?;
    let mask = aes128_hp_mask(&cipher, &pkt[pn_off + 4..pn_off + 20]);
    pkt[0] ^= mask[0] & 0x0f;
    for i in 0..PN_LEN {
        pkt[pn_off + i] ^= mask[1 + i];
    }
    Ok(pkt)
}

#[allow(clippy::too_many_arguments)]
fn seal_handshake_reply_packet_sized(
    psk: &[u8; PSK_SIZE],
    eph_c: &[u8; 32],
    dcid: &[u8],
    scid: &[u8],
    pn: u32,
    reply: &HybridReply,
    server_hello: &[u8],
    target_size: usize,
) -> Result<(Vec<u8>, [u8; 16]), String> {
    if server_hello.len() < HELLO_TAIL_LEN {
        return Err("ServerHello shorter than 64B tail".to_string());
    }
    let hdr_len = handshake_header_len(dcid.len(), scid.len());
    let body_len = target_size
        .checked_sub(hdr_len)
        .ok_or_else(|| "QUIC Handshake header too large".to_string())?;
    let expected_sealed = body_len
        .checked_sub(NONCE_SIZE + HELLO_TAIL_LEN)
        .ok_or_else(|| "QUIC Handshake datagram too small".to_string())?;
    if reply.sealed.len() != expected_sealed {
        return Err("HybridReply sealed length does not fill Handshake datagram".to_string());
    }

    let tail_mask = derive_hello_tail_mask(psk, eph_c)?;
    let sh_tail = &server_hello[server_hello.len() - HELLO_TAIL_LEN..];
    let mut payload = Vec::with_capacity(body_len);
    payload.extend_from_slice(&reply.nonce);
    payload.extend_from_slice(&reply.sealed);
    for i in 0..HELLO_TAIL_LEN {
        payload.push(sh_tail[i] ^ tail_mask[i]);
    }

    let hp_key = derive_handshake_hp_key(psk, eph_c, &reply.x25519)?;
    let pkt = seal_handshake_packet_raw(&hp_key, dcid, scid, pn, &payload)?;
    Ok((pkt, hp_key))
}

fn open_handshake_reply_packet(
    psk: &[u8; PSK_SIZE],
    eph_c: &[u8; 32],
    expected_dcid: &[u8],
    expected_scid: &[u8],
    sh: &ParsedServerHello,
    dgram: &[u8],
) -> Option<(HybridReply, [u8; 16])> {
    let hdr = parse_long_header_ids(dgram)?;
    if hdr.pkt_type != 2 || hdr.version != QUIC_VERSION_1 {
        return None;
    }
    if hdr.dcid != expected_dcid || hdr.scid != expected_scid {
        return None;
    }
    let (length, n) = decode_varint(&dgram[hdr.after_scid..])?;
    let pn_off = hdr.after_scid + n;
    let length_usize = usize::try_from(length).ok()?;
    let pkt_end = pn_off.checked_add(length_usize)?;
    if pkt_end > dgram.len()
        || pn_off + 4 + 16 > dgram.len()
        || length_usize < PN_LEN + NONCE_SIZE + 44 + HELLO_TAIL_LEN
    {
        return None;
    }

    let hp_key = derive_handshake_hp_key(psk, eph_c, &sh.eph_s).ok()?;
    let cipher = Aes128::new_from_slice(&hp_key).ok()?;
    let mask = aes128_hp_mask(&cipher, &dgram[pn_off + 4..pn_off + 20]);
    let first_byte = dgram[0] ^ (mask[0] & 0x0f);
    if (first_byte & 0x0f) != 0x03 {
        return None;
    }
    let mut pn_bytes = [0u8; 4];
    for i in 0..PN_LEN {
        pn_bytes[i] = dgram[pn_off + i] ^ mask[1 + i];
    }
    if u32::from_be_bytes(pn_bytes) != 0 {
        return None;
    }

    let body = &dgram[pn_off + PN_LEN..pkt_end - HELLO_TAIL_LEN];
    let nonce: [u8; NONCE_SIZE] = body[..NONCE_SIZE].try_into().ok()?;
    let sealed = body[NONCE_SIZE..].to_vec();
    Some((
        HybridReply {
            x25519: sh.eph_s,
            kem_cipher: sh.kem_cipher.clone(),
            nonce,
            sealed,
        },
        hp_key,
    ))
}

// ---------------------------------------------------------------------------
// Public handshake API: QuicClientHandshake & QuicServerAcceptor
// ---------------------------------------------------------------------------

struct ServerInitialFlight {
    scid: Vec<u8>,
    largest_pn: Option<u64>,
    reassembler: CryptoReassembler,
}

struct ServerHelloCandidate {
    server_scid: Vec<u8>,
    hello: ParsedServerHello,
}

pub struct QuicClientHandshake {
    psk: [u8; PSK_SIZE],
    initiator: HybridInitiator,
    eph_c: [u8; 32],
    initial_dcid: [u8; CLIENT_DCID_LEN],
    initial_keys: QuicInitialKeys,
    client_hello: Vec<u8>,
    front: usize,
    next_pn: u64,
    server_initial_flights: VecDeque<ServerInitialFlight>,
    server_candidates: VecDeque<ServerHelloCandidate>,
    pending_handshake: VecDeque<Vec<u8>>,
    heard_server_pns: Vec<u64>,
    completed_server_scid: Option<Vec<u8>>,
    completed_hp_key: Option<[u8; 16]>,
    closing_sent: bool,
    completed: bool,
}

impl Drop for QuicClientHandshake {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.psk);
        if let Some(ref mut hp) = self.completed_hp_key {
            zeroize_bytes(hp);
        }
    }
}

impl QuicClientHandshake {
    pub fn new(
        psk: [u8; PSK_SIZE],
        server_name: &str,
        path_join: Option<PathJoin>,
    ) -> Result<(Self, Vec<Vec<u8>>), String> {
        let idx = (rand_bytes::<1>()[0] as usize) % ECH_PAYLOAD_LENS.len();
        let payload_len = ECH_PAYLOAD_LENS[idx];
        let sealed_len = payload_len - NONCE_SIZE;

        let (initiator, init) =
            HybridInitiator::new_with_sealed_len(psk, DEFAULT_CLIENT_CAPS, path_join, sealed_len)
                .map_err(|e| e.to_string())?;
        let eph_c = init.x25519;
        let client_hello = build_client_hello(server_name, &[], &init)?;
        let initial_dcid = rand_bytes::<CLIENT_DCID_LEN>();
        let initial_keys = QuicInitialKeys::derive(&initial_dcid)?;
        let front = draw_front();

        let flight = split_client_hello_initial_flight(
            &initial_keys.client,
            &initial_dcid,
            &[],
            &client_hello,
            1,
            front,
        )?;
        let next_pn = 1 + flight.len() as u64;
        let state = Self {
            psk,
            initiator,
            eph_c,
            initial_dcid,
            initial_keys,
            client_hello,
            front,
            next_pn,
            server_initial_flights: VecDeque::new(),
            server_candidates: VecDeque::new(),
            pending_handshake: VecDeque::new(),
            heard_server_pns: Vec::new(),
            completed_server_scid: None,
            completed_hp_key: None,
            closing_sent: false,
            completed: false,
        };
        Ok((state, flight))
    }

    pub fn resend(&mut self) -> Result<Vec<Vec<u8>>, String> {
        let first_pn = self.next_pn;
        let flight = split_client_hello_initial_flight(
            &self.initial_keys.client,
            &self.initial_dcid,
            &[],
            &self.client_hello,
            first_pn,
            self.front,
        )?;
        self.next_pn = self.next_pn.saturating_add(flight.len() as u64);
        Ok(flight)
    }

    pub fn initial_dcid(&self) -> [u8; CLIENT_DCID_LEN] {
        self.initial_dcid
    }

    pub fn server_scid(&self) -> Option<[u8; SERVER_SCID_LEN]> {
        self.completed_server_scid
            .as_deref()
            .and_then(|s| <[u8; SERVER_SCID_LEN]>::try_from(s).ok())
    }

    /// Emits Chrome 159's 3-datagram closing flight (`SecondFlight`):
    /// 1) 1250B Client Initial (`ACK` of server's Initial PNs + `PADDING`),
    /// 2) 39B Client Handshake (`pn = 0`, encrypted Handshake `ACK`),
    /// 3) 73B Client Handshake (`pn = 1`, encrypted TLS 1.3 `Finished`).
    pub fn closing_flight(&mut self) -> Result<Vec<Vec<u8>>, String> {
        if !self.completed || self.closing_sent {
            return Ok(Vec::new());
        }
        let (Some(ref server_scid), Some(hp_key)) =
            (&self.completed_server_scid, self.completed_hp_key)
        else {
            return Ok(Vec::new());
        };
        self.closing_sent = true;

        let ack_pns = if self.heard_server_pns.is_empty() {
            vec![0]
        } else {
            self.heard_server_pns.clone()
        };
        let mut init_frames = Vec::with_capacity(16);
        encode_ack_ranges_frame(&ack_pns, &mut init_frames);
        let first = seal_initial_packet(
            &self.initial_keys.client,
            server_scid,
            &[],
            self.next_pn,
            &init_frames,
        )?;
        self.next_pn = self.next_pn.saturating_add(1);

        // Chrome 159 Handshake ACK (5B frames + 16B tag - 3B PN delta = 18B body -> 39B datagram)
        // and Finished (39B frames + 16B tag - 3B PN delta = 52B body -> 73B datagram).
        let ack_body = rand_bytes::<18>();
        let fin_body = rand_bytes::<52>();
        let second = seal_handshake_packet_raw(&hp_key, server_scid, &[], 0, &ack_body)?;
        let fin = seal_handshake_packet_raw(&hp_key, server_scid, &[], 1, &fin_body)?;
        Ok(vec![first, second, fin])
    }

    pub fn receive(&mut self, dgram: &[u8]) -> Result<Option<Session>, CryptoError> {
        Ok(self.receive_with_meta(dgram)?.map(|(s, _)| s))
    }

    pub fn receive_with_meta(
        &mut self,
        dgram: &[u8],
    ) -> Result<Option<(Session, super::crypto::ReplyMeta)>, CryptoError> {
        if self.completed {
            return Ok(None);
        }
        let Some(hdr) = parse_long_header_ids(dgram) else {
            return Ok(None);
        };
        if hdr.version != QUIC_VERSION_1 || !hdr.dcid.is_empty() {
            return Ok(None);
        }

        match hdr.pkt_type {
            0 => {
                // Server Initial carrying ServerHello; keep bounded per-SCID reassembly buckets
                // so a racing spoofed ServerHello cannot latch or poison the authentic flight.
                let scid = hdr.scid.to_vec();
                let prev_largest_pn = self
                    .server_initial_flights
                    .iter()
                    .find(|f| f.scid == scid)
                    .and_then(|f| f.largest_pn);
                let Some(opened) = open_initial_packet(
                    &self.initial_keys.server,
                    dgram,
                    prev_largest_pn,
                ) else {
                    return Ok(None);
                };
                if self.heard_server_pns.len() < 8 && !self.heard_server_pns.contains(&opened.pn) {
                    self.heard_server_pns.push(opened.pn);
                }
                let Some(frames) = parse_initial_crypto_frames(&opened.payload) else {
                    return Ok(None);
                };

                let pos = match self.server_initial_flights.iter().position(|f| f.scid == scid) {
                    Some(i) => i,
                    None => {
                        if self.server_initial_flights.len() >= MAX_CANDIDATE_SERVER_HELLOS {
                            self.server_initial_flights.pop_front();
                        }
                        self.server_initial_flights.push_back(ServerInitialFlight {
                            scid: scid.clone(),
                            largest_pn: None,
                            reassembler: CryptoReassembler::new(),
                        });
                        self.server_initial_flights.len() - 1
                    }
                };

                let sh_res = {
                    let flight = &mut self.server_initial_flights[pos];
                    flight.largest_pn =
                        Some(flight.largest_pn.map_or(opened.pn, |prev| prev.max(opened.pn)));
                    let mut push_ok = true;
                    for (off, data) in frames {
                        if flight.reassembler.push(off, data).is_err() {
                            push_ok = false;
                            break;
                        }
                    }
                    if !push_ok {
                        Err(())
                    } else {
                        flight.reassembler.take_tls_message(TLS_MSG_SERVER_HELLO)
                    }
                };

                let sh_msg = match sh_res {
                    Ok(Some(msg)) => {
                        self.server_initial_flights.remove(pos);
                        msg
                    }
                    Ok(None) => return Ok(None),
                    Err(()) => {
                        self.server_initial_flights.remove(pos);
                        return Ok(None);
                    }
                };

                let Some(sh) = parse_server_hello(&sh_msg, &[]) else {
                    return Ok(None);
                };
                let dup = self.server_candidates.iter().any(|c| {
                    c.server_scid == opened.scid
                        && c.hello.eph_s == sh.eph_s
                        && c.hello.kem_cipher == sh.kem_cipher
                });
                if !dup {
                    if self.server_candidates.len() >= MAX_CANDIDATE_SERVER_HELLOS {
                        self.server_candidates.pop_front();
                    }
                    self.server_candidates.push_back(ServerHelloCandidate {
                        server_scid: opened.scid,
                        hello: sh,
                    });
                }

                // Drain buffered early Handshake datagrams, skipping any spoofed/mismatched ones
                // without aborting or discarding remaining candidates.
                let buffered = std::mem::take(&mut self.pending_handshake);
                let mut unmatched = VecDeque::new();
                for hs_dgram in buffered {
                    if let Some(done) = self.try_complete_with_candidates(&hs_dgram) {
                        return Ok(Some(done));
                    }
                    unmatched.push_back(hs_dgram);
                }
                while unmatched.len() > MAX_PENDING_CLIENT_HS {
                    unmatched.pop_front();
                }
                self.pending_handshake = unmatched;
                Ok(None)
            }
            2 => {
                if let Some(done) = self.try_complete_with_candidates(dgram) {
                    return Ok(Some(done));
                }
                if dgram.len() <= 2048 {
                    if self.pending_handshake.len() >= MAX_PENDING_CLIENT_HS {
                        self.pending_handshake.pop_front();
                    }
                    self.pending_handshake.push_back(dgram.to_vec());
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    fn try_complete_with_candidates(
        &mut self,
        dgram: &[u8],
    ) -> Option<(Session, super::crypto::ReplyMeta)> {
        let mut matched_done = None;
        for cand in &self.server_candidates {
            let Some((reply, mut hp_key)) = open_handshake_reply_packet(
                &self.psk,
                &self.eph_c,
                &[],
                &cand.server_scid,
                &cand.hello,
                dgram,
            ) else {
                continue;
            };
            if let Ok(done) = self.initiator.finish_with_meta(&reply) {
                matched_done = Some((done, cand.server_scid.clone(), hp_key));
                break;
            }
            zeroize_bytes(&mut hp_key);
        }
        if let Some((done, server_scid, hp_key)) = matched_done {
            self.completed = true;
            self.completed_server_scid = Some(server_scid);
            self.completed_hp_key = Some(hp_key);
            self.pending_handshake.clear();
            self.server_candidates.clear();
            self.server_initial_flights.clear();
            return Some(done);
        }
        None
    }
}

pub enum AcceptOutcome {
    Accepted(String, Session, Option<PathJoin>, Vec<Vec<u8>>),
    Repeat(Vec<Vec<u8>>),
    Pending,
    Stranger(Vec<Vec<u8>>),
}

struct PendingFlight {
    created_at: Instant,
    client_scid: Vec<u8>,
    largest_pn: Option<u64>,
    pns: Vec<u64>,
    reassembler: CryptoReassembler,
    raw_dgrams: Vec<Vec<u8>>,
    raw_bytes: usize,
    received_bytes: usize,
}

impl PendingFlight {
    fn take_with(mut self, current: &[u8]) -> Vec<Vec<u8>> {
        self.raw_dgrams.push(current.to_vec());
        self.raw_dgrams
    }
}

enum FlightRecord {
    Gathering(PendingFlight),
    Answered {
        created_at: Instant,
        last_sent_at: Instant,
        received_bytes: usize,
        sent_bytes: usize,
        answer: Vec<Vec<u8>>,
    },
}

impl FlightRecord {
    fn created_at(&self) -> Instant {
        match self {
            Self::Gathering(f) => f.created_at,
            Self::Answered { created_at, .. } => *created_at,
        }
    }

    fn is_unanswered(&self) -> bool {
        matches!(self, Self::Gathering(_))
    }
}

struct AcceptorState {
    flights: HashMap<(SocketAddr, Vec<u8>), FlightRecord>,
    issued_scids: HashMap<[u8; SERVER_SCID_LEN], Instant>,
    not_ours_dcids: HashMap<Vec<u8>, Instant>,
}

impl AcceptorState {
    fn new() -> Self {
        Self {
            flights: HashMap::new(),
            issued_scids: HashMap::new(),
            not_ours_dcids: HashMap::new(),
        }
    }

    fn prune(&mut self) {
        self.flights
            .retain(|_, f| f.created_at().elapsed() < ACCEPT_FLIGHT_TTL);
        self.issued_scids
            .retain(|_, ts| ts.elapsed() < ACCEPT_FLIGHT_TTL);
        self.not_ours_dcids
            .retain(|_, ts| ts.elapsed() < NOT_OURS_TTL);
    }

    fn is_not_ours(&mut self, dcid: &[u8]) -> bool {
        if let Some(&ts) = self.not_ours_dcids.get(dcid) {
            if ts.elapsed() < NOT_OURS_TTL {
                return true;
            }
            self.not_ours_dcids.remove(dcid);
        }
        false
    }

    fn mark_not_ours(&mut self, dcid: &[u8]) {
        if dcid.is_empty() || dcid.len() > 20 {
            return;
        }
        if self.not_ours_dcids.len() >= MAX_NOT_OURS_DCIDS && !self.not_ours_dcids.contains_key(dcid)
        {
            self.not_ours_dcids
                .retain(|_, ts| ts.elapsed() < NOT_OURS_TTL);
            if self.not_ours_dcids.len() >= MAX_NOT_OURS_DCIDS {
                if let Some(evict) = self.not_ours_dcids.keys().next().cloned() {
                    self.not_ours_dcids.remove(&evict);
                }
            }
        }
        self.not_ours_dcids.insert(dcid.to_vec(), Instant::now());
    }

    fn ensure_room(&mut self) -> bool {
        self.prune();
        if self.flights.len() < MAX_PENDING_FLIGHTS {
            return true;
        }
        // Evict oldest unanswered flight first (preserving answered flights for lossy clients).
        let oldest_unanswered = self
            .flights
            .iter()
            .filter(|(_, f)| f.is_unanswered())
            .min_by_key(|(_, f)| f.created_at())
            .map(|(k, _)| k.clone());
        if let Some(k) = oldest_unanswered {
            self.flights.remove(&k);
            return true;
        }
        false
    }
}

pub struct QuicServerAcceptor {
    responder: HybridMultiResponder,
    psks: HashMap<String, [u8; PSK_SIZE]>,
    state: Mutex<AcceptorState>,
    flight_profile: parking_lot::RwLock<Option<Vec<usize>>>,
}

impl Drop for QuicServerAcceptor {
    fn drop(&mut self) {
        for psk in self.psks.values_mut() {
            zeroize_bytes(psk);
        }
    }
}

impl QuicServerAcceptor {
    pub fn new(entries: Vec<PeerKeyEntry>, caps: Caps) -> Self {
        let mut psks = HashMap::with_capacity(entries.len());
        for e in &entries {
            psks.insert(e.binding_id.clone(), e.psk);
        }
        Self {
            responder: HybridMultiResponder::new(entries, caps),
            psks,
            state: Mutex::new(AcceptorState::new()),
            flight_profile: parking_lot::RwLock::new(None),
        }
    }

    pub fn set_flight_profile(&self, profile: Vec<usize>) {
        let sanitized: Vec<usize> = profile
            .into_iter()
            .filter(|&sz| (64..=1452).contains(&sz))
            .take(6)
            .collect();
        if sanitized.len() >= 2 && sanitized[0] >= PROBE_MIN_INITIAL_DGRAM_LEN {
            *self.flight_profile.write() = Some(sanitized);
        }
    }

    pub fn flight_profile(&self) -> Option<Vec<usize>> {
        self.flight_profile.read().clone()
    }

    pub fn is_issued_long_header(&self, dgram: &[u8]) -> bool {
        let Some(hdr) = parse_long_header_ids(dgram) else {
            return false;
        };
        let Ok(dcid_arr) = <[u8; SERVER_SCID_LEN]>::try_from(hdr.dcid) else {
            return false;
        };
        let mut guard = self.state.lock().unwrap();
        if let Some(&issued_at) = guard.issued_scids.get(&dcid_arr) {
            if issued_at.elapsed() < ACCEPT_FLIGHT_TTL {
                return true;
            }
            guard.issued_scids.remove(&dcid_arr);
        }
        false
    }

    pub fn accept(&self, peer_addr: SocketAddr, dgram: &[u8]) -> AcceptOutcome {
        self.accept_with_path_check(peer_addr, dgram, &[], |_, _| false)
    }

    pub fn accept_with_path_check(
        &self,
        peer_addr: SocketAddr,
        dgram: &[u8],
        spare_ports: &[u16],
        path_exists: impl Fn(&str, u32) -> bool,
    ) -> AcceptOutcome {
        let Some(hdr) = parse_long_header_ids(dgram) else {
            return AcceptOutcome::Stranger(vec![dgram.to_vec()]);
        };
        // Absorb authenticated clients' closing flights (Initial ACK + Handshake ACK/Finished)
        // addressed to a server_scid we issued within ACCEPT_FLIGHT_TTL.
        if let Ok(dcid_arr) = <[u8; SERVER_SCID_LEN]>::try_from(hdr.dcid) {
            let mut guard = self.state.lock().unwrap();
            if let Some(&issued_at) = guard.issued_scids.get(&dcid_arr) {
                if issued_at.elapsed() < ACCEPT_FLIGHT_TTL {
                    return AcceptOutcome::Pending;
                }
                guard.issued_scids.remove(&dcid_arr);
            }
        }

        if hdr.pkt_type != 0
            || hdr.version != QUIC_VERSION_1
            || dgram.len() < PROBE_MIN_INITIAL_DGRAM_LEN
        {
            return AcceptOutcome::Stranger(vec![dgram.to_vec()]);
        }
        let dcid = hdr.dcid.to_vec();
        let key = (peer_addr, dcid.clone());

        // Fast-forward cached `not_ours` prober DCIDs immediately without re-holding retransmits,
        // and check if this flight was already answered (client resending after lost server reply).
        let prev_largest_pn = {
            let mut guard = self.state.lock().unwrap();
            guard.prune();
            if guard.is_not_ours(&dcid) {
                return AcceptOutcome::Stranger(vec![dgram.to_vec()]);
            }
            match guard.flights.get_mut(&key) {
                Some(FlightRecord::Answered {
                    last_sent_at,
                    received_bytes,
                    sent_bytes,
                    answer,
                    ..
                }) => {
                    *received_bytes = received_bytes.saturating_add(dgram.len());
                    if last_sent_at.elapsed() < ACCEPT_RESEND_GAP {
                        return AcceptOutcome::Repeat(Vec::new());
                    }
                    let budget = received_bytes.saturating_mul(3);
                    let mut out = Vec::new();
                    for dg in answer {
                        if sent_bytes.saturating_add(dg.len()) > budget {
                            break;
                        }
                        *sent_bytes = sent_bytes.saturating_add(dg.len());
                        out.push(dg.clone());
                    }
                    if !out.is_empty() {
                        *last_sent_at = Instant::now();
                    }
                    return AcceptOutcome::Repeat(out);
                }
                Some(FlightRecord::Gathering(f)) => f.largest_pn,
                None => None,
            }
        };

        let Ok(initial_keys) = QuicInitialKeys::derive(&dcid) else {
            self.state.lock().unwrap().mark_not_ours(&dcid);
            return AcceptOutcome::Stranger(vec![dgram.to_vec()]);
        };
        let Some(opened) = open_initial_packet(&initial_keys.client, dgram, prev_largest_pn) else {
            return AcceptOutcome::Stranger(vec![dgram.to_vec()]);
        };
        let Some(frames) = parse_initial_crypto_frames(&opened.payload) else {
            self.state.lock().unwrap().mark_not_ours(&dcid);
            return AcceptOutcome::Stranger(vec![dgram.to_vec()]);
        };

        let (ch_msg, client_scid, pns, received_bytes, raw_flight) = {
            let mut guard = self.state.lock().unwrap();
            if !guard.flights.contains_key(&key) {
                if dgram.len() > MAX_PENDING_FLIGHT_RAW_BYTES || !guard.ensure_room() {
                    return AcceptOutcome::Stranger(vec![dgram.to_vec()]);
                }
                guard.flights.insert(
                    key.clone(),
                    FlightRecord::Gathering(PendingFlight {
                        created_at: Instant::now(),
                        client_scid: opened.scid.clone(),
                        largest_pn: None,
                        pns: Vec::new(),
                        reassembler: CryptoReassembler::new(),
                        raw_dgrams: Vec::new(),
                        raw_bytes: 0,
                        received_bytes: 0,
                    }),
                );
            }
            if matches!(guard.flights.get(&key), Some(FlightRecord::Answered { .. })) {
                return AcceptOutcome::Repeat(Vec::new());
            }
            let exceeds_budget = match guard.flights.get(&key) {
                Some(FlightRecord::Gathering(flight)) => {
                    flight.raw_dgrams.len() >= MAX_PENDING_FLIGHT_DGRAMS
                        || flight.raw_bytes.saturating_add(dgram.len())
                            > MAX_PENDING_FLIGHT_RAW_BYTES
                }
                _ => false,
            };
            if exceeds_budget {
                guard.mark_not_ours(&dcid);
                if let Some(FlightRecord::Gathering(evicted)) = guard.flights.remove(&key) {
                    return AcceptOutcome::Stranger(evicted.take_with(dgram));
                }
                return AcceptOutcome::Stranger(vec![dgram.to_vec()]);
            }

            let Some(FlightRecord::Gathering(flight)) = guard.flights.get_mut(&key) else {
                return AcceptOutcome::Pending;
            };
            flight.received_bytes = flight.received_bytes.saturating_add(dgram.len());
            flight.largest_pn = Some(flight.largest_pn.map_or(opened.pn, |p| p.max(opened.pn)));
            if flight.pns.len() < MAX_PENDING_FLIGHT_DGRAMS * 2 && !flight.pns.contains(&opened.pn)
            {
                flight.pns.push(opened.pn);
            }
            for (off, data) in frames {
                if flight.reassembler.push(off, data).is_err() {
                    let out = if let Some(FlightRecord::Gathering(evicted)) = guard.flights.remove(&key) {
                        evicted.take_with(dgram)
                    } else {
                        vec![dgram.to_vec()]
                    };
                    guard.mark_not_ours(&dcid);
                    return AcceptOutcome::Stranger(out);
                }
            }
            match flight.reassembler.take_tls_message(TLS_MSG_CLIENT_HELLO) {
                Ok(Some(msg)) => {
                    let Some(FlightRecord::Gathering(completed)) = guard.flights.remove(&key)
                    else {
                        return AcceptOutcome::Pending;
                    };
                    let scid = completed.client_scid.clone();
                    let pns = completed.pns.clone();
                    let rx_bytes = completed.received_bytes;
                    let raw = completed.take_with(dgram);
                    (msg, scid, pns, rx_bytes, raw)
                }
                Ok(None) => {
                    flight.raw_bytes = flight.raw_bytes.saturating_add(dgram.len());
                    flight.raw_dgrams.push(dgram.to_vec());
                    return AcceptOutcome::Pending;
                }
                Err(()) => {
                    let out = if let Some(FlightRecord::Gathering(evicted)) = guard.flights.remove(&key) {
                        evicted.take_with(dgram)
                    } else {
                        vec![dgram.to_vec()]
                    };
                    guard.mark_not_ours(&dcid);
                    return AcceptOutcome::Stranger(out);
                }
            }
        };

        let Some(ch) = parse_client_hello(&ch_msg) else {
            self.state.lock().unwrap().mark_not_ours(&dcid);
            return AcceptOutcome::Stranger(raw_flight);
        };

        let profile = self.flight_profile.read().clone();
        let init_dgram_size = profile
            .as_ref()
            .and_then(|p| p.first().copied())
            .unwrap_or(QUIC_DATAGRAM_LEN)
            .clamp(PROBE_MIN_INITIAL_DGRAM_LEN, 1452);

        let mut ack_frames = Vec::with_capacity(16);
        encode_ack_ranges_frame(&pns, &mut ack_frames);
        let expected_sh_len =
            4 + 40 + ch.legacy_session_id.len() + 6 + (8 + HYBRID_SERVER_SHARE_LEN);
        let init_hdr_1b =
            initial_header_prefix_len_with_pn(client_scid.len(), SERVER_SCID_LEN, 1);
        let init_room = init_dgram_size.saturating_sub(init_hdr_1b + TAG_SIZE);
        let sh_fits_single_initial =
            ack_frames.len() + crypto_hdr_len(0, expected_sh_len) + expected_sh_len <= init_room;
        let init_pkt_count = if sh_fits_single_initial { 1 } else { 2 };

        let hs_hdr_len = handshake_header_len(client_scid.len(), SERVER_SCID_LEN);
        let min_hs_dgram_size = hs_hdr_len + NONCE_SIZE + 80 + HELLO_TAIL_LEN;
        let hs_dgram_size = profile
            .as_ref()
            .and_then(|p| p.get(init_pkt_count).copied())
            .unwrap_or(QUIC_DATAGRAM_LEN)
            .clamp(min_hs_dgram_size, 1452);
        let Some(target_reply_sealed_len) =
            hs_dgram_size.checked_sub(hs_hdr_len + NONCE_SIZE + HELLO_TAIL_LEN)
        else {
            return AcceptOutcome::Stranger(raw_flight);
        };
        let now_secs = super::crypto::unix_now_secs();
        let Ok((binding_id, session, path_join, reply)) = self.responder.respond_at_with_sealed_len(
            &ch.init,
            now_secs,
            spare_ports,
            Some(target_reply_sealed_len),
            path_exists,
        ) else {
            if !self.psks.is_empty() {
                self.state.lock().unwrap().mark_not_ours(&dcid);
            }
            return AcceptOutcome::Stranger(raw_flight);
        };
        let Some(psk) = self.psks.get(&binding_id) else {
            return AcceptOutcome::Stranger(raw_flight);
        };

        // Issue a fresh per-flow unlinkable 8-byte SCID via AES(cid_key, sid || path || 1 || flow_nonce)
        // so multiple UDP 5-tuples (including rotated PathJoin flows on the same path_id) never share a CID!
        let (target_sid, target_path) = match path_join.as_ref() {
            Some(pj) => (pj.sid, pj.path),
            None => (session.id(), 0),
        };
        let flow_nonce = rand_bytes::<4>();
        let server_scid = QuicDataShaper::flow_conn_id(psk, &flow_nonce, target_sid, target_path);
        debug_assert_eq!(server_scid.len(), SERVER_SCID_LEN);

        let Ok(sh_msg) = build_server_hello(&ch.legacy_session_id, &reply) else {
            return AcceptOutcome::Stranger(raw_flight);
        };
        debug_assert_eq!(sh_msg.len(), expected_sh_len);

        let mut answer = Vec::with_capacity(4);
        let mut full_init_frames = ack_frames.clone();
        encode_crypto_frame(0, &sh_msg, &mut full_init_frames);

        if sh_fits_single_initial && full_init_frames.len() <= init_room {
            let Ok(dgram1) = seal_initial_packet_sized(
                &initial_keys.server,
                &client_scid,
                &server_scid,
                0,
                &full_init_frames,
                init_dgram_size,
            ) else {
                return AcceptOutcome::Stranger(raw_flight);
            };
            answer.push(dgram1);
        } else {
            // Split ServerHello across 2 Initial packets when learned origin Initial size is ~1200B.
            let init2_dgram_size = profile
                .as_ref()
                .and_then(|p| p.get(1).copied())
                .unwrap_or(init_dgram_size)
                .clamp(PROBE_MIN_INITIAL_DGRAM_LEN, 1452);
            let max_chunk0 = init_room
                .saturating_sub(ack_frames.len() + crypto_hdr_len(0, sh_msg.len()))
                .max(64)
                .min(sh_msg.len() - 1);
            let mut f0 = ack_frames;
            encode_crypto_frame(0, &sh_msg[..max_chunk0], &mut f0);
            let Ok(dg0) = seal_initial_packet_sized(
                &initial_keys.server,
                &client_scid,
                &server_scid,
                0,
                &f0,
                init_dgram_size,
            ) else {
                return AcceptOutcome::Stranger(raw_flight);
            };
            let mut f1 = Vec::with_capacity(sh_msg.len() - max_chunk0 + 8);
            encode_crypto_frame(max_chunk0, &sh_msg[max_chunk0..], &mut f1);
            let Ok(dg1) = seal_initial_packet_sized(
                &initial_keys.server,
                &client_scid,
                &server_scid,
                1,
                &f1,
                init2_dgram_size,
            ) else {
                return AcceptOutcome::Stranger(raw_flight);
            };
            answer.push(dg0);
            answer.push(dg1);
        }

        let Ok((dgram_hs, mut hp_key)) = seal_handshake_reply_packet_sized(
            psk,
            &ch.init.x25519,
            &client_scid,
            &server_scid,
            0,
            &reply,
            &sh_msg,
            hs_dgram_size,
        ) else {
            return AcceptOutcome::Stranger(raw_flight);
        };
        answer.push(dgram_hs);

        if let Some(ref prof) = profile {
            for (extra_idx, &extra_sz) in prof.iter().skip(init_pkt_count + 1).enumerate() {
                let min_extra = hs_hdr_len + 16;
                if extra_sz >= min_extra && extra_sz <= 1452 {
                    let mut rand_body = vec![0u8; extra_sz - hs_hdr_len];
                    rand::rng().fill_bytes(&mut rand_body);
                    if let Ok(extra_dg) = seal_handshake_packet_raw(
                        &hp_key,
                        &client_scid,
                        &server_scid,
                        (extra_idx + 1) as u32,
                        &rand_body,
                    ) {
                        answer.push(extra_dg);
                    }
                }
            }
        }
        zeroize_bytes(&mut hp_key);

        let mut out = Vec::with_capacity(answer.len());
        let mut sent_bytes = 0usize;
        let budget = received_bytes.saturating_mul(3);
        for dg in &answer {
            if sent_bytes.saturating_add(dg.len()) > budget {
                break;
            }
            sent_bytes = sent_bytes.saturating_add(dg.len());
            out.push(dg.clone());
        }

        {
            let now = Instant::now();
            let mut guard = self.state.lock().unwrap();
            if guard.ensure_room() {
                guard.flights.insert(
                    key,
                    FlightRecord::Answered {
                        created_at: now,
                        last_sent_at: now,
                        received_bytes,
                        sent_bytes,
                        answer,
                    },
                );
            }
            if guard.issued_scids.len() >= MAX_ISSUED_SCIDS {
                if let Some(oldest) = guard
                    .issued_scids
                    .iter()
                    .min_by_key(|(_, &ts)| ts)
                    .map(|(k, _)| *k)
                {
                    guard.issued_scids.remove(&oldest);
                }
            }
            guard.issued_scids.insert(server_scid, now);
        }

        AcceptOutcome::Accepted(binding_id, session, path_join, out)
    }
}

// ---------------------------------------------------------------------------
// QuicDataShaper
// ---------------------------------------------------------------------------

pub struct QuicDataShaper {
    hp: Aes128,
    cid: Aes128,
    is_client: bool,
    short_hdr: bool,
    path_cids: parking_lot::RwLock<[Option<[u8; 8]>; super::crypto::MAX_PATHS]>,
}

impl QuicDataShaper {
    pub fn new(psk: &[u8; PSK_SIZE], is_client: bool, short_hdr: bool) -> Self {
        let mut hp_key = [0u8; 16];
        let mut cid_key = [0u8; 16];
        hkdf_expand_sha256(psk, DATA_HP_INFO, &mut hp_key)
            .expect("static HKDF expansion length is valid");
        hkdf_expand_sha256(psk, DATA_CID_INFO, &mut cid_key)
            .expect("static HKDF expansion length is valid");
        let hp = Aes128::new_from_slice(&hp_key).expect("16-byte AES-128 key");
        let cid = Aes128::new_from_slice(&cid_key).expect("16-byte AES-128 key");
        zeroize_bytes(&mut hp_key);
        zeroize_bytes(&mut cid_key);
        Self {
            hp,
            cid,
            is_client,
            short_hdr,
            path_cids: parking_lot::RwLock::new([None; super::crypto::MAX_PATHS]),
        }
    }

    pub fn set_path_cid(&self, path: u8, cid: [u8; 8]) {
        if let Some(slot) = self.path_cids.write().get_mut(path as usize) {
            *slot = Some(cid);
        }
    }

    pub fn conn_id(psk: &[u8; PSK_SIZE], sid: u32, path: u8) -> [u8; 8] {
        let mut cid_key = [0u8; 16];
        hkdf_expand_sha256(psk, DATA_CID_INFO, &mut cid_key)
            .expect("static HKDF expansion length is valid");
        let cipher = Aes128::new_from_slice(&cid_key).expect("16-byte AES-128 key");
        zeroize_bytes(&mut cid_key);
        Self::conn_id_with_cipher(&cipher, sid, path)
    }

    pub fn flow_conn_id(psk: &[u8; PSK_SIZE], flow: &[u8; 4], sid: u32, path: u8) -> [u8; 8] {
        let mut cid_key = [0u8; 16];
        hkdf_expand_sha256(psk, DATA_CID_INFO, &mut cid_key)
            .expect("static HKDF expansion length is valid");
        let cipher = Aes128::new_from_slice(&cid_key).expect("16-byte AES-128 key");
        zeroize_bytes(&mut cid_key);
        Self::flow_conn_id_with_cipher(&cipher, flow, sid, path)
    }

    fn conn_id_with_cipher(cipher: &Aes128, sid: u32, path: u8) -> [u8; 8] {
        let mut block = [0u8; 16];
        block[..4].copy_from_slice(&sid.to_be_bytes());
        block[4] = path & 0x7f;
        cipher.encrypt_block((&mut block).into());
        let mut out = [0u8; 8];
        out.copy_from_slice(&block[..8]);
        out
    }

    fn flow_conn_id_with_cipher(cipher: &Aes128, flow: &[u8; 4], sid: u32, path: u8) -> [u8; 8] {
        let mut block = [0u8; 16];
        block[..4].copy_from_slice(&sid.to_be_bytes());
        block[4] = path & 0x7f;
        block[5] = 1;
        block[6..10].copy_from_slice(flow);
        cipher.encrypt_block((&mut block).into());
        let mut out = [0u8; 8];
        out[..4].copy_from_slice(flow);
        out[4..8].copy_from_slice(&block[..4]);
        out
    }

    fn known_cid(&self, id: &[u8], sid: u32, path: u8) -> bool {
        if id.len() != 8 {
            return false;
        }
        let expected_a = Self::conn_id_with_cipher(&self.cid, sid, path);
        let flow: [u8; 4] = [id[0], id[1], id[2], id[3]];
        let expected_b = Self::flow_conn_id_with_cipher(&self.cid, &flow, sid, path);
        bool::from(id.ct_eq(&expected_a) | id.ct_eq(&expected_b))
    }

    fn inner_hdr_len(&self) -> usize {
        if self.short_hdr {
            SHORT_HEADER_SIZE
        } else {
            HEADER_SIZE
        }
    }

    pub fn overhead(&self) -> usize {
        if self.is_client {
            DATA_OVERHEAD_C2S
        } else {
            DATA_OVERHEAD_S2C
        }
    }

    fn client_cid_for(&self, sid: u32, path: u8) -> [u8; 8] {
        if let Some(cid) = self.path_cids.read().get(path as usize).copied().flatten() {
            return cid;
        }
        Self::conn_id_with_cipher(&self.cid, sid, path)
    }

    /// Masks an already-assembled packet buffer `[overhead_space || inner_pkt]` in-place without
    /// allocating a second `Vec<u8>`.
    pub fn wrap_in_place(&self, buf: &mut [u8]) -> bool {
        let inner = self.inner_hdr_len();
        let prefix = self.overhead();
        if buf.len() < prefix + inner + TAG_SIZE {
            return false;
        }
        let sample_off = prefix + inner;
        let mask = aes128_hp_mask(&self.hp, &buf[sample_off..sample_off + 16]);
        buf[0] = 0x40 | (mask[inner] & 0x1f);
        if self.is_client {
            let sid = u32::from_be_bytes([
                buf[prefix],
                buf[prefix + 1],
                buf[prefix + 2],
                buf[prefix + 3],
            ]);
            let path = buf[prefix + 4] & 0x7f;
            let cid = self.client_cid_for(sid, path);
            buf[1..9].copy_from_slice(&cid);
        }
        for i in 0..inner {
            buf[prefix + i] ^= mask[i];
        }
        true
    }

    pub fn wrap(&self, pkt: &[u8]) -> Option<Vec<u8>> {
        let inner = self.inner_hdr_len();
        if pkt.len() < inner + TAG_SIZE {
            return None;
        }
        let extra = self.overhead();
        let mut out = Vec::with_capacity(extra + pkt.len());
        out.resize(extra, 0);
        out.extend_from_slice(pkt);
        if !self.wrap_in_place(&mut out) {
            return None;
        }
        Some(out)
    }

    pub fn unwrap(&self, dgram: &[u8]) -> Option<Vec<u8>> {
        let mut hdr = [0u8; HEADER_SIZE];
        let (ct_slice, inner) = self.unwrap_split(dgram, &mut hdr)?;
        let mut out = Vec::with_capacity(inner + ct_slice.len());
        out.extend_from_slice(&hdr[..inner]);
        out.extend_from_slice(ct_slice);
        Some(out)
    }

    /// Zero-allocation unwrap: unmasks the inner header into stack buffer `hdr_out[..inner]` and
    /// borrows the trailing AEAD ciphertext+tag slice directly from `dgram`.
    pub fn unwrap_split<'a>(
        &self,
        dgram: &'a [u8],
        hdr_out: &mut [u8; HEADER_SIZE],
    ) -> Option<(&'a [u8], usize)> {
        let inner = self.inner_hdr_len();
        let hdr_off = if self.is_client {
            DATA_OVERHEAD_S2C
        } else {
            DATA_OVERHEAD_C2S
        };
        if dgram.len() < hdr_off + inner + TAG_SIZE || (dgram[0] & 0xc0) != 0x40 {
            return None;
        }
        let mask = aes128_hp_mask(&self.hp, &dgram[hdr_off + inner..hdr_off + inner + 16]);
        for i in 0..inner {
            hdr_out[i] = dgram[hdr_off + i] ^ mask[i];
        }
        if !self.is_client {
            let sid = u32::from_be_bytes([hdr_out[0], hdr_out[1], hdr_out[2], hdr_out[3]]);
            let path = hdr_out[4] & 0x7f;
            if !self.known_cid(&dgram[1..9], sid, path) {
                return None;
            }
        }
        Some((&dgram[hdr_off + inner..], inner))
    }

    pub fn peek_sid(&self, dgram: &[u8]) -> Option<u32> {
        let inner = self.inner_hdr_len();
        let hdr_off = if self.is_client {
            DATA_OVERHEAD_S2C
        } else {
            DATA_OVERHEAD_C2S
        };
        if dgram.len() < hdr_off + inner + TAG_SIZE || (dgram[0] & 0xc0) != 0x40 {
            return None;
        }
        let mask = aes128_hp_mask(&self.hp, &dgram[hdr_off + inner..hdr_off + inner + 16]);
        let sid_bytes = [
            dgram[hdr_off] ^ mask[0],
            dgram[hdr_off + 1] ^ mask[1],
            dgram[hdr_off + 2] ^ mask[2],
            dgram[hdr_off + 3] ^ mask[3],
        ];
        let sid = u32::from_be_bytes(sid_bytes);
        if !self.is_client {
            let path = (dgram[hdr_off + 4] ^ mask[4]) & 0x7f;
            if !self.known_cid(&dgram[1..9], sid, path) {
                return None;
            }
        }
        Some(sid)
    }
}

// ---------------------------------------------------------------------------
// Origin QUIC v1 first-flight sizing learner (6h in-memory TTL cache)
// ---------------------------------------------------------------------------

fn origin_flight_cache() -> &'static Mutex<HashMap<String, (Instant, Vec<usize>)>> {
    static CACHE: std::sync::OnceLock<Mutex<HashMap<String, (Instant, Vec<usize>)>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn build_origin_probe_client_hello(server_name: &str, client_scid: &[u8]) -> Result<Vec<u8>, String> {
    if server_name.is_empty() || server_name.len() > 253 {
        return Err("invalid server_name".to_string());
    }
    let mut ext_entries: Vec<(u16, Vec<u8>)> = Vec::with_capacity(11);
    let mut sni = Vec::with_capacity(5 + server_name.len());
    sni.extend_from_slice(&((server_name.len() + 3) as u16).to_be_bytes());
    sni.push(0x00);
    sni.extend_from_slice(&(server_name.len() as u16).to_be_bytes());
    sni.extend_from_slice(server_name.as_bytes());
    ext_entries.push((TLS_EXT_SERVER_NAME, sni));

    let mut groups = Vec::with_capacity(8);
    groups.extend_from_slice(&6u16.to_be_bytes());
    for g in [GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1] {
        groups.extend_from_slice(&g.to_be_bytes());
    }
    ext_entries.push((TLS_EXT_SUPPORTED_GROUPS, groups));

    let sig_algs: [u16; 9] = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
    ];
    let mut sig_buf = Vec::with_capacity(20);
    sig_buf.extend_from_slice(&18u16.to_be_bytes());
    for s in sig_algs {
        sig_buf.extend_from_slice(&s.to_be_bytes());
    }
    ext_entries.push((TLS_EXT_SIGNATURE_ALGORITHMS, sig_buf));
    ext_entries.push((TLS_EXT_ALPN, vec![0x00, 0x03, 0x02, b'h', b'3']));
    ext_entries.push((TLS_EXT_COMPRESS_CERTIFICATE, vec![0x02, 0x00, 0x02]));
    ext_entries.push((TLS_EXT_SUPPORTED_VERSIONS, vec![0x02, 0x03, 0x04]));
    ext_entries.push((TLS_EXT_PSK_KEY_EXCHANGE_MODES, vec![0x01, 0x01]));

    let x_pub = rand_x25519_public();
    let mut ks = Vec::with_capacity(38);
    ks.extend_from_slice(&36u16.to_be_bytes());
    ks.extend_from_slice(&GROUP_X25519.to_be_bytes());
    ks.extend_from_slice(&32u16.to_be_bytes());
    ks.extend_from_slice(&x_pub);
    ext_entries.push((TLS_EXT_KEY_SHARE, ks));
    ext_entries.push((
        TLS_EXT_QUIC_TRANSPORT_PARAMS,
        build_chrome_transport_params(client_scid),
    ));
    ext_entries.push((
        TLS_EXT_APPLICATION_SETTINGS,
        vec![0x00, 0x03, 0x02, b'h', b'3'],
    ));
    shuffle_slice(&mut ext_entries);

    let mut exts = Vec::with_capacity(320);
    for (et, eb) in ext_entries {
        push_ext(&mut exts, et, &eb);
    }
    let mut body = Vec::with_capacity(48 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&rand_bytes::<32>());
    body.push(0x00);
    body.extend_from_slice(&6u16.to_be_bytes());
    for suite in [
        TLS_CIPHER_AES_128_GCM_SHA256,
        TLS_CIPHER_AES_256_GCM_SHA384,
        TLS_CIPHER_CHACHA20_POLY1305_SHA256,
    ] {
        body.extend_from_slice(&suite.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let len = body.len();
    let mut msg = Vec::with_capacity(4 + len);
    msg.push(TLS_MSG_CLIENT_HELLO);
    msg.push(((len >> 16) & 0xff) as u8);
    msg.push(((len >> 8) & 0xff) as u8);
    msg.push((len & 0xff) as u8);
    msg.extend_from_slice(&body);
    Ok(msg)
}

/// Probes `domain:port` once (cached in-memory for `6h`) with a genuine RFC 9001 QUIC v1 Initial
/// and records the origin's first-flight UDP datagram sizes. Returns `None` cleanly if offline.
pub async fn probe_origin_quic_flight_cached(domain: &str, port: u16) -> Option<Vec<usize>> {
    let host = domain.trim().to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let cache_key = format!("{host}:{port}");
    {
        let mut cache = origin_flight_cache().lock().unwrap();
        if let Some((at, sizes)) = cache.get(&cache_key) {
            if at.elapsed() < FLIGHT_PROFILE_CACHE_TTL {
                return Some(sizes.clone());
            }
            cache.remove(&cache_key);
        }
    }

    let target = tokio::time::timeout(
        Duration::from_millis(900),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    .ok()?
    .ok()?
    .next()?;

    let bind_addr = if target.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let sock = UdpSocket::bind(bind_addr).await.ok()?;
    sock.connect(target).await.ok()?;

    let dcid = rand_bytes::<CLIENT_DCID_LEN>();
    let scid = rand_bytes::<CLIENT_DCID_LEN>();
    let keys = QuicInitialKeys::derive(&dcid).ok()?;
    let ch = build_origin_probe_client_hello(&host, &scid).ok()?;
    let mut frames = Vec::with_capacity(ch.len() + 8);
    encode_crypto_frame(0, &ch, &mut frames);
    let pkt = seal_initial_packet(&keys.client, &dcid, &scid, 1, &frames).ok()?;
    sock.send(&pkt).await.ok()?;

    let mut buf = [0u8; 2048];
    let first_n = tokio::time::timeout(Duration::from_millis(800), sock.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    if parse_long_header_ids(&buf[..first_n]).is_none() || !(64..=1452).contains(&first_n) {
        return None;
    }
    let mut sizes = vec![first_n];
    let burst_deadline = tokio::time::Instant::now() + Duration::from_millis(80);
    while sizes.len() < 6 {
        let wait = burst_deadline.saturating_duration_since(tokio::time::Instant::now());
        if wait.is_zero() {
            break;
        }
        match tokio::time::timeout(wait, sock.recv(&mut buf)).await {
            Ok(Ok(n)) if (64..=1452).contains(&n) => sizes.push(n),
            _ => break,
        }
    }
    if sizes.len() < 2 || sizes[0] < PROBE_MIN_INITIAL_DGRAM_LEN {
        return None;
    }

    let mut cache = origin_flight_cache().lock().unwrap();
    if cache.len() >= 128 && !cache.contains_key(&cache_key) {
        cache.retain(|_, (ts, _)| ts.elapsed() < FLIGHT_PROFILE_CACHE_TTL);
        if cache.len() >= 128 {
            if let Some(k) = cache.keys().next().cloned() {
                cache.remove(&k);
            }
        }
    }
    cache.insert(cache_key, (Instant::now(), sizes.clone()));
    Some(sizes)
}

// ---------------------------------------------------------------------------
// RFC 9000 <= 3x Anti-Amplification ProbeRelay
// ---------------------------------------------------------------------------

type ProbeFlowKey = (SocketAddr, Option<SocketAddr>);

struct ProbeFlow {
    upstream: Arc<UdpSocket>,
    reader: JoinHandle<()>,
    last_seen: Instant,
    received_bytes: usize,
    sent_bytes: usize,
    validated: bool,
    prober_cids: HashSet<Vec<u8>>,
    server_scids: HashSet<Vec<u8>>,
    held: VecDeque<Vec<u8>>,
    held_bytes: usize,
}

impl Drop for ProbeFlow {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl ProbeFlow {
    fn record_server_scid(&mut self, pkt: &[u8]) {
        if let Some(hdr) = parse_long_header_ids(pkt) {
            if hdr.version != 0
                && hdr.scid.len() >= 8
                && !self.prober_cids.contains(hdr.scid)
                && self.server_scids.len() < PROBE_MAX_CIDS
            {
                self.server_scids.insert(hdr.scid.to_vec());
            }
        }
    }

    fn record_prober_cids(&mut self, dgram: &[u8]) {
        if let Some(hdr) = parse_long_header_ids(dgram) {
            if !hdr.dcid.is_empty() && self.prober_cids.len() < PROBE_MAX_CIDS {
                self.prober_cids.insert(hdr.dcid.to_vec());
            }
            if !hdr.scid.is_empty() && self.prober_cids.len() < PROBE_MAX_CIDS {
                self.prober_cids.insert(hdr.scid.to_vec());
            }
        }
    }

    fn echoes_server_scid(&self, dgram: &[u8]) -> bool {
        if self.server_scids.is_empty() || dgram.is_empty() {
            return false;
        }
        if let Some(hdr) = parse_long_header_ids(dgram) {
            return self.server_scids.contains(hdr.dcid);
        }
        if (dgram[0] & 0xc0) == 0x40 {
            for cid in &self.server_scids {
                if dgram.len() > cid.len() && &dgram[1..1 + cid.len()] == cid.as_slice() {
                    return true;
                }
            }
        }
        false
    }

    fn drain_within_budget(&mut self, out: &mut Vec<Vec<u8>>) {
        let budget = self.received_bytes.saturating_mul(3);
        while let Some(front) = self.held.front() {
            if self.sent_bytes.saturating_add(front.len()) > budget {
                break;
            }
            let pkt = self.held.pop_front().unwrap();
            self.held_bytes = self.held_bytes.saturating_sub(pkt.len());
            self.sent_bytes = self.sent_bytes.saturating_add(pkt.len());
            self.record_server_scid(&pkt);
            out.push(pkt);
        }
    }
}

pub struct ProbeRelay {
    fallback: Arc<parking_lot::RwLock<Option<SocketAddr>>>,
    default_reply_sock: Option<Arc<UdpSocket>>,
    flows: Arc<Mutex<HashMap<ProbeFlowKey, ProbeFlow>>>,
}

impl ProbeRelay {
    pub fn new(fallback: Option<SocketAddr>, reply_sock: Arc<UdpSocket>) -> Self {
        Self {
            fallback: Arc::new(parking_lot::RwLock::new(fallback)),
            default_reply_sock: Some(reply_sock),
            flows: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn new_shared(fallback: Option<SocketAddr>) -> Self {
        Self {
            fallback: Arc::new(parking_lot::RwLock::new(fallback)),
            default_reply_sock: None,
            flows: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn set_fallback(&self, addr: Option<SocketAddr>) {
        *self.fallback.write() = addr;
    }

    pub fn has_peer(&self, peer_addr: SocketAddr) -> bool {
        let flows = self.flows.lock().unwrap();
        flows
            .iter()
            .any(|(&(p, _), f)| p == peer_addr && f.last_seen.elapsed() < PROBE_IDLE_TIMEOUT)
    }

    #[cfg(test)]
    pub(crate) fn flow_count(&self) -> usize {
        self.flows.lock().unwrap().len()
    }

    pub async fn forward(&self, peer_addr: SocketAddr, dgram: &[u8]) {
        let Some(ref reply_sock) = self.default_reply_sock else {
            return;
        };
        self.forward_with_sock(peer_addr, dgram, reply_sock).await;
    }

    pub async fn forward_with_sock(
        &self,
        peer_addr: SocketAddr,
        dgram: &[u8],
        reply_sock: &Arc<UdpSocket>,
    ) {
        let Some(fallback) = *self.fallback.read() else {
            return;
        };
        let key: ProbeFlowKey = (peer_addr, reply_sock.local_addr().ok());

        let existing = {
            let mut flows = self.flows.lock().unwrap();
            flows.retain(|_, f| f.last_seen.elapsed() < PROBE_IDLE_TIMEOUT);
            let has_any_for_peer = flows.keys().any(|&(p, _)| p == peer_addr);
            if !has_any_for_peer
                && (parse_long_header_ids(dgram).is_none()
                    || dgram.len() < PROBE_MIN_INITIAL_DGRAM_LEN)
            {
                // Silently drop non-QUIC / <1200B UDP scanner garbage with 0 bytes and 0 sockets opened.
                return;
            }
            if flows.contains_key(&key) {
                true
            } else if flows.len() >= PROBE_MAX_FLOWS {
                return;
            } else {
                false
            }
        };

        let new_upstream = if existing {
            None
        } else {
            let bind_addr = if fallback.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let Ok(sock) = UdpSocket::bind(bind_addr).await else {
                return;
            };
            if sock.connect(fallback).await.is_err() {
                return;
            }
            Some(Arc::new(sock))
        };

        let (upstream, to_flush) = {
            let mut flows = self.flows.lock().unwrap();
            flows.retain(|_, f| f.last_seen.elapsed() < PROBE_IDLE_TIMEOUT);
            if !flows.contains_key(&key) {
                let Some(upstream) = new_upstream else {
                    return;
                };
                if flows.len() >= PROBE_MAX_FLOWS {
                    return;
                }
                let reader = spawn_probe_reader(
                    Arc::downgrade(&self.flows),
                    key,
                    upstream.clone(),
                    reply_sock.clone(),
                    peer_addr,
                );
                flows.insert(
                    key,
                    ProbeFlow {
                        upstream,
                        reader,
                        last_seen: Instant::now(),
                        received_bytes: 0,
                        sent_bytes: 0,
                        validated: false,
                        prober_cids: HashSet::new(),
                        server_scids: HashSet::new(),
                        held: VecDeque::new(),
                        held_bytes: 0,
                    },
                );
            }

            let flow = flows.get_mut(&key).unwrap();
            flow.last_seen = Instant::now();
            flow.received_bytes = flow.received_bytes.saturating_add(dgram.len());

            let mut flush = Vec::new();
            if !flow.validated {
                if flow.echoes_server_scid(dgram) {
                    flow.validated = true;
                    while let Some(pkt) = flow.held.pop_front() {
                        flow.held_bytes = flow.held_bytes.saturating_sub(pkt.len());
                        flow.sent_bytes = flow.sent_bytes.saturating_add(pkt.len());
                        flush.push(pkt);
                    }
                } else {
                    flow.record_prober_cids(dgram);
                    flow.drain_within_budget(&mut flush);
                }
            }
            (flow.upstream.clone(), flush)
        };

        // Flush held datagrams before forwarding the triggering packet to preserve reply order.
        for pkt in to_flush {
            let _ = reply_sock.send_to(&pkt, peer_addr).await;
        }
        let _ = upstream.send(dgram).await;
    }
}

fn spawn_probe_reader(
    flows_weak: Weak<Mutex<HashMap<ProbeFlowKey, ProbeFlow>>>,
    key: ProbeFlowKey,
    upstream: Arc<UdpSocket>,
    reply_sock: Arc<UdpSocket>,
    peer_addr: SocketAddr,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        let mut consecutive_errs: u8 = 0;
        loop {
            let wait = {
                let Some(flows_arc) = flows_weak.upgrade() else {
                    break;
                };
                let mut flows = flows_arc.lock().unwrap();
                let Some(flow) = flows.get(&key) else {
                    break;
                };
                if !Arc::ptr_eq(&flow.upstream, &upstream) {
                    break;
                }
                let elapsed = flow.last_seen.elapsed();
                if elapsed >= PROBE_IDLE_TIMEOUT {
                    flows.remove(&key);
                    break;
                }
                PROBE_IDLE_TIMEOUT - elapsed
            };

            let recv_res = tokio::time::timeout(wait, upstream.recv(&mut buf)).await;
            let n = match recv_res {
                Ok(Ok(n)) => {
                    consecutive_errs = 0;
                    n
                }
                Ok(Err(_)) => {
                    consecutive_errs = consecutive_errs.saturating_add(1);
                    if consecutive_errs < PROBE_MAX_CONSECUTIVE_READ_ERRS {
                        continue;
                    }
                    if let Some(flows_arc) = flows_weak.upgrade() {
                        let mut flows = flows_arc.lock().unwrap();
                        if flows
                            .get(&key)
                            .is_some_and(|f| Arc::ptr_eq(&f.upstream, &upstream))
                        {
                            flows.remove(&key);
                        }
                    }
                    break;
                }
                Err(_) => {
                    if let Some(flows_arc) = flows_weak.upgrade() {
                        let mut flows = flows_arc.lock().unwrap();
                        if flows.get(&key).is_some_and(|f| {
                            Arc::ptr_eq(&f.upstream, &upstream)
                                && f.last_seen.elapsed() >= PROBE_IDLE_TIMEOUT
                        }) {
                            flows.remove(&key);
                            break;
                        }
                    } else {
                        break;
                    }
                    continue;
                }
            };

            let pkt = &buf[..n];
            let send_now = {
                let Some(flows_arc) = flows_weak.upgrade() else {
                    break;
                };
                let mut flows = flows_arc.lock().unwrap();
                let Some(flow) = flows.get_mut(&key) else {
                    break;
                };
                if !Arc::ptr_eq(&flow.upstream, &upstream) {
                    break;
                }
                if flow.validated {
                    flow.last_seen = Instant::now();
                    true
                } else {
                    let budget = flow.received_bytes.saturating_mul(3);
                    if flow.held.is_empty() && flow.sent_bytes.saturating_add(pkt.len()) <= budget {
                        flow.sent_bytes = flow.sent_bytes.saturating_add(pkt.len());
                        flow.record_server_scid(pkt);
                        true
                    } else {
                        if flow.held_bytes.saturating_add(pkt.len()) <= PROBE_MAX_HELD_BYTES {
                            flow.held_bytes += pkt.len();
                            flow.held.push_back(pkt.to_vec());
                        }
                        false
                    }
                }
            };

            if send_now {
                let _ = reply_sock.send_to(pkt, peer_addr).await;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::tsubasa::crypto::TYPE_DATA;

    fn make_long_header_initial(dcid: &[u8], scid: &[u8], total_len: usize) -> Vec<u8> {
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0xc3; // long header, fixed=1, type=Initial, pn_len=4
        pkt[1..5].copy_from_slice(&1u32.to_be_bytes());
        pkt[5] = dcid.len() as u8;
        let mut off = 6;
        pkt[off..off + dcid.len()].copy_from_slice(dcid);
        off += dcid.len();
        pkt[off] = scid.len() as u8;
        off += 1;
        pkt[off..off + scid.len()].copy_from_slice(scid);
        off += scid.len();
        pkt[off] = 0; // token len
        off += 1;
        let rem = (total_len - off - 2) as u16;
        pkt[off..off + 2].copy_from_slice(&(0x4000 | rem).to_be_bytes());
        pkt
    }

    fn inspect_client_hello_extensions(flight: &[Vec<u8>]) {
        // Independently decrypt the two RFC 9001 Initial packets and inspect ClientHello extensions.
        let hdr = parse_long_header_ids(&flight[0]).expect("valid long header");
        assert_eq!(hdr.pkt_type, 0);
        assert_eq!(hdr.version, 1);
        assert_eq!(hdr.dcid.len(), CLIENT_DCID_LEN);
        assert!(hdr.scid.is_empty());

        let keys = QuicInitialKeys::derive(hdr.dcid).expect("derive RFC 9001 keys");
        let mut reasm = CryptoReassembler::new();
        for pkt in flight {
            let opened = open_initial_packet(&keys.client, pkt, None).expect("open Initial");
            for (off, data) in parse_initial_crypto_frames(&opened.payload).expect("crypto frames") {
                reasm.push(off, data).expect("reassemble");
            }
        }
        let msg = reasm
            .take_tls_message(TLS_MSG_CLIENT_HELLO)
            .expect("valid CH")
            .expect("complete CH");
        let body = &msg[4..];
        let mut pos = 34;
        pos += 1 + body[pos] as usize; // sid
        pos += 2 + u16::from_be_bytes([body[pos], body[pos + 1]]) as usize; // suites
        pos += 1 + body[pos] as usize; // comp
        let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let exts_end = pos + exts_len;

        let mut saw_sni = false;
        let mut saw_alpn_h3 = false;
        let mut saw_tls13 = false;
        let mut saw_quic_tp = false;
        let mut saw_x25519 = false;
        let mut saw_mlkem_hybrid = false;
        let mut ech_len = None;

        while pos < exts_end {
            let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            let ext = &body[pos + 4..pos + 4 + ext_len];
            pos += 4 + ext_len;
            match ext_type {
                TLS_EXT_SERVER_NAME => {
                    assert_eq!(&ext[5..], b"cdn.example.com");
                    saw_sni = true;
                }
                TLS_EXT_ALPN => {
                    assert_eq!(ext, &[0x00, 0x03, 0x02, b'h', b'3']);
                    saw_alpn_h3 = true;
                }
                TLS_EXT_SUPPORTED_VERSIONS => {
                    assert_eq!(ext, &[0x02, 0x03, 0x04]);
                    saw_tls13 = true;
                }
                TLS_EXT_QUIC_TRANSPORT_PARAMS => {
                    assert!(!ext.is_empty());
                    saw_quic_tp = true;
                }
                TLS_EXT_KEY_SHARE => {
                    let mut kp = 2;
                    while kp < ext.len() {
                        let g = u16::from_be_bytes([ext[kp], ext[kp + 1]]);
                        let kl = u16::from_be_bytes([ext[kp + 2], ext[kp + 3]]) as usize;
                        kp += 4 + kl;
                        if g == GROUP_X25519 && kl == 32 {
                            saw_x25519 = true;
                        } else if g == GROUP_X25519_MLKEM768 && kl == HYBRID_CLIENT_SHARE_LEN {
                            saw_mlkem_hybrid = true;
                        }
                    }
                }
                TLS_EXT_ECH => {
                    assert_eq!(ext[0], 0x00);
                    assert_eq!(&ext[1..5], &[0x00, 0x01, 0x00, 0x01]);
                    assert_eq!(&ext[6..8], &[0x00, 0x20]);
                    let pl = u16::from_be_bytes([ext[40], ext[41]]) as usize;
                    assert_eq!(42 + pl, ext.len());
                    ech_len = Some(pl);
                }
                _ => {}
            }
        }
        assert!(saw_sni && saw_alpn_h3 && saw_tls13 && saw_quic_tp);
        assert!(saw_x25519 && saw_mlkem_hybrid);
        let pl = ech_len.expect("ECH extension present");
        assert!(ECH_PAYLOAD_LENS.contains(&pl), "unexpected ECH payload len {pl}");
    }

    #[test]
    fn quic_initial_hybrid_handshake_with_packet_loss_and_reorder() {
        let psk = [0x42u8; PSK_SIZE];
        let other_psk = [0x99u8; PSK_SIZE];
        let peer_addr: SocketAddr = "127.0.0.1:44321".parse().unwrap();
        let caps = Caps::CAP_PQ | Caps::CAP_STREAM | Caps::CAP_DATAGRAM | Caps::CAP_312;

        let acceptor = QuicServerAcceptor::new(
            vec![
                PeerKeyEntry {
                    binding_id: "other-binding".to_string(),
                    psk: other_psk,
                },
                PeerKeyEntry {
                    binding_id: "target-binding".to_string(),
                    psk,
                },
            ],
            caps,
        );

        let pj = PathJoin {
            sid: 0x0102_0304,
            path: 2,
            back: true,
        };
        let (mut client, flight1) =
            QuicClientHandshake::new(psk, "cdn.example.com", Some(pj.clone()))
                .expect("client init");
        assert_eq!(flight1.len(), 2);
        assert_eq!(flight1[0].len(), QUIC_DATAGRAM_LEN);
        assert_eq!(flight1[1].len(), QUIC_DATAGRAM_LEN);
        inspect_client_hello_extensions(&flight1);

        // Drop first Initial packet once; deliver second Initial first -> Pending.
        assert!(matches!(
            acceptor.accept(peer_addr, &flight1[1]),
            AcceptOutcome::Pending
        ));

        // Client resends with fresh packet numbers.
        let flight2 = client.resend().expect("client resend");
        assert_eq!(flight2.len(), 2);
        assert_eq!(flight2[0].len(), QUIC_DATAGRAM_LEN);
        assert_eq!(flight2[1].len(), QUIC_DATAGRAM_LEN);
        assert_ne!(flight2[0], flight1[0]);

        // Duplicate delivery of second Initial remains Pending.
        assert!(matches!(
            acceptor.accept(peer_addr, &flight2[1]),
            AcceptOutcome::Pending
        ));

        // Deliver re-sent first Initial -> server completes 1-RTT Phase 1 handshake.
        let (binding_id, srv_session, got_pj, srv_reply) =
            match acceptor.accept(peer_addr, &flight2[0]) {
                AcceptOutcome::Accepted(b, s, p, r) => (b, s, p, r),
                AcceptOutcome::Repeat(_) => panic!("expected Accepted, got Repeat"),
                AcceptOutcome::Pending => panic!("expected Accepted, got Pending"),
                AcceptOutcome::Stranger(_) => panic!("expected Accepted, got Stranger"),
            };
        assert_eq!(binding_id, "target-binding");
        assert_eq!(got_pj, Some(pj));
        assert!(srv_session.upgraded());
        assert!(!srv_session.has_phase0());
        assert_eq!(srv_reply.len(), 2);
        assert_eq!(srv_reply[0].len(), QUIC_DATAGRAM_LEN);
        assert_eq!(srv_reply[1].len(), QUIC_DATAGRAM_LEN);

        // Deliver Handshake packet before Initial packet to test client reordering tolerance too.
        assert!(client.receive(&srv_reply[1]).expect("buffered hs").is_none());
        let cli_session = client
            .receive(&srv_reply[0])
            .expect("initial completes session")
            .expect("expected Some(Session)");
        assert_eq!(cli_session.id(), srv_session.id());
        assert!(cli_session.upgraded());
        assert!(!cli_session.has_phase0());

        // Round-trip data packets via QuicDataShaper in both directions with peek_sid check.
        let short_hdr = cli_session.has(Caps::CAP_312);
        let c_shaper = QuicDataShaper::new(&psk, true, short_hdr);
        let s_shaper = QuicDataShaper::new(&psk, false, short_hdr);

        let (c_pkt, _) = cli_session.seal_path(0, false, &[TYPE_DATA, 1, 2, 3, 4]);
        let c_wire = c_shaper.wrap(&c_pkt).expect("client wrap");
        assert_eq!(c_wire.len(), c_pkt.len() + 9);
        assert_eq!(c_wire[0] & 0xc0, 0x40);
        assert_eq!(
            &c_wire[1..9],
            &QuicDataShaper::conn_id(&psk, cli_session.id(), 0)
        );
        let c_snap = c_wire.clone();
        assert_eq!(s_shaper.peek_sid(&c_wire), Some(cli_session.id()));
        assert_eq!(c_wire, c_snap);
        let c_unwrapped = s_shaper.unwrap(&c_wire).expect("server unwrap");
        let (c_plain, c_meta) = srv_session.open_packet(&c_unwrapped).expect("server open");
        assert_eq!(c_plain, &[TYPE_DATA, 1, 2, 3, 4]);
        assert!(c_meta.upgraded);

        let (s_pkt, _) = srv_session.seal_path(0, false, &[TYPE_DATA, 9, 8, 7]);
        let s_wire = s_shaper.wrap(&s_pkt).expect("server wrap");
        assert_eq!(s_wire.len(), s_pkt.len() + 1);
        assert_eq!(s_wire[0] & 0xc0, 0x40);
        let s_snap = s_wire.clone();
        assert_eq!(c_shaper.peek_sid(&s_wire), Some(srv_session.id()));
        assert_eq!(s_wire, s_snap);
        let s_unwrapped = c_shaper.unwrap(&s_wire).expect("client unwrap");
        let (s_plain, s_meta) = cli_session.open_packet(&s_unwrapped).expect("client open");
        assert_eq!(s_plain, &[TYPE_DATA, 9, 8, 7]);
        assert!(s_meta.upgraded);

        // Tampered connection ID on client->server packet is rejected by peek_sid & unwrap.
        let mut tampered = c_wire.clone();
        tampered[3] ^= 0xff;
        assert_eq!(s_shaper.peek_sid(&tampered), None);
        assert_eq!(s_shaper.unwrap(&tampered), None);

        // Also check QuicDataShaper long-header mode (short_hdr = false) round-trip.
        let c_long = QuicDataShaper::new(&psk, true, false);
        let s_long = QuicDataShaper::new(&psk, false, false);
        let mut long_pkt = vec![0xaa; HEADER_SIZE + TAG_SIZE + 8];
        long_pkt[..4].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        long_pkt[4] = 0x83; // phase=1, path=3
        let long_wire = c_long.wrap(&long_pkt).expect("long wrap");
        assert_eq!(long_wire.len(), long_pkt.len() + 9);
        assert_eq!(s_long.peek_sid(&long_wire), Some(0x1234_5678));
        assert_eq!(s_long.unwrap(&long_wire), Some(long_pkt));

        // Wrong-PSK Tsubasa flight & garbage are classified as Stranger carrying all raw datagrams.
        let wrong_psk = [0x11u8; PSK_SIZE];
        let (_, wrong_flight) =
            QuicClientHandshake::new(wrong_psk, "cdn.example.com", None).expect("wrong client");
        assert!(matches!(
            acceptor.accept(peer_addr, &wrong_flight[0]),
            AcceptOutcome::Pending
        ));
        match acceptor.accept(peer_addr, &wrong_flight[1]) {
            AcceptOutcome::Stranger(dgrams) => {
                assert_eq!(dgrams, wrong_flight);
            }
            AcceptOutcome::Repeat(_) => panic!("expected Stranger, got Repeat"),
            AcceptOutcome::Pending => panic!("expected Stranger, got Pending"),
            AcceptOutcome::Accepted(..) => panic!("expected Stranger, got Accepted"),
        }
        match acceptor.accept(peer_addr, &[0xde, 0xad, 0xbe, 0xef]) {
            AcceptOutcome::Stranger(dgrams) => {
                assert_eq!(dgrams, vec![vec![0xde, 0xad, 0xbe, 0xef]]);
            }
            _ => panic!("expected Stranger with single raw datagram"),
        }
    }

    #[test]
    fn client_handshake_survives_spoofed_server_hello_and_handshake_packets() {
        let psk = [0x55u8; PSK_SIZE];
        let peer_addr: SocketAddr = "127.0.0.1:44322".parse().unwrap();
        let caps = Caps::CAP_PQ | Caps::CAP_STREAM | Caps::CAP_DATAGRAM | Caps::CAP_312;
        let acceptor = QuicServerAcceptor::new(
            vec![PeerKeyEntry {
                binding_id: "real".to_string(),
                psk,
            }],
            caps,
        );

        let (mut client, flight) =
            QuicClientHandshake::new(psk, "cdn.example.com", None).expect("client init");
        assert!(matches!(
            acceptor.accept(peer_addr, &flight[0]),
            AcceptOutcome::Pending
        ));
        let (_, srv_session, _, srv_reply) = match acceptor.accept(peer_addr, &flight[1]) {
            AcceptOutcome::Accepted(b, s, p, r) => (b, s, p, r),
            _ => panic!("expected Accepted"),
        };

        // Craft a spoofed ServerHello Initial (publicly encryptable using client initial_dcid).
        let spoof_scid: [u8; 8] = [0xfa, 0xce, 0xb0, 0x0c, 0x01, 0x02, 0x03, 0x04];
        let spoof_reply = HybridReply {
            x25519: [0x77u8; 32],
            kem_cipher: vec![0x88u8; MLKEM768_CT_LEN],
            nonce: [0x99u8; NONCE_SIZE],
            sealed: vec![0xaau8; 60],
        };
        let spoof_sh = build_server_hello(&[], &spoof_reply).expect("spoof sh");
        let mut spoof_frames = Vec::new();
        encode_ack_frame(1, &mut spoof_frames);
        encode_crypto_frame(0, &spoof_sh, &mut spoof_frames);
        let spoof_initial = seal_initial_packet(
            &client.initial_keys.server,
            &[],
            &spoof_scid,
            0,
            &spoof_frames,
        )
        .expect("spoof initial");

        // Craft a spoofed 0xe3 Handshake packet targeting the authentic server_scid.
        let real_hdr = parse_long_header_ids(&srv_reply[0]).expect("real initial header");
        let mut spoof_hs = vec![0x33u8; QUIC_DATAGRAM_LEN];
        spoof_hs[0] = 0xe3;
        spoof_hs[1..5].copy_from_slice(&QUIC_VERSION_1.to_be_bytes());
        spoof_hs[5] = 0;
        spoof_hs[6] = real_hdr.scid.len() as u8;
        spoof_hs[7..7 + real_hdr.scid.len()].copy_from_slice(real_hdr.scid);
        let len_off = 7 + real_hdr.scid.len();
        let hs_rem = (QUIC_DATAGRAM_LEN - len_off - 2) as u16;
        spoof_hs[len_off..len_off + 2].copy_from_slice(&(0x4000 | hs_rem).to_be_bytes());

        // Inject spoofed Handshake, authentic Handshake, spoofed ServerHello, then authentic ServerHello.
        assert!(client.receive(&spoof_hs).expect("spoof hs ignored").is_none());
        assert!(client.receive(&srv_reply[1]).expect("real hs buffered").is_none());
        assert!(client
            .receive(&spoof_initial)
            .expect("spoof sh does not latch")
            .is_none());
        let cli_session = client
            .receive(&srv_reply[0])
            .expect("real sh completes despite spoofed packets")
            .expect("expected Some(Session)");
        assert_eq!(cli_session.id(), srv_session.id());
        assert!(cli_session.upgraded());
    }

    #[tokio::test]
    async fn probe_relay_unvalidated_upstream_packets_do_not_extend_idle_lifetime() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("bind upstream");
        let upstream_addr = upstream.local_addr().unwrap();
        let reply_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind listener"));
        let relay = ProbeRelay::new(Some(upstream_addr), reply_sock.clone());
        let prober_addr: SocketAddr = "127.0.0.1:51234".parse().unwrap();
        let flow_key = (prober_addr, reply_sock.local_addr().ok());

        // Single 1200B RFC 9000 Initial gives a 3,600B unvalidated budget; upstream will send 70 x 1,200B
        // covering forwarded (first 3), held (up to 64 KiB), and dropped (> 64 KiB) packets.
        let initial = make_long_header_initial(&[0xaa; 8], &[], 1200);
        relay.forward(prober_addr, &initial).await;

        let t0 = relay.flows.lock().unwrap().get(&flow_key).unwrap().last_seen;
        tokio::time::sleep(Duration::from_millis(60)).await;

        let mut buf = [0u8; 2048];
        let (_, relay_ep) = upstream.recv_from(&mut buf).await.unwrap();
        let s_cid: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        for i in 0u8..70 {
            let mut resp = make_long_header_initial(&[], &s_cid, 1200);
            resp[1199] = i;
            upstream.send_to(&resp, relay_ep).await.unwrap();
        }

        tokio::time::sleep(Duration::from_millis(120)).await;
        {
            let flows = relay.flows.lock().unwrap();
            let flow = flows.get(&flow_key).expect("flow still present before timeout");
            assert!(!flow.validated);
            assert_eq!(flow.sent_bytes, 3600);
            assert!(flow.held_bytes <= PROBE_MAX_HELD_BYTES);
            assert_eq!(flow.last_seen, t0);
        }

        // Once idle lifetime elapses, the next unvalidated upstream packet evicts the flow.
        {
            let mut flows = relay.flows.lock().unwrap();
            flows.get_mut(&flow_key).unwrap().last_seen =
                Instant::now() - PROBE_IDLE_TIMEOUT - Duration::from_secs(1);
        }
        let resp = make_long_header_initial(&[], &s_cid, 1200);
        upstream.send_to(&resp, relay_ep).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(!relay.flows.lock().unwrap().contains_key(&flow_key));
    }

    #[tokio::test]
    async fn probe_relay_enforces_3x_amplification_limit_until_dcid_validated() {
        let upstream = UdpSocket::bind("[::1]:0").await.expect("bind upstream ipv6");
        let upstream_addr = upstream.local_addr().unwrap();
        assert!(upstream_addr.is_ipv6());

        let s_cid: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let c_dcid: [u8; 8] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11];

        let upstream_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (_, relay_ep) = upstream.recv_from(&mut buf).await.unwrap();
            // Reply with ten 1200B datagrams (12,000B total) carrying 8B server SCID = s_cid.
            for i in 0u8..10 {
                let mut resp = make_long_header_initial(&[], &s_cid, 1200);
                resp[1199] = i;
                upstream.send_to(&resp, relay_ep).await.unwrap();
            }
            // Wait for prober's 100B packet echoing s_cid, then send 5 more 1200B datagrams.
            let (n, _) = upstream.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, 100);
            for i in 10u8..15 {
                let mut resp = make_long_header_initial(&[], &s_cid, 1200);
                resp[1199] = i;
                upstream.send_to(&resp, relay_ep).await.unwrap();
            }
        });

        let reply_sock = Arc::new(UdpSocket::bind("[::1]:0").await.expect("bind listener ipv6"));
        let relay = ProbeRelay::new(Some(upstream_addr), reply_sock.clone());
        let prober = UdpSocket::bind("[::1]:0").await.expect("bind prober ipv6");
        let prober_addr = prober.local_addr().unwrap();

        // Prober sends one 1200B stranger Initial.
        let initial = make_long_header_initial(&c_dcid, &[], 1200);
        relay.forward(prober_addr, &initial).await;

        // Prober must receive at most 3,600B (<= 3 * 1200B) initially.
        let mut initial_bytes = 0usize;
        let mut received_seq = Vec::new();
        let mut buf = [0u8; 2048];
        loop {
            match tokio::time::timeout(Duration::from_millis(180), prober.recv_from(&mut buf)).await
            {
                Ok(Ok((n, _))) => {
                    initial_bytes += n;
                    received_seq.push(buf[n - 1]);
                }
                Ok(Err(e)) => panic!("prober recv error: {e}"),
                Err(_) => break,
            }
        }
        assert_eq!(initial_bytes, 3600);
        assert_eq!(received_seq, vec![0, 1, 2]);

        // Prober sends a 100B packet addressed to DCID = s_cid (short header).
        let mut echo = vec![0u8; 100];
        echo[0] = 0x40;
        echo[1..9].copy_from_slice(&s_cid);
        relay.forward(prober_addr, &echo).await;

        // All 7 held datagrams + 5 subsequent datagrams (12 * 1200B = 14,400B) must arrive.
        let mut post_bytes = 0usize;
        while received_seq.len() < 15 {
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), prober.recv_from(&mut buf))
                    .await
                    .expect("timed out waiting for flushed/post-validation packets")
                    .expect("prober recv error");
            post_bytes += n;
            received_seq.push(buf[n - 1]);
        }
        assert_eq!(post_bytes, 12 * 1200);
        assert_eq!(received_seq, (0u8..15).collect::<Vec<_>>());
        upstream_task.await.unwrap();
    }

    #[tokio::test]
    async fn probe_relay_silent_drop_when_fallback_none() {
        let reply_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind listener"));
        let relay = ProbeRelay::new(None, reply_sock);
        let prober = UdpSocket::bind("127.0.0.1:0").await.expect("bind prober");
        let prober_addr = prober.local_addr().unwrap();

        let wrong_psk = [0xeeu8; PSK_SIZE];
        let (_, wrong_flight) =
            QuicClientHandshake::new(wrong_psk, "fallback.example.com", None).unwrap();

        // Random garbage, truncated QUIC Initials, and wrong-PSK Tsubasa Initials.
        let garbage = vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03];
        let truncated = vec![0xc3, 0x00, 0x00, 0x00, 0x01, 0x08, 0xaa, 0xbb];

        relay.forward(prober_addr, &garbage).await;
        relay.forward(prober_addr, &truncated).await;
        for pkt in &wrong_flight {
            relay.forward(prober_addr, pkt).await;
        }

        let mut buf = [0u8; 2048];
        let res = tokio::time::timeout(Duration::from_millis(150), prober.recv_from(&mut buf)).await;
        assert!(res.is_err(), "expected silent drop with 0 bytes sent");
    }

    #[tokio::test]
    async fn shared_probe_relay_routes_per_port_and_shares_flow_cap() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("bind upstream");
        let upstream_addr = upstream.local_addr().unwrap();
        let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind sock_a"));
        let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind sock_b"));
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let (keep_tx, mut keep_rx) = tokio::sync::oneshot::channel::<()>();
        let upstream_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let s_cid: [u8; 8] = [0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28];
            for _ in 0..2 {
                let (_, relay_ep) =
                    tokio::time::timeout(Duration::from_secs(2), upstream.recv_from(&mut buf))
                        .await
                        .expect("upstream recv timeout")
                        .unwrap();
                let resp = make_long_header_initial(&[], &s_cid, 600);
                upstream.send_to(&resp, relay_ep).await.unwrap();
            }
            // Keep upstream socket bound while filling PROBE_MAX_FLOWS so ICMP ECONNREFUSED does not evict flows.
            loop {
                tokio::select! {
                    _ = &mut keep_rx => break,
                    res = upstream.recv_from(&mut buf) => {
                        if res.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let relay = ProbeRelay::new_shared(Some(upstream_addr));
        let prober_a = UdpSocket::bind("127.0.0.1:0").await.expect("bind prober_a");
        let prober_b = UdpSocket::bind("127.0.0.1:0").await.expect("bind prober_b");
        let probe_pkt = make_long_header_initial(&[0xaa; 8], &[], 1200);

        relay
            .forward_with_sock(prober_a.local_addr().unwrap(), &probe_pkt, &sock_a)
            .await;
        relay
            .forward_with_sock(prober_b.local_addr().unwrap(), &probe_pkt, &sock_b)
            .await;

        let mut buf = [0u8; 2048];
        let (na, from_a) =
            tokio::time::timeout(Duration::from_secs(2), prober_a.recv_from(&mut buf))
                .await
                .expect("prober_a reply timeout")
                .unwrap();
        assert_eq!(na, 600);
        assert_eq!(from_a, addr_a, "reply for port A must originate from sock_a");

        let (nb, from_b) =
            tokio::time::timeout(Duration::from_secs(2), prober_b.recv_from(&mut buf))
                .await
                .expect("prober_b reply timeout")
                .unwrap();
        assert_eq!(nb, 600);
        assert_eq!(from_b, addr_b, "reply for port B must originate from sock_b");

        // Fill the single shared PROBE_MAX_FLOWS cap using sock_a, then confirm sock_b cannot add another flow.
        let before = relay.flow_count();
        let remaining = PROBE_MAX_FLOWS.saturating_sub(before);
        for i in 0..remaining {
            let ip = std::net::Ipv4Addr::new(10, 0, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8);
            let port = 20000 + (i % 40000) as u16;
            relay
                .forward_with_sock(SocketAddr::from((ip, port)), &probe_pkt, &sock_a)
                .await;
        }
        assert_eq!(relay.flow_count(), PROBE_MAX_FLOWS);
        let overflow_peer: SocketAddr = "10.9.9.9:33333".parse().unwrap();
        relay
            .forward_with_sock(overflow_peer, &probe_pkt, &sock_b)
            .await;
        assert_eq!(
            relay.flow_count(),
            PROBE_MAX_FLOWS,
            "second port must share the single PROBE_MAX_FLOWS cap"
        );
        let _ = keep_tx.send(());
        upstream_task.await.unwrap();
    }

    #[tokio::test]
    async fn probe_relay_set_fallback_dynamically_activates_forwarding() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.expect("bind upstream");
        let upstream_addr = upstream.local_addr().unwrap();
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind listener"));
        let prober = UdpSocket::bind("127.0.0.1:0").await.expect("bind prober");
        let prober_addr = prober.local_addr().unwrap();
        let probe_pkt = make_long_header_initial(&[0xcc; 8], &[], 1200);

        let relay = ProbeRelay::new_shared(None);
        relay.forward_with_sock(prober_addr, &probe_pkt, &sock).await;
        let mut buf = [0u8; 2048];
        assert!(
            tokio::time::timeout(Duration::from_millis(80), upstream.recv_from(&mut buf))
                .await
                .is_err(),
            "fallback=None must silently drop without forwarding"
        );

        relay.set_fallback(Some(upstream_addr));
        relay.forward_with_sock(prober_addr, &probe_pkt, &sock).await;
        let (n, relay_ep) =
            tokio::time::timeout(Duration::from_secs(2), upstream.recv_from(&mut buf))
                .await
                .expect("expected forwarded packet after set_fallback(Some)")
                .unwrap();
        assert_eq!(n, 1200);
        let s_cid: [u8; 8] = [0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38];
        let resp = make_long_header_initial(&[], &s_cid, 500);
        upstream.send_to(&resp, relay_ep).await.unwrap();
        let (rn, _) = tokio::time::timeout(Duration::from_secs(2), prober.recv_from(&mut buf))
            .await
            .expect("expected reply after dynamic fallback activation")
            .unwrap();
        assert_eq!(rn, 500);

        // Clearing fallback stops new flows from forwarding.
        relay.set_fallback(None);
        let prober2: SocketAddr = "127.0.0.1:44444".parse().unwrap();
        relay.forward_with_sock(prober2, &probe_pkt, &sock).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(80), upstream.recv_from(&mut buf))
                .await
                .is_err(),
            "after set_fallback(None), new flows must be silently dropped"
        );
    }

    #[test]
    fn chrome_158_quic_wire_alignment_chaos_framing_closing_flight_and_per_path_scid() {
        let psk = [0x37u8; PSK_SIZE];
        let peer_addr: SocketAddr = "127.0.0.1:50123".parse().unwrap();
        let caps = Caps::CAP_PQ
            | Caps::CAP_STREAM
            | Caps::CAP_DATAGRAM
            | Caps::CAP_312
            | Caps::CAP_TWO_KEYS
            | Caps::CAP_ELSEWHERE;
        let acceptor = QuicServerAcceptor::new(
            vec![PeerKeyEntry {
                binding_id: "wire-align".to_string(),
                psk,
            }],
            caps,
        );

        let pj = PathJoin {
            sid: 0x1122_3344,
            path: 3,
            back: false,
        };
        let (mut client, flight) =
            QuicClientHandshake::new(psk, "cdn.example.com", Some(pj.clone()))
                .expect("client init");
        assert_eq!(flight.len(), 2);
        assert_eq!(flight[0].len(), QUIC_DATAGRAM_LEN);
        assert_eq!(flight[1].len(), QUIC_DATAGRAM_LEN);

        // 1. Dissect Client Initial wire header protection, PN widths, and QuicChaosProtector framing.
        let hdr0 = parse_long_header_ids(&flight[0]).expect("hdr0");
        let keys = QuicInitialKeys::derive(hdr0.dcid).expect("initial keys");
        let inspect_raw_initial = |dgram: &[u8], kp: &QuicPacketKeys| -> (u8, u64, usize, usize, Vec<(usize, usize)>) {
            let h = parse_long_header_ids(dgram).unwrap();
            let (tok_len, n1) = decode_varint(&dgram[h.after_scid..]).unwrap();
            let mut p = h.after_scid + n1 + tok_len as usize;
            let (len_val, n2) = decode_varint(&dgram[p..]).unwrap();
            p += n2;
            let pn_off = p;
            let mask = aes128_hp_mask(&kp.hp, &dgram[pn_off + 4..pn_off + 20]);
            let first = dgram[0] ^ (mask[0] & 0x0f);
            let pn_len = ((first & 0x03) as usize) + 1;
            let mut aad = Vec::with_capacity(pn_off + pn_len);
            aad.push(first);
            aad.extend_from_slice(&dgram[1..pn_off]);
            let mut pn = 0u64;
            for i in 0..pn_len {
                let b = dgram[pn_off + i] ^ mask[1 + i];
                aad.push(b);
                pn = (pn << 8) | u64::from(b);
            }
            let nonce = kp.nonce_for_pn(pn);
            let plain = kp
                .aead
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &dgram[pn_off + pn_len..pn_off + len_val as usize],
                        aad: &aad,
                    },
                )
                .expect("decrypt initial");
            let mut pos = 0usize;
            let mut pings = 0usize;
            let mut cryptos = Vec::new();
            while pos < plain.len() {
                let ft = plain[pos];
                pos += 1;
                match ft {
                    0x00 => {}
                    0x01 => pings += 1,
                    0x02 => {
                        for _ in 0..4 {
                            let (_, n) = decode_varint(&plain[pos..]).unwrap();
                            pos += n;
                        }
                    }
                    0x06 => {
                        let (off, n_off) = decode_varint(&plain[pos..]).unwrap();
                        pos += n_off;
                        let (clen, n_len) = decode_varint(&plain[pos..]).unwrap();
                        pos += n_len + clen as usize;
                        cryptos.push((off as usize, clen as usize));
                    }
                    other => panic!("unexpected Initial frame 0x{other:02x}"),
                }
            }
            (first, pn, pn_len, pings, cryptos)
        };

        let (f0, pn0, pn_len0, pings0, cryptos0) = inspect_raw_initial(&flight[0], &keys.client);
        let (f1, pn1, pn_len1, pings1, cryptos1) = inspect_raw_initial(&flight[1], &keys.client);
        assert_eq!((f0, pn0, pn_len0), (0xc0, 1, 1), "Chrome pkt 1 must be pn=1 with 1B PN (0xc0)");
        assert_eq!((f1, pn1, pn_len1), (0xc1, 2, 2), "Chrome pkt 2 must be pn=2 with 2B PN (0xc1)");
        assert!(pings0 >= 2 && pings1 >= 2, "QuicChaosProtector must inject >=2 PING frames per pkt");
        assert!(cryptos0.len() >= 3 && cryptos1.len() >= 2, "QuicChaosProtector must split CRYPTO runs");
        assert!(cryptos0.iter().any(|&(off, len)| off == 0 && len <= 86), "pkt 1 must carry front 55..=86 split");

        // 2. Reassemble ClientHello and verify exact Chrome 158 extension set, shuffling, and QUIC TPs.
        let parse_ch_ext_types = |fl: &[Vec<u8>]| -> (Vec<u16>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
            let h = parse_long_header_ids(&fl[0]).unwrap();
            let k = QuicInitialKeys::derive(h.dcid).unwrap();
            let mut reasm = CryptoReassembler::new();
            for pkt in fl {
                let op = open_initial_packet(&k.client, pkt, None).unwrap();
                for (off, data) in parse_initial_crypto_frames(&op.payload).unwrap() {
                    reasm.push(off, data).unwrap();
                }
            }
            let msg = reasm.take_tls_message(TLS_MSG_CLIENT_HELLO).unwrap().unwrap();
            let body = &msg[4..];
            let mut pos = 34;
            pos += 1 + body[pos] as usize;
            pos += 2 + u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 1 + body[pos] as usize;
            let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            pos += 2;
            let exts_end = pos + exts_len;
            let mut types = Vec::new();
            let mut sig_ext = Vec::new();
            let mut alps_ext = Vec::new();
            let mut trust_ext = Vec::new();
            let mut tp_ext = Vec::new();
            while pos < exts_end {
                let et = u16::from_be_bytes([body[pos], body[pos + 1]]);
                let el = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
                let eb = body[pos + 4..pos + 4 + el].to_vec();
                pos += 4 + el;
                types.push(et);
                match et {
                    0x000d => sig_ext = eb,
                    0x44cd => alps_ext = eb,
                    0xca34 => trust_ext = eb,
                    0x0039 => tp_ext = eb,
                    _ => {}
                }
            }
            (types, sig_ext, alps_ext, trust_ext, tp_ext)
        };

        let (ext_order_0, sig_ext, alps_ext, trust_ext, tp_ext) = parse_ch_ext_types(&flight);
        let mut sorted_exts = ext_order_0.clone();
        sorted_exts.sort_unstable();
        assert_eq!(
            sorted_exts,
            vec![
                0x0000, 0x000a, 0x000d, 0x0010, 0x001b, 0x002b, 0x002d, 0x0033, 0x0039, 0x44cd,
                0xca34, 0xfe0d
            ],
            "must match exact 12 Chrome 158 QUIC ClientHello extensions (no TCP-only 0x0017/0xff01/0x0005)"
        );
        assert_eq!(alps_ext, vec![0x00, 0x03, 0x02, b'h', b'3']);
        assert_eq!(trust_ext.len(), 186);
        assert_eq!(
            sig_ext,
            vec![
                0x00, 0x12, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01,
                0x08, 0x06, 0x06, 0x01, 0x02, 0x01
            ]
        );

        // Verify extension order is shuffled across handshakes.
        let mut saw_different_order = false;
        for _ in 0..6 {
            let (_, fl_other) = QuicClientHandshake::new(psk, "cdn.example.com", None).unwrap();
            let (ord_other, _, _, _, _) = parse_ch_ext_types(&fl_other);
            if ord_other != ext_order_0 {
                saw_different_order = true;
                break;
            }
        }
        assert!(saw_different_order, "Chrome ClientHello extension order must be randomized");

        // Verify Chrome 158 QUIC transport parameters.
        let mut tp_pos = 0usize;
        let mut tp_map = HashMap::new();
        let mut grease_tp_count = 0usize;
        while tp_pos < tp_ext.len() {
            let (id, n1) = decode_varint(&tp_ext[tp_pos..]).unwrap();
            tp_pos += n1;
            let (vlen, n2) = decode_varint(&tp_ext[tp_pos..]).unwrap();
            tp_pos += n2;
            let val = tp_ext[tp_pos..tp_pos + vlen as usize].to_vec();
            tp_pos += vlen as usize;
            if id >= 27 && (id - 27) % 31 == 0 {
                assert!(val.len() <= 15);
                grease_tp_count += 1;
            } else {
                tp_map.insert(id, val);
            }
        }
        assert_eq!(grease_tp_count, 1, "expected 1 RFC 9000 31*N+27 GREASE transport parameter");
        assert_eq!(tp_map.get(&0x03).map(Vec::as_slice), Some(&[0x45, 0xc0][..])); // 1472
        assert_eq!(tp_map.get(&0x09).map(Vec::as_slice), Some(&[0x40, 0x67][..])); // 103
        assert_eq!(tp_map.get(&0x20).map(Vec::as_slice), Some(&[0x80, 0x01, 0x00, 0x00][..])); // 65536
        assert_eq!(tp_map.get(&0x3128).map(Vec::as_slice), Some(&b"ORIG"[..]));
        assert_eq!(tp_map.get(&0x11).map(Vec::len), Some(12)); // version_information

        // 3. Feed flight to server with existing session check for PathJoin(path=3).
        assert!(matches!(
            acceptor.accept_with_path_check(peer_addr, &flight[0], &[8443], |_, sid| sid == 0x1122_3344),
            AcceptOutcome::Pending
        ));
        let (bid, srv_sess, got_pj, srv_reply) = match acceptor.accept_with_path_check(
            peer_addr,
            &flight[1],
            &[8443],
            |_, sid| sid == 0x1122_3344,
        ) {
            AcceptOutcome::Accepted(b, s, p, r) => (b, s, p, r),
            _ => panic!("expected Accepted"),
        };
        assert_eq!(bid, "wire-align");
        assert_eq!(got_pj, Some(pj));
        assert_eq!(srv_sess.id(), 0x1122_3344);
        assert_eq!(srv_reply.len(), 2);

        // Verify Server Initial: 1B PN (0xc0, pn=0), per-flow unlinkable SCID for (sid, path=3), ACK[1..2].
        let srv_hdr0 = parse_long_header_ids(&srv_reply[0]).unwrap();
        assert_eq!(srv_hdr0.scid.len(), SERVER_SCID_LEN);
        let issued_path3_scid: [u8; 8] = srv_hdr0.scid.try_into().unwrap();
        let s_shaper_verify = QuicDataShaper::new(&psk, false, false);
        assert!(
            s_shaper_verify.known_cid(&issued_path3_scid, 0x1122_3344, 3),
            "PathJoin SCID must validate as flow CID for (sid, path=3)"
        );
        assert!(
            !s_shaper_verify.known_cid(&issued_path3_scid, 0x1122_3344, 0),
            "PathJoin SCID for path=3 must not validate for path=0"
        );
        let (sf0, spn0, spn_len0, _, _) = inspect_raw_initial(&srv_reply[0], &keys.server);
        assert_eq!((sf0, spn0, spn_len0), (0xc0, 0, 1), "Server Initial must use pn=0 with 1B PN");
        let srv_opened = open_initial_packet(&keys.server, &srv_reply[0], None).unwrap();
        assert_eq!(
            &srv_opened.payload[..5],
            &[0x02, 0x02, 0x00, 0x00, 0x01],
            "Server Initial ACK must acknowledge client packets [1..2] (first_ack_range=1)"
        );

        // Verify Server Handshake: 4B PN (0xe3, pn=0) and masked 64B helloTail at end.
        let srv_sh_frames = parse_initial_crypto_frames(&srv_opened.payload).unwrap();
        let sh_bytes = srv_sh_frames[0].1;
        let parsed_sh = parse_server_hello(sh_bytes, &[]).unwrap();
        let hp_key = derive_handshake_hp_key(&psk, &client.eph_c, &parsed_sh.eph_s).unwrap();
        let hp_cipher = Aes128::new_from_slice(&hp_key).unwrap();
        let hs_hdr = parse_long_header_ids(&srv_reply[1]).unwrap();
        let (_, hs_len_var) = decode_varint(&srv_reply[1][hs_hdr.after_scid..]).unwrap();
        let hs_pn_off = hs_hdr.after_scid + hs_len_var;
        let hs_mask = aes128_hp_mask(&hp_cipher, &srv_reply[1][hs_pn_off + 4..hs_pn_off + 20]);
        assert_eq!(srv_reply[1][0] ^ (hs_mask[0] & 0x0f), 0xe3);
        let mut hs_pn_bytes = [0u8; 4];
        for i in 0..4 {
            hs_pn_bytes[i] = srv_reply[1][hs_pn_off + i] ^ hs_mask[1 + i];
        }
        assert_eq!(u32::from_be_bytes(hs_pn_bytes), 0, "Server Handshake reply must use pn=0");
        let mut tail_info = b"tsubasa hello tail|".to_vec();
        tail_info.extend_from_slice(&client.eph_c);
        let mut tail_mask = [0u8; 64];
        hkdf_expand_sha256(&psk, &tail_info, &mut tail_mask).unwrap();
        let mut unmasked_tail = [0u8; 64];
        for i in 0..64 {
            unmasked_tail[i] = srv_reply[1][QUIC_DATAGRAM_LEN - 64 + i] ^ tail_mask[i];
        }
        assert_eq!(&unmasked_tail[..], &sh_bytes[sh_bytes.len() - 64..]);

        // 4. Client completes handshake, emits Chrome 159 3-datagram closing_flight (1250B, 39B, 73B),
        // and server silently absorbs closing_flight + re-answers resent ClientHello with Repeat!
        assert!(client.receive_with_meta(&srv_reply[0]).unwrap().is_none());
        let (cli_sess, meta) = client
            .receive_with_meta(&srv_reply[1])
            .unwrap()
            .expect("client session ready");
        assert!(meta.here);
        assert_eq!(cli_sess.id(), 0x1122_3344);
        assert_eq!(client.server_scid(), Some(issued_path3_scid));
        assert!(!cli_sess.has(Caps::CAP_312));
        assert!(!cli_sess.has(Caps::CAP_BACK));
        assert!(!cli_sess.has(Caps::CAP_ELSEWHERE));

        let closing = client.closing_flight().expect("closing flight");
        assert_eq!(
            closing.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![1250, 39, 73],
            "Chrome 159 SecondFlight must emit [1250B Initial ACK, 39B Handshake ACK, 73B Handshake Finished]"
        );
        for (idx, dg) in closing.iter().enumerate() {
            let h = parse_long_header_ids(dg).expect("closing long header");
            assert_eq!(h.dcid, &issued_path3_scid[..], "closing pkt {idx} must target server_scid");
            assert!(
                matches!(acceptor.accept(peer_addr, dg), AcceptOutcome::Pending),
                "server must absorb client closing flight pkt {idx} without leaking to Stranger/ProbeRelay"
            );
        }

        // Simulate lost server reply -> client resends ClientHello after >=100ms gap -> Repeat!
        std::thread::sleep(Duration::from_millis(115));
        let resent = client.resend().expect("client resend");
        match acceptor.accept(peer_addr, &resent[0]) {
            AcceptOutcome::Repeat(dgrams) => {
                assert_eq!(dgrams, srv_reply, "server must re-emit cached reply on resent flight");
            }
            other => panic!(
                "expected AcceptOutcome::Repeat on resent flight, got {}",
                match other {
                    AcceptOutcome::Accepted(..) => "Accepted",
                    AcceptOutcome::Repeat(_) => "Repeat",
                    AcceptOutcome::Pending => "Pending",
                    AcceptOutcome::Stranger(_) => "Stranger",
                }
            ),
        }

        // 5. Verify QuicDataShaper exact mask offset (mask[0..inner] + 0x40 | (mask[inner] & 0x1f)).
        let short_hdr = cli_sess.has(Caps::CAP_312);
        let hdr_sz = cli_sess.header_len();
        let shaper_c = QuicDataShaper::new(&psk, true, short_hdr);
        shaper_c.set_path_cid(3, issued_path3_scid);
        let (raw_pkt, _) = cli_sess.seal_path(3, false, &[TYPE_DATA, 1, 2, 3]);
        let wire_pkt = shaper_c.wrap(&raw_pkt).unwrap();
        assert_eq!(wire_pkt[0] & 0xe0, 0x40, "spin bit (0x20) must be 0 and fixed bit (0x40) must be 1");
        assert_eq!(&wire_pkt[1..9], &issued_path3_scid[..]);
        let mut hp_data_key = [0u8; 16];
        hkdf_expand_sha256(&psk, DATA_HP_INFO, &mut hp_data_key).unwrap();
        let data_hp = Aes128::new_from_slice(&hp_data_key).unwrap();
        let expected_mask = aes128_hp_mask(&data_hp, &raw_pkt[hdr_sz..hdr_sz + 16]);
        assert_eq!(wire_pkt[0], 0x40 | (expected_mask[hdr_sz] & 0x1f));
        for i in 0..hdr_sz {
            assert_eq!(wire_pkt[9 + i], raw_pkt[i] ^ expected_mask[i]);
        }

        // 6. Verify dynamic server QUIC flight sizing profile [1250, 1200, 420].
        acceptor.set_flight_profile(vec![1250, 1200, 420]);
        let (mut cli_prof, fl_prof) =
            QuicClientHandshake::new(psk, "cdn.example.com", None).unwrap();
        assert!(matches!(
            acceptor.accept(peer_addr, &fl_prof[0]),
            AcceptOutcome::Pending
        ));
        let shaped_reply = match acceptor.accept(peer_addr, &fl_prof[1]) {
            AcceptOutcome::Accepted(_, _, _, r) => r,
            _ => panic!("expected Accepted with custom flight profile"),
        };
        assert_eq!(
            shaped_reply.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![1250, 1200, 420],
            "server QUIC flight must match learned origin profile [1250, 1200, 420]"
        );
        // Deliver out-of-order [extra 420B Handshake, 1200B Handshake, 1250B Initial] -> completes!
        assert!(cli_prof.receive(&shaped_reply[2]).unwrap().is_none());
        assert!(cli_prof.receive(&shaped_reply[1]).unwrap().is_none());
        assert!(cli_prof.receive(&shaped_reply[0]).unwrap().is_some());

        // 7. Verify 2-Initial split profile [1200, 1200, 420] emits 3 packets [1200, 1200, 420] (not 4!).
        acceptor.set_flight_profile(vec![1200, 1200, 420]);
        let (mut cli_split, fl_split) =
            QuicClientHandshake::new(psk, "cdn.example.com", None).unwrap();
        assert!(matches!(
            acceptor.accept(peer_addr, &fl_split[0]),
            AcceptOutcome::Pending
        ));
        let split_reply = match acceptor.accept(peer_addr, &fl_split[1]) {
            AcceptOutcome::Accepted(_, _, _, r) => r,
            _ => panic!("expected Accepted with [1200, 1200, 420] flight profile"),
        };
        assert_eq!(
            split_reply.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![1200, 1200, 420],
            "2-Initial split profile [1200, 1200, 420] must emit 3 packets [1200, 1200, 420], not 4"
        );
        assert!(cli_split.receive(&split_reply[0]).unwrap().is_none());
        assert!(cli_split.receive(&split_reply[1]).unwrap().is_none());
        assert!(cli_split.receive(&split_reply[2]).unwrap().is_some());
    }

    #[tokio::test]
    async fn probe_relay_drops_non_quic_garbage_caps_cids_and_acceptor_caches_not_ours_dcid() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay = ProbeRelay::new_shared(Some(upstream_addr));
        let scanner: SocketAddr = "127.0.0.1:59999".parse().unwrap();

        // 1. Non-QUIC garbage and <1200B Initials from unknown peer must open 0 flows & send 0 bytes.
        relay
            .forward_with_sock(scanner, &[0xde, 0xad, 0xbe, 0xef], &sock)
            .await;
        let short_init = make_long_header_initial(&[0xaa; 8], &[], 1199);
        relay.forward_with_sock(scanner, &short_init, &sock).await;
        assert_eq!(relay.flow_count(), 0);
        assert!(!relay.has_peer(scanner));

        // 2. Valid >=1200B QUIC Long Header opens flow; prober_cids is capped at PROBE_MAX_CIDS = 4.
        for i in 0..8u8 {
            let init = make_long_header_initial(&[i + 1; 8], &[i + 0x80; 8], 1200);
            relay.forward_with_sock(scanner, &init, &sock).await;
        }
        assert!(relay.has_peer(scanner));
        {
            let flows = relay.flows.lock().unwrap();
            let flow = flows.values().next().unwrap();
            assert_eq!(flow.prober_cids.len(), PROBE_MAX_CIDS);
        }

        // 3. QuicServerAcceptor caches `not_ours` DCID for 10s so prober retransmits forward immediately!
        let psk = [0x91u8; PSK_SIZE];
        let wrong_psk = [0x19u8; PSK_SIZE];
        let acceptor = QuicServerAcceptor::new(
            vec![PeerKeyEntry {
                binding_id: "b".to_string(),
                psk,
            }],
            DEFAULT_CLIENT_CAPS,
        );
        let (mut prober_hs, prober_flight) =
            QuicClientHandshake::new(wrong_psk, "cdn.example.com", None).unwrap();
        assert!(matches!(
            acceptor.accept(scanner, &prober_flight[0]),
            AcceptOutcome::Pending
        ));
        assert!(matches!(
            acceptor.accept(scanner, &prober_flight[1]),
            AcceptOutcome::Stranger(_)
        ));
        // Retransmission of packet 0 with the same DCID must NOT return Pending (re-held);
        // it must immediately return Stranger([resent[0]])!
        let resent = prober_hs.resend().unwrap();
        match acceptor.accept(scanner, &resent[0]) {
            AcceptOutcome::Stranger(dgs) => assert_eq!(dgs.len(), 1),
            _ => panic!("cached not_ours DCID retransmission must forward immediately as Stranger"),
        }
    }
}
