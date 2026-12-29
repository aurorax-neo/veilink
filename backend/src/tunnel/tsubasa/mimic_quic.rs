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
const MAX_PENDING_FLIGHTS: usize = 1024;
const MAX_PENDING_FLIGHT_DGRAMS: usize = 8;
const MAX_PENDING_FLIGHT_RAW_BYTES: usize = 12 * 1024;
const MAX_PENDING_CLIENT_HS: usize = 4;
const MAX_CANDIDATE_SERVER_HELLOS: usize = 4;
const MAX_FLOW_SERVER_CIDS: usize = 16;
const MAX_FLOW_PROBER_CIDS: usize = 32;
const PN_LEN: usize = 4;
const CLIENT_DCID_LEN: usize = 8;
const SERVER_SCID_LEN: usize = 8;
const DATA_OVERHEAD_C2S: usize = 9;
const DATA_OVERHEAD_S2C: usize = 1;

const TLS_MSG_CLIENT_HELLO: u8 = 0x01;
const TLS_MSG_SERVER_HELLO: u8 = 0x02;
const TLS_CIPHER_AES_128_GCM_SHA256: u16 = 0x1301;
const TLS_CIPHER_AES_256_GCM_SHA384: u16 = 0x1302;
const TLS_CIPHER_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
const TLS_EXT_SERVER_NAME: u16 = 0x0000;
const TLS_EXT_STATUS_REQUEST: u16 = 0x0005;
const TLS_EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const TLS_EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const TLS_EXT_ALPN: u16 = 0x0010;
const TLS_EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const TLS_EXT_COMPRESS_CERTIFICATE: u16 = 0x001b;
const TLS_EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const TLS_EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
const TLS_EXT_KEY_SHARE: u16 = 0x0033;
const TLS_EXT_QUIC_TRANSPORT_PARAMS: u16 = 0x0039;
const TLS_EXT_ECH: u16 = 0xfe0d;
const TLS_EXT_RENEGOTIATION_INFO: u16 = 0xff01;
const GROUP_X25519: u16 = 0x001d;
const GROUP_SECP256R1: u16 = 0x0017;
const GROUP_SECP384R1: u16 = 0x0018;
const GROUP_X25519_MLKEM768: u16 = 0x11ec;
const HYBRID_CLIENT_SHARE_LEN: usize = MLKEM768_EK_LEN + 32; // 1216
const HYBRID_SERVER_SHARE_LEN: usize = MLKEM768_CT_LEN + 32; // 1120

const DEFAULT_CLIENT_CAPS: Caps = Caps::CAP_PQ
    .union(Caps::CAP_STREAM)
    .union(Caps::CAP_DATAGRAM)
    .union(Caps::CAP_310)
    .union(Caps::CAP_BACK)
    .union(Caps::CAP_312);

const HANDSHAKE_HP_INFO_PREFIX: &[u8] = b"tsubasa handshake hp|";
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

fn initial_header_prefix_len(dcid_len: usize, scid_len: usize) -> usize {
    // first(1) + version(4) + dcid_len(1) + dcid + scid_len(1) + scid + token_len(1) + len_varint(2) + pn(4)
    1 + 4 + 1 + dcid_len + 1 + scid_len + 1 + 2 + PN_LEN
}

fn seal_initial_packet(
    keys: &QuicPacketKeys,
    dcid: &[u8],
    scid: &[u8],
    pn: u64,
    frames: &[u8],
) -> Result<Vec<u8>, String> {
    if dcid.len() > 20 || scid.len() > 20 {
        return Err("QUIC connection ID too long".to_string());
    }
    let hdr_len = initial_header_prefix_len(dcid.len(), scid.len());
    let payload_budget = QUIC_DATAGRAM_LEN
        .checked_sub(hdr_len + TAG_SIZE)
        .ok_or_else(|| "QUIC Initial header exceeds datagram size".to_string())?;
    if frames.len() > payload_budget {
        return Err("QUIC Initial payload exceeds 1250B budget".to_string());
    }

    let mut plain = Vec::with_capacity(payload_budget);
    plain.extend_from_slice(frames);
    plain.resize(payload_budget, 0x00); // PADDING frames to exact 1250B

    let length_field = (PN_LEN + plain.len() + TAG_SIZE) as u16;
    let mut pkt = Vec::with_capacity(QUIC_DATAGRAM_LEN);
    pkt.push(0xc3); // Long header, fixed=1, type=Initial(0), reserved=0, pn_len=4(3)
    pkt.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    pkt.push(dcid.len() as u8);
    pkt.extend_from_slice(dcid);
    pkt.push(scid.len() as u8);
    pkt.extend_from_slice(scid);
    pkt.push(0x00); // token length = 0
    encode_varint_2b(length_field, &mut pkt)?;
    let pn_off = pkt.len();
    pkt.extend_from_slice(&(pn as u32).to_be_bytes());

    let nonce = keys.nonce_for_pn(pn);
    let ct = keys
        .aead
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: &pkt,
            },
        )
        .map_err(|_| "QUIC Initial AEAD encrypt failed".to_string())?;
    pkt.extend_from_slice(&ct);
    debug_assert_eq!(pkt.len(), QUIC_DATAGRAM_LEN);

    let mask = aes128_hp_mask(&keys.hp, &pkt[pn_off + 4..pn_off + 20]);
    pkt[0] ^= mask[0] & 0x0f;
    for i in 0..PN_LEN {
        pkt[pn_off + i] ^= mask[1 + i];
    }
    Ok(pkt)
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

fn push_tp(out: &mut Vec<u8>, id: u64, value: u64) {
    encode_varint(id, out);
    encode_varint(varint_len(value) as u64, out);
    encode_varint(value, out);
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

    let mut exts = Vec::with_capacity(1700);

    // 1. server_name (0x0000)
    let mut sni = Vec::with_capacity(5 + server_name.len());
    sni.extend_from_slice(&((server_name.len() + 3) as u16).to_be_bytes());
    sni.push(0x00);
    sni.extend_from_slice(&(server_name.len() as u16).to_be_bytes());
    sni.extend_from_slice(server_name.as_bytes());
    push_ext(&mut exts, TLS_EXT_SERVER_NAME, &sni);

    // 2. extended_master_secret (0x0017)
    push_ext(&mut exts, TLS_EXT_EXTENDED_MASTER_SECRET, &[]);

    // 3. renegotiation_info (0xff01)
    push_ext(&mut exts, TLS_EXT_RENEGOTIATION_INFO, &[0x00]);

    // 4. supported_groups (0x000a)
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
    push_ext(&mut exts, TLS_EXT_SUPPORTED_GROUPS, &groups);

    // 5. ALPN (0x0010): "h3"
    push_ext(&mut exts, TLS_EXT_ALPN, &[0x00, 0x03, 0x02, b'h', b'3']);

    // 6. status_request (0x0005)
    push_ext(
        &mut exts,
        TLS_EXT_STATUS_REQUEST,
        &[0x01, 0x00, 0x00, 0x00, 0x00],
    );

    // 7. signature_algorithms (0x000d)
    let sig_algs: [u16; 8] = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
    ];
    let mut sig_buf = Vec::with_capacity(2 + sig_algs.len() * 2);
    sig_buf.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
    for s in sig_algs {
        sig_buf.extend_from_slice(&s.to_be_bytes());
    }
    push_ext(&mut exts, TLS_EXT_SIGNATURE_ALGORITHMS, &sig_buf);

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
    push_ext(&mut exts, TLS_EXT_KEY_SHARE, &ks);

    // 9. psk_key_exchange_modes (0x002d)
    push_ext(&mut exts, TLS_EXT_PSK_KEY_EXCHANGE_MODES, &[0x01, 0x01]);

    // 10. supported_versions (0x002b): TLS 1.3
    push_ext(&mut exts, TLS_EXT_SUPPORTED_VERSIONS, &[0x02, 0x03, 0x04]);

    // 11. compress_certificate (0x001b): brotli
    push_ext(&mut exts, TLS_EXT_COMPRESS_CERTIFICATE, &[0x02, 0x00, 0x02]);

    // 12. quic_transport_parameters (0x0039)
    let mut tp = Vec::with_capacity(64);
    push_tp(&mut tp, 0x01, 30_000); // max_idle_timeout
    push_tp(&mut tp, 0x04, 15_728_640); // initial_max_data
    push_tp(&mut tp, 0x05, 6_291_456); // initial_max_stream_data_bidi_local
    push_tp(&mut tp, 0x06, 6_291_456); // initial_max_stream_data_bidi_remote
    push_tp(&mut tp, 0x07, 6_291_456); // initial_max_stream_data_uni
    push_tp(&mut tp, 0x08, 100); // initial_max_streams_bidi
    push_tp(&mut tp, 0x09, 100); // initial_max_streams_uni
    push_tp(&mut tp, 0x20, 65_535); // max_datagram_frame_size
    // initial_source_connection_id (0x0f)
    encode_varint(0x0f, &mut tp);
    encode_varint(client_scid.len() as u64, &mut tp);
    tp.extend_from_slice(client_scid);
    push_ext(&mut exts, TLS_EXT_QUIC_TRANSPORT_PARAMS, &tp);

    // 13. outer encrypted_client_hello (0xfe0d)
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
    push_ext(&mut exts, TLS_EXT_ECH, &ech);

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
    if cs_len == 0 || cs_len % 2 != 0 || pos + cs_len + 1 > body.len() {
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
                if 42 + payload_len != ext.len() || payload_len < NONCE_SIZE + 40 {
                    return None;
                }
                ech_payload = Some(&ext[42..]);
            }
            _ => {}
        }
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
            TLS_EXT_KEY_SHARE => {
                if ext.len() == 4 + HYBRID_SERVER_SHARE_LEN {
                    let group = u16::from_be_bytes([ext[0], ext[1]]);
                    let klen = u16::from_be_bytes([ext[2], ext[3]]) as usize;
                    if group == GROUP_X25519_MLKEM768 && klen == HYBRID_SERVER_SHARE_LEN {
                        let kem_cipher = ext[4..4 + MLKEM768_CT_LEN].to_vec();
                        let eph_s: [u8; 32] = ext[4 + MLKEM768_CT_LEN..].try_into().ok()?;
                        share = Some((kem_cipher, eph_s));
                    }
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

fn split_client_hello_initial_flight(
    keys: &QuicPacketKeys,
    dcid: &[u8],
    scid: &[u8],
    client_hello: &[u8],
    first_pn: u64,
) -> Result<Vec<Vec<u8>>, String> {
    let hdr_len = initial_header_prefix_len(dcid.len(), scid.len());
    let payload_budget = QUIC_DATAGRAM_LEN
        .checked_sub(hdr_len + TAG_SIZE)
        .ok_or_else(|| "QUIC Initial header too large".to_string())?;
    // First CRYPTO header: type(1) + offset=0(1) + len(2) = 4 bytes.
    let max_chunk0 = payload_budget
        .checked_sub(4)
        .ok_or_else(|| "QUIC Initial payload too small".to_string())?;
    let len0 = max_chunk0.min(client_hello.len());
    let rem = client_hello.len() - len0;
    // Second CRYPTO header: type(1) + offset(<=2) + len(<=2) = 5 bytes max.
    let max_chunk1 = payload_budget.saturating_sub(1 + varint_len(len0 as u64) + varint_len(rem as u64));
    if rem > max_chunk1 {
        return Err("ClientHello does not fit in two 1250B QUIC Initial datagrams".to_string());
    }

    let mut f0 = Vec::with_capacity(4 + len0);
    encode_crypto_frame(0, &client_hello[..len0], &mut f0);
    let pkt0 = seal_initial_packet(keys, dcid, scid, first_pn, &f0)?;

    let mut f1 = Vec::with_capacity(5 + rem);
    encode_crypto_frame(len0, &client_hello[len0..], &mut f1);
    let pkt1 = seal_initial_packet(keys, dcid, scid, first_pn + 1, &f1)?;

    Ok(vec![pkt0, pkt1])
}

fn seal_handshake_reply_packet(
    psk: &[u8; PSK_SIZE],
    eph_c: &[u8; 32],
    dcid: &[u8],
    scid: &[u8],
    pn: u64,
    reply: &HybridReply,
) -> Result<Vec<u8>, String> {
    let hdr_len = 1 + 4 + 1 + dcid.len() + 1 + scid.len() + 2 + PN_LEN;
    let body_len = QUIC_DATAGRAM_LEN
        .checked_sub(hdr_len)
        .ok_or_else(|| "QUIC Handshake header too large".to_string())?;
    let inner_len = NONCE_SIZE
        .checked_add(reply.sealed.len())
        .ok_or_else(|| "HybridReply overflow".to_string())?;
    if inner_len > u16::MAX as usize || 2 + inner_len > body_len {
        return Err("HybridReply exceeds 1250B Handshake datagram".to_string());
    }

    let mut pkt = Vec::with_capacity(QUIC_DATAGRAM_LEN);
    pkt.push(0xe3); // Long header, fixed=1, type=Handshake(2), reserved=0, pn_len=4(3)
    pkt.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    pkt.push(dcid.len() as u8);
    pkt.extend_from_slice(dcid);
    pkt.push(scid.len() as u8);
    pkt.extend_from_slice(scid);
    encode_varint_2b((PN_LEN + body_len) as u16, &mut pkt)?;
    let pn_off = pkt.len();
    pkt.extend_from_slice(&(pn as u32).to_be_bytes());

    pkt.extend_from_slice(&(inner_len as u16).to_be_bytes());
    pkt.extend_from_slice(&reply.nonce);
    pkt.extend_from_slice(&reply.sealed);
    let chaff_start = pkt.len();
    pkt.resize(QUIC_DATAGRAM_LEN, 0);
    rand::rng().fill_bytes(&mut pkt[chaff_start..]);

    let mut hp_key = derive_handshake_hp_key(psk, eph_c, &reply.x25519)?;
    let cipher = Aes128::new_from_slice(&hp_key).map_err(|_| "invalid HP key".to_string())?;
    zeroize_bytes(&mut hp_key);
    let mask = aes128_hp_mask(&cipher, &pkt[pn_off + 4..pn_off + 20]);
    pkt[0] ^= mask[0] & 0x0f;
    for i in 0..PN_LEN {
        pkt[pn_off + i] ^= mask[1 + i];
    }
    Ok(pkt)
}

fn open_handshake_reply_packet(
    psk: &[u8; PSK_SIZE],
    eph_c: &[u8; 32],
    expected_dcid: &[u8],
    expected_scid: &[u8],
    sh: &ParsedServerHello,
    dgram: &[u8],
) -> Option<HybridReply> {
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
        || length_usize < PN_LEN + 2 + NONCE_SIZE + TAG_SIZE
    {
        return None;
    }

    let mut hp_key = derive_handshake_hp_key(psk, eph_c, &sh.eph_s).ok()?;
    let cipher = Aes128::new_from_slice(&hp_key).ok()?;
    zeroize_bytes(&mut hp_key);
    let mask = aes128_hp_mask(&cipher, &dgram[pn_off + 4..pn_off + 20]);
    let first_byte = dgram[0] ^ (mask[0] & 0x0f);
    if (first_byte & 0x0f) != 0x03 {
        return None;
    }

    let body = &dgram[pn_off + PN_LEN..pkt_end];
    let inner_len = u16::from_be_bytes([body[0], body[1]]) as usize;
    if inner_len < NONCE_SIZE + TAG_SIZE || 2 + inner_len > body.len() {
        return None;
    }
    let nonce: [u8; NONCE_SIZE] = body[2..2 + NONCE_SIZE].try_into().ok()?;
    let sealed = body[2 + NONCE_SIZE..2 + inner_len].to_vec();
    Some(HybridReply {
        x25519: sh.eph_s,
        kem_cipher: sh.kem_cipher.clone(),
        nonce,
        sealed,
    })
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
    next_pn: u64,
    server_initial_flights: VecDeque<ServerInitialFlight>,
    server_candidates: VecDeque<ServerHelloCandidate>,
    pending_handshake: VecDeque<Vec<u8>>,
    completed: bool,
}

impl Drop for QuicClientHandshake {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.psk);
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

        let flight =
            split_client_hello_initial_flight(&initial_keys.client, &initial_dcid, &[], &client_hello, 0)?;
        let state = Self {
            psk,
            initiator,
            eph_c,
            initial_dcid,
            initial_keys,
            client_hello,
            next_pn: 2,
            server_initial_flights: VecDeque::new(),
            server_candidates: VecDeque::new(),
            pending_handshake: VecDeque::new(),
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
        )?;
        self.next_pn = self.next_pn.saturating_add(flight.len() as u64);
        Ok(flight)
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
        for cand in &self.server_candidates {
            let Some(reply) = open_handshake_reply_packet(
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
                self.completed = true;
                self.pending_handshake.clear();
                self.server_candidates.clear();
                self.server_initial_flights.clear();
                return Some(done);
            }
        }
        None
    }
}

pub enum AcceptOutcome {
    Accepted(String, Session, Option<PathJoin>, Vec<Vec<u8>>),
    Pending,
    Stranger(Vec<Vec<u8>>),
}

struct PendingFlight {
    created_at: Instant,
    client_scid: Vec<u8>,
    largest_pn: Option<u64>,
    reassembler: CryptoReassembler,
    raw_dgrams: Vec<Vec<u8>>,
    raw_bytes: usize,
}

impl PendingFlight {
    fn take_with(mut self, current: &[u8]) -> Vec<Vec<u8>> {
        self.raw_dgrams.push(current.to_vec());
        self.raw_dgrams
    }
}

pub struct QuicServerAcceptor {
    responder: HybridMultiResponder,
    psks: HashMap<String, [u8; PSK_SIZE]>,
    pending: Mutex<HashMap<(SocketAddr, Vec<u8>), PendingFlight>>,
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
            pending: Mutex::new(HashMap::new()),
        }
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
        if hdr.pkt_type != 0 || hdr.version != QUIC_VERSION_1 {
            return AcceptOutcome::Stranger(vec![dgram.to_vec()]);
        }
        let dcid = hdr.dcid.to_vec();
        let Ok(initial_keys) = QuicInitialKeys::derive(&dcid) else {
            return AcceptOutcome::Stranger(vec![dgram.to_vec()]);
        };
        let prev_largest_pn = {
            let mut guard = self.pending.lock().unwrap();
            guard.retain(|_, f| f.created_at.elapsed() < ACCEPT_FLIGHT_TTL);
            guard.get(&(peer_addr, dcid.clone())).and_then(|f| f.largest_pn)
        };
        let Some(opened) = open_initial_packet(&initial_keys.client, dgram, prev_largest_pn) else {
            return AcceptOutcome::Stranger(vec![dgram.to_vec()]);
        };
        let Some(frames) = parse_initial_crypto_frames(&opened.payload) else {
            return AcceptOutcome::Stranger(vec![dgram.to_vec()]);
        };

        let key = (peer_addr, dcid.clone());
        let (ch_msg, client_scid, largest_pn, raw_flight) = {
            let mut guard = self.pending.lock().unwrap();
            guard.retain(|_, f| f.created_at.elapsed() < ACCEPT_FLIGHT_TTL);
            if !guard.contains_key(&key) {
                if guard.len() >= MAX_PENDING_FLIGHTS || dgram.len() > MAX_PENDING_FLIGHT_RAW_BYTES
                {
                    return AcceptOutcome::Stranger(vec![dgram.to_vec()]);
                }
                guard.insert(
                    key.clone(),
                    PendingFlight {
                        created_at: Instant::now(),
                        client_scid: opened.scid.clone(),
                        largest_pn: None,
                        reassembler: CryptoReassembler::new(),
                        raw_dgrams: Vec::new(),
                        raw_bytes: 0,
                    },
                );
            }
            let exceeds_budget = {
                let flight = guard.get(&key).unwrap();
                flight.raw_dgrams.len() >= MAX_PENDING_FLIGHT_DGRAMS
                    || flight.raw_bytes.saturating_add(dgram.len()) > MAX_PENDING_FLIGHT_RAW_BYTES
            };
            if exceeds_budget {
                let evicted = guard.remove(&key).unwrap();
                return AcceptOutcome::Stranger(evicted.take_with(dgram));
            }

            let flight = guard.get_mut(&key).unwrap();
            flight.largest_pn = Some(flight.largest_pn.map_or(opened.pn, |p| p.max(opened.pn)));
            for (off, data) in frames {
                if flight.reassembler.push(off, data).is_err() {
                    let evicted = guard.remove(&key).unwrap();
                    return AcceptOutcome::Stranger(evicted.take_with(dgram));
                }
            }
            match flight.reassembler.take_tls_message(TLS_MSG_CLIENT_HELLO) {
                Ok(Some(msg)) => {
                    let completed = guard.remove(&key).unwrap();
                    let scid = completed.client_scid.clone();
                    let pn = completed.largest_pn.unwrap_or(0);
                    let raw = completed.take_with(dgram);
                    (msg, scid, pn, raw)
                }
                Ok(None) => {
                    flight.raw_bytes = flight.raw_bytes.saturating_add(dgram.len());
                    flight.raw_dgrams.push(dgram.to_vec());
                    return AcceptOutcome::Pending;
                }
                Err(()) => {
                    let evicted = guard.remove(&key).unwrap();
                    return AcceptOutcome::Stranger(evicted.take_with(dgram));
                }
            }
        };

        let Some(ch) = parse_client_hello(&ch_msg) else {
            return AcceptOutcome::Stranger(raw_flight);
        };
        let now_secs = super::crypto::unix_now_secs();
        let Ok((binding_id, session, path_join, reply)) =
            self.responder
                .respond_at(&ch.init, now_secs, spare_ports, path_exists)
        else {
            return AcceptOutcome::Stranger(raw_flight);
        };
        let Some(psk) = self.psks.get(&binding_id) else {
            return AcceptOutcome::Stranger(raw_flight);
        };

        let server_scid = QuicDataShaper::conn_id(psk, session.id(), 0);
        debug_assert_eq!(server_scid.len(), SERVER_SCID_LEN);

        let Ok(sh_msg) = build_server_hello(&ch.legacy_session_id, &reply) else {
            return AcceptOutcome::Stranger(raw_flight);
        };
        let mut init_frames = Vec::with_capacity(12 + sh_msg.len());
        encode_ack_frame(largest_pn, &mut init_frames);
        encode_crypto_frame(0, &sh_msg, &mut init_frames);

        let Ok(dgram1) = seal_initial_packet(
            &initial_keys.server,
            &client_scid,
            &server_scid,
            0,
            &init_frames,
        ) else {
            return AcceptOutcome::Stranger(raw_flight);
        };
        let Ok(dgram2) = seal_handshake_reply_packet(
            psk,
            &ch.init.x25519,
            &client_scid,
            &server_scid,
            1,
            &reply,
        ) else {
            return AcceptOutcome::Stranger(raw_flight);
        };

        AcceptOutcome::Accepted(binding_id, session, path_join, vec![dgram1, dgram2])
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

    fn conn_id_with_cipher(cipher: &Aes128, sid: u32, path: u8) -> [u8; 8] {
        let mut block = [0u8; 16];
        block[..4].copy_from_slice(&sid.to_be_bytes());
        block[4] = path & 0x7f;
        cipher.encrypt_block((&mut block).into());
        let mut out = [0u8; 8];
        out.copy_from_slice(&block[..8]);
        out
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

    pub fn wrap(&self, pkt: &[u8]) -> Option<Vec<u8>> {
        let inner = self.inner_hdr_len();
        if pkt.len() < inner + TAG_SIZE {
            return None;
        }
        let mask = aes128_hp_mask(&self.hp, &pkt[inner..inner + 16]);
        let first_byte = (0x40 | (rand_bytes::<1>()[0] & 0x1f)) ^ (mask[0] & 0x1f);

        let extra = self.overhead();
        let mut out = Vec::with_capacity(extra + pkt.len());
        out.push(first_byte);
        if self.is_client {
            let sid = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
            let path = pkt[4] & 0x7f;
            let cid = Self::conn_id_with_cipher(&self.cid, sid, path);
            out.extend_from_slice(&cid);
        }
        for i in 0..inner {
            out.push(pkt[i] ^ mask[1 + i]);
        }
        out.extend_from_slice(&pkt[inner..]);
        Some(out)
    }

    pub fn unwrap(&self, dgram: &[u8]) -> Option<Vec<u8>> {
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
        let mut out = Vec::with_capacity(dgram.len() - hdr_off);
        for i in 0..inner {
            out.push(dgram[hdr_off + i] ^ mask[1 + i]);
        }
        if !self.is_client {
            let sid = u32::from_be_bytes([out[0], out[1], out[2], out[3]]);
            let path = out[4] & 0x7f;
            let expected_cid = Self::conn_id_with_cipher(&self.cid, sid, path);
            if !bool::from(dgram[1..9].ct_eq(&expected_cid)) {
                return None;
            }
        }
        out.extend_from_slice(&dgram[hdr_off + inner..]);
        Some(out)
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
            dgram[hdr_off] ^ mask[1],
            dgram[hdr_off + 1] ^ mask[2],
            dgram[hdr_off + 2] ^ mask[3],
            dgram[hdr_off + 3] ^ mask[4],
        ];
        let sid = u32::from_be_bytes(sid_bytes);
        if !self.is_client {
            let path = (dgram[hdr_off + 4] ^ mask[5]) & 0x7f;
            let expected_cid = Self::conn_id_with_cipher(&self.cid, sid, path);
            if !bool::from(dgram[1..9].ct_eq(&expected_cid)) {
                return None;
            }
        }
        Some(sid)
    }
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
                && self.server_scids.len() < MAX_FLOW_SERVER_CIDS
            {
                self.server_scids.insert(hdr.scid.to_vec());
            }
        }
    }

    fn record_prober_cids(&mut self, dgram: &[u8]) {
        if let Some(hdr) = parse_long_header_ids(dgram) {
            if !hdr.dcid.is_empty() && self.prober_cids.len() < MAX_FLOW_PROBER_CIDS {
                self.prober_cids.insert(hdr.dcid.to_vec());
            }
            if !hdr.scid.is_empty() && self.prober_cids.len() < MAX_FLOW_PROBER_CIDS {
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
                if dgram.len() >= 1 + cid.len() && &dgram[1..1 + cid.len()] == cid.as_slice() {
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
                Ok(Ok(n)) => n,
                Ok(Err(_)) => {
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
        let (binding_id, mut srv_session, got_pj, srv_reply) =
            match acceptor.accept(peer_addr, &flight2[0]) {
                AcceptOutcome::Accepted(b, s, p, r) => (b, s, p, r),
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
        let mut cli_session = client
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

        // Single 400B Initial gives a 1,200B unvalidated budget; upstream will send 70 x 1,200B
        // covering forwarded (1st), held (up to 64 KiB), and dropped (> 64 KiB) packets.
        let initial = make_long_header_initial(&[0xaa; 8], &[], 400);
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
            assert_eq!(flow.sent_bytes, 1200);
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
        let probe_pkt = make_long_header_initial(&[0xaa; 8], &[], 400);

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
        let probe_pkt = make_long_header_initial(&[0xcc; 8], &[], 400);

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
        assert_eq!(n, 400);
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
}
