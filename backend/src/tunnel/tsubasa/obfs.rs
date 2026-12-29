use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use rand::RngCore;
use sha2::{Digest, Sha256};

use super::crypto::PSK_SIZE;

type Aes256Ctr = ctr::Ctr128BE<Aes256>;

pub const OVERHEAD: usize = 17;
pub const TLS_HEADER_LEN: usize = 5;
pub const SHORT_MIN_LEN: usize = 8 + 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObfsMode {
    Plain,
    Tls,
}

fn derive_obfs_key(psk: &[u8; PSK_SIZE]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"tsubasa-obfs-v1\0");
    hasher.update(psk);
    hasher.finalize().into()
}

fn make_ctr(key: &[u8; 32], nonce12: &[u8]) -> Aes256Ctr {
    let mut iv = [0u8; 16];
    iv[..12].copy_from_slice(&nonce12[..12]);
    Aes256Ctr::new(key.into(), (&iv).into())
}

pub struct Obfuscator {
    key: [u8; 32],
    mode: ObfsMode,
}

impl Obfuscator {
    pub fn new(psk: &[u8; PSK_SIZE], mode: ObfsMode) -> Self {
        Self {
            key: derive_obfs_key(psk),
            mode,
        }
    }

    pub fn wrap(&self, pkt: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(OVERHEAD + pkt.len());
        match self.mode {
            ObfsMode::Tls => {
                let rec_len = (12 + pkt.len()) as u16;
                out.extend_from_slice(&[0x17, 0x03, 0x03]);
                out.extend_from_slice(&rec_len.to_be_bytes());
            }
            ObfsMode::Plain => {
                let mut prefix = [0u8; TLS_HEADER_LEN];
                rand::rng().fill_bytes(&mut prefix);
                out.extend_from_slice(&prefix);
            }
        }
        let mut nonce = [0u8; 12];
        rand::rng().fill_bytes(&mut nonce);
        out.extend_from_slice(&nonce);

        let body_start = out.len();
        out.extend_from_slice(pkt);
        let mut ctr = make_ctr(&self.key, &nonce);
        ctr.apply_keystream(&mut out[body_start..]);
        out
    }

    pub fn unwrap(&self, dgram: &[u8]) -> Option<Vec<u8>> {
        if dgram.len() < OVERHEAD {
            return None;
        }
        let nonce = &dgram[TLS_HEADER_LEN..OVERHEAD];
        let mut out = dgram[OVERHEAD..].to_vec();
        let mut ctr = make_ctr(&self.key, nonce);
        ctr.apply_keystream(&mut out);
        Some(out)
    }

    pub fn peek_sid(&self, dgram: &[u8]) -> Option<u32> {
        if dgram.len() < OVERHEAD + 4 {
            return None;
        }
        let nonce = &dgram[TLS_HEADER_LEN..OVERHEAD];
        let mut sid_bytes = [0u8; 4];
        sid_bytes.copy_from_slice(&dgram[OVERHEAD..OVERHEAD + 4]);
        let mut ctr = make_ctr(&self.key, nonce);
        ctr.apply_keystream(&mut sid_bytes);
        Some(u32::from_be_bytes(sid_bytes))
    }
}

pub struct ShortObfuscator {
    key: [u8; 32],
    mode: ObfsMode,
}

impl ShortObfuscator {
    pub fn new(psk: &[u8; PSK_SIZE], mode: ObfsMode) -> Self {
        Self {
            key: derive_obfs_key(psk),
            mode,
        }
    }

    pub fn wrap(&self, pkt: &[u8]) -> Option<Vec<u8>> {
        if pkt.len() < SHORT_MIN_LEN {
            return None;
        }
        let extra = if self.mode == ObfsMode::Tls {
            if pkt.len() > u16::MAX as usize {
                return None;
            }
            TLS_HEADER_LEN
        } else {
            0
        };
        let mut out = Vec::with_capacity(extra + pkt.len());
        if self.mode == ObfsMode::Tls {
            let rec_len = pkt.len() as u16;
            out.extend_from_slice(&[0x17, 0x03, 0x03]);
            out.extend_from_slice(&rec_len.to_be_bytes());
        }
        let start = out.len();
        out.extend_from_slice(pkt);
        let mut ctr = make_ctr(&self.key, &pkt[8..20]);
        ctr.apply_keystream(&mut out[start..start + 8]);
        Some(out)
    }

    pub fn unwrap(&self, dgram: &[u8]) -> Option<Vec<u8>> {
        let body = strip_tls_prefix(dgram);
        if body.len() < SHORT_MIN_LEN {
            return None;
        }
        let mut out = body.to_vec();
        let mut ctr = make_ctr(&self.key, &body[8..20]);
        ctr.apply_keystream(&mut out[..8]);
        Some(out)
    }

    pub fn peek_sid(&self, dgram: &[u8]) -> Option<u32> {
        let body = strip_tls_prefix(dgram);
        if body.len() < SHORT_MIN_LEN {
            return None;
        }
        let mut sid_bytes = [0u8; 4];
        sid_bytes.copy_from_slice(&body[..4]);
        let mut ctr = make_ctr(&self.key, &body[8..20]);
        ctr.apply_keystream(&mut sid_bytes);
        Some(u32::from_be_bytes(sid_bytes))
    }
}

fn strip_tls_prefix(dgram: &[u8]) -> &[u8] {
    if dgram.len() >= TLS_HEADER_LEN && dgram[0] == 0x17 && dgram[1] == 0x03 && dgram[2] == 0x03 {
        let len = u16::from_be_bytes([dgram[3], dgram[4]]) as usize;
        if len == dgram.len() - TLS_HEADER_LEN {
            return &dgram[TLS_HEADER_LEN..];
        }
    }
    dgram
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obfs_full_and_short_roundtrip_and_peek_sid() {
        let psk = [0x5au8; PSK_SIZE];
        let sid: u32 = 0xDEADBEEF;

        let mut payload = Vec::with_capacity(64);
        payload.extend_from_slice(&sid.to_be_bytes());
        payload.extend_from_slice(&[0x80, 0x00, 0x00, 0x2a]); // phase=1, path=0, low24=42
        for i in 0..56u8 {
            payload.push(i.wrapping_mul(7).wrapping_add(3));
        }

        for mode in [ObfsMode::Plain, ObfsMode::Tls] {
            let obfs = Obfuscator::new(&psk, mode);
            let wrapped = obfs.wrap(&payload);
            assert_eq!(wrapped.len(), payload.len() + OVERHEAD);
            if mode == ObfsMode::Tls {
                assert_eq!(&wrapped[..3], &[0x17, 0x03, 0x03]);
                let rec_len = u16::from_be_bytes([wrapped[3], wrapped[4]]) as usize;
                assert_eq!(rec_len, 12 + payload.len());
            }
            let snapshot = wrapped.clone();
            assert_eq!(obfs.peek_sid(&wrapped), Some(sid));
            assert_eq!(wrapped, snapshot);

            // Unwrap is mode-agnostic.
            let other_mode = match mode {
                ObfsMode::Plain => ObfsMode::Tls,
                ObfsMode::Tls => ObfsMode::Plain,
            };
            let other = Obfuscator::new(&psk, other_mode);
            assert_eq!(other.unwrap(&wrapped), Some(payload.clone()));
            assert_eq!(other.peek_sid(&wrapped), Some(sid));

            // ShortObfuscator roundtrip & TLS header length check.
            let sh = ShortObfuscator::new(&psk, mode);
            let sh_wrapped = sh.wrap(&payload).expect("short wrap");
            let expected_len = if mode == ObfsMode::Tls {
                payload.len() + TLS_HEADER_LEN
            } else {
                payload.len()
            };
            assert_eq!(sh_wrapped.len(), expected_len);
            if mode == ObfsMode::Tls {
                assert_eq!(&sh_wrapped[..3], &[0x17, 0x03, 0x03]);
                assert_eq!(
                    u16::from_be_bytes([sh_wrapped[3], sh_wrapped[4]]) as usize,
                    payload.len()
                );
            }
            // Ciphertext bytes after the 8-byte header are left untouched.
            let body_offset = if mode == ObfsMode::Tls {
                TLS_HEADER_LEN
            } else {
                0
            };
            assert_eq!(&sh_wrapped[body_offset + 8..], &payload[8..]);
            assert_ne!(&sh_wrapped[body_offset..body_offset + 8], &payload[..8]);

            let sh_snapshot = sh_wrapped.clone();
            assert_eq!(sh.peek_sid(&sh_wrapped), Some(sid));
            assert_eq!(sh_wrapped, sh_snapshot);
            assert_eq!(sh.unwrap(&sh_wrapped), Some(payload.clone()));

            // Unwrap also works cross-mode when TLS length matches or no TLS header is present.
            let sh_other = ShortObfuscator::new(&psk, other_mode);
            assert_eq!(sh_other.unwrap(&sh_wrapped), Some(payload.clone()));
            assert_eq!(sh_other.peek_sid(&sh_wrapped), Some(sid));
        }

        // Truncated packets return None cleanly.
        let obfs = Obfuscator::new(&psk, ObfsMode::Plain);
        assert_eq!(obfs.unwrap(&[0u8; OVERHEAD - 1]), None);
        assert_eq!(obfs.peek_sid(&[0u8; OVERHEAD + 3]), None);

        let sh = ShortObfuscator::new(&psk, ObfsMode::Tls);
        assert_eq!(sh.wrap(&[0u8; SHORT_MIN_LEN - 1]), None);
        assert_eq!(sh.unwrap(&[0u8; SHORT_MIN_LEN - 1]), None);
        assert_eq!(sh.peek_sid(&[0u8; SHORT_MIN_LEN - 1]), None);

        // Bogus 0x17 0x03 0x03 prefix whose length does NOT match dgram.len() - 5 is NOT stripped.
        let mut raw_bogus = vec![0x17, 0x03, 0x03, 0x00, 0x01];
        raw_bogus.extend_from_slice(&[0x42u8; SHORT_MIN_LEN]);
        let sh_plain = ShortObfuscator::new(&psk, ObfsMode::Plain);
        assert_eq!(sh_plain.unwrap(&raw_bogus).unwrap().len(), raw_bogus.len());
        assert_eq!(strip_tls_prefix(&raw_bogus), raw_bogus.as_slice());
    }
}
