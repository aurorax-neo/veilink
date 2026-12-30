use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes256;
use rand::RngCore;
use sha2::{Digest, Sha256};

use super::crypto::PSK_SIZE;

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

#[inline]
fn zeroize_key(buf: &mut [u8; 32]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, uniquely borrowed mutable byte.
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[inline]
fn apply_aes256_ctr_cached(cipher: &Aes256, nonce12: &[u8], mut data: &mut [u8]) {
    let mut ctr: u32 = 0;
    let mut base = [0u8; 16];
    base[..12].copy_from_slice(&nonce12[..12]);

    while data.len() >= 16 {
        let mut block = base;
        block[12..16].copy_from_slice(&ctr.to_be_bytes());
        cipher.encrypt_block((&mut block).into());
        for i in 0..16 {
            data[i] ^= block[i];
        }
        ctr = ctr.wrapping_add(1);
        data = &mut data[16..];
    }
    if !data.is_empty() {
        let mut block = base;
        block[12..16].copy_from_slice(&ctr.to_be_bytes());
        cipher.encrypt_block((&mut block).into());
        for (d, &k) in data.iter_mut().zip(block.iter()) {
            *d ^= k;
        }
    }
}

#[inline]
fn apply_aes256_first_block(cipher: &Aes256, nonce12: &[u8], data: &mut [u8]) {
    debug_assert!(data.len() <= 16);
    let mut block = [0u8; 16];
    block[..12].copy_from_slice(&nonce12[..12]);
    cipher.encrypt_block((&mut block).into());
    for (d, &k) in data.iter_mut().zip(block.iter()) {
        *d ^= k;
    }
}

pub struct Obfuscator {
    cipher: Aes256,
    mode: ObfsMode,
}

impl Obfuscator {
    pub fn new(psk: &[u8; PSK_SIZE], mode: ObfsMode) -> Self {
        let mut key = derive_obfs_key(psk);
        let cipher = Aes256::new((&key).into());
        zeroize_key(&mut key);
        Self { cipher, mode }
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
        apply_aes256_ctr_cached(&self.cipher, &nonce, &mut out[body_start..]);
        out
    }

    pub fn unwrap(&self, dgram: &[u8]) -> Option<Vec<u8>> {
        if dgram.len() < OVERHEAD {
            return None;
        }
        let nonce = &dgram[TLS_HEADER_LEN..OVERHEAD];
        let mut out = dgram[OVERHEAD..].to_vec();
        apply_aes256_ctr_cached(&self.cipher, nonce, &mut out);
        Some(out)
    }

    pub fn peek_sid(&self, dgram: &[u8]) -> Option<u32> {
        if dgram.len() < OVERHEAD + 4 {
            return None;
        }
        let nonce = &dgram[TLS_HEADER_LEN..OVERHEAD];
        let mut sid_bytes = [0u8; 4];
        sid_bytes.copy_from_slice(&dgram[OVERHEAD..OVERHEAD + 4]);
        apply_aes256_first_block(&self.cipher, nonce, &mut sid_bytes);
        Some(u32::from_be_bytes(sid_bytes))
    }
}

pub struct ShortObfuscator {
    cipher: Aes256,
    mode: ObfsMode,
}

impl ShortObfuscator {
    pub fn new(psk: &[u8; PSK_SIZE], mode: ObfsMode) -> Self {
        let mut key = derive_obfs_key(psk);
        let cipher = Aes256::new((&key).into());
        zeroize_key(&mut key);
        Self { cipher, mode }
    }

    pub fn prefix_len(&self) -> usize {
        if self.mode == ObfsMode::Tls {
            TLS_HEADER_LEN
        } else {
            0
        }
    }

    /// Masks an already-assembled packet buffer `[prefix_space || inner_pkt]` in-place without
    /// allocating a second `Vec<u8>`.
    pub fn wrap_in_place(&self, buf: &mut [u8]) -> bool {
        let prefix = self.prefix_len();
        if buf.len() < prefix + SHORT_MIN_LEN {
            return false;
        }
        let pkt_len = buf.len() - prefix;
        if self.mode == ObfsMode::Tls {
            if pkt_len > u16::MAX as usize {
                return false;
            }
            let rec_len = pkt_len as u16;
            buf[0] = 0x17;
            buf[1] = 0x03;
            buf[2] = 0x03;
            buf[3..5].copy_from_slice(&rec_len.to_be_bytes());
        }
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&buf[prefix + 8..prefix + 20]);
        apply_aes256_first_block(&self.cipher, &nonce, &mut buf[prefix..prefix + 8]);
        true
    }

    pub fn wrap(&self, pkt: &[u8]) -> Option<Vec<u8>> {
        if pkt.len() < SHORT_MIN_LEN {
            return None;
        }
        let extra = self.prefix_len();
        if self.mode == ObfsMode::Tls && pkt.len() > u16::MAX as usize {
            return None;
        }
        let mut out = Vec::with_capacity(extra + pkt.len());
        if extra > 0 {
            out.resize(extra, 0);
        }
        out.extend_from_slice(pkt);
        if !self.wrap_in_place(&mut out) {
            return None;
        }
        Some(out)
    }

    pub fn unwrap(&self, dgram: &[u8]) -> Option<Vec<u8>> {
        let body = strip_tls_prefix(dgram);
        if body.len() < SHORT_MIN_LEN {
            return None;
        }
        let mut out = body.to_vec();
        apply_aes256_first_block(&self.cipher, &body[8..20], &mut out[..8]);
        Some(out)
    }

    /// Zero-allocation unwrap: unmasks the inner header (`hdr_len` bytes: `8` or `12`) into stack
    /// buffer `hdr_out` and borrows the trailing AEAD ciphertext+tag slice directly from `dgram`.
    pub fn unwrap_split<'a>(
        &self,
        dgram: &'a [u8],
        hdr_len: usize,
        hdr_out: &mut [u8; 12],
    ) -> Option<(&'a [u8], usize)> {
        if !(8..=12).contains(&hdr_len) {
            return None;
        }
        let body = strip_tls_prefix(dgram);
        if body.len() < hdr_len + 16 || body.len() < SHORT_MIN_LEN {
            return None;
        }
        hdr_out[..hdr_len].copy_from_slice(&body[..hdr_len]);
        apply_aes256_first_block(&self.cipher, &body[8..20], &mut hdr_out[..8]);
        Some((&body[hdr_len..], hdr_len))
    }

    pub fn peek_sid(&self, dgram: &[u8]) -> Option<u32> {
        let body = strip_tls_prefix(dgram);
        if body.len() < SHORT_MIN_LEN {
            return None;
        }
        let mut sid_bytes = [0u8; 4];
        sid_bytes.copy_from_slice(&body[..4]);
        apply_aes256_first_block(&self.cipher, &body[8..20], &mut sid_bytes);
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

        // Verify cached Aes256 multi-block stream matches ctr::Ctr128BE<Aes256> bit-for-bit,
        // and unwrap_split matches unwrap without allocating a Vec.
        use ctr::cipher::{KeyIvInit, StreamCipher};
        type RefCtr = ctr::Ctr128BE<Aes256>;
        let key = derive_obfs_key(&psk);
        let mut big = vec![0u8; 317];
        for (i, b) in big.iter_mut().enumerate() {
            *b = (i.wrapping_mul(29) ^ 0xA3) as u8;
        }
        let obfs_tls = Obfuscator::new(&psk, ObfsMode::Tls);
        let wrapped_big = obfs_tls.wrap(&big);
        let mut iv = [0u8; 16];
        iv[..12].copy_from_slice(&wrapped_big[TLS_HEADER_LEN..OVERHEAD]);
        let mut ref_dec = wrapped_big[OVERHEAD..].to_vec();
        RefCtr::new((&key).into(), (&iv).into()).apply_keystream(&mut ref_dec);
        assert_eq!(ref_dec, big);

        let sh_tls = ShortObfuscator::new(&psk, ObfsMode::Tls);
        let sh_wire = sh_tls.wrap(&big).unwrap();
        let mut hdr_buf = [0u8; 12];
        let (ct_slice, hlen) = sh_tls.unwrap_split(&sh_wire, 12, &mut hdr_buf).unwrap();
        assert_eq!(hlen, 12);
        assert_eq!(&hdr_buf[..12], &big[..12]);
        assert_eq!(ct_slice, &big[12..]);
    }
}
