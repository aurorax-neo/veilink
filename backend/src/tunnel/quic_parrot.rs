use std::any::Any;
use std::io::Cursor;
use std::sync::Arc;

use bytes::BytesMut;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::kem::Decapsulate;
use ml_kem::{DecapsulationKey, Kem, KeyExport, MlKem768};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use quinn_proto::crypto::{
    ClientConfig as QuinnCryptoClientConfig, CryptoError, ExportKeyingMaterialError, HeaderKey,
    KeyPair, Keys, PacketKey, Session as QuinnCryptoSession,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectError, ConnectionId, Side, TransportError, TransportErrorCode};
use rand::RngCore;
use ring::aead::{
    quic as ring_quic, Aad as RingAad, LessSafeKey, Nonce as RingNonce, UnboundKey, AES_128_GCM,
    AES_256_GCM, CHACHA20_POLY1305,
};
use rustls::client::danger::ServerCertVerifier;
use rustls::client::WebPkiServerVerifier;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256, Sha384};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

const QUIC_VERSION_1: u32 = 0x0000_0001;
const MAX_HANDSHAKE_MSG_LEN: usize = 262_144;
const MAX_CRYPTO_STREAM_BUF: usize = MAX_HANDSHAKE_MSG_LEN + 16_384;

const RFC9001_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
    0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];
const RETRY_INTEGRITY_KEY_V1: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8,
    0x4e,
];
const RETRY_INTEGRITY_NONCE_V1: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];
const TLS13_HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
    0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
    0x33, 0x9c,
];

const GREASE_VALUES: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa,
    0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
];

const CHROME_QUIC_SIG_ALGS: [u16; 8] = [
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];

const ECH_BORING_PAYLOAD_LENS: [usize; 4] = [144, 176, 208, 240];

// Exact 186-byte Chrome 158 QUIC trust_anchors (0xca34) extension payload.
const CHROME_158_TRUST_ANCHORS: [u8; 186] = [
    0x00, 0xb8, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x01, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x06, 0x05,
    0x82, 0xdf, 0x13, 0x02, 0x0d, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0e, 0x05, 0x82, 0xdf, 0x13,
    0x02, 0x0f, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x12, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x13, 0x05,
    0x82, 0xdf, 0x13, 0x02, 0x14, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07, 0x08,
    0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x08, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d,
    0x01, 0x09, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a, 0x08, 0x83, 0x9a, 0x64,
    0x8c, 0x9b, 0x2d, 0x01, 0x0b, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c, 0x08,
    0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0d, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d,
    0x01, 0x12, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x13, 0x04, 0xd6, 0x79, 0x09,
    0x01, 0x04, 0xd6, 0x79, 0x09, 0x04, 0x04, 0xd6, 0x79, 0x09, 0x05, 0x04, 0xd6, 0x79, 0x09,
    0x06, 0x04, 0xd6, 0x79, 0x09, 0x07, 0x04, 0xd6, 0x79, 0x09, 0x08, 0x04, 0xd6, 0x79, 0x09,
    0x0a, 0x04, 0xd6, 0x79, 0x09, 0x0b, 0x04, 0xd6, 0x79, 0x09, 0x0c, 0x04, 0xd6, 0x79, 0x09,
    0x0d, 0x04, 0xd6, 0x79, 0x09, 0x0f,
];

fn pick_grease(seed: u8) -> u16 {
    GREASE_VALUES[(seed as usize) & 0x0f]
}

fn rand_u16() -> u16 {
    let mut b = [0u8; 2];
    rand::rng().fill_bytes(&mut b);
    u16::from_le_bytes(b)
}

fn rand_usize(upper_exclusive: usize) -> usize {
    if upper_exclusive <= 1 {
        return 0;
    }
    let mut b = [0u8; 8];
    rand::rng().fill_bytes(&mut b);
    (u64::from_le_bytes(b) as usize) % upper_exclusive
}

fn shuffle_slice<T>(slice: &mut [T]) {
    for i in (1..slice.len()).rev() {
        let j = rand_usize(i + 1);
        slice.swap(i, j);
    }
}

fn crypto_err(alert: u8, reason: impl Into<String>) -> TransportError {
    TransportError {
        code: TransportErrorCode::crypto(alert),
        frame: None,
        reason: reason.into(),
    }
}

#[derive(Debug)]
struct RejectAllServerCertVerifier;

impl ServerCertVerifier for RejectAllServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Err(rustls::Error::General(
            "no trusted root certificates configured".into(),
        ))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 disabled in QUIC".into()))
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(
            "no trusted root certificates configured".into(),
        ))
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        Vec::new()
    }
}

pub fn random_8byte_cid_provider() -> Arc<dyn Fn() -> ConnectionId + Send + Sync> {
    Arc::new(|| {
        let mut bytes = [0u8; 8];
        rand::rng().fill_bytes(&mut bytes);
        ConnectionId::new(&bytes)
    })
}

pub fn build_chrome_quic_client_crypto(
    roots: Arc<rustls::RootCertStore>,
    alpn: Vec<Vec<u8>>,
    omit_datagram_tp: bool,
) -> Arc<ChromeQuicClientConfig> {
    let verifier: Arc<dyn ServerCertVerifier> =
        match WebPkiServerVerifier::builder_with_provider(roots, super::fast_crypto_provider())
            .build()
        {
            Ok(v) => v,
            Err(_) => Arc::new(RejectAllServerCertVerifier),
        };
    Arc::new(ChromeQuicClientConfig {
        verifier,
        alpn,
        omit_datagram_tp,
    })
}

pub struct ChromeQuicClientConfig {
    verifier: Arc<dyn ServerCertVerifier>,
    alpn: Vec<Vec<u8>>,
    omit_datagram_tp: bool,
}

impl QuinnCryptoClientConfig for ChromeQuicClientConfig {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn QuinnCryptoSession>, ConnectError> {
        if version != QUIC_VERSION_1 {
            return Err(ConnectError::UnsupportedVersion);
        }
        let unbracketed = server_name
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(server_name);
        let pki_server_name = ServerName::try_from(unbracketed)
            .map_err(|_| ConnectError::InvalidServerName(server_name.into()))?
            .to_owned();
        let tp_bytes = build_shuffled_chrome_transport_params(params, self.omit_datagram_tp);
        Ok(Box::new(ChromeQuicSession::new(
            self.verifier.clone(),
            pki_server_name,
            self.alpn.clone(),
            tp_bytes,
        )))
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

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn hash_len(self) -> usize {
        match self {
            Self::Aes256GcmSha384 => 48,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Aes256GcmSha384 => Sha384::digest(data).to_vec(),
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => Sha256::digest(data).to_vec(),
        }
    }

    fn empty_hash(self) -> Vec<u8> {
        self.hash(&[])
    }

    fn aead_alg(self) -> &'static ring::aead::Algorithm {
        match self {
            Self::Aes128GcmSha256 => &AES_128_GCM,
            Self::Aes256GcmSha384 => &AES_256_GCM,
            Self::ChaCha20Poly1305Sha256 => &CHACHA20_POLY1305,
        }
    }

    fn hp_alg(self) -> &'static ring_quic::Algorithm {
        match self {
            Self::Aes128GcmSha256 => &ring_quic::AES_128,
            Self::Aes256GcmSha384 => &ring_quic::AES_256,
            Self::ChaCha20Poly1305Sha256 => &ring_quic::CHACHA20,
        }
    }

    fn confidentiality_limit(self) -> u64 {
        match self {
            Self::Aes128GcmSha256 | Self::Aes256GcmSha384 => 1 << 23,
            Self::ChaCha20Poly1305Sha256 => u64::MAX,
        }
    }

    fn integrity_limit(self) -> u64 {
        match self {
            Self::Aes128GcmSha256 | Self::Aes256GcmSha384 => 1 << 52,
            Self::ChaCha20Poly1305Sha256 => 1 << 36,
        }
    }
}

fn hkdf_extract(cipher: Tls13Cipher, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    match cipher {
        Tls13Cipher::Aes256GcmSha384 => Hkdf::<Sha384>::extract(Some(salt), ikm).0.to_vec(),
        _ => Hkdf::<Sha256>::extract(Some(salt), ikm).0.to_vec(),
    }
}

fn hkdf_expand_label_into(
    cipher: Tls13Cipher,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), ExportKeyingMaterialError> {
    let full_label_len = 6usize.saturating_add(label.len());
    if out.len() > u16::MAX as usize
        || full_label_len > u8::MAX as usize
        || context.len() > u8::MAX as usize
    {
        return Err(ExportKeyingMaterialError);
    }
    let mut info = Vec::with_capacity(4 + full_label_len + context.len());
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    match cipher {
        Tls13Cipher::Aes256GcmSha384 => {
            let hk = Hkdf::<Sha384>::from_prk(secret).map_err(|_| ExportKeyingMaterialError)?;
            hk.expand(&info, out).map_err(|_| ExportKeyingMaterialError)
        }
        _ => {
            let hk = Hkdf::<Sha256>::from_prk(secret).map_err(|_| ExportKeyingMaterialError)?;
            hk.expand(&info, out).map_err(|_| ExportKeyingMaterialError)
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
    let mut out = vec![0u8; len];
    hkdf_expand_label_into(cipher, secret, label, context, &mut out)
        .expect("valid TLS 1.3 HKDF-Expand-Label parameters");
    out
}

fn derive_secret(cipher: Tls13Cipher, secret: &[u8], label: &[u8], th: &[u8]) -> Vec<u8> {
    hkdf_expand_label(cipher, secret, label, th, cipher.hash_len())
}

fn compute_finished_verify_data(
    cipher: Tls13Cipher,
    base_secret: &[u8],
    transcript_hash: &[u8],
) -> Vec<u8> {
    let finished_key = hkdf_expand_label(cipher, base_secret, b"finished", b"", cipher.hash_len());
    match cipher {
        Tls13Cipher::Aes256GcmSha384 => {
            let mut mac =
                <Hmac<Sha384> as Mac>::new_from_slice(&finished_key).expect("valid HMAC-SHA384");
            mac.update(transcript_hash);
            mac.finalize().into_bytes().to_vec()
        }
        _ => {
            let mut mac =
                <Hmac<Sha256> as Mac>::new_from_slice(&finished_key).expect("valid HMAC-SHA256");
            mac.update(transcript_hash);
            mac.finalize().into_bytes().to_vec()
        }
    }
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

    fn new_with_cipher(cipher: Tls13Cipher) -> Self {
        Self {
            sha256: Sha256::new(),
            sha384: Sha384::new(),
            cipher: Some(cipher),
        }
    }

    fn set_cipher(&mut self, cipher: Tls13Cipher) {
        self.cipher = Some(cipher);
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

struct Tls13KeySchedule {
    cipher: Tls13Cipher,
    handshake_secret: Vec<u8>,
    client_handshake_traffic_secret: Vec<u8>,
    server_handshake_traffic_secret: Vec<u8>,
}

impl Tls13KeySchedule {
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

    fn compute_app_and_exporter_secrets(
        &self,
        server_finished_hash: &[u8],
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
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
        let exp_master = derive_secret(
            self.cipher,
            &master_secret,
            b"exp master",
            server_finished_hash,
        );
        (c_ap, s_ap, exp_master)
    }
}

struct QuicHeaderKey {
    key: ring_quic::HeaderProtectionKey,
}

impl QuicHeaderKey {
    fn from_secret(cipher: Tls13Cipher, secret: &[u8]) -> Box<dyn HeaderKey> {
        let hp_bytes = hkdf_expand_label(cipher, secret, b"quic hp", b"", cipher.key_len());
        let key = ring_quic::HeaderProtectionKey::new(cipher.hp_alg(), &hp_bytes)
            .expect("valid QUIC header protection key");
        Box::new(Self { key })
    }

    fn apply_in_place(&self, pn_offset: usize, packet: &mut [u8], masked: bool) {
        let (header, sample) = packet.split_at_mut(pn_offset + 4);
        let sample_len = self.sample_size();
        let mask = self
            .key
            .new_mask(&sample[..sample_len])
            .expect("valid QUIC HP sample");
        let (first, rest) = header.split_at_mut(1);
        let pn_end = Ord::min(pn_offset + 3, rest.len());
        let packet_number = &mut rest[pn_offset - 1..pn_end];

        const LONG_HEADER_FORM: u8 = 0x80;
        let bits = if (first[0] & LONG_HEADER_FORM) == LONG_HEADER_FORM {
            0x0f
        } else {
            0x1f
        };
        let first_plain = if masked {
            first[0] ^ (mask[0] & bits)
        } else {
            first[0]
        };
        let pn_len = ((first_plain & 0x03) as usize) + 1;
        first[0] ^= mask[0] & bits;
        for (dst, &m) in packet_number.iter_mut().zip(&mask[1..]).take(pn_len) {
            *dst ^= m;
        }
    }
}

impl HeaderKey for QuicHeaderKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.apply_in_place(pn_offset, packet, true);
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.apply_in_place(pn_offset, packet, false);
    }

    fn sample_size(&self) -> usize {
        self.key.algorithm().sample_len()
    }
}

struct QuicPacketKey {
    key: LessSafeKey,
    iv: [u8; 12],
    confidentiality_limit: u64,
    integrity_limit: u64,
}

impl QuicPacketKey {
    fn from_secret(cipher: Tls13Cipher, secret: &[u8]) -> Box<dyn PacketKey> {
        let key_bytes = hkdf_expand_label(cipher, secret, b"quic key", b"", cipher.key_len());
        let iv_bytes = hkdf_expand_label(cipher, secret, b"quic iv", b"", 12);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_bytes);
        let unbound =
            UnboundKey::new(cipher.aead_alg(), &key_bytes).expect("valid QUIC AEAD key length");
        Box::new(Self {
            key: LessSafeKey::new(unbound),
            iv,
            confidentiality_limit: cipher.confidentiality_limit(),
            integrity_limit: cipher.integrity_limit(),
        })
    }

    #[inline]
    fn nonce(&self, packet_number: u64) -> RingNonce {
        let mut nonce = self.iv;
        let pn_be = packet_number.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= pn_be[i];
        }
        RingNonce::assume_unique_for_key(nonce)
    }
}

impl PacketKey for QuicPacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, payload_tag) = buf.split_at_mut(header_len);
        let tag_len = self.tag_len();
        let (payload, tag_storage) = payload_tag.split_at_mut(payload_tag.len() - tag_len);
        let tag = self
            .key
            .seal_in_place_separate_tag(self.nonce(packet), RingAad::from(&*header), payload)
            .expect("QUIC packet AEAD seal");
        tag_storage.copy_from_slice(tag.as_ref());
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        if payload.len() < self.tag_len() {
            return Err(CryptoError);
        }
        let plain_len = self
            .key
            .open_in_place(self.nonce(packet), RingAad::from(header), payload.as_mut())
            .map_err(|_| CryptoError)?
            .len();
        payload.truncate(plain_len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        self.key.algorithm().tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        self.confidentiality_limit
    }

    fn integrity_limit(&self) -> u64 {
        self.integrity_limit
    }
}

fn build_quic_keys(cipher: Tls13Cipher, local_secret: &[u8], remote_secret: &[u8]) -> Keys {
    Keys {
        header: KeyPair {
            local: QuicHeaderKey::from_secret(cipher, local_secret),
            remote: QuicHeaderKey::from_secret(cipher, remote_secret),
        },
        packet: KeyPair {
            local: QuicPacketKey::from_secret(cipher, local_secret),
            remote: QuicPacketKey::from_secret(cipher, remote_secret),
        },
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

fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

fn build_shuffled_chrome_transport_params(
    params: &TransportParameters,
    omit_datagram_tp: bool,
) -> Vec<u8> {
    let mut raw = Vec::with_capacity(96);
    params.write(&mut raw);

    let mut tuples: Vec<(u64, Vec<u8>)> = Vec::with_capacity(14);
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some((id, n1)) = decode_varint(&raw[pos..]) else {
            break;
        };
        pos += n1;
        let Some((vlen, n2)) = decode_varint(&raw[pos..]) else {
            break;
        };
        pos += n2;
        let Ok(vlen_usize) = usize::try_from(vlen) else {
            break;
        };
        if pos + vlen_usize > raw.len() {
            break;
        }
        let val = &raw[pos..pos + vlen_usize];
        pos += vlen_usize;

        // Strip quinn's draft min_ack_delay (0xff04de1b) and quinn's 62-bit GREASE TP
        if id == 0xff04_de1b || (id >= 27 && (id - 27) % 31 == 0) {
            continue;
        }
        if omit_datagram_tp && id == 0x0020 {
            continue;
        }
        tuples.push((id, val.to_vec()));
    }

    // Append 1 Chrome GREASE transport parameter: id = 27 + 31 * (rand_u16 % 16), 0..=16 random bytes
    let grease_id = 27 + 31 * u64::from(rand_u16() % 16);
    let grease_len = rand_usize(17);
    let mut grease_val = vec![0u8; grease_len];
    rand::rng().fill_bytes(&mut grease_val);
    tuples.push((grease_id, grease_val));

    shuffle_slice(&mut tuples);

    let mut out = Vec::with_capacity(raw.len() + 24);
    for (id, val) in tuples {
        encode_varint(id, &mut out);
        encode_varint(val.len() as u64, &mut out);
        out.extend_from_slice(&val);
    }
    out
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_u24(out: &mut Vec<u8>, v: usize) {
    out.push(((v >> 16) & 0xff) as u8);
    out.push(((v >> 8) & 0xff) as u8);
    out.push((v & 0xff) as u8);
}

fn write_ext(out: &mut Vec<u8>, ext_type: u16, body: &[u8]) {
    put_u16(out, ext_type);
    put_u16(out, body.len() as u16);
    out.extend_from_slice(body);
}

fn encode_proto_list_payload(protos: &[Vec<u8>]) -> Option<Vec<u8>> {
    let mut list = Vec::new();
    for p in protos {
        if !p.is_empty() && p.len() <= u8::MAX as usize {
            list.push(p.len() as u8);
            list.extend_from_slice(p);
        }
    }
    if list.is_empty() {
        return None;
    }
    let mut payload = Vec::with_capacity(2 + list.len());
    put_u16(&mut payload, list.len() as u16);
    payload.extend_from_slice(&list);
    Some(payload)
}

const CLIENT_ALPS_EE: [u8; 10] = [0x08, 0x00, 0x00, 0x06, 0x00, 0x04, 0x44, 0xcd, 0x00, 0x00];

fn build_chrome158_quic_client_hello(
    server_name: &ServerName<'static>,
    alpn: &[Vec<u8>],
    quic_tp_bytes: &[u8],
    pq_11ec_share: &[u8],
    classic_x25519_pk: &[u8; 32],
) -> (Vec<u8>, bool) {
    let mut seeds = [0u8; 8];
    rand::rng().fill_bytes(&mut seeds);
    let g_cipher = pick_grease(seeds[0]);
    let g_ext1 = pick_grease(seeds[1]);
    let mut g_ext2 = pick_grease(seeds[2]);
    if g_ext2 == g_ext1 {
        g_ext2 = pick_grease(seeds[2].wrapping_add(1));
    }
    let g_group = pick_grease(seeds[3]);
    let g_vers = pick_grease(seeds[4]);

    let mut inner_exts: Vec<(u16, Vec<u8>)> = Vec::with_capacity(13);

    // 0x0000 server_name (omitted for IP literals per RFC 6066 §3)
    if let ServerName::DnsName(ref dns) = server_name {
        let host = dns.as_ref().as_bytes();
        let mut sni = Vec::with_capacity(5 + host.len());
        put_u16(&mut sni, (3 + host.len()) as u16);
        sni.push(0x00);
        put_u16(&mut sni, host.len() as u16);
        sni.extend_from_slice(host);
        inner_exts.push((0x0000, sni));
    }

    // 0x000a supported_groups: [GREASE, 0x11ec, 0x001d, 0x0017, 0x0018]
    let groups = [g_group, 0x11ec, 0x001d, 0x0017, 0x0018];
    let mut sg = Vec::with_capacity(2 + groups.len() * 2);
    put_u16(&mut sg, (groups.len() * 2) as u16);
    for g in groups {
        put_u16(&mut sg, g);
    }
    inner_exts.push((0x000a, sg));

    // 0x000d signature_algorithms (no 0x0807)
    let mut sa = Vec::with_capacity(2 + CHROME_QUIC_SIG_ALGS.len() * 2);
    put_u16(&mut sa, (CHROME_QUIC_SIG_ALGS.len() * 2) as u16);
    for alg in CHROME_QUIC_SIG_ALGS {
        put_u16(&mut sa, alg);
    }
    inner_exts.push((0x000d, sa));

    // 0x0010 ALPN + 0x44cd application_settings (ALPS)
    let mut offered_alps_0x44cd = false;
    if let Some(proto_list) = encode_proto_list_payload(alpn) {
        inner_exts.push((0x0010, proto_list.clone()));
        inner_exts.push((0x44cd, proto_list));
        offered_alps_0x44cd = true;
    }

    // 0x001b compress_certificate: Brotli (0x0002)
    inner_exts.push((0x001b, vec![0x02, 0x00, 0x02]));

    // 0x002b supported_versions: [GREASE, 0x0304] (TLS 1.3 only per RFC 9001 §4.2)
    let mut sv = Vec::with_capacity(5);
    sv.push(4);
    put_u16(&mut sv, g_vers);
    put_u16(&mut sv, 0x0304);
    inner_exts.push((0x002b, sv));

    // 0x002d psk_key_exchange_modes: psk_dhe_ke
    inner_exts.push((0x002d, vec![0x01, 0x01]));

    // 0x0033 key_share: [(g_group, [0x00]), (0x11ec, 1216B), (0x001d, 32B)]
    let entries_len = 5 + (4 + pq_11ec_share.len()) + (4 + classic_x25519_pk.len());
    let mut ks = Vec::with_capacity(2 + entries_len);
    put_u16(&mut ks, entries_len as u16);
    put_u16(&mut ks, g_group);
    put_u16(&mut ks, 1);
    ks.push(0x00);
    put_u16(&mut ks, 0x11ec);
    put_u16(&mut ks, pq_11ec_share.len() as u16);
    ks.extend_from_slice(pq_11ec_share);
    put_u16(&mut ks, 0x001d);
    put_u16(&mut ks, 32);
    ks.extend_from_slice(classic_x25519_pk);
    inner_exts.push((0x0033, ks));

    // 0x0039 quic_transport_parameters
    inner_exts.push((0x0039, quic_tp_bytes.to_vec()));

    // 0xca34 trust_anchors
    inner_exts.push((0xca34, CHROME_158_TRUST_ANCHORS.to_vec()));

    // 0xfe0d encrypted_client_hello (BoringSSL GREASE ECH)
    let mut ech_rnd = [0u8; 34];
    rand::rng().fill_bytes(&mut ech_rnd);
    let ech_payload_len = ECH_BORING_PAYLOAD_LENS[(ech_rnd[33] as usize) & 0x03];
    let mut ech = Vec::with_capacity(42 + ech_payload_len);
    ech.push(0x00); // outer
    put_u16(&mut ech, 0x0001); // HKDF-SHA256
    put_u16(&mut ech, 0x0001); // AES-128-GCM
    ech.push(ech_rnd[0]); // config_id
    put_u16(&mut ech, 32);
    ech.extend_from_slice(&ech_rnd[1..33]);
    put_u16(&mut ech, ech_payload_len as u16);
    let payload_off = ech.len();
    ech.resize(payload_off + ech_payload_len, 0);
    rand::rng().fill_bytes(&mut ech[payload_off..]);
    inner_exts.push((0xfe0d, ech));

    shuffle_slice(&mut inner_exts);

    let mut exts = Vec::with_capacity(1920);
    write_ext(&mut exts, g_ext1, &[]);
    for (et, eb) in inner_exts {
        write_ext(&mut exts, et, &eb);
    }
    write_ext(&mut exts, g_ext2, &[0x00]);

    let mut client_random = [0u8; 32];
    rand::rng().fill_bytes(&mut client_random);

    let mut body = Vec::with_capacity(52 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(&client_random);
    body.push(0x00); // 0-byte legacy_session_id (RFC 9001 §8.4)
    put_u16(&mut body, 8);
    for suite in [g_cipher, 0x1301, 0x1302, 0x1303] {
        put_u16(&mut body, suite);
    }
    body.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods
    put_u16(&mut body, exts.len() as u16);
    body.extend_from_slice(&exts);

    let mut msg = Vec::with_capacity(4 + body.len());
    msg.push(0x01);
    put_u24(&mut msg, body.len());
    msg.extend_from_slice(&body);
    (msg, offered_alps_0x44cd)
}

fn rebuild_quic_client_hello_for_hrr(
    ch1_msg: &[u8],
    replacement_ks: Option<(u16, &[u8])>,
    hrr_cookie: Option<&[u8]>,
) -> Option<Vec<u8>> {
    if ch1_msg.len() < 44 || ch1_msg[0] != 0x01 {
        return None;
    }
    let hs_len =
        ((ch1_msg[1] as usize) << 16) | ((ch1_msg[2] as usize) << 8) | (ch1_msg[3] as usize);
    if 4 + hs_len != ch1_msg.len() {
        return None;
    }
    let hs_body = &ch1_msg[4..];
    let mut pos = 34usize;
    let sid_len = *hs_body.get(pos)? as usize;
    pos += 1 + sid_len;
    if pos + 2 > hs_body.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([hs_body[pos], hs_body[pos + 1]]) as usize;
    pos += 2 + cs_len;
    let comp_len = *hs_body.get(pos)? as usize;
    pos += 1 + comp_len;
    if pos + 2 > hs_body.len() {
        return None;
    }
    let prefix = &hs_body[..pos];
    let exts_len = u16::from_be_bytes([hs_body[pos], hs_body[pos + 1]]) as usize;
    pos += 2;
    if pos + exts_len != hs_body.len() {
        return None;
    }

    let mut rebuilt_exts: Vec<(u16, Vec<u8>)> = Vec::new();
    let mut replaced_ks = false;
    while pos + 4 <= hs_body.len() {
        let et = u16::from_be_bytes([hs_body[pos], hs_body[pos + 1]]);
        let el = u16::from_be_bytes([hs_body[pos + 2], hs_body[pos + 3]]) as usize;
        pos += 4;
        if pos + el > hs_body.len() {
            return None;
        }
        let edata = &hs_body[pos..pos + el];
        pos += el;
        match et {
            0x0015 | 0x002a | 0x002c => {}
            0x0033 => {
                if let Some((selected_group, key_share_bytes)) = replacement_ks {
                    let mut entry = Vec::with_capacity(6 + key_share_bytes.len());
                    put_u16(&mut entry, (4 + key_share_bytes.len()) as u16);
                    put_u16(&mut entry, selected_group);
                    put_u16(&mut entry, key_share_bytes.len() as u16);
                    entry.extend_from_slice(key_share_bytes);
                    rebuilt_exts.push((0x0033, entry));
                } else {
                    rebuilt_exts.push((0x0033, edata.to_vec()));
                }
                replaced_ks = true;
            }
            _ => rebuilt_exts.push((et, edata.to_vec())),
        }
    }
    if !replaced_ks {
        return None;
    }
    if let Some(cookie) = hrr_cookie {
        if !cookie.is_empty() {
            let mut cpayload = Vec::with_capacity(2 + cookie.len());
            put_u16(&mut cpayload, cookie.len() as u16);
            cpayload.extend_from_slice(cookie);
            let insert_idx = if rebuilt_exts
                .last()
                .map(|(id, _)| (*id & 0x0f0f) == 0x0a0a)
                .unwrap_or(false)
            {
                rebuilt_exts.len() - 1
            } else {
                rebuilt_exts.len()
            };
            rebuilt_exts.insert(insert_idx, (0x002c, cpayload));
        }
    }

    let mut ext_bytes = Vec::with_capacity(hs_body.len());
    for (et, ep) in &rebuilt_exts {
        write_ext(&mut ext_bytes, *et, ep);
    }

    let mut body = Vec::with_capacity(prefix.len() + 2 + ext_bytes.len());
    body.extend_from_slice(prefix);
    put_u16(&mut body, ext_bytes.len() as u16);
    body.extend_from_slice(&ext_bytes);

    let mut out = Vec::with_capacity(4 + body.len());
    out.push(0x01);
    put_u24(&mut out, body.len());
    out.extend_from_slice(&body);
    Some(out)
}

struct ParsedQuicServerHello {
    is_hrr: bool,
    cipher_suite: u16,
    key_share_group: u16,
    key_share_bytes: Vec<u8>,
    cookie: Option<Vec<u8>>,
}

fn parse_quic_server_hello(body: &[u8]) -> Result<ParsedQuicServerHello, TransportError> {
    if body.len() < 38 || body[0] != 0x03 || body[1] != 0x03 {
        return Err(crypto_err(0x32, "malformed ServerHello header"));
    }
    let is_hrr = body[2..34] == TLS13_HRR_RANDOM;
    let sid_len = body[34] as usize;
    if sid_len != 0 {
        return Err(crypto_err(
            0x2f,
            "ServerHello legacy_session_id_echo mismatch for 0-byte QUIC ClientHello",
        ));
    }
    let mut pos = 35;
    if pos + 5 > body.len() {
        return Err(crypto_err(0x32, "truncated ServerHello"));
    }
    let cipher_suite = u16::from_be_bytes([body[pos], body[pos + 1]]);
    let comp_method = body[pos + 2];
    if comp_method != 0x00 {
        return Err(crypto_err(0x2f, "invalid ServerHello compression method"));
    }
    pos += 3;
    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + exts_len != body.len() {
        return Err(crypto_err(0x32, "ServerHello extensions length mismatch"));
    }

    let mut selected_version = 0u16;
    let mut key_share_group = 0u16;
    let mut key_share_bytes = Vec::new();
    let mut cookie = None;
    while pos < body.len() {
        if pos + 4 > body.len() {
            return Err(crypto_err(0x32, "truncated ServerHello extension"));
        }
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > body.len() {
            return Err(crypto_err(0x32, "ServerHello extension exceeds bounds"));
        }
        let ext_body = &body[pos..pos + ext_len];
        pos += ext_len;
        match ext_type {
            0x002b => {
                if ext_body.len() != 2 {
                    return Err(crypto_err(0x32, "malformed ServerHello supported_versions"));
                }
                selected_version = u16::from_be_bytes([ext_body[0], ext_body[1]]);
            }
            0x002c if is_hrr => {
                if ext_body.len() < 2 {
                    return Err(crypto_err(0x32, "malformed HRR cookie"));
                }
                let clen = u16::from_be_bytes([ext_body[0], ext_body[1]]) as usize;
                if clen == 0 || 2 + clen != ext_body.len() {
                    return Err(crypto_err(0x32, "invalid HRR cookie length"));
                }
                cookie = Some(ext_body[2..].to_vec());
            }
            0x0033 => {
                if is_hrr {
                    if ext_body.len() != 2 {
                        return Err(crypto_err(0x32, "malformed HRR key_share"));
                    }
                    key_share_group = u16::from_be_bytes([ext_body[0], ext_body[1]]);
                } else {
                    if ext_body.len() < 4 {
                        return Err(crypto_err(0x32, "malformed ServerHello key_share"));
                    }
                    key_share_group = u16::from_be_bytes([ext_body[0], ext_body[1]]);
                    let klen = u16::from_be_bytes([ext_body[2], ext_body[3]]) as usize;
                    if 4 + klen != ext_body.len() {
                        return Err(crypto_err(0x32, "ServerHello key_share length mismatch"));
                    }
                    key_share_bytes = ext_body[4..].to_vec();
                }
            }
            0xfe0d if is_hrr => {
                // RFC 9849 §5 / §7.1: ECH-capable servers send an 8-byte ECH confirmation in HRR.
                if ext_body.len() != 8 {
                    return Err(crypto_err(0x32, "invalid HRR ECH confirmation length"));
                }
            }
            _ => {
                return Err(crypto_err(
                    0x6e,
                    format!("unsupported extension 0x{ext_type:04x} in ServerHello"),
                ));
            }
        }
    }

    if selected_version != 0x0304 {
        return Err(crypto_err(0x46, "QUIC requires TLS 1.3 (0x0304)"));
    }
    Ok(ParsedQuicServerHello {
        is_hrr,
        cipher_suite,
        key_share_group,
        key_share_bytes,
        cookie,
    })
}

fn extract_server_cert_chain_and_ocsp(
    cert_msg_body: &[u8],
) -> Result<(Vec<Vec<u8>>, Vec<u8>), TransportError> {
    if cert_msg_body.len() < 4 {
        return Err(crypto_err(0x32, "TLS Certificate message too short"));
    }
    let ctx_len = cert_msg_body[0] as usize;
    if ctx_len != 0 {
        return Err(crypto_err(
            0x2f,
            "server TLS 1.3 Certificate request_context must be empty",
        ));
    }
    let list_len = ((cert_msg_body[1] as usize) << 16)
        | ((cert_msg_body[2] as usize) << 8)
        | (cert_msg_body[3] as usize);
    if 4 + list_len != cert_msg_body.len() {
        return Err(crypto_err(0x32, "TLS Certificate list length mismatch"));
    }
    let mut pos = 4usize;
    let end = cert_msg_body.len();
    let mut certs = Vec::new();
    let mut ocsp_resp = Vec::new();

    while pos < end {
        if pos + 3 > end {
            return Err(crypto_err(0x32, "truncated CertificateEntry"));
        }
        let clen = ((cert_msg_body[pos] as usize) << 16)
            | ((cert_msg_body[pos + 1] as usize) << 8)
            | (cert_msg_body[pos + 2] as usize);
        pos += 3;
        if clen == 0 || pos + clen + 2 > end {
            return Err(crypto_err(0x32, "invalid CertificateEntry length"));
        }
        let is_end_entity = certs.is_empty();
        certs.push(cert_msg_body[pos..pos + clen].to_vec());
        pos += clen;

        let elen = u16::from_be_bytes([cert_msg_body[pos], cert_msg_body[pos + 1]]) as usize;
        pos += 2;
        if pos + elen > end {
            return Err(crypto_err(0x32, "truncated CertificateEntry extensions"));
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
                    return Err(crypto_err(0x32, "malformed CertificateEntry extension"));
                }
                let edata = &cert_msg_body[epos..epos + el];
                epos += el;
                if et == 0x0005 && edata.len() >= 4 && edata[0] == 0x01 {
                    let olen = ((edata[1] as usize) << 16)
                        | ((edata[2] as usize) << 8)
                        | (edata[3] as usize);
                    if 4 + olen == edata.len() {
                        ocsp_resp = edata[4..].to_vec();
                    }
                }
            }
        }
        pos += elen;
    }

    if certs.is_empty() {
        return Err(crypto_err(0x2a, "server sent empty certificate chain"));
    }
    Ok((certs, ocsp_resp))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HsStage {
    ExpectServerHello,
    ExpectEncryptedExtensions,
    ExpectCertOrCertReq,
    ExpectCertificate,
    ExpectCertVerify,
    ExpectFinished,
    PostHandshake,
}

pub struct ChromeQuicSession {
    verifier: Arc<dyn ServerCertVerifier>,
    server_name: ServerName<'static>,
    alpn: Vec<Vec<u8>>,
    pq_x25519_sk: X25519Secret,
    classic_x25519_sk: X25519Secret,
    mlkem_dk: Option<Box<DecapsulationKey<MlKem768>>>,
    p256_sk: Option<p256::SecretKey>,
    ch1_msg: Vec<u8>,
    offered_alps_0x44cd: bool,
    peer_negotiated_alps: bool,
    transcript: Transcript,
    stage: HsStage,
    saw_hrr: bool,
    hrr_selected_group: Option<u16>,
    hrr_cipher: Option<Tls13Cipher>,
    cipher: Option<Tls13Cipher>,
    key_schedule: Option<Tls13KeySchedule>,
    cert_req_context: Option<Vec<u8>>,
    hs_buf: Vec<u8>,
    pending_initial_out: Vec<u8>,
    pending_hs_out: Vec<u8>,
    pending_hs_keys: Option<Keys>,
    pending_1rtt_keys: Option<Keys>,
    app_secrets: Option<(Vec<u8>, Vec<u8>)>,
    exporter_master_secret: Option<Vec<u8>>,
    peer_params: Option<TransportParameters>,
    peer_certs: Vec<CertificateDer<'static>>,
    negotiated_alpn: Option<Vec<u8>>,
    got_handshake_data: bool,
    handshaking: bool,
}

impl ChromeQuicSession {
    fn new(
        verifier: Arc<dyn ServerCertVerifier>,
        server_name: ServerName<'static>,
        alpn: Vec<Vec<u8>>,
        quic_tp_bytes: Vec<u8>,
    ) -> Self {
        let mut pq_x_seed = [0u8; 32];
        rand::rng().fill_bytes(&mut pq_x_seed);
        let pq_x25519_sk = X25519Secret::from(pq_x_seed);
        let pq_x25519_pk = X25519Public::from(&pq_x25519_sk);

        let (classic_x25519_sk, classic_x25519_pk) = loop {
            let mut classic_seed = [0u8; 32];
            rand::rng().fill_bytes(&mut classic_seed);
            let sk = X25519Secret::from(classic_seed);
            let pk = X25519Public::from(&sk);
            if pk.as_bytes() != pq_x25519_pk.as_bytes() {
                break (sk, pk);
            }
        };

        let (mlkem_dk, mlkem_ek) = MlKem768::generate_keypair();
        let mut pq_11ec_share = Vec::with_capacity(1216);
        pq_11ec_share.extend_from_slice(mlkem_ek.to_bytes().as_slice());
        pq_11ec_share.extend_from_slice(pq_x25519_pk.as_bytes());

        let (ch1_msg, offered_alps_0x44cd) = build_chrome158_quic_client_hello(
            &server_name,
            &alpn,
            &quic_tp_bytes,
            &pq_11ec_share,
            classic_x25519_pk.as_bytes(),
        );
        let mut transcript = Transcript::new();
        transcript.update(&ch1_msg);

        Self {
            verifier,
            server_name,
            alpn,
            pq_x25519_sk,
            classic_x25519_sk,
            mlkem_dk: Some(Box::new(mlkem_dk)),
            p256_sk: None,
            ch1_msg: ch1_msg.clone(),
            offered_alps_0x44cd,
            peer_negotiated_alps: false,
            transcript,
            stage: HsStage::ExpectServerHello,
            saw_hrr: false,
            hrr_selected_group: None,
            hrr_cipher: None,
            cipher: None,
            key_schedule: None,
            cert_req_context: None,
            hs_buf: Vec::new(),
            pending_initial_out: ch1_msg,
            pending_hs_out: Vec::new(),
            pending_hs_keys: None,
            pending_1rtt_keys: None,
            app_secrets: None,
            exporter_master_secret: None,
            peer_params: None,
            peer_certs: Vec::new(),
            negotiated_alpn: None,
            got_handshake_data: false,
            handshaking: true,
        }
    }

    fn handle_server_hello(
        &mut self,
        full_msg: &[u8],
        msg_body: &[u8],
    ) -> Result<(), TransportError> {
        let sh = parse_quic_server_hello(msg_body)?;
        let cipher = Tls13Cipher::from_id(sh.cipher_suite)
            .ok_or_else(|| crypto_err(0x2f, "unoffered TLS 1.3 cipher suite"))?;
        if let Some(prev_cipher) = self.hrr_cipher {
            if prev_cipher != cipher {
                return Err(crypto_err(
                    0x2f,
                    "ServerHello cipher suite changed after HelloRetryRequest",
                ));
            }
        }

        if sh.is_hrr {
            if self.saw_hrr {
                return Err(crypto_err(0x0a, "duplicate HelloRetryRequest"));
            }
            if !self.hs_buf.is_empty() {
                return Err(crypto_err(
                    0x0a,
                    "unexpected trailing bytes after HelloRetryRequest",
                ));
            }
            self.saw_hrr = true;
            self.hrr_cipher = Some(cipher);

            // RFC 8446 §4.4.1: replace CH1 in transcript with message_hash(CH1)
            self.transcript.set_cipher(cipher);
            let ch1_hash = self.transcript.current_hash();
            self.transcript = Transcript::new_with_cipher(cipher);
            self.transcript
                .update(&[0xfe, 0x00, 0x00, ch1_hash.len() as u8]);
            self.transcript.update(&ch1_hash);
            self.transcript.update(full_msg);

            let replacement_ks: Option<(u16, Vec<u8>)> = match sh.key_share_group {
                0 if sh.cookie.is_some() => {
                    self.hrr_selected_group = None;
                    None
                }
                0x001d => {
                    let mut fresh_seed = [0u8; 32];
                    rand::rng().fill_bytes(&mut fresh_seed);
                    let fresh_sk = X25519Secret::from(fresh_seed);
                    let fresh_pk = X25519Public::from(&fresh_sk);
                    let pub_bytes = fresh_pk.as_bytes().to_vec();
                    self.classic_x25519_sk = fresh_sk;
                    self.mlkem_dk = None;
                    self.hrr_selected_group = Some(0x001d);
                    Some((0x001d, pub_bytes))
                }
                0x0017 => {
                    let mut p256_seed = [0u8; 32];
                    let sk = loop {
                        rand::rng().fill_bytes(&mut p256_seed);
                        if let Ok(k) = p256::SecretKey::from_slice(&p256_seed) {
                            break k;
                        }
                    };
                    let pub_bytes = sk
                        .public_key()
                        .to_encoded_point(false)
                        .as_bytes()
                        .to_vec();
                    self.p256_sk = Some(sk);
                    self.mlkem_dk = None;
                    self.hrr_selected_group = Some(0x0017);
                    Some((0x0017, pub_bytes))
                }
                _ => {
                    return Err(crypto_err(
                        0x2f,
                        format!(
                            "invalid or unsupported HRR key_share group 0x{:04x}",
                            sh.key_share_group
                        ),
                    ));
                }
            };

            let ch2_msg = rebuild_quic_client_hello_for_hrr(
                &self.ch1_msg,
                replacement_ks.as_ref().map(|(g, b)| (*g, b.as_slice())),
                sh.cookie.as_deref(),
            )
            .ok_or_else(|| crypto_err(0x50, "failed to rebuild ClientHello2"))?;
            self.transcript.update(&ch2_msg);
            self.pending_initial_out.extend_from_slice(&ch2_msg);
            return Ok(());
        }

        if !self.hs_buf.is_empty() {
            return Err(crypto_err(
                0x0a,
                "unexpected trailing Initial handshake bytes after ServerHello",
            ));
        }

        if let Some(expected_grp) = self.hrr_selected_group {
            if sh.key_share_group != expected_grp {
                return Err(crypto_err(
                    0x2f,
                    "ServerHello key_share group mismatches HelloRetryRequest",
                ));
            }
        }

        let shared_secret: Vec<u8> = match sh.key_share_group {
            0x11ec if self.hrr_selected_group.is_none() && sh.key_share_bytes.len() == 1120 => {
                let mlkem_dk = self
                    .mlkem_dk
                    .take()
                    .ok_or_else(|| crypto_err(0x2f, "missing ML-KEM-768 decapsulation key"))?;
                let mlkem_ss = mlkem_dk
                    .decapsulate_slice(&sh.key_share_bytes[..1088])
                    .map_err(|_| crypto_err(0x33, "X25519MLKEM768 decapsulation failed"))?;
                let mut srv_pub_arr = [0u8; 32];
                srv_pub_arr.copy_from_slice(&sh.key_share_bytes[1088..1120]);
                let x_ss = self
                    .pq_x25519_sk
                    .diffie_hellman(&X25519Public::from(srv_pub_arr));
                if x_ss.as_bytes().iter().all(|&b| b == 0) {
                    return Err(crypto_err(0x2f, "X25519MLKEM768 low-order point"));
                }
                let mut combined = Vec::with_capacity(64);
                combined.extend_from_slice(mlkem_ss.as_slice());
                combined.extend_from_slice(x_ss.as_bytes());
                combined
            }
            0x001d if sh.key_share_bytes.len() == 32 => {
                let mut srv_pub_arr = [0u8; 32];
                srv_pub_arr.copy_from_slice(&sh.key_share_bytes);
                let x_ss = self
                    .classic_x25519_sk
                    .diffie_hellman(&X25519Public::from(srv_pub_arr));
                if x_ss.as_bytes().iter().all(|&b| b == 0) {
                    return Err(crypto_err(0x2f, "X25519 low-order point"));
                }
                x_ss.as_bytes().to_vec()
            }
            0x0017
                if self.saw_hrr
                    && sh.key_share_bytes.len() == 65
                    && self.p256_sk.is_some() =>
            {
                let p256_sk = self.p256_sk.take().unwrap();
                let peer_pk = p256::PublicKey::from_sec1_bytes(&sh.key_share_bytes)
                    .map_err(|_| crypto_err(0x2f, "invalid secp256r1 key share"))?;
                let shared =
                    p256::ecdh::diffie_hellman(p256_sk.to_nonzero_scalar(), peer_pk.as_affine());
                shared.raw_secret_bytes().to_vec()
            }
            _ => {
                return Err(crypto_err(
                    0x2f,
                    format!(
                        "invalid or unoffered ServerHello key_share group 0x{:04x}",
                        sh.key_share_group
                    ),
                ));
            }
        };

        self.cipher = Some(cipher);
        self.transcript.set_cipher(cipher);
        self.transcript.update(full_msg);

        let hello_hash = self.transcript.current_hash();
        let ks = Tls13KeySchedule::compute(cipher, &shared_secret, &hello_hash);
        let hs_keys = build_quic_keys(
            cipher,
            &ks.client_handshake_traffic_secret,
            &ks.server_handshake_traffic_secret,
        );
        self.pending_hs_keys = Some(hs_keys);
        self.key_schedule = Some(ks);
        self.stage = HsStage::ExpectEncryptedExtensions;
        Ok(())
    }

    fn handle_encrypted_extensions(&mut self, msg_body: &[u8]) -> Result<bool, TransportError> {
        if msg_body.len() < 2 {
            return Err(crypto_err(0x32, "EncryptedExtensions too short"));
        }
        let exts_len = u16::from_be_bytes([msg_body[0], msg_body[1]]) as usize;
        if 2 + exts_len != msg_body.len() {
            return Err(crypto_err(0x32, "EncryptedExtensions length mismatch"));
        }

        let mut pos = 2usize;
        let mut got_tp: Option<TransportParameters> = None;
        let mut got_alpn: Option<Vec<u8>> = None;
        let mut saw_alps = false;
        while pos < msg_body.len() {
            if pos + 4 > msg_body.len() {
                return Err(crypto_err(0x32, "truncated EncryptedExtensions entry"));
            }
            let et = u16::from_be_bytes([msg_body[pos], msg_body[pos + 1]]);
            let el = u16::from_be_bytes([msg_body[pos + 2], msg_body[pos + 3]]) as usize;
            pos += 4;
            if pos + el > msg_body.len() {
                return Err(crypto_err(0x32, "EncryptedExtensions entry exceeds bounds"));
            }
            let edata = &msg_body[pos..pos + el];
            pos += el;
            match et {
                0x0039 => {
                    if got_tp.is_some() {
                        return Err(crypto_err(0x6e, "duplicate quic_transport_parameters"));
                    }
                    let tp = TransportParameters::read(Side::Client, &mut Cursor::new(edata))?;
                    got_tp = Some(tp);
                }
                0x0010 => {
                    if got_alpn.is_some() || edata.len() < 4 {
                        return Err(crypto_err(0x32, "malformed EncryptedExtensions ALPN"));
                    }
                    let list_len = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                    let proto_len = edata[2] as usize;
                    if 2 + list_len != edata.len() || proto_len == 0 || 1 + proto_len != list_len {
                        return Err(crypto_err(0x32, "invalid EncryptedExtensions ALPN list"));
                    }
                    got_alpn = Some(edata[3..3 + proto_len].to_vec());
                }
                0x44cd => {
                    if saw_alps {
                        return Err(crypto_err(
                            0x6e,
                            "duplicate application_settings (0x44cd) in EncryptedExtensions",
                        ));
                    }
                    if !self.offered_alps_0x44cd {
                        return Err(crypto_err(
                            0x6e,
                            "unsolicited application_settings (0x44cd) in EncryptedExtensions",
                        ));
                    }
                    saw_alps = true;
                }
                _ => {}
            }
        }

        let tp = got_tp.ok_or_else(|| {
            crypto_err(
                0x6d,
                "missing quic_transport_parameters in EncryptedExtensions",
            )
        })?;
        self.peer_params = Some(tp);

        if !self.alpn.is_empty() {
            let Some(proto) = got_alpn else {
                return Err(crypto_err(0x78, "missing negotiated ALPN protocol"));
            };
            if !self.alpn.iter().any(|p| p == &proto) {
                return Err(crypto_err(0x78, "server selected unoffered ALPN protocol"));
            }
            self.negotiated_alpn = Some(proto);
        } else {
            self.negotiated_alpn = got_alpn;
        }
        self.peer_negotiated_alps = saw_alps;

        let first_ready = !self.got_handshake_data;
        self.got_handshake_data = true;
        Ok(first_ready)
    }
}

impl QuinnCryptoSession for ChromeQuicSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        let initial_secret = hkdf_extract(
            Tls13Cipher::Aes128GcmSha256,
            &RFC9001_INITIAL_SALT,
            dst_cid,
        );
        let client_in = hkdf_expand_label(
            Tls13Cipher::Aes128GcmSha256,
            &initial_secret,
            b"client in",
            b"",
            32,
        );
        let server_in = hkdf_expand_label(
            Tls13Cipher::Aes128GcmSha256,
            &initial_secret,
            b"server in",
            b"",
            32,
        );
        let (local, remote) = match side {
            Side::Client => (&client_in, &server_in),
            Side::Server => (&server_in, &client_in),
        };
        build_quic_keys(Tls13Cipher::Aes128GcmSha256, local, remote)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.got_handshake_data {
            return None;
        }
        Some(Box::new(quinn::crypto::rustls::HandshakeData {
            protocol: self.negotiated_alpn.clone(),
            server_name: None,
        }))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        if self.peer_certs.is_empty() {
            return None;
        }
        Some(Box::new(self.peer_certs.clone()))
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        Some(false)
    }

    fn is_handshaking(&self) -> bool {
        self.handshaking
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        if self.hs_buf.len().saturating_add(buf.len()) > MAX_CRYPTO_STREAM_BUF {
            return Err(TransportError {
                code: TransportErrorCode::CRYPTO_BUFFER_EXCEEDED,
                frame: None,
                reason: "TLS handshake buffer exceeded".into(),
            });
        }
        self.hs_buf.extend_from_slice(buf);

        let mut emitted_handshake_data = false;
        while self.hs_buf.len() >= 4 {
            let msg_type = self.hs_buf[0];
            let msg_len = ((self.hs_buf[1] as usize) << 16)
                | ((self.hs_buf[2] as usize) << 8)
                | (self.hs_buf[3] as usize);
            if msg_len > MAX_HANDSHAKE_MSG_LEN {
                return Err(TransportError {
                    code: TransportErrorCode::CRYPTO_BUFFER_EXCEEDED,
                    frame: None,
                    reason: "TLS handshake message exceeds 256 KiB".into(),
                });
            }
            if self.hs_buf.len() < 4 + msg_len {
                break;
            }
            let full_msg: Vec<u8> = self.hs_buf.drain(..4 + msg_len).collect();
            let msg_body = &full_msg[4..];

            match (self.stage, msg_type) {
                (HsStage::ExpectServerHello, 0x02) => {
                    self.handle_server_hello(&full_msg, msg_body)?;
                }
                (HsStage::ExpectEncryptedExtensions, 0x08) => {
                    if self.handle_encrypted_extensions(msg_body)? {
                        emitted_handshake_data = true;
                    }
                    self.transcript.update(&full_msg);
                    self.stage = HsStage::ExpectCertOrCertReq;
                }
                (HsStage::ExpectCertOrCertReq, 0x0d) => {
                    if msg_body.len() < 3 {
                        return Err(crypto_err(0x32, "malformed TLS CertificateRequest"));
                    }
                    let ctx_len = msg_body[0] as usize;
                    if 1 + ctx_len + 2 > msg_body.len() {
                        return Err(crypto_err(0x32, "truncated CertificateRequest context"));
                    }
                    let exts_len = u16::from_be_bytes([
                        msg_body[1 + ctx_len],
                        msg_body[1 + ctx_len + 1],
                    ]) as usize;
                    if 1 + ctx_len + 2 + exts_len != msg_body.len() {
                        return Err(crypto_err(0x32, "CertificateRequest extensions mismatch"));
                    }
                    self.cert_req_context = Some(msg_body[1..1 + ctx_len].to_vec());
                    self.transcript.update(&full_msg);
                    self.stage = HsStage::ExpectCertificate;
                }
                (HsStage::ExpectCertOrCertReq | HsStage::ExpectCertificate, 0x0b | 0x19) => {
                    let decompressed;
                    let cert_body: &[u8] = if msg_type == 0x19 {
                        decompressed = super::reality::decode_compressed_certificate_body(msg_body)
                            .map_err(|e| crypto_err(0x2a, e))?;
                        &decompressed
                    } else {
                        msg_body
                    };
                    let (cert_ders, ocsp_resp) = extract_server_cert_chain_and_ocsp(cert_body)?;
                    let end_entity = CertificateDer::from(cert_ders[0].as_slice());
                    let intermediates: Vec<CertificateDer<'_>> = cert_ders[1..]
                        .iter()
                        .map(|d| CertificateDer::from(d.as_slice()))
                        .collect();
                    self.verifier
                        .verify_server_cert(
                            &end_entity,
                            &intermediates,
                            &self.server_name,
                            &ocsp_resp,
                            UnixTime::now(),
                        )
                        .map_err(|e| {
                            crypto_err(
                                0x2a,
                                format!("X.509 server certificate verification failed: {e}"),
                            )
                        })?;
                    self.peer_certs = cert_ders.into_iter().map(CertificateDer::from).collect();
                    self.transcript.update(&full_msg);
                    self.stage = HsStage::ExpectCertVerify;
                }
                (HsStage::ExpectCertVerify, 0x0f) => {
                    if self.peer_certs.is_empty() || msg_body.len() < 4 {
                        return Err(crypto_err(0x32, "malformed CertificateVerify"));
                    }
                    let scheme = u16::from_be_bytes([msg_body[0], msg_body[1]]);
                    if !CHROME_QUIC_SIG_ALGS.contains(&scheme) {
                        return Err(crypto_err(
                            0x2f,
                            format!("server signed with unoffered scheme 0x{scheme:04x}"),
                        ));
                    }
                    let sig_len = u16::from_be_bytes([msg_body[2], msg_body[3]]) as usize;
                    if 4 + sig_len != msg_body.len() {
                        return Err(crypto_err(0x32, "CertificateVerify length mismatch"));
                    }
                    let th = self.transcript.current_hash();
                    let mut verify_msg = Vec::with_capacity(64 + 34 + th.len());
                    verify_msg.extend_from_slice(&[0x20u8; 64]);
                    verify_msg.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
                    verify_msg.extend_from_slice(&th);

                    let mut dss_reader = rustls::internal::msgs::codec::Reader::init(msg_body);
                    let dss = <rustls::DigitallySignedStruct as rustls::internal::msgs::codec::Codec>::read(
                        &mut dss_reader,
                    )
                    .map_err(|_| crypto_err(0x32, "malformed DigitallySignedStruct"))?;
                    self.verifier
                        .verify_tls13_signature(&verify_msg, &self.peer_certs[0], &dss)
                        .map_err(|e| {
                            crypto_err(0x33, format!("CertificateVerify signature invalid: {e}"))
                        })?;
                    self.transcript.update(&full_msg);
                    self.stage = HsStage::ExpectFinished;
                }
                (HsStage::ExpectFinished, 0x14) => {
                    let cipher = self
                        .cipher
                        .ok_or_else(|| crypto_err(0x50, "missing cipher"))?;
                    let ks = self
                        .key_schedule
                        .as_ref()
                        .ok_or_else(|| crypto_err(0x50, "missing key schedule"))?;
                    let expected_verify = compute_finished_verify_data(
                        cipher,
                        &ks.server_handshake_traffic_secret,
                        &self.transcript.current_hash(),
                    );
                    if msg_body.ct_eq(&expected_verify).unwrap_u8() != 1 {
                        return Err(crypto_err(0x33, "Server Finished verify_data mismatch"));
                    }
                    if !self.hs_buf.is_empty() {
                        return Err(crypto_err(
                            0x0a,
                            "unexpected trailing handshake bytes after Server Finished",
                        ));
                    }
                    self.transcript.update(&full_msg);
                    let after_sfin_hash = self.transcript.current_hash();
                    let (c_ap_0, s_ap_0, exp_master) =
                        ks.compute_app_and_exporter_secrets(&after_sfin_hash);
                    let one_rtt_keys = build_quic_keys(cipher, &c_ap_0, &s_ap_0);
                    self.app_secrets = Some((c_ap_0, s_ap_0));
                    self.exporter_master_secret = Some(exp_master);

                    if self.peer_negotiated_alps {
                        self.transcript.update(&CLIENT_ALPS_EE);
                        self.pending_hs_out.extend_from_slice(&CLIENT_ALPS_EE);
                    }

                    if let Some(ctx) = self.cert_req_context.take() {
                        let body_len = 1 + ctx.len() + 3;
                        let mut empty_cert = Vec::with_capacity(4 + body_len);
                        empty_cert.push(0x0b);
                        put_u24(&mut empty_cert, body_len);
                        empty_cert.push(ctx.len() as u8);
                        empty_cert.extend_from_slice(&ctx);
                        empty_cert.extend_from_slice(&[0x00, 0x00, 0x00]);
                        self.transcript.update(&empty_cert);
                        self.pending_hs_out.extend_from_slice(&empty_cert);
                    }

                    let client_fin_hash = self.transcript.current_hash();
                    let client_verify = compute_finished_verify_data(
                        cipher,
                        &ks.client_handshake_traffic_secret,
                        &client_fin_hash,
                    );
                    let mut cfin_msg = Vec::with_capacity(4 + client_verify.len());
                    cfin_msg.push(0x14);
                    put_u24(&mut cfin_msg, client_verify.len());
                    cfin_msg.extend_from_slice(&client_verify);
                    self.transcript.update(&cfin_msg);
                    self.pending_hs_out.extend_from_slice(&cfin_msg);
                    self.pending_1rtt_keys = Some(one_rtt_keys);
                    self.handshaking = false;
                    self.stage = HsStage::PostHandshake;
                }
                (HsStage::PostHandshake, 0x04) => {
                    // NewSessionTicket: ignore cleanly
                }
                (_, other) => {
                    return Err(crypto_err(
                        0x0a,
                        format!(
                            "unexpected TLS 1.3 handshake message 0x{other:02x} in {:?}",
                            self.stage
                        ),
                    ));
                }
            }
        }

        Ok(emitted_handshake_data)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        Ok(self.peer_params)
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        if !self.pending_initial_out.is_empty() {
            buf.extend_from_slice(&self.pending_initial_out);
            self.pending_initial_out.clear();
            return None;
        }
        if let Some(hs_keys) = self.pending_hs_keys.take() {
            return Some(hs_keys);
        }
        if let Some(one_rtt_keys) = self.pending_1rtt_keys.take() {
            buf.extend_from_slice(&self.pending_hs_out);
            self.pending_hs_out.clear();
            return Some(one_rtt_keys);
        }
        if !self.pending_hs_out.is_empty() {
            buf.extend_from_slice(&self.pending_hs_out);
            self.pending_hs_out.clear();
        }
        None
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let cipher = self.cipher?;
        let (ref mut c_ap, ref mut s_ap) = self.app_secrets.as_mut()?;
        let next_c = hkdf_expand_label(cipher, c_ap, b"quic ku", b"", cipher.hash_len());
        let next_s = hkdf_expand_label(cipher, s_ap, b"quic ku", b"", cipher.hash_len());
        let pair = KeyPair {
            local: QuicPacketKey::from_secret(cipher, &next_c),
            remote: QuicPacketKey::from_secret(cipher, &next_s),
        };
        *c_ap = next_c;
        *s_ap = next_s;
        Some(pair)
    }

    fn is_valid_retry(
        &self,
        orig_dst_cid: &ConnectionId,
        header: &[u8],
        payload: &[u8],
    ) -> bool {
        let Some(tag_start) = payload.len().checked_sub(16) else {
            return false;
        };
        let mut pseudo_packet =
            Vec::with_capacity(1 + orig_dst_cid.len() + header.len() + payload.len());
        pseudo_packet.push(orig_dst_cid.len() as u8);
        pseudo_packet.extend_from_slice(orig_dst_cid);
        pseudo_packet.extend_from_slice(header);
        let tag_offset = pseudo_packet.len() + tag_start;
        pseudo_packet.extend_from_slice(payload);

        let nonce = RingNonce::assume_unique_for_key(RETRY_INTEGRITY_NONCE_V1);
        let key = LessSafeKey::new(
            UnboundKey::new(&AES_128_GCM, &RETRY_INTEGRITY_KEY_V1).expect("valid Retry key"),
        );
        let (aad, tag) = pseudo_packet.split_at_mut(tag_offset);
        key.open_in_place(nonce, RingAad::from(aad), tag).is_ok()
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        let cipher = self.cipher.ok_or(ExportKeyingMaterialError)?;
        let exp_master = self
            .exporter_master_secret
            .as_ref()
            .ok_or(ExportKeyingMaterialError)?;
        let sub_secret = hkdf_expand_label(
            cipher,
            exp_master,
            label,
            &cipher.empty_hash(),
            cipher.hash_len(),
        );
        let ctx_hash = cipher.hash(context);
        hkdf_expand_label_into(cipher, &sub_secret, b"exporter", &ctx_hash, output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::Cursor;
    use std::net::SocketAddr;
    use std::time::Duration;

    use bytes::BytesMut;
    use hkdf::Hkdf;
    use hmac::{Hmac, Mac};
    use ml_kem::kem::Encapsulate;
    use ml_kem::{EncapsulationKey, MlKem768};
    use rand::RngCore;
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
    use ring::signature::EcdsaKeyPair;
    use rustls_pki_types::CertificateDer;
    use sha2::{Digest, Sha256, Sha384};
    use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

    use crate::model::{Hysteria2, LocalTLS, XHTTP};
    use crate::tunnel::hysteria2::{
        build_quic_client_config, build_quic_server_config, encode_hy2_udp_datagrams,
        Hy2UdpDefragmenter,
    };

    const TEST_INITIAL_SALT_V1: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ];
    const TEST_RETRY_KEY_V1: [u8; 16] = [
        0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8,
        0x4e,
    ];
    const TEST_RETRY_NONCE_V1: [u8; 12] = [
        0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
    ];

    fn is_grease_u16(v: u16) -> bool {
        (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff)
    }

    fn decode_quic_varint(buf: &[u8]) -> Option<(u64, usize)> {
        let first = *buf.first()?;
        let len = 1usize << (first >> 6);
        if buf.len() < len {
            return None;
        }
        let mut val = u64::from(first & 0x3f);
        for &b in &buf[1..len] {
            val = (val << 8) | u64::from(b);
        }
        Some((val, len))
    }

    fn encode_quic_varint(v: u64, out: &mut Vec<u8>) {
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

    fn test_hkdf_expand_label_sha256(secret: &[u8], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
        let full_len = 6 + label.len();
        let mut info = Vec::with_capacity(4 + full_len + context.len());
        info.extend_from_slice(&(len as u16).to_be_bytes());
        info.push(full_len as u8);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label);
        info.push(context.len() as u8);
        info.extend_from_slice(context);
        let hk = Hkdf::<Sha256>::from_prk(secret).unwrap();
        let mut out = vec![0u8; len];
        hk.expand(&info, &mut out).unwrap();
        out
    }

    fn test_hkdf_expand_label_sha384(secret: &[u8], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
        let full_len = 6 + label.len();
        let mut info = Vec::with_capacity(4 + full_len + context.len());
        info.extend_from_slice(&(len as u16).to_be_bytes());
        info.push(full_len as u8);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label);
        info.push(context.len() as u8);
        info.extend_from_slice(context);
        let hk = Hkdf::<Sha384>::from_prk(secret).unwrap();
        let mut out = vec![0u8; len];
        hk.expand(&info, &mut out).unwrap();
        out
    }

    fn decrypt_client_initial_datagram(
        dgram: &[u8],
        expected_dcid: Option<&[u8]>,
    ) -> (Vec<u8>, Vec<(usize, Vec<u8>)>) {
        decrypt_client_initial_datagram_inner(dgram, expected_dcid, true)
    }

    fn decrypt_client_initial_datagram_inner(
        dgram: &[u8],
        key_dcid: Option<&[u8]>,
        enforce_same_header_dcid: bool,
    ) -> (Vec<u8>, Vec<(usize, Vec<u8>)>) {
        assert!(dgram.len() >= 1200, "Initial UDP datagram must be >= 1200B, got {}", dgram.len());
        let mut pos = 0usize;
        let mut dcid_out: Option<Vec<u8>> = key_dcid.map(|d| d.to_vec());
        let mut crypto_chunks = Vec::new();

        while pos < dgram.len() {
            if (dgram[pos] & 0x80) == 0 {
                break;
            }
            let pkt = &dgram[pos..];
            assert!(pkt.len() >= 7, "truncated QUIC Long Header");
            let pkt_type = (pkt[0] >> 4) & 0x03;
            let version = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
            assert_eq!(version, 0x0000_0001, "expected QUIC v1");
            let dcid_len = pkt[5] as usize;
            if enforce_same_header_dcid {
                assert_eq!(dcid_len, 8, "client QUIC Initial DCID length must be 8 bytes, got {dcid_len}");
            }
            let dcid = &pkt[6..6 + dcid_len];
            if let Some(ref exp) = dcid_out {
                if enforce_same_header_dcid {
                    assert_eq!(dcid, exp.as_slice(), "Initial DCID changed mid-flight");
                }
            } else {
                dcid_out = Some(dcid.to_vec());
            }
            let scid_len = pkt[6 + dcid_len] as usize;
            assert_eq!(scid_len, 0, "client QUIC Initial SCID length must be 0 bytes, got {scid_len}");
            let mut hpos = 6 + dcid_len + 1 + scid_len;
            if pkt_type != 0 {
                break;
            }
            let (tok_len, n) = decode_quic_varint(&pkt[hpos..]).expect("token_len varint");
            hpos += n + (tok_len as usize);
            let (rem_len, n) = decode_quic_varint(&pkt[hpos..]).expect("length varint");
            hpos += n;
            let pn_off = hpos;
            let pkt_total = pn_off + (rem_len as usize);
            assert!(pkt_total <= pkt.len(), "Initial packet length exceeds datagram");

            let salt_dcid = dcid_out.as_deref().unwrap();
            let (prk, _) = Hkdf::<Sha256>::extract(Some(&TEST_INITIAL_SALT_V1), salt_dcid);
            let client_in = test_hkdf_expand_label_sha256(&prk, b"client in", b"", 32);
            let key_bytes = test_hkdf_expand_label_sha256(&client_in, b"quic key", b"", 16);
            let iv_bytes = test_hkdf_expand_label_sha256(&client_in, b"quic iv", b"", 12);
            let hp_bytes = test_hkdf_expand_label_sha256(&client_in, b"quic hp", b"", 16);

            let hp_key =
                ring::aead::quic::HeaderProtectionKey::new(&ring::aead::quic::AES_128, &hp_bytes)
                    .unwrap();
            let mask = hp_key.new_mask(&pkt[pn_off + 4..pn_off + 20]).unwrap();
            let first_unmasked = pkt[0] ^ (mask[0] & 0x0f);
            let pn_len = ((first_unmasked & 0x03) as usize) + 1;

            let mut header = pkt[..pn_off + pn_len].to_vec();
            header[0] = first_unmasked;
            let mut pn = 0u64;
            for i in 0..pn_len {
                header[pn_off + i] ^= mask[1 + i];
                pn = (pn << 8) | u64::from(header[pn_off + i]);
            }

            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&iv_bytes);
            let pn_be = pn.to_be_bytes();
            for i in 0..8 {
                nonce[4 + i] ^= pn_be[i];
            }

            let aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key_bytes).unwrap());
            let mut ciphertext = pkt[pn_off + pn_len..pkt_total].to_vec();
            let plain = aead
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(&header),
                    &mut ciphertext,
                )
                .expect("decrypt QUIC v1 Initial payload");

            let mut fpos = 0usize;
            while fpos < plain.len() {
                let ft = plain[fpos];
                fpos += 1;
                match ft {
                    0x00 | 0x01 => {}
                    0x02 | 0x03 => {
                        let (_, n1) = decode_quic_varint(&plain[fpos..]).unwrap();
                        fpos += n1;
                        let (_, n2) = decode_quic_varint(&plain[fpos..]).unwrap();
                        fpos += n2;
                        let (rc, n3) = decode_quic_varint(&plain[fpos..]).unwrap();
                        fpos += n3;
                        let (_, n4) = decode_quic_varint(&plain[fpos..]).unwrap();
                        fpos += n4;
                        for _ in 0..rc {
                            let (_, ng) = decode_quic_varint(&plain[fpos..]).unwrap();
                            fpos += ng;
                            let (_, nr) = decode_quic_varint(&plain[fpos..]).unwrap();
                            fpos += nr;
                        }
                        if ft == 0x03 {
                            for _ in 0..3 {
                                let (_, ne) = decode_quic_varint(&plain[fpos..]).unwrap();
                                fpos += ne;
                            }
                        }
                    }
                    0x06 => {
                        let (off, n1) = decode_quic_varint(&plain[fpos..]).unwrap();
                        fpos += n1;
                        let (clen, n2) = decode_quic_varint(&plain[fpos..]).unwrap();
                        fpos += n2;
                        let clen_u = clen as usize;
                        crypto_chunks.push((off as usize, plain[fpos..fpos + clen_u].to_vec()));
                        fpos += clen_u;
                    }
                    other => panic!("unexpected frame 0x{other:02x} in client Initial"),
                }
            }

            pos += pkt_total;
        }

        (dcid_out.expect("at least one Initial packet"), crypto_chunks)
    }

    struct ParsedTestClientHello {
        legacy_session_id: Vec<u8>,
        ciphers: Vec<u16>,
        ext_order: Vec<u16>,
        exts: HashMap<u16, Vec<u8>>,
    }

    fn parse_raw_tls_client_hello(msg: &[u8]) -> ParsedTestClientHello {
        assert!(msg.len() >= 4 && msg[0] == 0x01, "expected TLS ClientHello (0x01)");
        let body_len = ((msg[1] as usize) << 16) | ((msg[2] as usize) << 8) | (msg[3] as usize);
        assert_eq!(4 + body_len, msg.len(), "ClientHello handshake length mismatch");
        let body = &msg[4..];
        assert_eq!(&body[0..2], &[0x03, 0x03], "legacy_version 0x0303");
        let mut pos = 34usize;
        let sid_len = body[pos] as usize;
        pos += 1;
        let legacy_session_id = body[pos..pos + sid_len].to_vec();
        pos += sid_len;

        let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        assert_eq!(cs_len % 2, 0);
        let mut ciphers = Vec::with_capacity(cs_len / 2);
        for &chunk in body[pos..pos + cs_len].as_chunks::<2>().0 {
            ciphers.push(u16::from_be_bytes(chunk));
        }
        pos += cs_len;

        let comp_len = body[pos] as usize;
        pos += 1;
        assert_eq!(&body[pos..pos + comp_len], &[0x00]);
        pos += comp_len;

        let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        assert_eq!(pos + exts_len, body.len(), "extensions total length mismatch");
        let mut ext_order = Vec::new();
        let mut exts = HashMap::new();
        while pos < body.len() {
            let et = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let el = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            ext_order.push(et);
            exts.insert(et, body[pos..pos + el].to_vec());
            pos += el;
        }
        ParsedTestClientHello {
            legacy_session_id,
            ciphers,
            ext_order,
            exts,
        }
    }

    fn make_zero_scid_client_endpoint(client_cfg: quinn::ClientConfig) -> quinn::Endpoint {
        let udp_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        udp_sock.set_nonblocking(true).unwrap();
        let mut ep_cfg = quinn::EndpointConfig::default();
        ep_cfg.cid_generator(|| Box::new(quinn_proto::RandomConnectionIdGenerator::new(0)));
        let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
        let abstract_sock = runtime.wrap_udp_socket(udp_sock).unwrap();
        let mut ep =
            quinn::Endpoint::new_with_abstract_socket(ep_cfg, None, abstract_sock, runtime)
                .unwrap();
        ep.set_default_client_config(client_cfg);
        ep
    }

    async fn capture_client_hello_from_quinn(local: &LocalTLS, server_name: &str) -> ParsedTestClientHello {
        let capture_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let capture_addr = capture_sock.local_addr().unwrap();

        let client_cfg = build_quic_client_config(local).expect("build_quic_client_config");
        let ep = make_zero_scid_client_endpoint(client_cfg);
        let connecting = ep.connect(capture_addr, server_name).expect("ep.connect");
        let dial_task = tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(10), connecting).await;
        });

        let mut dcid: Option<Vec<u8>> = None;
        let mut reassembled: Vec<u8> = Vec::new();
        let mut seen: Vec<bool> = Vec::new();
        let mut expected_total: Option<usize> = None;

        for _ in 0..8 {
            let mut buf = [0u8; 2048];
            let (n, _) = tokio::time::timeout(Duration::from_secs(10), capture_sock.recv_from(&mut buf))
                .await
                .expect("capture recv_from timeout")
                .expect("capture recv_from io");
            let (pkt_dcid, chunks) = decrypt_client_initial_datagram(&buf[..n], dcid.as_deref());
            dcid = Some(pkt_dcid);
            for (off, data) in chunks {
                let end = off + data.len();
                if end > reassembled.len() {
                    reassembled.resize(end, 0);
                    seen.resize(end, false);
                }
                for (i, &b) in data.iter().enumerate() {
                    reassembled[off + i] = b;
                    seen[off + i] = true;
                }
            }
            let contig = seen.iter().take_while(|&&s| s).count();
            if contig >= 4 {
                assert_eq!(reassembled[0], 0x01, "CRYPTO offset 0 must start with TLS ClientHello");
                let blen = ((reassembled[1] as usize) << 16)
                    | ((reassembled[2] as usize) << 8)
                    | (reassembled[3] as usize);
                expected_total = Some(4 + blen);
                if contig >= 4 + blen {
                    reassembled.truncate(4 + blen);
                    break;
                }
            }
        }

        dial_task.abort();
        ep.close(0u32.into(), b"");

        let total = expected_total.expect("received ClientHello header");
        assert_eq!(reassembled.len(), total, "incomplete reassembled ClientHello");
        parse_raw_tls_client_hello(&reassembled)
    }

    fn assert_chrome158_quic_client_hello(
        ch: &ParsedTestClientHello,
        expect_sni: Option<&str>,
        expect_datagram_tp: bool,
    ) {
        assert!(
            ch.legacy_session_id.is_empty(),
            "QUIC Chrome 158 ClientHello must use 0-byte legacy_session_id"
        );

        // Ciphers: [GREASE, 0x1301, 0x1302, 0x1303]
        assert_eq!(ch.ciphers.len(), 4, "Chrome QUIC ciphers must be [GREASE, 0x1301, 0x1302, 0x1303], got {:04x?}", ch.ciphers);
        assert!(is_grease_u16(ch.ciphers[0]), "first cipher must be GREASE, got 0x{:04x}", ch.ciphers[0]);
        assert_eq!(&ch.ciphers[1..], &[0x1301, 0x1302, 0x1303]);

        // Leading & trailing GREASE extensions
        assert!(ch.ext_order.len() >= 13, "expected Chrome 158 QUIC extension set");
        let first_ext = *ch.ext_order.first().unwrap();
        let last_ext = *ch.ext_order.last().unwrap();
        assert!(is_grease_u16(first_ext), "leading extension must be GREASE, got 0x{first_ext:04x}");
        assert!(is_grease_u16(last_ext), "trailing extension must be GREASE, got 0x{last_ext:04x}");
        assert_ne!(first_ext, last_ext, "leading and trailing GREASE extensions must be distinct");

        // SNI presence / omission for IP literals
        match expect_sni {
            Some(host) => {
                let sni = ch.exts.get(&0x0000).expect("SNI 0x0000 must be present for DNS host");
                assert_eq!(&sni[5..], host.as_bytes());
            }
            None => {
                assert!(
                    !ch.exts.contains_key(&0x0000),
                    "RFC 6066 forbids SNI 0x0000 for IP literal server_name"
                );
            }
        }

        // supported_groups (0x000a): [GREASE, 0x11ec, 0x001d, 0x0017, 0x0018]
        let sg = ch.exts.get(&0x000a).expect("supported_groups 0x000a");
        assert_eq!(sg.len(), 2 + 5 * 2);
        let sg_first = u16::from_be_bytes([sg[2], sg[3]]);
        assert!(is_grease_u16(sg_first), "supported_groups must start with GREASE");
        assert_eq!(
            &sg[4..],
            &[0x11, 0xec, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18],
            "supported_groups must be [GREASE, 0x11ec, 0x001d, 0x0017, 0x0018]"
        );

        // signature_algorithms (0x000d): 8 Chrome algs, NO 0x0807
        let sa = ch.exts.get(&0x000d).expect("signature_algorithms 0x000d");
        let sa_list_len = u16::from_be_bytes([sa[0], sa[1]]) as usize;
        assert_eq!(2 + sa_list_len, sa.len());
        let mut sig_algs = Vec::new();
        for &c in sa[2..].as_chunks::<2>().0 {
            sig_algs.push(u16::from_be_bytes(c));
        }
        assert!(
            !sig_algs.contains(&0x0807),
            "Chrome QUIC signature_algorithms must NOT advertise 0x0807 (Ed25519)"
        );
        assert_eq!(
            sig_algs,
            vec![0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]
        );

        // supported_versions (0x002b): [GREASE, 0x0304] (TLS 1.3 only in QUIC)
        let sv = ch.exts.get(&0x002b).expect("supported_versions 0x002b");
        assert_eq!(sv.len(), 5, "QUIC supported_versions must be [len=4, GREASE, 0x0304]");
        assert_eq!(sv[0], 4);
        assert!(is_grease_u16(u16::from_be_bytes([sv[1], sv[2]])));
        assert_eq!(&sv[3..5], &[0x03, 0x04]);

        // key_share (0x0033): [(sg_first, 1B 0x00), (0x11ec, 1216B), (0x001d, 32B)]
        let ks = ch.exts.get(&0x0033).expect("key_share 0x0033");
        let ks_list_len = u16::from_be_bytes([ks[0], ks[1]]) as usize;
        assert_eq!(2 + ks_list_len, ks.len());
        let mut kpos = 2usize;
        let mut ks_entries: Vec<(u16, Vec<u8>)> = Vec::new();
        while kpos < ks.len() {
            let grp = u16::from_be_bytes([ks[kpos], ks[kpos + 1]]);
            let klen = u16::from_be_bytes([ks[kpos + 2], ks[kpos + 3]]) as usize;
            kpos += 4;
            ks_entries.push((grp, ks[kpos..kpos + klen].to_vec()));
            kpos += klen;
        }
        assert_eq!(
            ks_entries.len(),
            3,
            "Chrome 158 QUIC key_share must contain [(g_group, 1B), (0x11ec, 1216B), (0x001d, 32B)], got groups: {:04x?}",
            ks_entries.iter().map(|(g, b)| (*g, b.len())).collect::<Vec<_>>()
        );
        assert_eq!(
            ks_entries[0].0, sg_first,
            "leading GREASE key_share group must match supported_groups[0]"
        );
        assert_eq!(ks_entries[0].1.as_slice(), &[0x00]);
        assert_eq!((ks_entries[1].0, ks_entries[1].1.len()), (0x11ec, 1216));
        assert_eq!((ks_entries[2].0, ks_entries[2].1.len()), (0x001d, 32));
        assert_ne!(
            &ks_entries[1].1[1184..1216],
            ks_entries[2].1.as_slice(),
            "0x11ec X25519 share and 0x001d X25519 share must use independent secret keys"
        );

        // ECH (0xfe0d), ALPS (0x44cd), Brotli (0x001b), trust_anchors (0xca34), psk_key_exchange_modes (0x002d)
        assert_eq!(ch.exts.get(&0x0010).map(|v| v.as_slice()), Some(&[0x00, 0x03, 0x02, b'h', b'3'][..]));
        assert_eq!(ch.exts.get(&0x44cd).map(|v| v.as_slice()), Some(&[0x00, 0x03, 0x02, b'h', b'3'][..]));
        assert_eq!(ch.exts.get(&0x001b).map(|v| v.as_slice()), Some(&[0x02, 0x00, 0x02][..]));
        assert_eq!(ch.exts.get(&0x002d).map(|v| v.as_slice()), Some(&[0x01, 0x01][..]));
        let ta = ch.exts.get(&0xca34).expect("trust_anchors 0xca34");
        assert_eq!(ta.len(), 186, "Chrome 158 trust_anchors must be 186 bytes");

        let ech = ch.exts.get(&0xfe0d).expect("ECH 0xfe0d");
        assert!(ech.len() >= 42 && ech[0] == 0x00);
        assert_eq!(&ech[1..5], &[0x00, 0x01, 0x00, 0x01]);
        assert_eq!(u16::from_be_bytes([ech[6], ech[7]]), 32);
        let ech_payload_len = u16::from_be_bytes([ech[40], ech[41]]) as usize;
        assert!([144, 176, 208, 240].contains(&ech_payload_len));
        assert_eq!(42 + ech_payload_len, ech.len());

        // QUIC transport parameters (0x0039)
        let tp = ch.exts.get(&0x0039).expect("quic_transport_parameters 0x0039");
        let mut tpos = 0usize;
        let mut tp_ids = Vec::new();
        while tpos < tp.len() {
            let (id, n1) = decode_quic_varint(&tp[tpos..]).expect("tp id varint");
            tpos += n1;
            let (vlen, n2) = decode_quic_varint(&tp[tpos..]).expect("tp len varint");
            tpos += n2 + (vlen as usize);
            assert!(tpos <= tp.len());
            tp_ids.push(id);
        }
        assert!(
            !tp_ids.contains(&0xff04_de1b),
            "quinn draft min_ack_delay (0xff04de1b) MUST be stripped from transport parameters"
        );
        let grease_tp_count = tp_ids
            .iter()
            .filter(|&&id| id >= 27 && (id - 27) % 31 == 0)
            .count();
        assert_eq!(
            grease_tp_count, 1,
            "exactly one Chrome GREASE transport parameter (27 + 31*N) must be present, got ids: {tp_ids:x?}"
        );
        assert_eq!(
            tp_ids.contains(&0x0020),
            expect_datagram_tp,
            "max_datagram_frame_size (0x0020) mismatch (expected {expect_datagram_tp}) in {tp_ids:x?}"
        );
    }

    #[tokio::test]
    async fn hy2_and_xhttp_h3_emit_chrome158_pq_ech_quic_initial_with_8b_dcid_and_no_min_ack_delay() {
        tokio::time::timeout(Duration::from_secs(10), async move {
            let cert = rcgen::generate_simple_self_signed(vec![
                "localhost".to_string(),
                "127.0.0.1".to_string(),
            ])
            .unwrap();
            let cert_pem = cert.cert.pem();
            let key_pem = cert.key_pair.serialize_pem();

            let untrusted_cert =
                rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
            let untrusted_pem = untrusted_cert.cert.pem();

            let hy2_cli_local = LocalTLS {
                protocol: "hysteria2".to_string(),
                ca_pem: cert_pem.clone(),
                hysteria2: Hysteria2 {
                    password: "hy2-test-password".to_string(),
                    ..Default::default()
                },
                ..Default::default()
            };
            let xhttp_h3_cli_local = LocalTLS {
                protocol: "vless".to_string(),
                transport_security: "tls".to_string(),
                ca_pem: cert_pem.clone(),
                xhttp: XHTTP {
                    path: "/xhttp-h3".to_string(),
                    ..Default::default()
                },
                ..Default::default()
            };

            // 1. Intercept Initial UDP datagrams for Hysteria2 (DNS SNI -> 0x0020 present, 0xff04de1b absent)
            let ch_hy2 = tokio::time::timeout(
                Duration::from_secs(10),
                capture_client_hello_from_quinn(&hy2_cli_local, "localhost"),
            )
            .await
            .expect("capture hy2 ClientHello timeout");
            assert_chrome158_quic_client_hello(&ch_hy2, Some("localhost"), true);

            // 2. Intercept Initial UDP datagrams for XHTTP-h3 (DNS SNI -> 0x0020 absent, 0xff04de1b absent)
            let ch_xhttp = tokio::time::timeout(
                Duration::from_secs(10),
                capture_client_hello_from_quinn(&xhttp_h3_cli_local, "localhost"),
            )
            .await
            .expect("capture xhttp-h3 ClientHello timeout");
            assert_chrome158_quic_client_hello(&ch_xhttp, Some("localhost"), false);

            // 3. Intercept Initial UDP datagrams for IP literal ("127.0.0.1" -> RFC 6066 omits SNI 0x0000)
            let ch_ip = tokio::time::timeout(
                Duration::from_secs(10),
                capture_client_hello_from_quinn(&xhttp_h3_cli_local, "127.0.0.1"),
            )
            .await
            .expect("capture IP ClientHello timeout");
            assert_chrome158_quic_client_hello(&ch_ip, None, false);

            // 4. Full end-to-end QUIC handshake against build_quic_server_config (triggers HRR 0x11ec -> 0x001d!)
            //    + bidi stream echo + HY2 UDP datagram echo + IP SAN connect!
            let srv_local = LocalTLS {
                protocol: "hysteria2".to_string(),
                cert_pem: cert_pem.clone(),
                key_pem,
                hysteria2: Hysteria2 {
                    password: "hy2-test-password".to_string(),
                    ..Default::default()
                },
                ..Default::default()
            };
            let srv_cfg = build_quic_server_config(&srv_local).expect("build_quic_server_config");
            let srv_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            srv_udp.set_nonblocking(true).unwrap();
            let srv_addr: SocketAddr = srv_udp.local_addr().unwrap();
            let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
            let srv_ep = quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                Some(srv_cfg),
                srv_udp,
                runtime,
            )
            .unwrap();

            let srv_ep_clone = srv_ep.clone();
            let srv_task = tokio::spawn(async move {
                while let Ok(Some(incoming)) =
                    tokio::time::timeout(Duration::from_secs(10), srv_ep_clone.accept()).await
                {
                    tokio::spawn(async move {
                        let Ok(Ok(conn)) =
                            tokio::time::timeout(Duration::from_secs(10), incoming).await
                        else {
                            return;
                        };
                        let conn_dgram = conn.clone();
                        tokio::spawn(async move {
                            if let Ok(Ok(dg)) = tokio::time::timeout(
                                Duration::from_secs(10),
                                conn_dgram.read_datagram(),
                            )
                            .await
                            {
                                let _ = conn_dgram.send_datagram(dg);
                            }
                        });
                        if let Ok(Ok((mut send, mut recv))) =
                            tokio::time::timeout(Duration::from_secs(10), conn.accept_bi()).await
                        {
                            if let Ok(Ok(data)) = tokio::time::timeout(
                                Duration::from_secs(10),
                                recv.read_to_end(65536),
                            )
                            .await
                            {
                                let _ = tokio::time::timeout(
                                    Duration::from_secs(10),
                                    send.write_all(&data),
                                )
                                .await;
                                let _ = send.finish();
                            }
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    });
                }
            });

            // 4a. Connect with DNS SNI ("localhost") -> HRR 0x11ec -> 0x001d -> bidi echo + HY2 UDP datagram echo
            let cli_ep = make_zero_scid_client_endpoint(
                build_quic_client_config(&hy2_cli_local).unwrap(),
            );
            let conn = tokio::time::timeout(
                Duration::from_secs(10),
                cli_ep.connect(srv_addr, "localhost").unwrap(),
            )
            .await
            .expect("QUIC connect timeout")
            .expect("QUIC HRR handshake should succeed");

            let hs_any = conn.handshake_data().expect("handshake_data present");
            let hs_data = hs_any
                .downcast::<quinn::crypto::rustls::HandshakeData>()
                .expect("downcast HandshakeData");
            assert_eq!(hs_data.protocol.as_deref(), Some(&b"h3"[..]));
            let peer_any = conn.peer_identity().expect("peer_identity present");
            let peer_certs = peer_any
                .downcast::<Vec<CertificateDer<'static>>>()
                .expect("downcast Vec<CertificateDer>");
            assert_eq!(peer_certs.len(), 1);

            let (mut send, mut recv) =
                tokio::time::timeout(Duration::from_secs(10), conn.open_bi())
                    .await
                    .expect("open_bi timeout")
                    .expect("open_bi ok");
            let payload = b"chrome158-pq-ech-bidi-echo-payload";
            tokio::time::timeout(Duration::from_secs(10), send.write_all(payload))
                .await
                .expect("write_all timeout")
                .expect("write_all ok");
            send.finish().unwrap();
            let echoed = tokio::time::timeout(Duration::from_secs(10), recv.read_to_end(4096))
                .await
                .expect("read_to_end timeout")
                .expect("read_to_end ok");
            assert_eq!(echoed, payload);

            // HY2 UDP datagram echo over negotiated RFC 9221 QUIC datagrams
            let hy2_dgrams =
                encode_hy2_udp_datagrams(42, 1, "8.8.8.8:53", b"hy2-udp-over-chrome-quic", 1200);
            assert_eq!(hy2_dgrams.len(), 1);
            conn.send_datagram(hy2_dgrams[0].clone())
                .expect("send_datagram must succeed when 0x0020 negotiated");
            let rx_dg = tokio::time::timeout(Duration::from_secs(10), conn.read_datagram())
                .await
                .expect("read_datagram timeout")
                .expect("read_datagram ok");
            let mut defrag = Hy2UdpDefragmenter::new();
            let (sid, addr, udp_body) = defrag.push(&rx_dg).expect("decode echoed HY2 UDP datagram");
            assert_eq!(sid, 42);
            assert_eq!(addr, "8.8.8.8:53");
            assert_eq!(udp_body, b"hy2-udp-over-chrome-quic");

            // 4b. Connect by IP SAN ("127.0.0.1", no SNI extension) succeeds
            let ip_conn = tokio::time::timeout(
                Duration::from_secs(10),
                cli_ep.connect(srv_addr, "127.0.0.1").unwrap(),
            )
            .await
            .expect("IP connect timeout")
            .expect("IP SAN QUIC handshake should succeed");
            ip_conn.close(0u32.into(), b"");

            // 4c. Wrong hostname MUST fail X.509 verification cleanly
            let wrong_host_res = tokio::time::timeout(
                Duration::from_secs(10),
                cli_ep.connect(srv_addr, "wrong-host.veilink.test").unwrap(),
            )
            .await
            .expect("wrong hostname connect timeout");
            assert!(
                wrong_host_res.is_err(),
                "wrong hostname must fail X.509 server certificate verification"
            );

            // 4d. Wrong CA MUST fail X.509 verification cleanly
            let wrong_ca_local = LocalTLS {
                ca_pem: untrusted_pem,
                ..hy2_cli_local.clone()
            };
            let wrong_ca_ep = make_zero_scid_client_endpoint(
                build_quic_client_config(&wrong_ca_local).unwrap(),
            );
            let wrong_ca_res = tokio::time::timeout(
                Duration::from_secs(10),
                wrong_ca_ep.connect(srv_addr, "localhost").unwrap(),
            )
            .await
            .expect("wrong CA connect timeout");
            assert!(
                wrong_ca_res.is_err(),
                "untrusted CA must fail X.509 server certificate verification"
            );

            conn.close(0u32.into(), b"");
            cli_ep.close(0u32.into(), b"");
            wrong_ca_ep.close(0u32.into(), b"");
            srv_ep.close(0u32.into(), b"");
            srv_task.abort();
        })
        .await
        .expect("test timed out after 10s");
    }

    fn brotli_compress_test_bytes(input: &[u8]) -> Vec<u8> {
        use std::io::Read as _;
        let mut reader = brotli::CompressorReader::new(input, 4096, 6, 22);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        out
    }

    fn wrap_hs_msg(msg_type: u8, body: &[u8]) -> Vec<u8> {
        let len = body.len();
        let mut out = Vec::with_capacity(4 + len);
        out.push(msg_type);
        out.push(((len >> 16) & 0xff) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn chrome_quic_session_direct_mlkem768_1rtt_and_brotli_cert_and_key_update() {
        let domain = "pq.veilink.test";
        let certified = rcgen::generate_simple_self_signed(vec![domain.to_string()]).unwrap();
        let cert_der = certified.cert.der().clone();
        let key_pkcs8 = certified.key_pair.serialize_der();
        let signing_key = EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &key_pkcs8,
            &ring::rand::SystemRandom::new(),
        )
        .unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();
        let crypto =
            build_chrome_quic_client_crypto(Arc::new(roots), vec![b"h3".to_vec()], false);

        // Build realistic client TransportParameters containing min_ack_delay (0xff04de1b) and datagram (0x0020)
        let mut raw_client_tp = Vec::new();
        encode_quic_varint(0x0f, &mut raw_client_tp);
        encode_quic_varint(0, &mut raw_client_tp);
        encode_quic_varint(0x20, &mut raw_client_tp);
        encode_quic_varint(2, &mut raw_client_tp);
        raw_client_tp.extend_from_slice(&0x44b0u16.to_be_bytes()); // 1200
        encode_quic_varint(0xff04_de1b, &mut raw_client_tp);
        encode_quic_varint(2, &mut raw_client_tp);
        raw_client_tp.extend_from_slice(&0x43e8u16.to_be_bytes()); // 1000us
        let client_tp =
            TransportParameters::read(Side::Server, &mut Cursor::new(&raw_client_tp)).unwrap();

        // Unsupported QUIC version must return Err(ConnectError::UnsupportedVersion)
        assert!(matches!(
            crypto
                .clone()
                .start_session(0x1234_5678, domain, &client_tp),
            Err(ConnectError::UnsupportedVersion)
        ));

        // Drive full 1-RTT X25519MLKEM768 + Brotli CompressedCertificate + KeyUpdate across all 3 TLS 1.3 cipher suites!
        for suite in [0x1301u16, 0x1302u16, 0x1303u16] {
            let mut session = crypto
                .clone()
                .start_session(0x0000_0001, domain, &client_tp)
                .expect("start_session QUIC v1");
            assert!(session.is_handshaking());

            let mut ch1 = Vec::new();
            assert!(
                session.write_handshake(&mut ch1).is_none(),
                "initial write_handshake must stay in Initial space"
            );
            let parsed_ch = parse_raw_tls_client_hello(&ch1);
            assert_chrome158_quic_client_hello(&parsed_ch, Some(domain), true);

            // Extract client's 1216-byte 0x11ec share (1184B ML-KEM-768 ek + 32B X25519 pub)
            let ks = parsed_ch.exts.get(&0x0033).unwrap();
            let mut kpos = 2usize;
            let mut client_11ec: Option<Vec<u8>> = None;
            while kpos < ks.len() {
                let grp = u16::from_be_bytes([ks[kpos], ks[kpos + 1]]);
                let klen = u16::from_be_bytes([ks[kpos + 2], ks[kpos + 3]]) as usize;
                kpos += 4;
                if grp == 0x11ec && klen == 1216 {
                    client_11ec = Some(ks[kpos..kpos + klen].to_vec());
                }
                kpos += klen;
            }
            let client_11ec = client_11ec.expect("0x11ec share");
            let ek_arr: &[u8; 1184] = client_11ec[..1184].try_into().unwrap();
            let cli_x_arr: [u8; 32] = client_11ec[1184..1216].try_into().unwrap();

            let ek = EncapsulationKey::<MlKem768>::new(ek_arr.into()).unwrap();
            let (ct, mlkem_ss) = ek.encapsulate();
            let mut srv_x_seed = [0u8; 32];
            rand::rng().fill_bytes(&mut srv_x_seed);
            let srv_x_sk = X25519Secret::from(srv_x_seed);
            let srv_x_pk = X25519Public::from(&srv_x_sk);
            let x_ss = srv_x_sk.diffie_hellman(&X25519Public::from(cli_x_arr));

            let mut shared_secret = Vec::with_capacity(64);
            shared_secret.extend_from_slice(mlkem_ss.as_slice());
            shared_secret.extend_from_slice(x_ss.as_bytes());

            // Build ServerHello selecting `suite` and `0x11ec` (1120B = 1088B ct + 32B srv_x_pk)
            let mut sh_exts = Vec::new();
            // supported_versions = 0x0304
            sh_exts.extend_from_slice(&0x002bu16.to_be_bytes());
            sh_exts.extend_from_slice(&2u16.to_be_bytes());
            sh_exts.extend_from_slice(&0x0304u16.to_be_bytes());
            // key_share = (0x11ec, 1120B)
            sh_exts.extend_from_slice(&0x0033u16.to_be_bytes());
            sh_exts.extend_from_slice(&(4 + 1120u16).to_be_bytes());
            sh_exts.extend_from_slice(&0x11ecu16.to_be_bytes());
            sh_exts.extend_from_slice(&1120u16.to_be_bytes());
            sh_exts.extend_from_slice(ct.as_slice());
            sh_exts.extend_from_slice(srv_x_pk.as_bytes());

            let mut sh_body = Vec::new();
            sh_body.extend_from_slice(&[0x03, 0x03]);
            let mut srv_random = [0u8; 32];
            rand::rng().fill_bytes(&mut srv_random);
            sh_body.extend_from_slice(&srv_random);
            sh_body.push(0x00); // 0-len session_id echo
            sh_body.extend_from_slice(&suite.to_be_bytes());
            sh_body.push(0x00); // compression
            sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
            sh_body.extend_from_slice(&sh_exts);
            let sh_msg = wrap_hs_msg(0x02, &sh_body);

            assert!(!session.read_handshake(&sh_msg).expect("read ServerHello"));
            let mut hs_out = Vec::new();
            let _hs_keys = session
                .write_handshake(&mut hs_out)
                .expect("Handshake keys must be returned after ServerHello");
            assert!(hs_out.is_empty());

            // Helper closures for SHA-256 vs SHA-384 TLS 1.3 key schedule
            let is_384 = suite == 0x1302;
            let hash_len = if is_384 { 48usize } else { 32usize };
            let hash_fn = |data: &[u8]| -> Vec<u8> {
                if is_384 {
                    Sha384::digest(data).to_vec()
                } else {
                    Sha256::digest(data).to_vec()
                }
            };
            let extract_fn = |salt: &[u8], ikm: &[u8]| -> Vec<u8> {
                if is_384 {
                    Hkdf::<Sha384>::extract(Some(salt), ikm).0.to_vec()
                } else {
                    Hkdf::<Sha256>::extract(Some(salt), ikm).0.to_vec()
                }
            };
            let expand_fn = |prk: &[u8], label: &[u8], ctx: &[u8], len: usize| -> Vec<u8> {
                if is_384 {
                    test_hkdf_expand_label_sha384(prk, label, ctx, len)
                } else {
                    test_hkdf_expand_label_sha256(prk, label, ctx, len)
                }
            };
            let hmac_fn = |key: &[u8], msg: &[u8]| -> Vec<u8> {
                if is_384 {
                    let mut m = <Hmac<Sha384> as Mac>::new_from_slice(key).unwrap();
                    m.update(msg);
                    m.finalize().into_bytes().to_vec()
                } else {
                    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
                    m.update(msg);
                    m.finalize().into_bytes().to_vec()
                }
            };

            let mut transcript_bytes = Vec::new();
            transcript_bytes.extend_from_slice(&ch1);
            transcript_bytes.extend_from_slice(&sh_msg);

            let zero = vec![0u8; hash_len];
            let empty_h = hash_fn(&[]);
            let early_secret = extract_fn(&zero, &zero);
            let derived_0 = expand_fn(&early_secret, b"derived", &empty_h, hash_len);
            let hs_secret = extract_fn(&derived_0, &shared_secret);
            let hello_hash = hash_fn(&transcript_bytes);
            let c_hs_secret = expand_fn(&hs_secret, b"c hs traffic", &hello_hash, hash_len);
            let s_hs_secret = expand_fn(&hs_secret, b"s hs traffic", &hello_hash, hash_len);

            // EncryptedExtensions (0x08): ALPN "h3" + quic_transport_parameters
            let mut srv_tp = Vec::new();
            encode_quic_varint(0x00, &mut srv_tp); // original_destination_connection_id
            encode_quic_varint(8, &mut srv_tp);
            srv_tp.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
            encode_quic_varint(0x0f, &mut srv_tp); // initial_source_connection_id
            encode_quic_varint(8, &mut srv_tp);
            srv_tp.extend_from_slice(&[9, 10, 11, 12, 13, 14, 15, 16]);

            let mut ee_exts = Vec::new();
            ee_exts.extend_from_slice(&0x0010u16.to_be_bytes());
            ee_exts.extend_from_slice(&5u16.to_be_bytes());
            ee_exts.extend_from_slice(&[0x00, 0x03, 0x02, b'h', b'3']);
            ee_exts.extend_from_slice(&0x0039u16.to_be_bytes());
            ee_exts.extend_from_slice(&(srv_tp.len() as u16).to_be_bytes());
            ee_exts.extend_from_slice(&srv_tp);
            let mut ee_body = Vec::with_capacity(2 + ee_exts.len());
            ee_body.extend_from_slice(&(ee_exts.len() as u16).to_be_bytes());
            ee_body.extend_from_slice(&ee_exts);
            let ee_msg = wrap_hs_msg(0x08, &ee_body);
            transcript_bytes.extend_from_slice(&ee_msg);

            // CompressedCertificate (0x19) with Brotli (0x0002)
            let cert_len = cert_der.as_ref().len();
            let entry_len = 3 + cert_len + 2;
            let mut raw_cert_body = Vec::with_capacity(4 + entry_len);
            raw_cert_body.push(0x00); // request_context len
            raw_cert_body.push(((entry_len >> 16) & 0xff) as u8);
            raw_cert_body.push(((entry_len >> 8) & 0xff) as u8);
            raw_cert_body.push((entry_len & 0xff) as u8);
            raw_cert_body.push(((cert_len >> 16) & 0xff) as u8);
            raw_cert_body.push(((cert_len >> 8) & 0xff) as u8);
            raw_cert_body.push((cert_len & 0xff) as u8);
            raw_cert_body.extend_from_slice(cert_der.as_ref());
            raw_cert_body.extend_from_slice(&[0x00, 0x00]); // cert extensions

            let compressed_cert = brotli_compress_test_bytes(&raw_cert_body);
            let u_len = raw_cert_body.len();
            let c_len = compressed_cert.len();
            let mut cc_body = Vec::with_capacity(8 + c_len);
            cc_body.extend_from_slice(&0x0002u16.to_be_bytes()); // Brotli
            cc_body.push(((u_len >> 16) & 0xff) as u8);
            cc_body.push(((u_len >> 8) & 0xff) as u8);
            cc_body.push((u_len & 0xff) as u8);
            cc_body.push(((c_len >> 16) & 0xff) as u8);
            cc_body.push(((c_len >> 8) & 0xff) as u8);
            cc_body.push((c_len & 0xff) as u8);
            cc_body.extend_from_slice(&compressed_cert);
            let cc_msg = wrap_hs_msg(0x19, &cc_body);
            transcript_bytes.extend_from_slice(&cc_msg);

            // CertificateVerify (0x0f) signed with ECDSA P-256 (0x0403)
            let cv_th = hash_fn(&transcript_bytes);
            let mut verify_input = Vec::with_capacity(64 + 34 + cv_th.len());
            verify_input.extend_from_slice(&[0x20u8; 64]);
            verify_input.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
            verify_input.extend_from_slice(&cv_th);
            let sig = signing_key
                .sign(&ring::rand::SystemRandom::new(), &verify_input)
                .unwrap();
            let mut cv_body = Vec::with_capacity(4 + sig.as_ref().len());
            cv_body.extend_from_slice(&0x0403u16.to_be_bytes());
            cv_body.extend_from_slice(&(sig.as_ref().len() as u16).to_be_bytes());
            cv_body.extend_from_slice(sig.as_ref());
            let cv_msg = wrap_hs_msg(0x0f, &cv_body);
            transcript_bytes.extend_from_slice(&cv_msg);

            // Server Finished (0x14)
            let sfin_th = hash_fn(&transcript_bytes);
            let s_fin_key = expand_fn(&s_hs_secret, b"finished", b"", hash_len);
            let s_verify = hmac_fn(&s_fin_key, &sfin_th);
            let sfin_msg = wrap_hs_msg(0x14, &s_verify);
            transcript_bytes.extend_from_slice(&sfin_msg);

            // Feed fragmented server Handshake flight across 2 calls to also test reassembly!
            let mut srv_flight = Vec::new();
            srv_flight.extend_from_slice(&ee_msg);
            srv_flight.extend_from_slice(&cc_msg);
            srv_flight.extend_from_slice(&cv_msg);
            srv_flight.extend_from_slice(&sfin_msg);
            let split = ee_msg.len() + 7;
            assert!(
                session.read_handshake(&srv_flight[..split]).expect("read EE + partial CompressedCert"),
                "read_handshake must return true once when EncryptedExtensions ALPN is ready"
            );
            assert!(
                !session.read_handshake(&srv_flight[split..]).expect("read rest of flight"),
                "subsequent read_handshake calls must return false"
            );
            assert!(!session.is_handshaking(), "handshake must be complete after Server Finished");

            // Verify handshake_data, peer_identity, transport_parameters
            let hs_data = session
                .handshake_data()
                .expect("handshake_data")
                .downcast::<quinn::crypto::rustls::HandshakeData>()
                .expect("HandshakeData downcast");
            assert_eq!(hs_data.protocol.as_deref(), Some(&b"h3"[..]));
            let peer_certs = session
                .peer_identity()
                .expect("peer_identity")
                .downcast::<Vec<CertificateDer<'static>>>()
                .expect("Vec<CertificateDer> downcast");
            assert_eq!(peer_certs.len(), 1);
            assert_eq!(peer_certs[0].as_ref(), cert_der.as_ref());
            assert!(session.transport_parameters().unwrap().is_some());

            // Verify Client Finished + 1-RTT Keys
            let mut cfin_out = Vec::new();
            let one_rtt_keys = session
                .write_handshake(&mut cfin_out)
                .expect("1-RTT keys must be returned with Client Finished");
            let after_sfin_th = hash_fn(&transcript_bytes);
            let c_fin_key = expand_fn(&c_hs_secret, b"finished", b"", hash_len);
            let expected_c_verify = hmac_fn(&c_fin_key, &after_sfin_th);
            let expected_cfin = wrap_hs_msg(0x14, &expected_c_verify);
            assert_eq!(cfin_out, expected_cfin, "Client Finished verify_data mismatch");

            // Post-handshake NewSessionTicket (0x04) must be accepted and ignored cleanly
            let nst_msg = wrap_hs_msg(0x04, &[0, 0, 1, 0, 0, 0, 0, 0, 1, 0xaa, 0, 4, 1, 2, 3, 4, 0, 0]);
            assert!(!session.read_handshake(&nst_msg).expect("post-handshake NST accepted"));

            // Verify 1-RTT packet seal/open + HeaderKey encrypt/decrypt roundtrip
            let derived_1 = expand_fn(&hs_secret, b"derived", &empty_h, hash_len);
            let master_secret = extract_fn(&derived_1, &zero);
            let c_ap_0 = expand_fn(&master_secret, b"c ap traffic", &after_sfin_th, hash_len);
            let s_ap_0 = expand_fn(&master_secret, b"s ap traffic", &after_sfin_th, hash_len);

            let aead_alg: &'static ring::aead::Algorithm = match suite {
                0x1301 => &ring::aead::AES_128_GCM,
                0x1302 => &ring::aead::AES_256_GCM,
                0x1303 => &ring::aead::CHACHA20_POLY1305,
                _ => unreachable!(),
            };
            let key_len = aead_alg.key_len();

            // Test next_1rtt_keys() ("quic ku" generation 1) roundtrip against responder!
            let ku1 = session.next_1rtt_keys().expect("next_1rtt_keys gen 1");
            let c_ap_1 = expand_fn(&c_ap_0, b"quic ku", b"", hash_len);
            let s_ap_1 = expand_fn(&s_ap_0, b"quic ku", b"", hash_len);

            // Client ku1.local encrypt -> responder decrypt with c_ap_1
            let hdr = [0x43u8, 0xaa, 0xbb, 0xcc, 0xdd, 0x00, 0x00, 0x00, 0x07];
            let plain_msg = b"1rtt-key-update-client-to-server-payload";
            let mut pkt_buf = Vec::with_capacity(hdr.len() + plain_msg.len() + 16);
            pkt_buf.extend_from_slice(&hdr);
            pkt_buf.extend_from_slice(plain_msg);
            pkt_buf.resize(pkt_buf.len() + 16, 0);
            ku1.local.encrypt(7, &mut pkt_buf, hdr.len());

            // Old gen-0 key must fail to decrypt gen-1 packet
            let c0_key = expand_fn(&c_ap_0, b"quic key", b"", key_len);
            let c0_iv = expand_fn(&c_ap_0, b"quic iv", b"", 12);
            let mut c0_nonce = [0u8; 12];
            c0_nonce.copy_from_slice(&c0_iv);
            c0_nonce[11] ^= 7;
            let mut wrong_gen_ct = pkt_buf[hdr.len()..].to_vec();
            assert!(
                LessSafeKey::new(UnboundKey::new(aead_alg, &c0_key).unwrap())
                    .open_in_place(
                        Nonce::assume_unique_for_key(c0_nonce),
                        Aad::from(&hdr),
                        &mut wrong_gen_ct,
                    )
                    .is_err(),
                "gen-0 key must NOT decrypt gen-1 key-updated packet"
            );

            // Gen-1 c_ap_1 key must decrypt cleanly
            let c1_key = expand_fn(&c_ap_1, b"quic key", b"", key_len);
            let c1_iv = expand_fn(&c_ap_1, b"quic iv", b"", 12);
            let mut c1_nonce = [0u8; 12];
            c1_nonce.copy_from_slice(&c1_iv);
            c1_nonce[11] ^= 7;
            let mut gen1_ct = pkt_buf[hdr.len()..].to_vec();
            let opened = LessSafeKey::new(UnboundKey::new(aead_alg, &c1_key).unwrap())
                .open_in_place(
                    Nonce::assume_unique_for_key(c1_nonce),
                    Aad::from(&hdr),
                    &mut gen1_ct,
                )
                .expect("responder decrypt client ku1 packet");
            assert_eq!(opened, plain_msg);

            // Responder encrypt with s_ap_1 -> client ku1.remote.decrypt
            let s1_key = expand_fn(&s_ap_1, b"quic key", b"", key_len);
            let s1_iv = expand_fn(&s_ap_1, b"quic iv", b"", 12);
            let mut s1_nonce = [0u8; 12];
            s1_nonce.copy_from_slice(&s1_iv);
            s1_nonce[11] ^= 9;
            let srv_reply = b"1rtt-key-update-server-to-client-reply";
            let mut srv_ct = srv_reply.to_vec();
            LessSafeKey::new(UnboundKey::new(aead_alg, &s1_key).unwrap())
                .seal_in_place_append_tag(
                    Nonce::assume_unique_for_key(s1_nonce),
                    Aad::from(&hdr),
                    &mut srv_ct,
                )
                .unwrap();
            let mut srv_bytes = BytesMut::from(srv_ct.as_slice());
            ku1.remote
                .decrypt(9, &hdr, &mut srv_bytes)
                .expect("client ku1.remote decrypt server packet");
            assert_eq!(srv_bytes.as_ref(), srv_reply);

            // Also verify HeaderKey encrypt/decrypt roundtrip on `one_rtt_keys.header.local`
            let mut hp_pkt = vec![0x43u8; 40];
            let orig_hp_pkt = hp_pkt.clone();
            one_rtt_keys.header.local.encrypt(5, &mut hp_pkt);
            assert_ne!(hp_pkt[..9], orig_hp_pkt[..9]);
            one_rtt_keys.header.local.decrypt(5, &mut hp_pkt);
            assert_eq!(hp_pkt, orig_hp_pkt);

            // Verify export_keying_material matches RFC 8446 §7.5
            let exp_master = expand_fn(&master_secret, b"exp master", &after_sfin_th, hash_len);
            let exp_sub = expand_fn(&exp_master, b"EXPORTER-test", &empty_h, hash_len);
            let ctx_h = hash_fn(b"ctx-data");
            let expected_ekm = expand_fn(&exp_sub, b"exporter", &ctx_h, 32);
            let mut got_ekm = [0u8; 32];
            session
                .export_keying_material(&mut got_ekm, b"EXPORTER-test", b"ctx-data")
                .expect("export_keying_material");
            assert_eq!(&got_ekm[..], expected_ekm.as_slice());

            // Verify is_valid_retry() positive & negative cases
            let orig_dcid = ConnectionId::new(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
            let retry_hdr = [
                0xf0u8, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6,
                0xa7, 0xa8,
            ];
            let retry_token = b"retry-address-validation-token";
            let mut pseudo = Vec::new();
            pseudo.push(orig_dcid.len() as u8);
            pseudo.extend_from_slice(&orig_dcid);
            pseudo.extend_from_slice(&retry_hdr);
            pseudo.extend_from_slice(retry_token);
            let retry_key =
                LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &TEST_RETRY_KEY_V1).unwrap());
            let retry_tag = retry_key
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(TEST_RETRY_NONCE_V1),
                    Aad::from(&pseudo),
                    &mut [],
                )
                .unwrap();
            let mut retry_payload = retry_token.to_vec();
            retry_payload.extend_from_slice(retry_tag.as_ref());

            assert!(
                session.is_valid_retry(&orig_dcid, &retry_hdr, &retry_payload),
                "authentic RFC 9001 v1 Retry packet must pass is_valid_retry"
            );
            let mut bad_payload = retry_payload.clone();
            *bad_payload.last_mut().unwrap() ^= 0x01;
            assert!(
                !session.is_valid_retry(&orig_dcid, &retry_hdr, &bad_payload),
                "tampered Retry tag must be rejected"
            );
            let wrong_odcid = ConnectionId::new(&[0x99; 8]);
            assert!(
                !session.is_valid_retry(&wrong_odcid, &retry_hdr, &retry_payload),
                "mismatched orig_dst_cid must be rejected"
            );
            assert!(
                !session.is_valid_retry(&orig_dcid, &retry_hdr, &retry_payload[..15]),
                "payload shorter than 16B tag must be rejected"
            );
        }

        // Also verify HRR selecting 0x0017 (secp256r1) with HRR cookie (0x002c) and RFC 9849 §7.1
        // ECH HRR confirmation extension (0xfe0d, 8B) + uncompressed 0x0b Certificate!
        let mut hrr_session = crypto
            .clone()
            .start_session(0x0000_0001, domain, &client_tp)
            .unwrap();
        let mut ch1_hrr = Vec::new();
        assert!(hrr_session.write_handshake(&mut ch1_hrr).is_none());

        let mut hrr_exts = Vec::new();
        hrr_exts.extend_from_slice(&0x002bu16.to_be_bytes());
        hrr_exts.extend_from_slice(&2u16.to_be_bytes());
        hrr_exts.extend_from_slice(&0x0304u16.to_be_bytes());
        hrr_exts.extend_from_slice(&0x0033u16.to_be_bytes());
        hrr_exts.extend_from_slice(&2u16.to_be_bytes());
        hrr_exts.extend_from_slice(&0x0017u16.to_be_bytes()); // request secp256r1
        hrr_exts.extend_from_slice(&0x002cu16.to_be_bytes()); // cookie
        hrr_exts.extend_from_slice(&6u16.to_be_bytes());
        hrr_exts.extend_from_slice(&4u16.to_be_bytes());
        hrr_exts.extend_from_slice(b"hrr!");
        hrr_exts.extend_from_slice(&0xfe0du16.to_be_bytes()); // ECH HRR 8B confirmation
        hrr_exts.extend_from_slice(&8u16.to_be_bytes());
        hrr_exts.extend_from_slice(&[0xaa; 8]);

        let mut hrr_body = Vec::new();
        hrr_body.extend_from_slice(&[0x03, 0x03]);
        hrr_body.extend_from_slice(&TLS13_HRR_RANDOM);
        hrr_body.push(0x00);
        hrr_body.extend_from_slice(&0x1301u16.to_be_bytes());
        hrr_body.push(0x00);
        hrr_body.extend_from_slice(&(hrr_exts.len() as u16).to_be_bytes());
        hrr_body.extend_from_slice(&hrr_exts);
        let hrr_msg = wrap_hs_msg(0x02, &hrr_body);

        assert!(!hrr_session.read_handshake(&hrr_msg).expect("read HRR with cookie + ECH 0xfe0d"));
        let mut ch2_hrr = Vec::new();
        assert!(hrr_session.write_handshake(&mut ch2_hrr).is_none());
        let parsed_ch2 = parse_raw_tls_client_hello(&ch2_hrr);
        assert_eq!(
            parsed_ch2.exts.get(&0x002c).map(|v| v.as_slice()),
            Some(&[0x00, 0x04, b'h', b'r', b'r', b'!'][..]),
            "CH2 must echo HRR cookie 0x002c"
        );
        let ch2_ks = parsed_ch2.exts.get(&0x0033).expect("CH2 key_share");
        assert_eq!(u16::from_be_bytes([ch2_ks[2], ch2_ks[3]]), 0x0017, "CH2 must offer secp256r1");
        assert_eq!(u16::from_be_bytes([ch2_ks[4], ch2_ks[5]]), 65, "uncompressed P-256 point");
    }

    #[tokio::test]
    async fn chrome_quic_1rtt_x25519_and_p256_hrr_and_alps_client_ee() {
        tokio::time::timeout(Duration::from_secs(10), async move {
            let domain = "localhost";
            let certified = rcgen::generate_simple_self_signed(vec![
                domain.to_string(),
                "127.0.0.1".to_string(),
            ])
            .unwrap();
            let cert_der = certified.cert.der().clone();
            let cert_pem = certified.cert.pem();
            let key_pem = certified.key_pair.serialize_pem();
            let key_pkcs8 = certified.key_pair.serialize_der();
            let signing_key = EcdsaKeyPair::from_pkcs8(
                &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                &key_pkcs8,
                &ring::rand::SystemRandom::new(),
            )
            .unwrap();

            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert_der.clone()).unwrap();
            let roots_arc = Arc::new(roots);

            let mut raw_client_tp = Vec::new();
            encode_quic_varint(0x0f, &mut raw_client_tp);
            encode_quic_varint(0, &mut raw_client_tp);
            let client_tp =
                TransportParameters::read(Side::Server, &mut Cursor::new(&raw_client_tp)).unwrap();

            // 1. Direct 1-RTT 0x001d ServerHello (!saw_hrr) + 0x44cd ALPS server EncryptedExtensions
            //    + CertificateRequest -> expects CLIENT_ALPS_EE before Client Certificate & Client Finished!
            let crypto =
                build_chrome_quic_client_crypto(roots_arc.clone(), vec![b"h3".to_vec()], false);
            let mut session = crypto
                .clone()
                .start_session(0x0000_0001, domain, &client_tp)
                .expect("start_session");
            let mut ch1 = Vec::new();
            assert!(session.write_handshake(&mut ch1).is_none());
            let parsed_ch = parse_raw_tls_client_hello(&ch1);
            assert_chrome158_quic_client_hello(&parsed_ch, Some(domain), false);

            let ks = parsed_ch.exts.get(&0x0033).unwrap();
            let mut kpos = 2usize;
            let mut cli_001d: Option<[u8; 32]> = None;
            while kpos < ks.len() {
                let grp = u16::from_be_bytes([ks[kpos], ks[kpos + 1]]);
                let klen = u16::from_be_bytes([ks[kpos + 2], ks[kpos + 3]]) as usize;
                kpos += 4;
                if grp == 0x001d && klen == 32 {
                    cli_001d = Some(ks[kpos..kpos + 32].try_into().unwrap());
                }
                kpos += klen;
            }
            let cli_001d = cli_001d.expect("CH1 must include 32B 0x001d key share");

            let srv_x_sk = X25519Secret::from([0x42u8; 32]);
            let srv_x_pk = X25519Public::from(&srv_x_sk);
            let shared_secret = srv_x_sk.diffie_hellman(&X25519Public::from(cli_001d));

            let mut sh_exts = Vec::new();
            sh_exts.extend_from_slice(&0x002bu16.to_be_bytes());
            sh_exts.extend_from_slice(&2u16.to_be_bytes());
            sh_exts.extend_from_slice(&0x0304u16.to_be_bytes());
            sh_exts.extend_from_slice(&0x0033u16.to_be_bytes());
            sh_exts.extend_from_slice(&36u16.to_be_bytes());
            sh_exts.extend_from_slice(&0x001du16.to_be_bytes());
            sh_exts.extend_from_slice(&32u16.to_be_bytes());
            sh_exts.extend_from_slice(srv_x_pk.as_bytes());

            let mut sh_body = Vec::new();
            sh_body.extend_from_slice(&[0x03, 0x03]);
            sh_body.extend_from_slice(&[0x77u8; 32]);
            sh_body.push(0x00);
            sh_body.extend_from_slice(&0x1301u16.to_be_bytes());
            sh_body.push(0x00);
            sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
            sh_body.extend_from_slice(&sh_exts);
            let sh_msg = wrap_hs_msg(0x02, &sh_body);

            assert!(
                !session
                    .read_handshake(&sh_msg)
                    .expect("1-RTT 0x001d ServerHello must be accepted without HRR")
            );
            let mut empty_hs_out = Vec::new();
            assert!(
                session.write_handshake(&mut empty_hs_out).is_some(),
                "Handshake keys must be installed immediately after 1-RTT 0x001d ServerHello"
            );

            let mut transcript_bytes = Vec::new();
            transcript_bytes.extend_from_slice(&ch1);
            transcript_bytes.extend_from_slice(&sh_msg);

            let zero = [0u8; 32];
            let empty_h = Sha256::digest([]).to_vec();
            let (early_secret, _) = Hkdf::<Sha256>::extract(Some(&zero), &zero);
            let derived_0 = test_hkdf_expand_label_sha256(&early_secret, b"derived", &empty_h, 32);
            let (hs_secret, _) = Hkdf::<Sha256>::extract(Some(&derived_0), shared_secret.as_bytes());
            let hello_hash = Sha256::digest(&transcript_bytes).to_vec();
            let c_hs_secret =
                test_hkdf_expand_label_sha256(&hs_secret, b"c hs traffic", &hello_hash, 32);
            let s_hs_secret =
                test_hkdf_expand_label_sha256(&hs_secret, b"s hs traffic", &hello_hash, 32);

            let mut srv_tp = Vec::new();
            encode_quic_varint(0x00, &mut srv_tp);
            encode_quic_varint(8, &mut srv_tp);
            srv_tp.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
            encode_quic_varint(0x0f, &mut srv_tp);
            encode_quic_varint(8, &mut srv_tp);
            srv_tp.extend_from_slice(&[9, 10, 11, 12, 13, 14, 15, 16]);

            // Server EncryptedExtensions includes ALPN "h3", quic_tp, AND 0x44cd ALPS with H3 SETTINGS bytes!
            let srv_h3_settings = [0x04u8, 0x04, 0x06, 0x40, 0x40, 0x00];
            let mut ee_exts = Vec::new();
            ee_exts.extend_from_slice(&0x0010u16.to_be_bytes());
            ee_exts.extend_from_slice(&5u16.to_be_bytes());
            ee_exts.extend_from_slice(&[0x00, 0x03, 0x02, b'h', b'3']);
            ee_exts.extend_from_slice(&0x44cdu16.to_be_bytes());
            ee_exts.extend_from_slice(&(srv_h3_settings.len() as u16).to_be_bytes());
            ee_exts.extend_from_slice(&srv_h3_settings);
            ee_exts.extend_from_slice(&0x0039u16.to_be_bytes());
            ee_exts.extend_from_slice(&(srv_tp.len() as u16).to_be_bytes());
            ee_exts.extend_from_slice(&srv_tp);
            let mut ee_body = Vec::with_capacity(2 + ee_exts.len());
            ee_body.extend_from_slice(&(ee_exts.len() as u16).to_be_bytes());
            ee_body.extend_from_slice(&ee_exts);
            let ee_msg = wrap_hs_msg(0x08, &ee_body);
            transcript_bytes.extend_from_slice(&ee_msg);

            // CertificateRequest (0x0d) with context [0xab] to verify order: CLIENT_ALPS_EE -> ClientCert -> ClientFinished
            let cr_body = [0x01u8, 0xab, 0x00, 0x04, 0x00, 0x0d, 0x00, 0x00];
            let cr_msg = wrap_hs_msg(0x0d, &cr_body);
            transcript_bytes.extend_from_slice(&cr_msg);

            let cert_len = cert_der.as_ref().len();
            let entry_len = 3 + cert_len + 2;
            let mut raw_cert_body = Vec::with_capacity(4 + entry_len);
            raw_cert_body.push(0x00);
            raw_cert_body.push(((entry_len >> 16) & 0xff) as u8);
            raw_cert_body.push(((entry_len >> 8) & 0xff) as u8);
            raw_cert_body.push((entry_len & 0xff) as u8);
            raw_cert_body.push(((cert_len >> 16) & 0xff) as u8);
            raw_cert_body.push(((cert_len >> 8) & 0xff) as u8);
            raw_cert_body.push((cert_len & 0xff) as u8);
            raw_cert_body.extend_from_slice(cert_der.as_ref());
            raw_cert_body.extend_from_slice(&[0x00, 0x00]);
            let cert_msg = wrap_hs_msg(0x0b, &raw_cert_body);
            transcript_bytes.extend_from_slice(&cert_msg);

            let cv_th = Sha256::digest(&transcript_bytes).to_vec();
            let mut verify_input = Vec::with_capacity(64 + 34 + cv_th.len());
            verify_input.extend_from_slice(&[0x20u8; 64]);
            verify_input.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
            verify_input.extend_from_slice(&cv_th);
            let sig = signing_key
                .sign(&ring::rand::SystemRandom::new(), &verify_input)
                .unwrap();
            let mut cv_body = Vec::with_capacity(4 + sig.as_ref().len());
            cv_body.extend_from_slice(&0x0403u16.to_be_bytes());
            cv_body.extend_from_slice(&(sig.as_ref().len() as u16).to_be_bytes());
            cv_body.extend_from_slice(sig.as_ref());
            let cv_msg = wrap_hs_msg(0x0f, &cv_body);
            transcript_bytes.extend_from_slice(&cv_msg);

            let sfin_th = Sha256::digest(&transcript_bytes).to_vec();
            let s_fin_key = test_hkdf_expand_label_sha256(&s_hs_secret, b"finished", b"", 32);
            let mut s_mac = <Hmac<Sha256> as Mac>::new_from_slice(&s_fin_key).unwrap();
            s_mac.update(&sfin_th);
            let s_verify = s_mac.finalize().into_bytes().to_vec();
            let sfin_msg = wrap_hs_msg(0x14, &s_verify);
            transcript_bytes.extend_from_slice(&sfin_msg);
            let after_sfin_th = Sha256::digest(&transcript_bytes).to_vec();

            let mut srv_flight = Vec::new();
            srv_flight.extend_from_slice(&ee_msg);
            srv_flight.extend_from_slice(&cr_msg);
            srv_flight.extend_from_slice(&cert_msg);
            srv_flight.extend_from_slice(&cv_msg);
            srv_flight.extend_from_slice(&sfin_msg);
            assert!(session.read_handshake(&srv_flight).expect("read ALPS server flight"));
            assert!(!session.is_handshaking());

            let mut cli_hs_flight = Vec::new();
            let one_rtt_keys = session
                .write_handshake(&mut cli_hs_flight)
                .expect("1-RTT keys after Server Finished");

            // Expected client Handshake flight: CLIENT_ALPS_EE || empty Client Certificate || Client Finished
            let expected_client_alps_ee: [u8; 10] =
                [0x08, 0x00, 0x00, 0x06, 0x00, 0x04, 0x44, 0xcd, 0x00, 0x00];
            let expected_empty_cert: [u8; 9] = [0x0b, 0x00, 0x00, 0x05, 0x01, 0xab, 0x00, 0x00, 0x00];
            transcript_bytes.extend_from_slice(&expected_client_alps_ee);
            transcript_bytes.extend_from_slice(&expected_empty_cert);
            let cfin_th = Sha256::digest(&transcript_bytes).to_vec();
            let c_fin_key = test_hkdf_expand_label_sha256(&c_hs_secret, b"finished", b"", 32);
            let mut c_mac = <Hmac<Sha256> as Mac>::new_from_slice(&c_fin_key).unwrap();
            c_mac.update(&cfin_th);
            let expected_c_verify = c_mac.finalize().into_bytes().to_vec();
            let expected_cfin = wrap_hs_msg(0x14, &expected_c_verify);

            let mut expected_cli_flight = Vec::new();
            expected_cli_flight.extend_from_slice(&expected_client_alps_ee);
            expected_cli_flight.extend_from_slice(&expected_empty_cert);
            expected_cli_flight.extend_from_slice(&expected_cfin);
            assert_eq!(
                cli_hs_flight, expected_cli_flight,
                "client must emit CLIENT_ALPS_EE before Client Certificate and Client Finished, and hash CLIENT_ALPS_EE into Client Finished transcript"
            );

            // RFC 8446 §7.1: 1-RTT app secrets and exporter master secret MUST derive from after_sfin_th (before CLIENT_ALPS_EE)!
            let derived_1 = test_hkdf_expand_label_sha256(&hs_secret, b"derived", &empty_h, 32);
            let (master_secret, _) = Hkdf::<Sha256>::extract(Some(&derived_1), &zero);
            let c_ap_0 =
                test_hkdf_expand_label_sha256(&master_secret, b"c ap traffic", &after_sfin_th, 32);
            let c0_key = test_hkdf_expand_label_sha256(&c_ap_0, b"quic key", b"", 16);
            let c0_iv = test_hkdf_expand_label_sha256(&c_ap_0, b"quic iv", b"", 12);
            let hdr = [0x43u8, 1, 2, 3, 4, 0, 0, 0, 1];
            let mut pkt = hdr.to_vec();
            pkt.extend_from_slice(b"alps-1rtt-check");
            pkt.resize(pkt.len() + 16, 0);
            one_rtt_keys.packet.local.encrypt(1, &mut pkt, hdr.len());
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&c0_iv);
            nonce[11] ^= 1;
            let mut ct_only = pkt[hdr.len()..].to_vec();
            let opened = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &c0_key).unwrap())
                .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(&hdr), &mut ct_only)
                .expect("1-RTT keys must be derived from Hash(CH..ServerFinished) before CLIENT_ALPS_EE");
            assert_eq!(opened, b"alps-1rtt-check");

            let exp_master =
                test_hkdf_expand_label_sha256(&master_secret, b"exp master", &after_sfin_th, 32);
            let exp_sub =
                test_hkdf_expand_label_sha256(&exp_master, b"EXPORTER-alps", &empty_h, 32);
            let ctx_h = Sha256::digest(b"ctx").to_vec();
            let expected_ekm = test_hkdf_expand_label_sha256(&exp_sub, b"exporter", &ctx_h, 32);
            let mut got_ekm = [0u8; 32];
            session
                .export_keying_material(&mut got_ekm, b"EXPORTER-alps", b"ctx")
                .unwrap();
            assert_eq!(&got_ekm[..], expected_ekm.as_slice());

            // 2. Unsolicited 0x44cd (when ALPN is empty so 0x44cd was NOT offered) & duplicate 0x44cd MUST fail with UNSUPPORTED_EXTENSION (0x016e)
            for duplicate_case in [false, true] {
                let test_crypto = build_chrome_quic_client_crypto(
                    roots_arc.clone(),
                    if duplicate_case {
                        vec![b"h3".to_vec()]
                    } else {
                        Vec::new()
                    },
                    false,
                );
                let mut s_bad = test_crypto
                    .start_session(0x0000_0001, domain, &client_tp)
                    .unwrap();
                let mut ch_bad = Vec::new();
                s_bad.write_handshake(&mut ch_bad);
                let pch_bad = parse_raw_tls_client_hello(&ch_bad);
                if !duplicate_case {
                    assert!(!pch_bad.exts.contains_key(&0x44cd));
                }
                let ks_bad = pch_bad.exts.get(&0x0033).unwrap();
                let mut kp = 2usize;
                let mut c1d = [0u8; 32];
                while kp < ks_bad.len() {
                    let g = u16::from_be_bytes([ks_bad[kp], ks_bad[kp + 1]]);
                    let kl = u16::from_be_bytes([ks_bad[kp + 2], ks_bad[kp + 3]]) as usize;
                    kp += 4;
                    if g == 0x001d && kl == 32 {
                        c1d.copy_from_slice(&ks_bad[kp..kp + 32]);
                    }
                    kp += kl;
                }
                let _ = srv_x_sk.diffie_hellman(&X25519Public::from(c1d));
                s_bad.read_handshake(&sh_msg).unwrap();
                let mut dummy = Vec::new();
                let _ = s_bad.write_handshake(&mut dummy);

                let mut bad_ee = Vec::new();
                if duplicate_case {
                    bad_ee.extend_from_slice(&0x0010u16.to_be_bytes());
                    bad_ee.extend_from_slice(&5u16.to_be_bytes());
                    bad_ee.extend_from_slice(&[0x00, 0x03, 0x02, b'h', b'3']);
                    bad_ee.extend_from_slice(&0x44cdu16.to_be_bytes());
                    bad_ee.extend_from_slice(&0u16.to_be_bytes());
                }
                bad_ee.extend_from_slice(&0x44cdu16.to_be_bytes());
                bad_ee.extend_from_slice(&0u16.to_be_bytes());
                bad_ee.extend_from_slice(&0x0039u16.to_be_bytes());
                bad_ee.extend_from_slice(&(srv_tp.len() as u16).to_be_bytes());
                bad_ee.extend_from_slice(&srv_tp);
                let mut bad_ee_body = Vec::with_capacity(2 + bad_ee.len());
                bad_ee_body.extend_from_slice(&(bad_ee.len() as u16).to_be_bytes());
                bad_ee_body.extend_from_slice(&bad_ee);
                let err = s_bad
                    .read_handshake(&wrap_hs_msg(0x08, &bad_ee_body))
                    .expect_err("unsolicited or duplicate 0x44cd must fail");
                assert_eq!(
                    err.code,
                    TransportErrorCode::crypto(0x6e),
                    "expected UNSUPPORTED_EXTENSION (0x016e) for duplicate_case={duplicate_case}, got {err:?}"
                );
            }

            // 3. Compressed 33-byte 0x0017 ServerHello key_share after HRR MUST be rejected (RFC 8446 §4.2.8.2 requires 65B uncompressed SEC1)
            {
                let mut p256_sess = crypto
                    .clone()
                    .start_session(0x0000_0001, domain, &client_tp)
                    .unwrap();
                let mut ch1_p = Vec::new();
                p256_sess.write_handshake(&mut ch1_p);
                let mut hrr_exts = Vec::new();
                hrr_exts.extend_from_slice(&0x002bu16.to_be_bytes());
                hrr_exts.extend_from_slice(&2u16.to_be_bytes());
                hrr_exts.extend_from_slice(&0x0304u16.to_be_bytes());
                hrr_exts.extend_from_slice(&0x0033u16.to_be_bytes());
                hrr_exts.extend_from_slice(&2u16.to_be_bytes());
                hrr_exts.extend_from_slice(&0x0017u16.to_be_bytes());
                let mut hrr_body = Vec::new();
                hrr_body.extend_from_slice(&[0x03, 0x03]);
                hrr_body.extend_from_slice(&TLS13_HRR_RANDOM);
                hrr_body.push(0x00);
                hrr_body.extend_from_slice(&0x1301u16.to_be_bytes());
                hrr_body.push(0x00);
                hrr_body.extend_from_slice(&(hrr_exts.len() as u16).to_be_bytes());
                hrr_body.extend_from_slice(&hrr_exts);
                p256_sess.read_handshake(&wrap_hs_msg(0x02, &hrr_body)).unwrap();
                let mut ch2_p = Vec::new();
                p256_sess.write_handshake(&mut ch2_p);

                let srv_p256_sk = p256::SecretKey::from_slice(&[0x33u8; 32]).unwrap();
                let compressed_pt = srv_p256_sk
                    .public_key()
                    .to_encoded_point(true)
                    .as_bytes()
                    .to_vec();
                assert_eq!(compressed_pt.len(), 33);
                let mut bad_sh_exts = Vec::new();
                bad_sh_exts.extend_from_slice(&0x002bu16.to_be_bytes());
                bad_sh_exts.extend_from_slice(&2u16.to_be_bytes());
                bad_sh_exts.extend_from_slice(&0x0304u16.to_be_bytes());
                bad_sh_exts.extend_from_slice(&0x0033u16.to_be_bytes());
                bad_sh_exts.extend_from_slice(&(4 + 33u16).to_be_bytes());
                bad_sh_exts.extend_from_slice(&0x0017u16.to_be_bytes());
                bad_sh_exts.extend_from_slice(&33u16.to_be_bytes());
                bad_sh_exts.extend_from_slice(&compressed_pt);
                let mut bad_sh_body = Vec::new();
                bad_sh_body.extend_from_slice(&[0x03, 0x03]);
                bad_sh_body.extend_from_slice(&[0x55u8; 32]);
                bad_sh_body.push(0x00);
                bad_sh_body.extend_from_slice(&0x1301u16.to_be_bytes());
                bad_sh_body.push(0x00);
                bad_sh_body.extend_from_slice(&(bad_sh_exts.len() as u16).to_be_bytes());
                bad_sh_body.extend_from_slice(&bad_sh_exts);
                assert!(
                    p256_sess
                        .read_handshake(&wrap_hs_msg(0x02, &bad_sh_body))
                        .is_err(),
                    "33-byte compressed secp256r1 ServerHello key share must be rejected"
                );
            }

            // 4. Live quinn end-to-end verification via UDP relay:
            //    (a) Default X25519 quinn server completes in 1-RTT (!saw_hrr: zero CH2 bytes on Initial CRYPTO stream!)
            //    (b) SECP256R1-only quinn server triggers HRR 0x0017 (CH2 emitted on Initial CRYPTO stream) and succeeds!
            let hy2_cli_local = LocalTLS {
                protocol: "hysteria2".to_string(),
                ca_pem: cert_pem.clone(),
                hysteria2: Hysteria2 {
                    password: "pw".to_string(),
                    ..Default::default()
                },
                ..Default::default()
            };
            for force_p256_hrr in [false, true] {
                let srv_cfg = if !force_p256_hrr {
                    let srv_local = LocalTLS {
                        protocol: "hysteria2".to_string(),
                        cert_pem: cert_pem.clone(),
                        key_pem: key_pem.clone(),
                        hysteria2: Hysteria2 {
                            password: "pw".to_string(),
                            ..Default::default()
                        },
                        ..Default::default()
                    };
                    build_quic_server_config(&srv_local).unwrap()
                } else {
                    let mut provider = rustls::crypto::ring::default_provider();
                    provider.kx_groups = vec![rustls::crypto::ring::kx_group::SECP256R1];
                    let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(
                        rustls_pki_types::PrivatePkcs8KeyDer::from(key_pkcs8.clone()),
                    );
                    let mut tls_srv = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
                        .with_protocol_versions(&[&rustls::version::TLS13])
                        .unwrap()
                        .with_no_client_auth()
                        .with_single_cert(vec![cert_der.clone()], key_der)
                        .unwrap();
                    tls_srv.alpn_protocols = vec![b"h3".to_vec()];
                    let quic_srv =
                        quinn::crypto::rustls::QuicServerConfig::try_from(tls_srv).unwrap();
                    quinn::ServerConfig::with_crypto(Arc::new(quic_srv))
                };

                let srv_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                srv_udp.set_nonblocking(true).unwrap();
                let real_srv_addr = srv_udp.local_addr().unwrap();
                let srv_ep = quinn::Endpoint::new(
                    quinn::EndpointConfig::default(),
                    Some(srv_cfg),
                    srv_udp,
                    Arc::new(quinn::TokioRuntime),
                )
                .unwrap();

                let srv_ep_accept = srv_ep.clone();
                let accept_task = tokio::spawn(async move {
                    if let Ok(Some(inc)) =
                        tokio::time::timeout(Duration::from_secs(10), srv_ep_accept.accept()).await
                    {
                        if let Ok(Ok(conn)) =
                            tokio::time::timeout(Duration::from_secs(10), inc).await
                        {
                            if let Ok(Ok((mut s, mut r))) =
                                tokio::time::timeout(Duration::from_secs(10), conn.accept_bi())
                                    .await
                            {
                                if let Ok(Ok(d)) = tokio::time::timeout(
                                    Duration::from_secs(10),
                                    r.read_to_end(1024),
                                )
                                .await
                                {
                                    let _ = tokio::time::timeout(
                                        Duration::from_secs(10),
                                        s.write_all(&d),
                                    )
                                    .await;
                                    let _ = s.finish();
                                }
                            }
                            tokio::time::sleep(Duration::from_millis(80)).await;
                        }
                    }
                });

                let proxy_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
                let proxy_addr = proxy_sock.local_addr().unwrap();
                let seen_crypto_max = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let ch1_len_slot = Arc::new(std::sync::atomic::AtomicUsize::new(0));

                let p_sock = proxy_sock.clone();
                let p_max = seen_crypto_max.clone();
                let p_ch1 = ch1_len_slot.clone();
                let proxy_task = tokio::spawn(async move {
                    let mut cli_addr_opt: Option<SocketAddr> = None;
                    let mut orig_dcid: Option<Vec<u8>> = None;
                    let mut ch_stream: Vec<u8> = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        let Ok(Ok((n, src))) = tokio::time::timeout(
                            Duration::from_secs(10),
                            p_sock.recv_from(&mut buf),
                        )
                        .await
                        else {
                            break;
                        };
                        if src != real_srv_addr {
                            cli_addr_opt = Some(src);
                            if (buf[0] & 0x80) != 0 && ((buf[0] >> 4) & 0x03) == 0 && n >= 1200 {
                                let (key_dcid, chunks) = decrypt_client_initial_datagram_inner(
                                    &buf[..n],
                                    orig_dcid.as_deref(),
                                    false,
                                );
                                if orig_dcid.is_none() {
                                    orig_dcid = Some(key_dcid);
                                }
                                for (off, data) in chunks {
                                    let end = off + data.len();
                                    if end > ch_stream.len() {
                                        ch_stream.resize(end, 0);
                                    }
                                    ch_stream[off..end].copy_from_slice(&data);
                                    p_max.fetch_max(end, std::sync::atomic::Ordering::SeqCst);
                                }
                                if ch_stream.len() >= 4 && ch_stream[0] == 0x01 {
                                    let l1 = 4
                                        + (((ch_stream[1] as usize) << 16)
                                            | ((ch_stream[2] as usize) << 8)
                                            | (ch_stream[3] as usize));
                                    p_ch1.store(l1, std::sync::atomic::Ordering::SeqCst);
                                }
                            }
                            let _ = tokio::time::timeout(
                                Duration::from_secs(10),
                                p_sock.send_to(&buf[..n], real_srv_addr),
                            )
                            .await;
                        } else if let Some(ca) = cli_addr_opt {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(10),
                                p_sock.send_to(&buf[..n], ca),
                            )
                            .await;
                        }
                    }
                });

                let cli_ep = make_zero_scid_client_endpoint(
                    build_quic_client_config(&hy2_cli_local).unwrap(),
                );
                let conn = tokio::time::timeout(
                    Duration::from_secs(10),
                    cli_ep.connect(proxy_addr, domain).unwrap(),
                )
                .await
                .unwrap()
                .unwrap();

                let (mut s, mut r) =
                    tokio::time::timeout(Duration::from_secs(10), conn.open_bi())
                        .await
                        .unwrap()
                        .unwrap();
                tokio::time::timeout(Duration::from_secs(10), s.write_all(b"echo-check"))
                    .await
                    .unwrap()
                    .unwrap();
                s.finish().unwrap();
                let echoed = tokio::time::timeout(Duration::from_secs(10), r.read_to_end(64))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(echoed, b"echo-check");

                let ch1_total = ch1_len_slot.load(std::sync::atomic::Ordering::SeqCst);
                let max_crypto = seen_crypto_max.load(std::sync::atomic::Ordering::SeqCst);
                assert!(ch1_total > 1200);
                if !force_p256_hrr {
                    assert_eq!(
                        max_crypto, ch1_total,
                        "X25519 quinn server MUST complete in 1-RTT (!saw_hrr) without ClientHello2"
                    );
                } else {
                    assert!(
                        max_crypto > ch1_total,
                        "SECP256R1-only quinn server MUST trigger HRR 0x0017 and emit ClientHello2"
                    );
                }

                conn.close(0u32.into(), b"");
                cli_ep.close(0u32.into(), b"");
                srv_ep.close(0u32.into(), b"");
                proxy_task.abort();
                let _ = tokio::time::timeout(Duration::from_secs(10), accept_task).await;
            }
        })
        .await
        .expect("chrome_quic_1rtt_x25519_and_p256_hrr_and_alps_client_ee timed out");
    }
}
