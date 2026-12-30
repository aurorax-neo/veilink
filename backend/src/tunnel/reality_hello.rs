use ml_kem::{DecapsulationKey, Kem, KeyExport, MlKem768};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use rand::{Rng, RngCore};

const GREASE_VALUES: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

fn pick_grease(seed: u8) -> u16 {
    GREASE_VALUES[(seed as usize) & 0x0f]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FingerprintProfile {
    Chrome,
    Firefox,
    Safari,
    Ios,
    Edge,
}

impl FingerprintProfile {
    pub fn parse(s: &str) -> Self {
        let lower = s.trim().to_ascii_lowercase();
        if lower.starts_with("firefox") {
            Self::Firefox
        } else if lower.starts_with("safari") {
            Self::Safari
        } else if lower.starts_with("ios") {
            Self::Ios
        } else if lower.starts_with("edge") {
            Self::Edge
        } else {
            Self::Chrome
        }
    }
}

pub struct BuiltClientHello {
    pub record: Vec<u8>,
    pub session_id_record_offset: usize,
    pub mlkem_dk: Option<Box<DecapsulationKey<MlKem768>>>,
    pub p256_sk: Option<p256::SecretKey>,
}

pub fn build_client_hello(
    profile: FingerprintProfile,
    sni: &str,
    client_random: &[u8; 32],
    session_id_placeholder: &[u8; 32],
    x25519_pub: &[u8; 32],
    alpn: &[&str],
) -> BuiltClientHello {
    build_client_hello_with_options(
        profile,
        sni,
        client_random,
        session_id_placeholder,
        x25519_pub,
        alpn,
        true,
    )
}

pub fn build_client_hello_with_options(
    profile: FingerprintProfile,
    sni: &str,
    client_random: &[u8; 32],
    session_id_placeholder: &[u8; 32],
    x25519_pub: &[u8; 32],
    alpn: &[&str],
    enable_pq: bool,
) -> BuiltClientHello {
    build_client_hello_full(
        profile,
        sni,
        client_random,
        session_id_placeholder,
        x25519_pub,
        alpn,
        enable_pq,
        true,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertCompressionMode {
    /// Omit `0x001b` (`compress_certificate`).
    Disabled,
    /// Emit the full uTLS browser parrot `0x001b` algorithms (used by REALITY).
    FullParrot,
    /// Normalize `0x001b` to Brotli-only `[0x02, 0x00, 0x02]` when the browser parrot
    /// includes Brotli `0x0002` (Chrome, Edge, Firefox), or omit `0x001b` when the
    /// parrot does not advertise Brotli (Safari / iOS Zlib-only).
    BrotliOnly,
}

impl CertCompressionMode {
    pub fn advertises_brotli_for(self, profile: FingerprintProfile) -> bool {
        match self {
            Self::Disabled => false,
            Self::FullParrot | Self::BrotliOnly => matches!(
                profile,
                FingerprintProfile::Chrome
                    | FingerprintProfile::Edge
                    | FingerprintProfile::Firefox
            ),
        }
    }
}

/// Builds a TLS 1.3 ClientHello matching upstream uTLS browser parrots:
/// - Chrome / Edge: `HelloChrome_133` (`0x44cd` ALPS, `0x11ec` + `0x001d`, no `0x0807`, `BoringGREASEECH`)
/// - Firefox: `HelloFirefox_148` (SCT `0x0012`, no `0x0023`/`0x002d`/`0x0807`, 239B ECH GREASE)
/// - Safari / iOS: `HelloSafari_26_3` (`0x11ec` ML-KEM-768 first, modern `supported_versions`, no `0x0807`)
#[allow(clippy::too_many_arguments)]
pub fn build_client_hello_full(
    profile: FingerprintProfile,
    sni: &str,
    client_random: &[u8; 32],
    session_id_placeholder: &[u8; 32],
    x25519_pub: &[u8; 32],
    alpn: &[&str],
    enable_pq: bool,
    allow_cert_compression: bool,
) -> BuiltClientHello {
    build_client_hello_with_cert_compression(
        profile,
        sni,
        client_random,
        session_id_placeholder,
        x25519_pub,
        alpn,
        enable_pq,
        if allow_cert_compression {
            CertCompressionMode::FullParrot
        } else {
            CertCompressionMode::Disabled
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_client_hello_with_cert_compression(
    profile: FingerprintProfile,
    sni: &str,
    client_random: &[u8; 32],
    session_id_placeholder: &[u8; 32],
    x25519_pub: &[u8; 32],
    alpn: &[&str],
    enable_pq: bool,
    cert_compression: CertCompressionMode,
) -> BuiltClientHello {
    let mut rng_bytes = [0u8; 8];
    rand::rng().fill_bytes(&mut rng_bytes);
    let g_cipher = pick_grease(rng_bytes[0]);
    let g_ext1 = pick_grease(rng_bytes[1]);
    let mut g_ext2 = pick_grease(rng_bytes[2]);
    if g_ext2 == g_ext1 {
        g_ext2 = pick_grease(rng_bytes[2].wrapping_add(1));
    }
    let g_group = pick_grease(rng_bytes[3]);
    let g_vers = pick_grease(rng_bytes[4]);

    let pq_pair = if enable_pq {
        let (dk, ek) = MlKem768::generate_keypair();
        let mut share = Vec::with_capacity(1216);
        share.extend_from_slice(ek.to_bytes().as_slice());
        share.extend_from_slice(x25519_pub);
        Some((Box::new(dk), share))
    } else {
        None
    };

    let mut body = Vec::with_capacity(if pq_pair.is_some() { 1856 } else { 640 });
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(client_random);
    body.push(32);
    let sid_body_offset = body.len();
    body.extend_from_slice(session_id_placeholder);

    let ciphers: Vec<u16> = match profile {
        FingerprintProfile::Chrome | FingerprintProfile::Edge => vec![
            g_cipher, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
            0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ],
        FingerprintProfile::Firefox => vec![
            0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a,
            0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ],
        FingerprintProfile::Safari | FingerprintProfile::Ios => vec![
            g_cipher, 0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8,
            0xc00a, 0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012,
            0x000a,
        ],
    };
    put_u16(&mut body, (ciphers.len() * 2) as u16);
    for c in ciphers {
        put_u16(&mut body, c);
    }
    body.extend_from_slice(&[0x01, 0x00]);

    let pq_share_ref = pq_pair.as_ref().map(|(_, sh)| sh.as_slice());
    let mut p256_sk_out: Option<p256::SecretKey> = None;
    let exts = match profile {
        FingerprintProfile::Chrome => build_chrome_extensions(
            sni,
            x25519_pub,
            pq_share_ref,
            alpn,
            g_ext1,
            g_ext2,
            g_group,
            g_vers,
            cert_compression,
        ),
        FingerprintProfile::Edge => build_edge_extensions(
            sni,
            x25519_pub,
            pq_share_ref,
            alpn,
            g_ext1,
            g_ext2,
            g_group,
            g_vers,
            cert_compression,
        ),
        FingerprintProfile::Firefox => {
            let (ext_bytes, sk_opt) =
                build_firefox_extensions(sni, x25519_pub, pq_share_ref, alpn, cert_compression);
            p256_sk_out = sk_opt;
            ext_bytes
        }
        FingerprintProfile::Safari => build_safari_extensions(
            sni,
            x25519_pub,
            pq_share_ref,
            alpn,
            g_ext1,
            g_ext2,
            g_group,
            g_vers,
            cert_compression,
        ),
        FingerprintProfile::Ios => build_ios_extensions(
            sni,
            x25519_pub,
            pq_share_ref,
            alpn,
            g_ext1,
            g_ext2,
            g_group,
            g_vers,
            cert_compression,
        ),
    };
    put_u16(&mut body, exts.len() as u16);
    body.extend_from_slice(&exts);

    let total_with_hs_header = 4 + body.len();
    if matches!(
        profile,
        FingerprintProfile::Chrome | FingerprintProfile::Edge
    ) && (256..512).contains(&total_with_hs_header)
    {
        let exts_len_pos = body.len() - exts.len() - 2;
        let needed = 512usize.saturating_sub(total_with_hs_header);
        let pad_payload_len = needed.saturating_sub(4);
        let trailing_grease = if body.len() >= exts_len_pos + 2 + 5 {
            Some(body.split_off(body.len() - 5))
        } else {
            None
        };
        put_u16(&mut body, 0x0015);
        put_u16(&mut body, pad_payload_len as u16);
        body.resize(body.len() + pad_payload_len, 0);
        if let Some(tg) = trailing_grease {
            body.extend_from_slice(&tg);
        }
        let new_exts_len = (body.len() - exts_len_pos - 2) as u16;
        body[exts_len_pos..exts_len_pos + 2].copy_from_slice(&new_exts_len.to_be_bytes());
    }

    let mut record = Vec::with_capacity(5 + 4 + body.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    put_u16(&mut record, (4 + body.len()) as u16);
    record.push(0x01);
    put_u24(&mut record, body.len() as u32);
    let session_id_record_offset = record.len() + sid_body_offset;
    record.extend_from_slice(&body);

    BuiltClientHello {
        record,
        session_id_record_offset,
        mlkem_dk: pq_pair.map(|(dk, _)| dk),
        p256_sk: p256_sk_out,
    }
}

pub fn patch_session_id(hello: &mut BuiltClientHello, encrypted_sid: &[u8; 32]) {
    let off = hello.session_id_record_offset;
    hello.record[off..off + 32].copy_from_slice(encrypted_sid);
}

/// Rebuilds an initial ClientHello record into a TLS 1.3 `ClientHello2` response to a
/// `HelloRetryRequest` (RFC 8446 Section 4.1.2), preserving `random`, `session_id`,
/// `cipher_suites`, and extension order while replacing `key_share` (`0x0033`) with the single
/// requested `(selected_group, key_share_bytes)` entry and inserting `cookie` (`0x002c`) if sent.
pub fn rebuild_client_hello_for_hrr(
    ch1_record: &[u8],
    selected_group: u16,
    key_share_bytes: &[u8],
    hrr_cookie: Option<&[u8]>,
) -> Option<Vec<u8>> {
    if ch1_record.len() < 49 || ch1_record[0] != 0x16 || ch1_record[5] != 0x01 {
        return None;
    }
    let hs = &ch1_record[5..];
    let hs_body_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hs.len() < 4 + hs_body_len {
        return None;
    }
    let hs_body = &hs[4..4 + hs_body_len];
    if hs_body.len() < 38 {
        return None;
    }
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
    if pos + exts_len > hs_body.len() {
        return None;
    }
    let exts_end = pos + exts_len;

    let mut rebuilt_exts: Vec<(u16, Vec<u8>)> = Vec::new();
    let mut replaced_ks = false;
    while pos + 4 <= exts_end {
        let et = u16::from_be_bytes([hs_body[pos], hs_body[pos + 1]]);
        let el = u16::from_be_bytes([hs_body[pos + 2], hs_body[pos + 3]]) as usize;
        pos += 4;
        if pos + el > exts_end {
            return None;
        }
        let edata = &hs_body[pos..pos + el];
        pos += el;
        match et {
            0x0015 | 0x002a | 0x002c => {
                // Strip old padding, early_data, or prior cookie; fresh cookie added below
            }
            0x0033 => {
                let mut entry = Vec::with_capacity(6 + key_share_bytes.len());
                put_u16(&mut entry, (4 + key_share_bytes.len()) as u16);
                put_u16(&mut entry, selected_group);
                put_u16(&mut entry, key_share_bytes.len() as u16);
                entry.extend_from_slice(key_share_bytes);
                rebuilt_exts.push((0x0033, entry));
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

    let mut ext_bytes = Vec::new();
    for (et, ep) in &rebuilt_exts {
        write_ext(&mut ext_bytes, *et, ep);
    }

    let mut body = Vec::with_capacity(prefix.len() + 2 + ext_bytes.len());
    body.extend_from_slice(prefix);
    put_u16(&mut body, ext_bytes.len() as u16);
    body.extend_from_slice(&ext_bytes);

    let mut record = Vec::with_capacity(5 + 4 + body.len());
    record.extend_from_slice(&[0x16, 0x03, 0x03]);
    put_u16(&mut record, (4 + body.len()) as u16);
    record.push(0x01);
    put_u24(&mut record, body.len() as u32);
    record.extend_from_slice(&body);
    Some(record)
}

fn shuffle_ext_items(items: &mut [Vec<u8>]) {
    if items.len() <= 1 {
        return;
    }
    let mut rng = rand::rng();
    for i in (1..items.len()).rev() {
        let j = rng.random_range(0..=i);
        items.swap(i, j);
    }
}

#[allow(clippy::too_many_arguments)]
fn build_chrome_extensions(
    sni: &str,
    x25519_pub: &[u8; 32],
    pq_share: Option<&[u8]>,
    alpn: &[&str],
    g_ext1: u16,
    g_ext2: u16,
    g_group: u16,
    g_vers: u16,
    cert_compression: CertCompressionMode,
) -> Vec<u8> {
    let mut items: Vec<Vec<u8>> = Vec::with_capacity(16);
    let push_item = |items: &mut Vec<Vec<u8>>, f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = Vec::new();
        f(&mut b);
        if !b.is_empty() {
            items.push(b);
        }
    };
    push_item(&mut items, &|b| write_ext_sni(b, sni));
    push_item(&mut items, &|b| write_ext(b, 0x0017, &[]));
    push_item(&mut items, &|b| write_ext(b, 0xff01, &[0x00]));
    push_item(&mut items, &|b| {
        if pq_share.is_some() {
            write_ext_supported_groups(b, &[g_group, 0x11ec, 0x001d, 0x0017, 0x0018]);
        } else {
            write_ext_supported_groups(b, &[g_group, 0x001d, 0x0017, 0x0018]);
        }
    });
    push_item(&mut items, &|b| write_ext(b, 0x000b, &[0x01, 0x00]));
    push_item(&mut items, &|b| write_ext(b, 0x0023, &[]));
    push_item(&mut items, &|b| write_ext_alpn(b, alpn));
    push_item(&mut items, &|b| {
        write_ext(b, 0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00])
    });
    push_item(&mut items, &|b| {
        write_ext_sig_algs(
            b,
            &[
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
            ],
        )
    });
    push_item(&mut items, &|b| write_ext(b, 0x0012, &[]));
    push_item(&mut items, &|b| {
        write_ext_key_share(b, Some(g_group), pq_share, x25519_pub, None)
    });
    push_item(&mut items, &|b| write_ext(b, 0x002d, &[0x01, 0x01]));
    push_item(&mut items, &|b| {
        write_ext_supported_versions(b, &[g_vers, 0x0304, 0x0303])
    });
    if matches!(
        cert_compression,
        CertCompressionMode::FullParrot | CertCompressionMode::BrotliOnly
    ) {
        push_item(&mut items, &|b| write_ext(b, 0x001b, &[0x02, 0x00, 0x02]));
    }
    if alpn.contains(&"h2") {
        push_item(&mut items, &|b| {
            write_ext(b, 0x44cd, &[0x00, 0x03, 0x02, b'h', b'2'])
        });
    }
    push_item(&mut items, &|b| write_ext_boring_grease_ech(b));
    shuffle_ext_items(&mut items);

    let mut out = Vec::with_capacity(if pq_share.is_some() { 1800 } else { 620 });
    write_ext(&mut out, g_ext1, &[]);
    for item in items {
        out.extend_from_slice(&item);
    }
    write_ext(&mut out, g_ext2, &[0x00]);
    out
}

#[allow(clippy::too_many_arguments)]
fn build_edge_extensions(
    sni: &str,
    x25519_pub: &[u8; 32],
    pq_share: Option<&[u8]>,
    alpn: &[&str],
    g_ext1: u16,
    g_ext2: u16,
    g_group: u16,
    g_vers: u16,
    cert_compression: CertCompressionMode,
) -> Vec<u8> {
    build_chrome_extensions(
        sni,
        x25519_pub,
        pq_share,
        alpn,
        g_ext1,
        g_ext2,
        g_group,
        g_vers,
        cert_compression,
    )
}

fn build_firefox_extensions(
    sni: &str,
    x25519_pub: &[u8; 32],
    pq_share: Option<&[u8]>,
    alpn: &[&str],
    cert_compression: CertCompressionMode,
) -> (Vec<u8>, Option<p256::SecretKey>) {
    let mut p256_seed = [0u8; 32];
    let p256_sk = loop {
        rand::rng().fill_bytes(&mut p256_seed);
        if let Ok(sk) = p256::SecretKey::from_slice(&p256_seed) {
            break Some(sk);
        }
    };
    let p256_pub = p256_sk
        .as_ref()
        .map(|sk| sk.public_key().to_encoded_point(false).as_bytes().to_vec());

    let mut out = Vec::with_capacity(if pq_share.is_some() { 1880 } else { 640 });
    write_ext_sni(&mut out, sni);
    write_ext(&mut out, 0x0017, &[]);
    write_ext(&mut out, 0xff01, &[0x00]);
    if pq_share.is_some() {
        write_ext_supported_groups(
            &mut out,
            &[0x11ec, 0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101],
        );
    } else {
        write_ext_supported_groups(&mut out, &[0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101]);
    }
    write_ext(&mut out, 0x000b, &[0x01, 0x00]);
    write_ext_alpn(&mut out, alpn);
    write_ext(&mut out, 0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00]);
    write_ext(
        &mut out,
        0x0022,
        &[0x00, 0x08, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x02, 0x03],
    );
    write_ext(&mut out, 0x0012, &[]);
    write_ext_key_share(
        &mut out,
        None,
        pq_share,
        x25519_pub,
        p256_pub.as_deref(),
    );
    write_ext_supported_versions(&mut out, &[0x0304, 0x0303]);
    write_ext_sig_algs(
        &mut out,
        &[
            0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203,
            0x0201,
        ],
    );
    write_ext(&mut out, 0x001c, &[0x40, 0x01]);
    match cert_compression {
        CertCompressionMode::FullParrot => {
            write_ext(&mut out, 0x001b, &[0x06, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03]);
        }
        CertCompressionMode::BrotliOnly => {
            write_ext(&mut out, 0x001b, &[0x02, 0x00, 0x02]);
        }
        CertCompressionMode::Disabled => {}
    }
    write_ext_firefox_grease_ech(&mut out);
    (out, p256_sk)
}

#[allow(clippy::too_many_arguments)]
fn build_safari_extensions(
    sni: &str,
    x25519_pub: &[u8; 32],
    pq_share: Option<&[u8]>,
    alpn: &[&str],
    g_ext1: u16,
    g_ext2: u16,
    g_group: u16,
    g_vers: u16,
    cert_compression: CertCompressionMode,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(if pq_share.is_some() { 1600 } else { 320 });
    write_ext(&mut out, g_ext1, &[]);
    write_ext_sni(&mut out, sni);
    write_ext(&mut out, 0x0017, &[]);
    write_ext(&mut out, 0xff01, &[0x00]);
    if pq_share.is_some() {
        write_ext_supported_groups(
            &mut out,
            &[g_group, 0x11ec, 0x001d, 0x0017, 0x0018, 0x0019],
        );
    } else {
        write_ext_supported_groups(&mut out, &[g_group, 0x001d, 0x0017, 0x0018, 0x0019]);
    }
    write_ext(&mut out, 0x000b, &[0x01, 0x00]);
    write_ext_alpn(&mut out, alpn);
    write_ext(&mut out, 0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00]);
    write_ext_sig_algs(
        &mut out,
        &[
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
        ],
    );
    write_ext(&mut out, 0x0012, &[]);
    write_ext_key_share(&mut out, Some(g_group), pq_share, x25519_pub, None);
    write_ext(&mut out, 0x002d, &[0x01, 0x01]);
    write_ext_supported_versions(&mut out, &[g_vers, 0x0304, 0x0303]);
    if cert_compression == CertCompressionMode::FullParrot {
        write_ext(&mut out, 0x001b, &[0x02, 0x00, 0x01]);
    }
    write_ext(&mut out, g_ext2, &[0x00]);
    out
}

#[allow(clippy::too_many_arguments)]
fn build_ios_extensions(
    sni: &str,
    x25519_pub: &[u8; 32],
    pq_share: Option<&[u8]>,
    alpn: &[&str],
    g_ext1: u16,
    g_ext2: u16,
    g_group: u16,
    g_vers: u16,
    cert_compression: CertCompressionMode,
) -> Vec<u8> {
    build_safari_extensions(
        sni,
        x25519_pub,
        pq_share,
        alpn,
        g_ext1,
        g_ext2,
        g_group,
        g_vers,
        cert_compression,
    )
}

fn write_ext_boring_grease_ech(out: &mut Vec<u8>) {
    // BoringSSL BoringGREASEECH: HKDF-SHA256 (0x0001) + AES-128-GCM (0x0001),
    // candidate plaintext lengths [128, 160, 192, 224] + 16B AEAD tag = [144, 176, 208, 240].
    const ECH_BORING_LENS: [usize; 4] = [144, 176, 208, 240];
    let mut rnd = [0u8; 34];
    rand::rng().fill_bytes(&mut rnd);
    let enc_len = ECH_BORING_LENS[(rnd[33] as usize) & 0x03];
    write_grease_ech_raw(out, 0x0001, 0x0001, rnd[0], &rnd[1..33], enc_len);
}

fn write_ext_firefox_grease_ech(out: &mut Vec<u8>) {
    // HelloFirefox_148: HKDF-SHA256 (0x0001) + {AES-128-GCM (0x0001) | ChaCha20-Poly1305 (0x0003)},
    // candidate payload len 223 + 16B AEAD tag = 239.
    let mut rnd = [0u8; 34];
    rand::rng().fill_bytes(&mut rnd);
    let aead_id = if (rnd[33] & 1) == 0 { 0x0001 } else { 0x0003 };
    write_grease_ech_raw(out, 0x0001, aead_id, rnd[0], &rnd[1..33], 239);
}

fn write_grease_ech_raw(
    out: &mut Vec<u8>,
    kdf_id: u16,
    aead_id: u16,
    config_id: u8,
    enc32: &[u8],
    payload_len: usize,
) {
    let mut payload = Vec::with_capacity(42 + payload_len);
    payload.push(0x00); // outer ECHClientHello
    put_u16(&mut payload, kdf_id);
    put_u16(&mut payload, aead_id);
    payload.push(config_id);
    put_u16(&mut payload, 32);
    payload.extend_from_slice(&enc32[..32]);
    put_u16(&mut payload, payload_len as u16);
    let start = payload.len();
    payload.resize(start + payload_len, 0);
    rand::rng().fill_bytes(&mut payload[start..]);
    write_ext(out, 0xfe0d, &payload);
}

fn write_ext(out: &mut Vec<u8>, ext_type: u16, payload: &[u8]) {
    put_u16(out, ext_type);
    put_u16(out, payload.len() as u16);
    out.extend_from_slice(payload);
}

fn write_ext_sni(out: &mut Vec<u8>, sni: &str) {
    let trimmed = sni.trim();
    if trimmed.is_empty() {
        return;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if unbracketed.parse::<std::net::IpAddr>().is_ok() {
        // RFC 6066 Section 3 forbids literal IPv4/IPv6 addresses in SNI HostName.
        return;
    }
    let host = trimmed.as_bytes();
    let mut payload = Vec::with_capacity(5 + host.len());
    put_u16(&mut payload, (3 + host.len()) as u16);
    payload.push(0x00);
    put_u16(&mut payload, host.len() as u16);
    payload.extend_from_slice(host);
    write_ext(out, 0x0000, &payload);
}

fn write_ext_alpn(out: &mut Vec<u8>, alpn: &[&str]) {
    if alpn.is_empty() {
        return;
    }
    let mut list = Vec::new();
    for proto in alpn {
        let b = proto.as_bytes();
        if !b.is_empty() && b.len() <= 255 {
            list.push(b.len() as u8);
            list.extend_from_slice(b);
        }
    }
    if list.is_empty() {
        return;
    }
    let mut payload = Vec::with_capacity(2 + list.len());
    put_u16(&mut payload, list.len() as u16);
    payload.extend_from_slice(&list);
    write_ext(out, 0x0010, &payload);
}

fn write_ext_supported_groups(out: &mut Vec<u8>, groups: &[u16]) {
    let mut payload = Vec::with_capacity(2 + groups.len() * 2);
    put_u16(&mut payload, (groups.len() * 2) as u16);
    for &g in groups {
        put_u16(&mut payload, g);
    }
    write_ext(out, 0x000a, &payload);
}

fn write_ext_sig_algs(out: &mut Vec<u8>, algs: &[u16]) {
    let mut payload = Vec::with_capacity(2 + algs.len() * 2);
    put_u16(&mut payload, (algs.len() * 2) as u16);
    for &a in algs {
        put_u16(&mut payload, a);
    }
    write_ext(out, 0x000d, &payload);
}

fn write_ext_supported_versions(out: &mut Vec<u8>, versions: &[u16]) {
    let mut payload = Vec::with_capacity(1 + versions.len() * 2);
    payload.push((versions.len() * 2) as u8);
    for &v in versions {
        put_u16(&mut payload, v);
    }
    write_ext(out, 0x002b, &payload);
}

fn write_ext_key_share(
    out: &mut Vec<u8>,
    grease_group: Option<u16>,
    pq_share: Option<&[u8]>,
    x25519_pub: &[u8; 32],
    p256_pub: Option<&[u8]>,
) {
    let mut entries = Vec::with_capacity(if pq_share.is_some() { 1340 } else { 120 });
    if let Some(gg) = grease_group {
        put_u16(&mut entries, gg);
        put_u16(&mut entries, 1);
        entries.push(0x00);
    }
    if let Some(pq) = pq_share {
        put_u16(&mut entries, 0x11ec);
        put_u16(&mut entries, pq.len() as u16);
        entries.extend_from_slice(pq);
    }
    put_u16(&mut entries, 0x001d);
    put_u16(&mut entries, 32);
    entries.extend_from_slice(x25519_pub);
    if let Some(p256_k) = p256_pub {
        put_u16(&mut entries, 0x0017);
        put_u16(&mut entries, p256_k.len() as u16);
        entries.extend_from_slice(p256_k);
    }

    let mut payload = Vec::with_capacity(2 + entries.len());
    put_u16(&mut payload, entries.len() as u16);
    payload.extend_from_slice(&entries);
    write_ext(out, 0x0033, &payload);
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_u24(out: &mut Vec<u8>, v: u32) {
    out.push(((v >> 16) & 0xff) as u8);
    out.push(((v >> 8) & 0xff) as u8);
    out.push((v & 0xff) as u8);
}
