use std::io::{self, Read as _, Write as _};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use parking_lot::Mutex;
use rand::{Rng, RngCore};
use ring::aead::{
    Aad as RingAad, LessSafeKey, Nonce as RingNonce, UnboundKey, AES_128_GCM, AES_256_GCM,
    CHACHA20_POLY1305,
};
use rustls::pki_types::ServerName;
use rustls::ConnectionTrafficSecrets;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;

use super::{BoxRead, BoxStream, BoxWrite};

pub const VISION_CMD_CONTINUE: u8 = 0x00;
pub const VISION_CMD_END: u8 = 0x01;
pub const VISION_CMD_DIRECT: u8 = 0x02;

const VISION_MAX_RECORD: usize = 8192;
const VISION_MAX_CONTENT: usize = VISION_MAX_RECORD - 21;
const VISION_LONG_PAD_MIN: usize = 900;
const VISION_LONG_PAD_SPAN: usize = 500;
const VISION_SHORT_PAD_MAX: usize = 256;
const VISION_PACKET_FILTER_COUNT: usize = 8;
const MAX_OUTER_TLS_CIPHERTEXT: usize = 16384 + 256;

const TLS_HANDSHAKE_HDR_CLIENT: [u8; 2] = [0x16, 0x03];
const TLS_APPDATA_HDR: [u8; 3] = [0x17, 0x03, 0x03];

pub fn encode_flow(flow: &str) -> Vec<u8> {
    if flow.is_empty() {
        return Vec::new();
    }
    let fb = flow.as_bytes();
    let mut out = Vec::with_capacity(2 + fb.len());
    out.push(0x0a); // field 1, wire type 2
    write_varint(&mut out, fb.len() as u64);
    out.extend_from_slice(fb);
    out
}

pub fn decode_flow(raw: &[u8]) -> Result<String, String> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    let mut idx = 0usize;
    let mut flow_out = String::new();
    while idx < raw.len() {
        let (key, n) = read_varint(&raw[idx..]).ok_or_else(|| "invalid addons key".to_string())?;
        idx += n;
        let wire_type = key & 0x07;
        match wire_type {
            0 => {
                let (_, vn) =
                    read_varint(&raw[idx..]).ok_or_else(|| "invalid addons varint".to_string())?;
                idx += vn;
            }
            1 => {
                if idx + 8 > raw.len() {
                    return Err("addons fixed64 truncated".to_string());
                }
                idx += 8;
            }
            2 => {
                let (length, m) = read_varint(&raw[idx..])
                    .ok_or_else(|| "invalid addons length".to_string())?;
                idx += m;
                let length = length as usize;
                if idx + length > raw.len() {
                    return Err("addons field truncated".to_string());
                }
                let val = &raw[idx..idx + length];
                idx += length;
                if key == 0x0a {
                    flow_out = String::from_utf8(val.to_vec()).map_err(|e| e.to_string())?;
                }
            }
            5 => {
                if idx + 4 > raw.len() {
                    return Err("addons fixed32 truncated".to_string());
                }
                idx += 4;
            }
            _ => {
                return Err(format!("unsupported addons wire type {}", wire_type));
            }
        }
    }
    Ok(flow_out)
}

fn write_varint(buf: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        buf.push((v as u8) | 0x80);
        v >>= 7;
    }
    buf.push(v as u8);
}

fn read_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut x = 0u64;
    let mut s = 0u32;
    for (i, &b) in buf.iter().enumerate() {
        if i >= 10 {
            return None;
        }
        if b < 0x80 {
            if i == 9 && b > 1 {
                return None;
            }
            return Some((x | ((b as u64) << s), i + 1));
        }
        x |= ((b & 0x7f) as u64) << s;
        s += 7;
    }
    None
}

fn calc_vision_padding(content_len: usize, long_pad: bool) -> usize {
    let mut rng = rand::rng();
    let pad = if long_pad && content_len < VISION_LONG_PAD_MIN {
        let target = VISION_LONG_PAD_MIN + rng.random_range(0..VISION_LONG_PAD_SPAN);
        target.saturating_sub(content_len)
    } else {
        rng.random_range(0..VISION_SHORT_PAD_MAX)
    };
    let max_pad = VISION_MAX_RECORD.saturating_sub(21 + content_len);
    pad.min(max_pad)
}

fn build_vision_frame_into(
    buf: &mut Vec<u8>,
    user_uuid: &[u8; 16],
    wrote_uuid: &mut bool,
    content: &[u8],
    cmd: u8,
    pad_len: usize,
) {
    let prefix_len = if *wrote_uuid { 0 } else { 16 };
    let total_len = prefix_len + 5 + content.len() + pad_len;
    let start = buf.len();
    buf.resize(start + total_len, 0);
    let mut off = start;
    if !*wrote_uuid {
        buf[off..off + 16].copy_from_slice(user_uuid);
        *wrote_uuid = true;
        off += 16;
    }
    buf[off] = cmd;
    buf[off + 1..off + 3].copy_from_slice(&(content.len() as u16).to_be_bytes());
    buf[off + 3..off + 5].copy_from_slice(&(pad_len as u16).to_be_bytes());
    off += 5;
    buf[off..off + content.len()].copy_from_slice(content);
    off += content.len();
    if pad_len > 0 {
        rand::rng().fill_bytes(&mut buf[off..off + pad_len]);
    }
}

struct Tls13AeadCipher {
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl Tls13AeadCipher {
    fn from_traffic_secrets(seq: u64, sec: ConnectionTrafficSecrets) -> Option<Self> {
        let (alg, key_bytes, iv_bytes): (&'static ring::aead::Algorithm, &[u8], &[u8]) = match &sec
        {
            ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
                (&AES_128_GCM, key.as_ref(), iv.as_ref())
            }
            ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
                (&AES_256_GCM, key.as_ref(), iv.as_ref())
            }
            ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
                (&CHACHA20_POLY1305, key.as_ref(), iv.as_ref())
            }
            _ => return None,
        };
        let unbound = UnboundKey::new(alg, key_bytes).ok()?;
        let iv: [u8; 12] = iv_bytes.try_into().ok()?;
        Some(Self {
            key: LessSafeKey::new(unbound),
            iv,
            seq,
        })
    }

    #[inline]
    fn next_nonce(&mut self) -> io::Result<RingNonce> {
        let seq = self.seq;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 sequence overflow"))?;
        let mut nonce = self.iv;
        let sb = seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= sb[i];
        }
        Ok(RingNonce::assume_unique_for_key(nonce))
    }

    fn seal_record(&mut self, inner_ct: u8, plain: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let rlen = plain.len() + 1 + 16;
        let hdr = [0x17, 0x03, 0x03, (rlen >> 8) as u8, rlen as u8];
        let nonce = self.next_nonce()?;
        out.reserve(5 + rlen);
        out.extend_from_slice(&hdr);
        let body_start = out.len();
        out.extend_from_slice(plain);
        out.push(inner_ct);
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, RingAad::from(hdr), &mut out[body_start..])
            .map_err(|_| io::Error::other("TLS 1.3 record seal failed"))?;
        out.extend_from_slice(tag.as_ref());
        Ok(())
    }

    fn open_record_in_place(&mut self, hdr: &[u8; 5], body: &mut [u8]) -> io::Result<(u8, usize)> {
        if body.len() < 17 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.3 ciphertext record too short",
            ));
        }
        let nonce = self.next_nonce()?;
        let plain = self
            .key
            .open_in_place(nonce, RingAad::from(*hdr), body)
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 record AEAD open failed")
            })?;
        let ct_idx = plain.iter().rposition(|&b| b != 0).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.3 inner content type missing",
            )
        })?;
        Ok((plain[ct_idx], ct_idx))
    }
}

enum RustlsReadBackend {
    Tls13(Tls13AeadCipher),
    Shared(Arc<Mutex<rustls::Connection>>),
    Broken,
}

enum RustlsWriteBackend {
    Tls13 {
        cipher: Tls13AeadCipher,
        is_client: bool,
    },
    Shared(Arc<Mutex<rustls::Connection>>),
    Broken,
}

pub struct RustlsSpliceReadHalf {
    tcp: OwnedReadHalf,
    backend: RustlsReadBackend,
    read_raw_buf: Vec<u8>,
    read_raw_pos: usize,
    read_plain_buf: Vec<u8>,
    read_plain_pos: usize,
    read_raw_passthrough: bool,
    yield_per_record: bool,
    warning_alerts: u8,
    pending_err: Option<(io::ErrorKind, &'static str)>,
    eof: bool,
}

pub struct RustlsSpliceWriteHalf {
    tcp: OwnedWriteHalf,
    backend: RustlsWriteBackend,
    write_cipher_buf: Vec<u8>,
    write_cipher_pos: usize,
    pending_write_len: usize,
    write_raw_passthrough: bool,
    sent_close_notify: bool,
}

/// Record-by-record outer TLS wrapper around `rustls::Connection` + `TcpStream`
/// that supports clean half-duplex transition to raw TCP for XTLS Vision `0x02` (`CommandPaddingDirect`)
/// and lock-free full-duplex RX/TX splitting via extracted TLS 1.3 traffic keys.
pub struct RustlsSpliceStream {
    tcp: TcpStream,
    tls: rustls::Connection,
    can_extract_secrets: bool,
    is_client: bool,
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
    sent_close_notify: bool,
    eof: bool,
}

impl RustlsSpliceStream {
    pub async fn accept(tcp: TcpStream, cfg: Arc<rustls::ServerConfig>) -> io::Result<Self> {
        let can_extract = cfg.enable_secret_extraction;
        let sc = rustls::ServerConnection::new(cfg)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let mut s = Self::new(tcp, rustls::Connection::Server(sc), can_extract, false);
        s.complete_handshake().await?;
        Ok(s)
    }

    pub async fn connect(
        tcp: TcpStream,
        cfg: Arc<rustls::ClientConfig>,
        server_name: ServerName<'static>,
    ) -> io::Result<Self> {
        let can_extract = cfg.enable_secret_extraction;
        let cc = rustls::ClientConnection::new(cfg, server_name)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let mut s = Self::new(tcp, rustls::Connection::Client(cc), can_extract, true);
        s.complete_handshake().await?;
        Ok(s)
    }

    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.tls.alpn_protocol()
    }

    pub fn into_split(self) -> (RustlsSpliceReadHalf, RustlsSpliceWriteHalf) {
        let (tcp_rd, tcp_wr) = self.tcp.into_split();
        let can_extract = self.can_extract_secrets
            && !self.tls.is_handshaking()
            && !self.tls.wants_write()
            && self.tls.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
        let (rd_backend, wr_backend) = if can_extract {
            match self.tls.dangerous_extract_secrets() {
                Ok(secrets) => {
                    let rx_opt =
                        Tls13AeadCipher::from_traffic_secrets(secrets.rx.0, secrets.rx.1);
                    let tx_opt =
                        Tls13AeadCipher::from_traffic_secrets(secrets.tx.0, secrets.tx.1);
                    match (rx_opt, tx_opt) {
                        (Some(rx), Some(tx)) => (
                            RustlsReadBackend::Tls13(rx),
                            RustlsWriteBackend::Tls13 {
                                cipher: tx,
                                is_client: self.is_client,
                            },
                        ),
                        _ => (RustlsReadBackend::Broken, RustlsWriteBackend::Broken),
                    }
                }
                Err(_) => (RustlsReadBackend::Broken, RustlsWriteBackend::Broken),
            }
        } else {
            let shared = Arc::new(Mutex::new(self.tls));
            (
                RustlsReadBackend::Shared(shared.clone()),
                RustlsWriteBackend::Shared(shared),
            )
        };
        (
            RustlsSpliceReadHalf {
                tcp: tcp_rd,
                backend: rd_backend,
                read_raw_buf: self.read_raw_buf,
                read_raw_pos: self.read_raw_pos,
                read_plain_buf: self.read_plain_buf,
                read_plain_pos: self.read_plain_pos,
                read_raw_passthrough: self.read_raw_passthrough,
                yield_per_record: self.yield_per_record,
                warning_alerts: 0,
                pending_err: None,
                eof: self.eof,
            },
            RustlsSpliceWriteHalf {
                tcp: tcp_wr,
                backend: wr_backend,
                write_cipher_buf: self.write_cipher_buf,
                write_cipher_pos: self.write_cipher_pos,
                pending_write_len: self.pending_write_len,
                write_raw_passthrough: self.write_raw_passthrough,
                sent_close_notify: self.sent_close_notify,
            },
        )
    }

    fn new(
        tcp: TcpStream,
        tls: rustls::Connection,
        can_extract_secrets: bool,
        is_client: bool,
    ) -> Self {
        Self {
            tcp,
            tls,
            can_extract_secrets,
            is_client,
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
            sent_close_notify: false,
            eof: false,
        }
    }

    async fn complete_handshake(&mut self) -> io::Result<()> {
        use tokio::io::AsyncReadExt as _;
        let mut out_buf = Vec::with_capacity(4096);
        while self.tls.is_handshaking() {
            while self.tls.wants_write() {
                out_buf.clear();
                self.tls.write_tls(&mut out_buf)?;
                if !out_buf.is_empty() {
                    self.tcp.write_all(&out_buf).await?;
                }
            }
            self.tcp.flush().await?;
            if !self.tls.is_handshaking() {
                break;
            }
            let mut hdr = [0u8; 5];
            self.tcp.read_exact(&mut hdr).await?;
            let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if rlen > MAX_OUTER_TLS_CIPHERTEXT {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "outer TLS handshake record exceeds maximum length",
                ));
            }
            let mut rec = Vec::with_capacity(5 + rlen);
            rec.extend_from_slice(&hdr);
            rec.resize(5 + rlen, 0);
            self.tcp.read_exact(&mut rec[5..]).await?;

            let mut cur = io::Cursor::new(&rec[..]);
            while (cur.position() as usize) < rec.len() {
                let n = self.tls.read_tls(&mut cur)?;
                if n == 0 {
                    break;
                }
                let state = self
                    .tls
                    .process_new_packets()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                let mut avail = state.plaintext_bytes_to_read();
                while avail > 0 {
                    let start = self.read_plain_buf.len();
                    self.read_plain_buf.resize(start + avail, 0);
                    let got = self.tls.reader().read(&mut self.read_plain_buf[start..])?;
                    self.read_plain_buf.truncate(start + got);
                    if got == 0 {
                        break;
                    }
                    avail -= got;
                }
            }
        }
        while self.tls.wants_write() {
            out_buf.clear();
            self.tls.write_tls(&mut out_buf)?;
            if !out_buf.is_empty() {
                self.tcp.write_all(&out_buf).await?;
            }
        }
        self.tcp.flush().await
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

    fn drain_tls_writes(&mut self) -> io::Result<()> {
        while self.tls.wants_write() {
            let n = self.tls.write_tls(&mut self.write_cipher_buf)?;
            if n == 0 {
                break;
            }
        }
        Ok(())
    }

    fn poll_flush_cipher_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_cipher_pos < self.write_cipher_buf.len() {
            match Pin::new(&mut self.tcp)
                .poll_write(cx, &self.write_cipher_buf[self.write_cipher_pos..])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "rustls splice write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => self.write_cipher_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.write_cipher_buf.clear();
        self.write_cipher_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for RustlsSpliceStream {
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
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.read_plain_pos += n;
                if this.read_plain_pos >= this.read_plain_buf.len() {
                    this.read_plain_buf.clear();
                    this.read_plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            if this.read_raw_passthrough {
                if this.read_raw_pos < this.read_raw_buf.len() {
                    let avail = &this.read_raw_buf[this.read_raw_pos..];
                    let n = avail.len().min(buf.remaining());
                    buf.put_slice(&avail[..n]);
                    this.read_raw_pos += n;
                    if this.read_raw_pos >= this.read_raw_buf.len() {
                        this.read_raw_buf.clear();
                        this.read_raw_pos = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                if produced {
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut this.tcp).poll_read(cx, buf);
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
                if rlen > MAX_OUTER_TLS_CIPHERTEXT {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "outer TLS record length overflow",
                    )));
                }
                if raw_avail >= 5 + rlen {
                    let rec_end = base + 5 + rlen;
                    this.read_raw_pos = rec_end;
                    let mut cur = io::Cursor::new(&this.read_raw_buf[base..rec_end]);
                    let mut peer_closed = false;
                    while (cur.position() as usize) < (5 + rlen) {
                        let n = this.tls.read_tls(&mut cur)?;
                        if n == 0 {
                            break;
                        }
                        let state = this
                            .tls
                            .process_new_packets()
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                        let mut plain_rem = state.plaintext_bytes_to_read();
                        while plain_rem > 0 && buf.remaining() > 0 {
                            let dst = buf.initialize_unfilled();
                            let cap = dst.len().min(plain_rem);
                            let got = this.tls.reader().read(&mut dst[..cap])?;
                            if got == 0 {
                                break;
                            }
                            buf.advance(got);
                            plain_rem -= got;
                            produced = true;
                        }
                        while plain_rem > 0 {
                            let start = this.read_plain_buf.len();
                            this.read_plain_buf.resize(start + plain_rem, 0);
                            let got = this.tls.reader().read(&mut this.read_plain_buf[start..])?;
                            this.read_plain_buf.truncate(start + got);
                            if got == 0 {
                                break;
                            }
                            plain_rem -= got;
                        }
                        if state.peer_has_closed() {
                            peer_closed = true;
                        }
                    }
                    if this.read_raw_pos == this.read_raw_buf.len() {
                        this.read_raw_buf.clear();
                        this.read_raw_pos = 0;
                    }
                    if peer_closed && this.read_plain_pos >= this.read_plain_buf.len() {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    if produced && (this.yield_per_record || buf.remaining() == 0) {
                        return Poll::Ready(Ok(()));
                    }
                    continue;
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
            }

            if this.read_raw_buf.capacity() - this.read_raw_buf.len() < 32832 {
                this.read_raw_buf.reserve(65664);
            }
            match tokio_util::io::poll_read_buf(Pin::new(&mut this.tcp), cx, &mut this.read_raw_buf)
            {
                Poll::Ready(Ok(0)) => {
                    this.eof = true;
                    if this.read_raw_pos == this.read_raw_buf.len() {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "outer TLS record truncated on EOF",
                    )));
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for RustlsSpliceStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_cipher_pos < this.write_cipher_buf.len() {
            match this.poll_flush_cipher_buf(cx) {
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
            return Pin::new(&mut this.tcp).poll_write(cx, buf);
        }
        let batch_len = buf.len().min(65536);
        this.write_cipher_buf.clear();
        this.write_cipher_pos = 0;
        this.tls.writer().write_all(&buf[..batch_len])?;
        if let Err(e) = this.drain_tls_writes() {
            return Poll::Ready(Err(e));
        }
        this.pending_write_len = batch_len;
        match this.poll_flush_cipher_buf(cx) {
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
        if !this.write_raw_passthrough && this.tls.wants_write() {
            if let Err(e) = this.drain_tls_writes() {
                return Poll::Ready(Err(e));
            }
        }
        match this.poll_flush_cipher_buf(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => {
                this.pending_write_len = 0;
                return Poll::Ready(Err(e));
            }
            Poll::Pending => return Poll::Pending,
        }
        this.pending_write_len = 0;
        Pin::new(&mut this.tcp).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.write_raw_passthrough && !this.sent_close_notify {
            match this.poll_flush_cipher_buf(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => {
                    this.pending_write_len = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
            this.pending_write_len = 0;
            this.sent_close_notify = true;
            this.tls.send_close_notify();
            let _ = this.drain_tls_writes();
        }
        match this.poll_flush_cipher_buf(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => {
                this.pending_write_len = 0;
                return Poll::Ready(Err(e));
            }
            Poll::Pending => return Poll::Pending,
        }
        this.pending_write_len = 0;
        Pin::new(&mut this.tcp).poll_shutdown(cx)
    }
}

impl RustlsSpliceReadHalf {
    pub fn enable_raw_read(&mut self) {
        self.read_raw_passthrough = true;
    }

    pub fn set_yield_per_record(&mut self, enable: bool) {
        self.yield_per_record = enable;
    }
}

impl AsyncRead for RustlsSpliceReadHalf {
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
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.read_plain_pos += n;
                if this.read_plain_pos >= this.read_plain_buf.len() {
                    this.read_plain_buf.clear();
                    this.read_plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.read_raw_passthrough {
                if this.read_raw_pos < this.read_raw_buf.len() {
                    let avail = &this.read_raw_buf[this.read_raw_pos..];
                    let n = avail.len().min(buf.remaining());
                    buf.put_slice(&avail[..n]);
                    this.read_raw_pos += n;
                    if this.read_raw_pos >= this.read_raw_buf.len() {
                        this.read_raw_buf.clear();
                        this.read_raw_pos = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                if produced {
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut this.tcp).poll_read(cx, buf);
            }
            if let Some((kind, msg)) = this.pending_err.take() {
                this.eof = true;
                return Poll::Ready(Err(io::Error::new(kind, msg)));
            }
            if matches!(this.backend, RustlsReadBackend::Broken) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "TLS connection closed before split",
                )));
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
                if rlen > MAX_OUTER_TLS_CIPHERTEXT {
                    if produced {
                        this.pending_err =
                            Some((io::ErrorKind::InvalidData, "outer TLS record length overflow"));
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "outer TLS record length overflow",
                    )));
                }
                if raw_avail >= 5 + rlen {
                    let rec_end = base + 5 + rlen;
                    this.read_raw_pos = rec_end;
                    match &mut this.backend {
                        RustlsReadBackend::Broken => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "TLS connection closed before split",
                            )));
                        }
                        RustlsReadBackend::Tls13(cipher) => {
                            let mut hdr = [0u8; 5];
                            hdr.copy_from_slice(&this.read_raw_buf[base..base + 5]);
                            let rec_start = base + 5;
                            match hdr[0] {
                                0x14 => {
                                    if this.read_raw_pos == this.read_raw_buf.len() {
                                        this.read_raw_buf.clear();
                                        this.read_raw_pos = 0;
                                    }
                                    continue;
                                }
                                0x17 => {
                                    let (inner_ct, plain_len) = match cipher.open_record_in_place(
                                        &hdr,
                                        &mut this.read_raw_buf[rec_start..rec_end],
                                    ) {
                                        Ok(v) => v,
                                        Err(e) => {
                                            if produced {
                                                this.pending_err = Some((
                                                    e.kind(),
                                                    "TLS 1.3 record AEAD open failed",
                                                ));
                                                return Poll::Ready(Ok(()));
                                            }
                                            return Poll::Ready(Err(e));
                                        }
                                    };
                                    match inner_ct {
                                        0x17 => {
                                            if plain_len > 0 {
                                                let plain_slice = &this.read_raw_buf
                                                    [rec_start..rec_start + plain_len];
                                                let direct =
                                                    plain_slice.len().min(buf.remaining());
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
                                            if produced
                                                && (this.yield_per_record || buf.remaining() == 0)
                                            {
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
                                            if plain.len() >= 2
                                                && plain[0] == 0x01
                                                && plain[1] == 0x5a
                                                && this.warning_alerts < 4
                                            {
                                                this.warning_alerts += 1;
                                                if this.read_raw_pos == this.read_raw_buf.len() {
                                                    this.read_raw_buf.clear();
                                                    this.read_raw_pos = 0;
                                                }
                                                continue;
                                            }
                                            if produced {
                                                this.pending_err = Some((
                                                    io::ErrorKind::ConnectionReset,
                                                    "outer TLS fatal alert",
                                                ));
                                                return Poll::Ready(Ok(()));
                                            }
                                            this.eof = true;
                                            return Poll::Ready(Err(io::Error::new(
                                                io::ErrorKind::ConnectionReset,
                                                "outer TLS fatal alert",
                                            )));
                                        }
                                        0x16 => {
                                            if plain_len >= 1
                                                && this.read_raw_buf[rec_start] == 0x18
                                            {
                                                if produced {
                                                    this.pending_err = Some((
                                                        io::ErrorKind::InvalidData,
                                                        "TLS 1.3 KeyUpdate unsupported on extracted splice cipher",
                                                    ));
                                                    return Poll::Ready(Ok(()));
                                                }
                                                return Poll::Ready(Err(io::Error::new(
                                                    io::ErrorKind::InvalidData,
                                                    "TLS 1.3 KeyUpdate unsupported on extracted splice cipher",
                                                )));
                                            }
                                            if this.read_raw_pos == this.read_raw_buf.len() {
                                                this.read_raw_buf.clear();
                                                this.read_raw_pos = 0;
                                            }
                                            continue;
                                        }
                                        _ => {
                                            if produced {
                                                this.pending_err = Some((
                                                    io::ErrorKind::InvalidData,
                                                    "unexpected outer TLS inner content type",
                                                ));
                                                return Poll::Ready(Ok(()));
                                            }
                                            return Poll::Ready(Err(io::Error::new(
                                                io::ErrorKind::InvalidData,
                                                "unexpected outer TLS inner content type",
                                            )));
                                        }
                                    }
                                }
                                0x15 => {
                                    if produced {
                                        this.pending_err = Some((
                                            io::ErrorKind::InvalidData,
                                            "unencrypted outer TLS 1.3 alert",
                                        ));
                                        return Poll::Ready(Ok(()));
                                    }
                                    this.eof = true;
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "unencrypted outer TLS 1.3 alert",
                                    )));
                                }
                                _ => {
                                    if produced {
                                        this.pending_err = Some((
                                            io::ErrorKind::InvalidData,
                                            "unexpected outer TLS record",
                                        ));
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "unexpected outer TLS record",
                                    )));
                                }
                            }
                        }
                        RustlsReadBackend::Shared(shared_tls) => {
                            let mut cur = io::Cursor::new(&this.read_raw_buf[base..rec_end]);
                            let mut peer_closed = false;
                            {
                                let mut tls = shared_tls.lock();
                                while (cur.position() as usize) < (5 + rlen) {
                                    let n = tls.read_tls(&mut cur)?;
                                    if n == 0 {
                                        break;
                                    }
                                    let state = tls
                                        .process_new_packets()
                                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                                    let mut plain_rem = state.plaintext_bytes_to_read();
                                    while plain_rem > 0 && buf.remaining() > 0 {
                                        let dst = buf.initialize_unfilled();
                                        let cap = dst.len().min(plain_rem);
                                        let got = tls.reader().read(&mut dst[..cap])?;
                                        if got == 0 {
                                            break;
                                        }
                                        buf.advance(got);
                                        plain_rem -= got;
                                        produced = true;
                                    }
                                    while plain_rem > 0 {
                                        let start = this.read_plain_buf.len();
                                        this.read_plain_buf.resize(start + plain_rem, 0);
                                        let got = tls
                                            .reader()
                                            .read(&mut this.read_plain_buf[start..])?;
                                        this.read_plain_buf.truncate(start + got);
                                        if got == 0 {
                                            break;
                                        }
                                        plain_rem -= got;
                                    }
                                    if state.peer_has_closed() {
                                        peer_closed = true;
                                    }
                                }
                            }
                            if this.read_raw_pos == this.read_raw_buf.len() {
                                this.read_raw_buf.clear();
                                this.read_raw_pos = 0;
                            }
                            if peer_closed && this.read_plain_pos >= this.read_plain_buf.len() {
                                this.eof = true;
                                return Poll::Ready(Ok(()));
                            }
                            if produced && (this.yield_per_record || buf.remaining() == 0) {
                                return Poll::Ready(Ok(()));
                            }
                            continue;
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
                Pin::new(&mut this.tcp),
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
                        "outer TLS record truncated on EOF",
                    )));
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl RustlsSpliceWriteHalf {
    pub fn enable_raw_write(&mut self) {
        self.write_raw_passthrough = true;
    }

    fn drain_shared_writes(&mut self) -> io::Result<()> {
        if let RustlsWriteBackend::Shared(ref shared_tls) = self.backend {
            let mut tls = shared_tls.lock();
            while tls.wants_write() {
                let n = tls.write_tls(&mut self.write_cipher_buf)?;
                if n == 0 {
                    break;
                }
            }
        }
        Ok(())
    }

    fn poll_flush_cipher_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_cipher_pos < self.write_cipher_buf.len() {
            match Pin::new(&mut self.tcp)
                .poll_write(cx, &self.write_cipher_buf[self.write_cipher_pos..])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "rustls splice write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => self.write_cipher_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.write_cipher_buf.clear();
        self.write_cipher_pos = 0;
        if self.write_cipher_buf.capacity() > 256 * 1024 {
            self.write_cipher_buf.shrink_to(65536 + 128);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for RustlsSpliceWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_cipher_pos < this.write_cipher_buf.len() {
            match this.poll_flush_cipher_buf(cx) {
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
            return Pin::new(&mut this.tcp).poll_write(cx, buf);
        }
        let batch_len = buf.len().min(65536);
        this.write_cipher_buf.clear();
        this.write_cipher_pos = 0;
        match &mut this.backend {
            RustlsWriteBackend::Broken => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "TLS connection closed before split",
                )));
            }
            RustlsWriteBackend::Tls13 { cipher, .. } => {
                for chunk in buf[..batch_len].chunks(16384) {
                    cipher.seal_record(0x17, chunk, &mut this.write_cipher_buf)?;
                }
            }
            RustlsWriteBackend::Shared(shared_tls) => {
                let mut tls = shared_tls.lock();
                tls.writer().write_all(&buf[..batch_len])?;
                while tls.wants_write() {
                    let n = tls.write_tls(&mut this.write_cipher_buf)?;
                    if n == 0 {
                        break;
                    }
                }
            }
        }
        this.pending_write_len = batch_len;
        match this.poll_flush_cipher_buf(cx) {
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
        if !this.write_raw_passthrough {
            if matches!(this.backend, RustlsWriteBackend::Broken) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "TLS connection closed before split",
                )));
            }
            if let Err(e) = this.drain_shared_writes() {
                return Poll::Ready(Err(e));
            }
        }
        match this.poll_flush_cipher_buf(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => {
                this.pending_write_len = 0;
                return Poll::Ready(Err(e));
            }
            Poll::Pending => return Poll::Pending,
        }
        this.pending_write_len = 0;
        Pin::new(&mut this.tcp).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.write_raw_passthrough
            && matches!(this.backend, RustlsWriteBackend::Broken)
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS connection closed before split",
            )));
        }
        if !this.write_raw_passthrough && !this.sent_close_notify {
            match this.poll_flush_cipher_buf(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => {
                    this.pending_write_len = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
            this.pending_write_len = 0;
            this.sent_close_notify = true;
            match &mut this.backend {
                RustlsWriteBackend::Broken => {}
                RustlsWriteBackend::Tls13 { cipher, is_client } => {
                    if !*is_client {
                        let _ = cipher.seal_record(0x15, &[0x01, 0x00], &mut this.write_cipher_buf);
                    }
                }
                RustlsWriteBackend::Shared(shared_tls) => {
                    let mut tls = shared_tls.lock();
                    tls.send_close_notify();
                    while tls.wants_write() {
                        let Ok(n) = tls.write_tls(&mut this.write_cipher_buf) else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                    }
                }
            }
        }
        match this.poll_flush_cipher_buf(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => {
                this.pending_write_len = 0;
                return Poll::Ready(Err(e));
            }
            Poll::Pending => return Poll::Pending,
        }
        this.pending_write_len = 0;
        Pin::new(&mut this.tcp).poll_shutdown(cx)
    }
}

pub enum VisionInner {
    Boxed(BoxStream),
    Reality(Box<super::reality::RealityTlsStream<TcpStream>>),
    Rustls(Box<RustlsSpliceStream>),
}

struct RealitySpliceSlot {
    stream: Option<Box<super::reality::RealityTlsStream<TcpStream>>>,
    promoted_rd: Option<Box<super::reality::RealityReadHalf<OwnedReadHalf>>>,
    promoted_wr: Option<Box<super::reality::RealityWriteHalf<OwnedWriteHalf>>>,
    vision_read_done: bool,
    vision_write_done: bool,
    read_waker: Option<std::task::Waker>,
    write_waker: Option<std::task::Waker>,
}

impl RealitySpliceSlot {
    fn new(stream: Box<super::reality::RealityTlsStream<TcpStream>>) -> Self {
        Self {
            stream: Some(stream),
            promoted_rd: None,
            promoted_wr: None,
            vision_read_done: false,
            vision_write_done: false,
            read_waker: None,
            write_waker: None,
        }
    }

    fn maybe_promote(&mut self) {
        if self.vision_read_done && self.vision_write_done {
            if let Some(s) = self.stream.take() {
                let (r, w) = (*s).into_split_tcp();
                self.promoted_rd = Some(Box::new(r));
                self.promoted_wr = Some(Box::new(w));
                if let Some(wk) = self.read_waker.take() {
                    wk.wake();
                }
                if let Some(wk) = self.write_waker.take() {
                    wk.wake();
                }
            }
        }
    }
}

struct RealityPromotableRead {
    slot: Arc<Mutex<RealitySpliceSlot>>,
    direct: Option<Box<super::reality::RealityReadHalf<OwnedReadHalf>>>,
}

struct RealityPromotableWrite {
    slot: Arc<Mutex<RealitySpliceSlot>>,
    direct: Option<Box<super::reality::RealityWriteHalf<OwnedWriteHalf>>>,
}

impl RealityPromotableRead {
    fn enable_raw_read(&mut self) {
        let mut g = self.slot.lock();
        if let Some(ref mut s) = g.stream {
            s.enable_raw_read();
        }
    }

    fn set_yield_per_record(&mut self, enable: bool) {
        let mut g = self.slot.lock();
        if let Some(ref mut s) = g.stream {
            s.set_yield_per_record(enable);
        }
    }

    fn finish_vision_read(&mut self) {
        let mut g = self.slot.lock();
        g.vision_read_done = true;
        g.maybe_promote();
        if self.direct.is_none() {
            self.direct = g.promoted_rd.take();
        }
    }

    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if let Some(ref mut r) = self.direct {
            return Pin::new(r).poll_read(cx, buf);
        }
        {
            let mut g = self.slot.lock();
            if let Some(r) = g.promoted_rd.take() {
                drop(g);
                self.direct = Some(r);
                return Pin::new(self.direct.as_mut().unwrap()).poll_read(cx, buf);
            }
            if let Some(ref mut s) = g.stream {
                let res = Pin::new(s).poll_read(cx, buf);
                if res.is_pending() {
                    g.read_waker = Some(cx.waker().clone());
                }
                return res;
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl RealityPromotableWrite {
    fn enable_raw_write(&mut self) {
        let mut g = self.slot.lock();
        if let Some(ref mut s) = g.stream {
            s.enable_raw_write();
        }
    }

    fn finish_vision_write(&mut self) {
        let mut g = self.slot.lock();
        g.vision_write_done = true;
        g.maybe_promote();
        if self.direct.is_none() {
            self.direct = g.promoted_wr.take();
        }
    }

    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if let Some(ref mut w) = self.direct {
            return Pin::new(w).poll_write(cx, buf);
        }
        {
            let mut g = self.slot.lock();
            if let Some(w) = g.promoted_wr.take() {
                drop(g);
                self.direct = Some(w);
                return Pin::new(self.direct.as_mut().unwrap()).poll_write(cx, buf);
            }
            if let Some(ref mut s) = g.stream {
                let res = Pin::new(s).poll_write(cx, buf);
                if res.is_pending() {
                    g.write_waker = Some(cx.waker().clone());
                }
                return res;
            }
        }
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "reality stream closed",
        )))
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(ref mut w) = self.direct {
            return Pin::new(w).poll_flush(cx);
        }
        {
            let mut g = self.slot.lock();
            if let Some(w) = g.promoted_wr.take() {
                drop(g);
                self.direct = Some(w);
                return Pin::new(self.direct.as_mut().unwrap()).poll_flush(cx);
            }
            if let Some(ref mut s) = g.stream {
                let res = Pin::new(s).poll_flush(cx);
                if res.is_pending() {
                    g.write_waker = Some(cx.waker().clone());
                }
                return res;
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(ref mut w) = self.direct {
            return Pin::new(w).poll_shutdown(cx);
        }
        {
            let mut g = self.slot.lock();
            if let Some(w) = g.promoted_wr.take() {
                drop(g);
                self.direct = Some(w);
                return Pin::new(self.direct.as_mut().unwrap()).poll_shutdown(cx);
            }
            if let Some(ref mut s) = g.stream {
                let res = Pin::new(s).poll_shutdown(cx);
                if res.is_pending() {
                    g.write_waker = Some(cx.waker().clone());
                }
                return res;
            }
        }
        Poll::Ready(Ok(()))
    }
}

enum VisionInnerRead {
    Boxed(BoxRead),
    Reality(RealityPromotableRead),
    Rustls(Box<RustlsSpliceReadHalf>),
}

enum VisionInnerWrite {
    Boxed(BoxWrite),
    Reality(RealityPromotableWrite),
    Rustls(Box<RustlsSpliceWriteHalf>),
}

trait VisionReadOps {
    fn enable_raw_read(&mut self);
    fn set_yield_per_record(&mut self, enable: bool);
    fn finish_vision_read(&mut self) {}
    fn poll_read_inner(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>>;
}

trait VisionWriteOps {
    fn enable_raw_write(&mut self);
    fn finish_vision_write(&mut self) {}
    fn poll_write_inner(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>>;
    fn poll_flush_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    fn poll_shutdown_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}

impl VisionInner {
    pub fn into_box_stream(self) -> BoxStream {
        match self {
            Self::Boxed(s) => s,
            Self::Reality(s) => s,
            Self::Rustls(s) => s,
        }
    }

    fn into_split(self) -> (VisionInnerRead, VisionInnerWrite) {
        match self {
            Self::Boxed(s) => {
                let (r, w) = super::split_box_stream(s);
                (VisionInnerRead::Boxed(r), VisionInnerWrite::Boxed(w))
            }
            Self::Reality(s) => {
                let slot = Arc::new(Mutex::new(RealitySpliceSlot::new(s)));
                (
                    VisionInnerRead::Reality(RealityPromotableRead {
                        slot: slot.clone(),
                        direct: None,
                    }),
                    VisionInnerWrite::Reality(RealityPromotableWrite {
                        slot,
                        direct: None,
                    }),
                )
            }
            Self::Rustls(s) => {
                let (r, w) = (*s).into_split();
                (
                    VisionInnerRead::Rustls(Box::new(r)),
                    VisionInnerWrite::Rustls(Box::new(w)),
                )
            }
        }
    }

    fn set_yield_per_record(&mut self, enable: bool) {
        match self {
            Self::Boxed(_) => {}
            Self::Reality(s) => s.set_yield_per_record(enable),
            Self::Rustls(s) => s.set_yield_per_record(enable),
        }
    }
}

impl VisionReadOps for VisionInner {
    fn enable_raw_read(&mut self) {
        match self {
            Self::Boxed(_) => {}
            Self::Reality(s) => s.enable_raw_read(),
            Self::Rustls(s) => s.enable_raw_read(),
        }
    }

    fn set_yield_per_record(&mut self, enable: bool) {
        VisionInner::set_yield_per_record(self, enable);
    }

    fn poll_read_inner(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Boxed(s) => Pin::new(s).poll_read(cx, buf),
            Self::Reality(s) => Pin::new(s).poll_read(cx, buf),
            Self::Rustls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl VisionWriteOps for VisionInner {
    fn enable_raw_write(&mut self) {
        match self {
            Self::Boxed(_) => {}
            Self::Reality(s) => s.enable_raw_write(),
            Self::Rustls(s) => s.enable_raw_write(),
        }
    }

    fn poll_write_inner(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self {
            Self::Boxed(s) => Pin::new(s).poll_write(cx, buf),
            Self::Reality(s) => Pin::new(s).poll_write(cx, buf),
            Self::Rustls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Boxed(s) => Pin::new(s).poll_flush(cx),
            Self::Reality(s) => Pin::new(s).poll_flush(cx),
            Self::Rustls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Boxed(s) => Pin::new(s).poll_shutdown(cx),
            Self::Reality(s) => Pin::new(s).poll_shutdown(cx),
            Self::Rustls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

impl VisionReadOps for VisionInnerRead {
    fn enable_raw_read(&mut self) {
        match self {
            Self::Boxed(_) => {}
            Self::Reality(s) => s.enable_raw_read(),
            Self::Rustls(s) => s.enable_raw_read(),
        }
    }

    fn set_yield_per_record(&mut self, enable: bool) {
        match self {
            Self::Boxed(_) => {}
            Self::Reality(s) => s.set_yield_per_record(enable),
            Self::Rustls(s) => s.set_yield_per_record(enable),
        }
    }

    fn finish_vision_read(&mut self) {
        if let Self::Reality(s) = self {
            s.finish_vision_read();
        }
    }

    fn poll_read_inner(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Boxed(s) => Pin::new(s).poll_read(cx, buf),
            Self::Reality(s) => s.poll_read(cx, buf),
            Self::Rustls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl VisionWriteOps for VisionInnerWrite {
    fn enable_raw_write(&mut self) {
        match self {
            Self::Boxed(_) => {}
            Self::Reality(s) => s.enable_raw_write(),
            Self::Rustls(s) => s.enable_raw_write(),
        }
    }

    fn finish_vision_write(&mut self) {
        if let Self::Reality(s) = self {
            s.finish_vision_write();
        }
    }

    fn poll_write_inner(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self {
            Self::Boxed(s) => Pin::new(s).poll_write(cx, buf),
            Self::Reality(s) => s.poll_write(cx, buf),
            Self::Rustls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Boxed(s) => Pin::new(s).poll_flush(cx),
            Self::Reality(s) => s.poll_flush(cx),
            Self::Rustls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Boxed(s) => Pin::new(s).poll_shutdown(cx),
            Self::Reality(s) => s.poll_shutdown(cx),
            Self::Rustls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Xray `XtlsFilterTls` state shared across read and write directions of a single Vision stream.
#[derive(Default)]
struct VisionFilterState {
    packets_to_filter: usize,
    is_tls12_or_above: bool,
    is_tls: bool,
    enable_xtls: bool,
    cipher: u16,
    server_hello_buf: Vec<u8>,
    server_hello_target_len: usize,
}

impl VisionFilterState {
    fn new() -> Self {
        Self {
            packets_to_filter: VISION_PACKET_FILTER_COUNT,
            ..Default::default()
        }
    }

    fn filter_packet(&mut self, data: &[u8]) {
        if data.is_empty() || self.packets_to_filter == 0 {
            return;
        }
        self.packets_to_filter = self.packets_to_filter.saturating_sub(1);

        if self.server_hello_target_len > 0 && self.server_hello_buf.len() < self.server_hello_target_len {
            let need = self.server_hello_target_len - self.server_hello_buf.len();
            let take = need.min(data.len());
            self.server_hello_buf.extend_from_slice(&data[..take]);
            self.try_parse_server_hello();
            return;
        }

        if data.len() >= 6 && data[0..2] == TLS_HANDSHAKE_HDR_CLIENT {
            if data[2] == 0x03 && data[5] == 0x02 {
                self.is_tls12_or_above = true;
                self.is_tls = true;
                let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
                let target = (5 + rec_len).min(16389);
                self.server_hello_target_len = target;
                self.server_hello_buf.clear();
                let take = target.min(data.len());
                self.server_hello_buf.extend_from_slice(&data[..take]);
                self.try_parse_server_hello();
            } else if data[5] == 0x01 {
                // Upstream XtlsFilterTls: ClientHello ONLY sets IsTLS = true (do NOT set
                // is_tls12_or_above = true and do NOT reset packets_to_filter = 8).
                self.is_tls = true;
            }
        }
    }

    fn try_parse_server_hello(&mut self) {
        let buf = &self.server_hello_buf;
        if buf.len() < 44 {
            return;
        }
        let sid_len = buf[43] as usize;
        let cipher_pos = 44 + sid_len;
        if buf.len() < cipher_pos + 3 {
            if buf.len() >= self.server_hello_target_len {
                self.packets_to_filter = 0;
                self.server_hello_target_len = 0;
                self.server_hello_buf.clear();
            }
            return;
        }
        self.cipher = u16::from_be_bytes([buf[cipher_pos], buf[cipher_pos + 1]]);
        // Exclude TLS_AES_128_CCM_8_SHA256 (0x1305) per Xray Vision spec
        let cipher_ok = (0x1301..=0x1304).contains(&self.cipher);
        if buf.len() < self.server_hello_target_len {
            return;
        }
        let ext_len_pos = cipher_pos + 3;
        if buf.len() < ext_len_pos + 2 {
            self.packets_to_filter = 0;
            self.server_hello_target_len = 0;
            self.server_hello_buf.clear();
            return;
        }
        let exts_len = u16::from_be_bytes([buf[ext_len_pos], buf[ext_len_pos + 1]]) as usize;
        let mut pos = ext_len_pos + 2;
        let end = (pos + exts_len).min(buf.len());
        let mut is_tls13 = false;
        while pos + 4 <= end {
            let et = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
            let el = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
            pos += 4;
            if pos + el > end {
                break;
            }
            if et == 0x002b && el == 2 && buf[pos..pos + 2] == [0x03, 0x04] {
                is_tls13 = true;
                break;
            }
            pos += el;
        }
        if is_tls13 && cipher_ok {
            self.enable_xtls = true;
        }
        self.packets_to_filter = 0;
        self.server_hello_target_len = 0;
        self.server_hello_buf.clear();
    }
}

/// Upstream Xray `tlsRecordEnd` (`3f47266d`):
/// Walks `b` as TLS records where the first `skip` bytes finish a record of type `typ` from an
/// earlier write. Returns `(end, remaining, last_type)`:
/// - `end`: end offset of the LAST complete `0x17` Application Data record in `b` (`0` if there is
///   none, OR if `b` contains any `0x16` Handshake record bytes including continuation bytes).
/// - `remaining`: bytes of the trailing TLS record still to arrive (`-1` if `b` is not TLS records
///   or ends inside a 5-byte record header — automatically resetting to `0` via `.max(0)` on the
///   next write without permanently disabling `VISION_CMD_DIRECT` after reverse-tunnel preambles!).
/// - `last_type`: TLS record content type of that trailing record.
fn tls_record_end(b: &[u8], skip: usize, mut typ: u8) -> (usize, isize, u8) {
    let mut i = skip;
    let mut handshake = skip > 0 && typ == 0x16;
    let mut end = if skip > 0 && typ == 0x17 && i <= b.len() {
        skip
    } else {
        0
    };
    while i + 5 <= b.len() {
        typ = b[i];
        let rlen = u16::from_be_bytes([b[i + 3], b[i + 4]]) as usize;
        if !(0x14..=0x17).contains(&typ) || b[i + 1] != 0x03 || rlen > 18432 {
            return (0, -1, 0);
        }
        handshake = handshake || typ == 0x16;
        let next = i + 5 + rlen;
        if typ == 0x17 && next <= b.len() {
            end = next;
        }
        i = next;
    }
    if handshake {
        end = 0;
    }
    if i < b.len() {
        return (end, -1, 0);
    }
    (end, (i - b.len()) as isize, typ)
}

#[inline]
fn find_last_tls_appdata_hdr(haystack: &[u8]) -> Option<usize> {
    if haystack.len() < 3 {
        return None;
    }
    haystack.windows(3).rposition(|w| w == TLS_APPDATA_HDR)
}

struct VisionReadState {
    user_uuid: [u8; 16],
    filter: Arc<Mutex<VisionFilterState>>,
    vless_resp_rem: u8,
    read_uuid: bool,
    read_direct: bool,
    read_raw_buf: Vec<u8>,
    read_raw_pos: usize,
    read_plain_buf: Vec<u8>,
    read_plain_pos: usize,
    eof: bool,
}

struct VisionWriteState {
    user_uuid: [u8; 16],
    wrote_uuid: bool,
    prepend_vless_resp: bool,
    filter: Arc<Mutex<VisionFilterState>>,
    record_remaining: isize,
    record_type: u8,
    write_direct: bool,
    pending_raw_write_switch: bool,
    pending_vision_write_done: bool,
    write_buf: Vec<u8>,
    write_pos: usize,
    pending_write_len: usize,
}

impl VisionReadState {
    fn poll_read_with<I: VisionReadOps>(
        &mut self,
        inner: &mut I,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.read_plain_pos < self.read_plain_buf.len() {
                let avail = &self.read_plain_buf[self.read_plain_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                self.read_plain_pos += n;
                if self.read_plain_pos >= self.read_plain_buf.len() {
                    self.read_plain_buf.clear();
                    self.read_plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            if self.read_direct {
                if self.read_raw_pos < self.read_raw_buf.len() {
                    let avail = &self.read_raw_buf[self.read_raw_pos..];
                    let n = avail.len().min(buf.remaining());
                    buf.put_slice(&avail[..n]);
                    self.read_raw_pos += n;
                    if self.read_raw_pos >= self.read_raw_buf.len() {
                        self.read_raw_buf.clear();
                        self.read_raw_pos = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                return inner.poll_read_inner(cx, buf);
            }

            if self.eof {
                return Poll::Ready(Ok(()));
            }

            if self.vless_resp_rem > 0 {
                let raw_avail = self.read_raw_buf.len() - self.read_raw_pos;
                let need = self.vless_resp_rem as usize;
                if raw_avail >= need {
                    let resp_slice =
                        &self.read_raw_buf[self.read_raw_pos..self.read_raw_pos + need];
                    if resp_slice.iter().any(|&b| b != 0) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid vless response header",
                        )));
                    }
                    self.read_raw_pos += need;
                    self.vless_resp_rem = 0;
                    continue;
                }
            } else {
                let need_hdr = (if self.read_uuid { 0 } else { 16 }) + 5;
                let raw_avail = self.read_raw_buf.len() - self.read_raw_pos;
                if raw_avail >= need_hdr {
                    if !self.read_uuid
                        && self.read_raw_buf[self.read_raw_pos..self.read_raw_pos + 16]
                            != self.user_uuid
                    {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "vision user uuid mismatch",
                        )));
                    }
                    let hdr_off = self.read_raw_pos + if self.read_uuid { 0 } else { 16 };
                    let cmd = self.read_raw_buf[hdr_off];
                    if cmd != VISION_CMD_CONTINUE
                        && cmd != VISION_CMD_END
                        && cmd != VISION_CMD_DIRECT
                    {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid vision command",
                        )));
                    }
                    let content_len = u16::from_be_bytes([
                        self.read_raw_buf[hdr_off + 1],
                        self.read_raw_buf[hdr_off + 2],
                    ]) as usize;
                    let pad_len = u16::from_be_bytes([
                        self.read_raw_buf[hdr_off + 3],
                        self.read_raw_buf[hdr_off + 4],
                    ]) as usize;
                    let total_frame = need_hdr + content_len + pad_len;
                    if raw_avail >= total_frame {
                        self.read_uuid = true;
                        let content_start = hdr_off + 5;
                        let content_end = content_start + content_len;
                        self.read_raw_pos += total_frame;
                        if cmd == VISION_CMD_END {
                            self.read_direct = true;
                            inner.set_yield_per_record(false);
                            inner.finish_vision_read();
                        } else if cmd == VISION_CMD_DIRECT {
                            self.read_direct = true;
                            inner.set_yield_per_record(false);
                            inner.enable_raw_read();
                            inner.finish_vision_read();
                        }
                        if content_len > 0 {
                            let content_slice = &self.read_raw_buf[content_start..content_end];
                            {
                                let mut f = self.filter.lock();
                                if f.packets_to_filter > 0 {
                                    f.filter_packet(content_slice);
                                }
                            }
                            let direct = content_slice.len().min(buf.remaining());
                            if direct > 0 {
                                buf.put_slice(&content_slice[..direct]);
                            }
                            if direct < content_slice.len() {
                                self.read_plain_buf.clear();
                                self.read_plain_buf
                                    .extend_from_slice(&content_slice[direct..]);
                                self.read_plain_pos = 0;
                            }
                            if self.read_raw_pos == self.read_raw_buf.len() {
                                self.read_raw_buf.clear();
                                self.read_raw_pos = 0;
                                if self.read_raw_buf.capacity() > 256 * 1024 {
                                    self.read_raw_buf.shrink_to(65536);
                                }
                            }
                            if direct > 0 {
                                return Poll::Ready(Ok(()));
                            }
                        } else if self.read_raw_pos == self.read_raw_buf.len() {
                            self.read_raw_buf.clear();
                            self.read_raw_pos = 0;
                            if self.read_raw_buf.capacity() > 256 * 1024 {
                                self.read_raw_buf.shrink_to(65536);
                            }
                        }
                        continue;
                    }
                }
            }

            if self.read_raw_pos > 0 {
                self.read_raw_buf.copy_within(self.read_raw_pos.., 0);
                let rem = self.read_raw_buf.len() - self.read_raw_pos;
                self.read_raw_buf.truncate(rem);
                self.read_raw_pos = 0;
                if self.read_raw_buf.capacity() > 256 * 1024 && rem < 16384 {
                    self.read_raw_buf.shrink_to(65536);
                }
            }

            if self.read_raw_buf.capacity() - self.read_raw_buf.len() < 32832 {
                self.read_raw_buf.reserve(65664);
            }
            let prev_len = self.read_raw_buf.len();
            let mut rbuf = ReadBuf::uninit(self.read_raw_buf.spare_capacity_mut());
            match inner.poll_read_inner(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    if n == 0 {
                        self.eof = true;
                        if self.vless_resp_rem > 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "vless closed before response header",
                            )));
                        }
                        if self.read_raw_pos == self.read_raw_buf.len() {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "vision frame truncated on EOF",
                        )));
                    }
                    // SAFETY: `rbuf.filled().len()` bytes were initialized by `poll_read_inner`.
                    unsafe {
                        self.read_raw_buf.set_len(prev_len + n);
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl VisionWriteState {
    fn poll_drain_write<I: VisionWriteOps>(
        &mut self,
        inner: &mut I,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match inner.poll_write_inner(cx, &self.write_buf[self.write_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vision write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    self.write_pos += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        if self.pending_raw_write_switch {
            self.pending_raw_write_switch = false;
            inner.enable_raw_write();
        }
        if self.pending_vision_write_done {
            self.pending_vision_write_done = false;
            inner.finish_vision_write();
        }
        Poll::Ready(Ok(()))
    }

    fn poll_write_with<I: VisionWriteOps>(
        &mut self,
        inner: &mut I,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_pos < self.write_buf.len() {
            match self.poll_drain_write(inner, cx) {
                Poll::Ready(Ok(())) => {
                    if self.pending_write_len > 0 {
                        let written = std::mem::replace(&mut self.pending_write_len, 0);
                        return Poll::Ready(Ok(written));
                    }
                }
                Poll::Ready(Err(e)) => {
                    self.pending_write_len = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_direct {
            return inner.poll_write_inner(cx, buf);
        }

        let input = &buf[..buf.len().min(65536)];
        {
            let mut f = self.filter.lock();
            if f.packets_to_filter > 0 {
                for slice in input.chunks(VISION_MAX_RECORD) {
                    f.filter_packet(slice);
                }
            }
        }

        let (is_tls, is_tls12_or_above, enable_xtls, packets_to_filter) = {
            let f = self.filter.lock();
            (
                f.is_tls,
                f.is_tls12_or_above,
                f.enable_xtls,
                f.packets_to_filter,
            )
        };
        let end = if is_tls {
            let skip = self.record_remaining.max(0) as usize;
            let (end, rem, rtype) = tls_record_end(input, skip, self.record_type);
            self.record_remaining = rem;
            self.record_type = rtype;
            end
        } else {
            self.record_remaining = 0;
            self.record_type = 0;
            0
        };
        let is_complete = is_tls && end > 0;
        let head = if is_complete && end < input.len() {
            &input[..end]
        } else {
            input
        };

        // Upstream ReshapeMultiBuffer: split >= 8171B buffers after the last [0x17, 0x03, 0x03]
        // header keeping chunk <= 8171B (and >= 21B), otherwise split at 4096B.
        let mut chunks: Vec<&[u8]> = Vec::with_capacity(4);
        for mb_buf in head.chunks(VISION_MAX_RECORD) {
            if mb_buf.len() >= VISION_MAX_CONTENT {
                let search_end = mb_buf.len().min(VISION_MAX_CONTENT + 3);
                let split_at = find_last_tls_appdata_hdr(&mb_buf[..search_end])
                    .filter(|&idx| (21..=VISION_MAX_CONTENT).contains(&idx))
                    .unwrap_or(VISION_MAX_RECORD / 2);
                let (c1, c2) = mb_buf.split_at(split_at);
                chunks.push(c1);
                chunks.push(c2);
            } else {
                chunks.push(mb_buf);
            }
        }

        self.write_buf.clear();
        self.write_pos = 0;
        if self.prepend_vless_resp {
            self.prepend_vless_resp = false;
            self.write_buf.extend_from_slice(&[0x00, 0x00]);
        }

        let mut consumed = 0usize;
        let last_idx = chunks.len() - 1;
        for (i, &chunk) in chunks.iter().enumerate() {
            consumed += chunk.len();
            if is_complete {
                let cmd = if i == last_idx {
                    if enable_xtls {
                        self.pending_raw_write_switch = true;
                        VISION_CMD_DIRECT
                    } else {
                        VISION_CMD_END
                    }
                } else {
                    VISION_CMD_CONTINUE
                };
                // Upstream WriteMultiBuffer: ALL frames in a completion write use longPadding = true
                let pad_len = calc_vision_padding(chunk.len(), true);
                build_vision_frame_into(
                    &mut self.write_buf,
                    &self.user_uuid,
                    &mut self.wrote_uuid,
                    chunk,
                    cmd,
                    pad_len,
                );
                self.write_direct = true;
                self.pending_vision_write_done = true;
            } else if !is_tls12_or_above && packets_to_filter <= 1 {
                self.write_direct = true;
                self.pending_vision_write_done = true;
                let pad_len = calc_vision_padding(chunk.len(), is_tls);
                build_vision_frame_into(
                    &mut self.write_buf,
                    &self.user_uuid,
                    &mut self.wrote_uuid,
                    chunk,
                    VISION_CMD_END,
                    pad_len,
                );
                break;
            } else {
                let pad_len = calc_vision_padding(chunk.len(), is_tls);
                build_vision_frame_into(
                    &mut self.write_buf,
                    &self.user_uuid,
                    &mut self.wrote_uuid,
                    chunk,
                    VISION_CMD_CONTINUE,
                    pad_len,
                );
            }
        }
        self.pending_write_len = consumed;

        match self.poll_drain_write(inner, cx) {
            Poll::Ready(Ok(())) => {
                let written = std::mem::replace(&mut self.pending_write_len, 0);
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Err(e)) => {
                self.pending_write_len = 0;
                Poll::Ready(Err(e))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush_with<I: VisionWriteOps>(
        &mut self,
        inner: &mut I,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        match self.poll_drain_write(inner, cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => {
                self.pending_write_len = 0;
                return Poll::Ready(Err(e));
            }
            Poll::Pending => return Poll::Pending,
        }
        self.pending_write_len = 0;
        inner.poll_flush_inner(cx)
    }

    fn poll_shutdown_with<I: VisionWriteOps>(
        &mut self,
        inner: &mut I,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.prepend_vless_resp && self.write_buf.is_empty() && !self.write_direct {
            self.prepend_vless_resp = false;
            self.write_direct = true;
            self.pending_vision_write_done = true;
            self.write_buf.extend_from_slice(&[0x00, 0x00]);
            let pad_len = calc_vision_padding(0, false);
            build_vision_frame_into(
                &mut self.write_buf,
                &self.user_uuid,
                &mut self.wrote_uuid,
                &[],
                VISION_CMD_END,
                pad_len,
            );
        }
        match self.poll_drain_write(inner, cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => {
                self.pending_write_len = 0;
                return Poll::Ready(Err(e));
            }
            Poll::Pending => return Poll::Pending,
        }
        self.pending_write_len = 0;
        inner.poll_shutdown_inner(cx)
    }
}

pub struct VisionStream {
    inner: VisionInner,
    rd: VisionReadState,
    wr: VisionWriteState,
}

pub struct VisionReadHalf {
    inner: VisionInnerRead,
    rd: VisionReadState,
}

pub struct VisionWriteHalf {
    inner: VisionInnerWrite,
    wr: VisionWriteState,
}

impl VisionStream {
    pub fn into_split(self) -> (VisionReadHalf, VisionWriteHalf) {
        let (r, w) = self.inner.into_split();
        (
            VisionReadHalf {
                inner: r,
                rd: self.rd,
            },
            VisionWriteHalf {
                inner: w,
                wr: self.wr,
            },
        )
    }
}

impl AsyncRead for VisionStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.rd.poll_read_with(&mut this.inner, cx, buf)
    }
}

impl AsyncWrite for VisionStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.wr.poll_write_with(&mut this.inner, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.wr.poll_flush_with(&mut this.inner, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.wr.poll_shutdown_with(&mut this.inner, cx)
    }
}

impl AsyncRead for VisionReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.rd.poll_read_with(&mut this.inner, cx, buf)
    }
}

impl AsyncWrite for VisionWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.wr.poll_write_with(&mut this.inner, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.wr.poll_flush_with(&mut this.inner, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.wr.poll_shutdown_with(&mut this.inner, cx)
    }
}

pub fn append_initial_camouflage(buf: &mut Vec<u8>, user_uuid: &[u8; 16]) {
    let mut wrote_uuid = false;
    let pad_len = calc_vision_padding(0, true);
    build_vision_frame_into(
        buf,
        user_uuid,
        &mut wrote_uuid,
        &[],
        VISION_CMD_CONTINUE,
        pad_len,
    );
}

fn new_vision_stream(
    mut inner: VisionInner,
    user_uuid: [u8; 16],
    wrote_uuid: bool,
    prepend_vless_resp: bool,
    vless_resp_rem: u8,
    write_buf: Vec<u8>,
) -> BoxStream {
    inner.set_yield_per_record(true);
    let filter = Arc::new(Mutex::new(VisionFilterState::new()));
    Box::new(VisionStream {
        inner,
        rd: VisionReadState {
            user_uuid,
            filter: filter.clone(),
            vless_resp_rem,
            read_uuid: false,
            read_direct: false,
            read_raw_buf: Vec::with_capacity(65664),
            read_raw_pos: 0,
            read_plain_buf: Vec::with_capacity(32768),
            read_plain_pos: 0,
            eof: false,
        },
        wr: VisionWriteState {
            user_uuid,
            wrote_uuid,
            prepend_vless_resp,
            filter,
            record_remaining: 0,
            record_type: 0,
            write_direct: false,
            pending_raw_write_switch: false,
            pending_vision_write_done: false,
            write_buf,
            write_pos: 0,
            pending_write_len: 0,
        },
    })
}

pub fn wrap_vision_inner_started(inner: VisionInner, user_uuid: [u8; 16]) -> BoxStream {
    new_vision_stream(
        inner,
        user_uuid,
        true,
        false,
        0,
        Vec::with_capacity(VISION_MAX_RECORD + 64),
    )
}

pub fn wrap_vision_inner_started_deferred_vless_resp(
    inner: VisionInner,
    user_uuid: [u8; 16],
) -> BoxStream {
    new_vision_stream(
        inner,
        user_uuid,
        true,
        false,
        2,
        Vec::with_capacity(VISION_MAX_RECORD + 64),
    )
}

/// Wraps a server-side Vision stream without emitting an unsolicited ~1KB empty camouflage frame:
/// prepends the 2-byte VLESS response header `[0x00, 0x00]` so it flushes coalesced with the
/// first real downlink Vision frame (matching upstream Xray `SetFlushNext`).
pub fn wrap_vision_inner_server_deferred_resp(
    inner: VisionInner,
    user_uuid: [u8; 16],
) -> BoxStream {
    new_vision_stream(
        inner,
        user_uuid,
        false,
        true,
        0,
        Vec::with_capacity(VISION_MAX_RECORD + 64),
    )
}

pub fn wrap_vision_stream_started(inner: BoxStream, user_uuid: [u8; 16]) -> BoxStream {
    wrap_vision_inner_started(VisionInner::Boxed(inner), user_uuid)
}

pub fn wrap_vision_inner(
    inner: VisionInner,
    user_uuid: [u8; 16],
    send_initial_camouflage: bool,
) -> BoxStream {
    let mut wrote_uuid = false;
    let mut write_buf = Vec::with_capacity(VISION_MAX_RECORD + 64);
    if send_initial_camouflage {
        let pad_len = calc_vision_padding(0, true);
        build_vision_frame_into(
            &mut write_buf,
            &user_uuid,
            &mut wrote_uuid,
            &[],
            VISION_CMD_CONTINUE,
            pad_len,
        );
    }
    new_vision_stream(inner, user_uuid, wrote_uuid, false, 0, write_buf)
}

pub fn wrap_vision_stream(
    inner: BoxStream,
    user_uuid: [u8; 16],
    send_initial_camouflage: bool,
) -> BoxStream {
    wrap_vision_inner(VisionInner::Boxed(inner), user_uuid, send_initial_camouflage)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct ThrottledStream {
        inner: tokio::io::DuplexStream,
        write_step: usize,
        yield_next_write: bool,
    }

    impl AsyncRead for ThrottledStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for ThrottledStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.yield_next_write {
                self.yield_next_write = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.yield_next_write = true;
            let cap = buf.len().min(self.write_step.max(1));
            Pin::new(&mut self.inner).poll_write(cx, &buf[..cap])
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn vision_stream_preserves_order_under_backpressure() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let uuid = [0x42u8; 16];
        let mut writer = wrap_vision_stream(
            Box::new(ThrottledStream {
                inner: a,
                write_step: 13,
                yield_next_write: true,
            }),
            uuid,
            true,
        );
        let mut reader = wrap_vision_stream(Box::new(b), uuid, false);

        let chunks: Vec<Vec<u8>> = (0..12)
            .map(|i| vec![(i + 1) as u8; 120 + i * 37])
            .collect();
        let expected: Vec<u8> = chunks.iter().flatten().copied().collect();

        let write_task = tokio::spawn(async move {
            for c in chunks {
                writer.write_all(&c).await.unwrap();
            }
            writer.shutdown().await.unwrap();
        });

        let mut received = Vec::new();
        reader.read_to_end(&mut received).await.unwrap();
        write_task.await.unwrap();
        assert_eq!(received, expected);
    }

    #[test]
    fn decode_flow_skips_unknown_varint_and_fixed_fields() {
        let mut buf = vec![0x10, 0x01, 0x1d, 1, 2, 3, 4]; // field 2 varint=1, field 3 fixed32
        buf.extend_from_slice(&encode_flow("xtls-rprx-vision"));
        buf.extend_from_slice(&[0x21, 1, 2, 3, 4, 5, 6, 7, 8]); // field 4 fixed64
        assert_eq!(decode_flow(&buf).unwrap(), "xtls-rprx-vision");
    }

    #[tokio::test]
    async fn vision_splices_inner_tls13_over_outer_reality_without_double_encryption() {
        use super::super::reality::{
            reality_accept_stream, reality_connect_stream, RealityClientConfig, RealityReplayCache,
            RealityServerConfig,
        };
        use tokio::net::TcpListener;
        use x25519_dalek::{PublicKey, StaticSecret};

        // Generate self-signed cert for inner TLS 1.3 server
        let mut params = rcgen::CertificateParams::new(vec!["inner.example.com".to_string()]).unwrap();
        params.is_ca = rcgen::IsCa::NoCa;
        let kp = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(kp.serialize_der()),
        );

        let provider = super::super::fast_crypto_provider();
        let inner_srv_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der.clone()], key_der)
                .unwrap(),
        );
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let inner_cli_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );

        let srv_priv = [0x31u8; 32];
        let srv_pub = *PublicKey::from(&StaticSecret::from(srv_priv)).as_bytes();
        let r_srv_cfg = Arc::new(RealityServerConfig {
            private_key: srv_priv,
            short_ids: vec![(vec![0xaa, 0xbb, 0, 0, 0, 0, 0, 0], 2)],
            server_names: vec!["www.cloudflare.com".to_string()],
            dest: String::new(),
            max_time_diff_ms: 180_000,
            mldsa65_seed: String::new(),
            replay_cache: Arc::new(RealityReplayCache::new()),
        });
        let r_cli_cfg = RealityClientConfig {
            server_name: "www.cloudflare.com".to_string(),
            public_key: srv_pub,
            short_id: vec![0xaa, 0xbb],
            fingerprint: "chrome".to_string(),
            alpn: vec!["h2".to_string()],
            mldsa65_verify: String::new(),
            spider_x: String::new(),
            spider_y: Vec::new(),
        };

        let uuid = [0x99u8; 16];
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let (tcp, _) = ln.accept().await.unwrap();
            let r_stream = reality_accept_stream(tcp, &r_srv_cfg).await.unwrap().unwrap();
            let vision_srv = wrap_vision_inner(VisionInner::Reality(Box::new(r_stream)), uuid, true);
            let acceptor = tokio_rustls::TlsAcceptor::from(inner_srv_cfg);
            let mut inner_tls = acceptor.accept(vision_srv).await.unwrap();
            let mut req = vec![0u8; 64 * 1024];
            inner_tls.read_exact(&mut req).await.unwrap();
            inner_tls.write_all(&req).await.unwrap();
            inner_tls.flush().await.unwrap();
            inner_tls.shutdown().await.unwrap();
        });

        let tcp_cli = TcpStream::connect(addr).await.unwrap();
        let r_cli_stream = reality_connect_stream(tcp_cli, &r_cli_cfg).await.unwrap();
        let vision_cli = wrap_vision_inner(VisionInner::Reality(Box::new(r_cli_stream)), uuid, true);
        let connector = tokio_rustls::TlsConnector::from(inner_cli_cfg);
        let sni = ServerName::try_from("inner.example.com".to_string()).unwrap();
        let mut inner_cli_tls = connector.connect(sni, vision_cli).await.unwrap();

        let payload: Vec<u8> = (0..(64 * 1024)).map(|i| (i % 251) as u8).collect();
        inner_cli_tls.write_all(&payload).await.unwrap();
        inner_cli_tls.flush().await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        inner_cli_tls.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
        let _ = inner_cli_tls.shutdown().await;
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn vision_never_splits_16k_inner_tls13_record_mid_frame_onto_raw_wire() {
        struct WireSpy {
            inner: tokio::io::DuplexStream,
            captured: Arc<std::sync::Mutex<Vec<u8>>>,
        }
        impl AsyncRead for WireSpy {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for WireSpy {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                match Pin::new(&mut self.inner).poll_write(cx, buf) {
                    Poll::Ready(Ok(n)) => {
                        self.captured.lock().unwrap().extend_from_slice(&buf[..n]);
                        Poll::Ready(Ok(n))
                    }
                    other => other,
                }
            }
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        // Build synthetic TLS 1.3 inner ClientHello + ServerHello (0x1301 + supported_versions=0x0304)
        // followed by a 16,401-byte (5 + 16,396 > 8,171!) TLS 1.3 ApplicationData record and a
        // second 4,101-byte TLS 1.3 ApplicationData record.
        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&[0x03, 0x03]); // legacy_version
        sh_body.extend_from_slice(&[0x11u8; 32]); // random
        sh_body.push(0); // session_id len = 0
        sh_body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        sh_body.push(0); // compression = null
        let ext = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]; // supported_versions = TLS 1.3
        sh_body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        sh_body.extend_from_slice(&ext);

        let mut sh_rec = vec![0x16, 0x03, 0x03];
        sh_rec.extend_from_slice(&((sh_body.len() + 4) as u16).to_be_bytes());
        sh_rec.push(0x02); // ServerHello
        let sh_len = sh_body.len() as u32;
        sh_rec.extend_from_slice(&sh_len.to_be_bytes()[1..]);
        sh_rec.extend_from_slice(&sh_body);

        let mut big_app = vec![0x17, 0x03, 0x03];
        let big_body_len: usize = 16_396;
        big_app.extend_from_slice(&(big_body_len as u16).to_be_bytes());
        big_app.extend((0..big_body_len).map(|i| (i % 251) as u8));

        let mut next_app = vec![0x17, 0x03, 0x03];
        let next_body_len: usize = 4_096;
        next_app.extend_from_slice(&(next_body_len as u16).to_be_bytes());
        next_app.extend((0..next_body_len).map(|i| ((i * 7) % 253) as u8));

        let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (a, b) = tokio::io::duplex(256 * 1024);
        let uuid = [0x5au8; 16];
        let mut writer = wrap_vision_stream(
            Box::new(WireSpy {
                inner: a,
                captured: captured.clone(),
            }),
            uuid,
            false,
        );
        let mut reader = wrap_vision_stream(Box::new(b), uuid, false);

        writer.write_all(&sh_rec).await.unwrap();
        writer.flush().await.unwrap();
        // Write the 16,401-byte ApplicationData record in one shot (triggers multiple Vision chunks)
        writer.write_all(&big_app).await.unwrap();
        writer.flush().await.unwrap();
        // Write the second ApplicationData record (now in VISION_CMD_DIRECT raw splice mode)
        writer.write_all(&next_app).await.unwrap();
        writer.shutdown().await.unwrap();

        let mut got = Vec::new();
        reader.read_to_end(&mut got).await.unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(&sh_rec);
        expected.extend_from_slice(&big_app);
        expected.extend_from_slice(&next_app);
        assert_eq!(got, expected);

        // Parse outer wire frames and verify VISION_CMD_DIRECT (0x02) switched ONLY at the exact
        // end of `big_app`, so the raw spliced tail starts cleanly with `next_app`'s TLS header!
        let wire = captured.lock().unwrap().clone();
        assert_eq!(&wire[..16], &uuid);
        let mut pos = 16usize;
        let mut saw_terminal_frame = false;
        while pos < wire.len() {
            let cmd = wire[pos];
            let clen = u16::from_be_bytes([wire[pos + 1], wire[pos + 2]]) as usize;
            let plen = u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]) as usize;
            pos += 5 + clen + plen;
            if cmd == VISION_CMD_DIRECT || cmd == VISION_CMD_END {
                saw_terminal_frame = true;
                break;
            }
            assert_eq!(cmd, VISION_CMD_CONTINUE, "unexpected vision cmd {}", cmd);
        }
        assert!(
            saw_terminal_frame,
            "VisionStream must transition out of CONTINUE framing after first complete 0x17 record"
        );
        assert_eq!(
            &wire[pos..],
            next_app.as_slice(),
            "bytes after terminal Vision frame must start at an exact TLS 0x17 record boundary, never mid-record!"
        );
    }

    #[tokio::test]
    async fn vision_tls13_server_first_flight_stays_padded_and_switches_at_last_appdata() {
        struct WireSpy {
            inner: tokio::io::DuplexStream,
            captured: Arc<std::sync::Mutex<Vec<u8>>>,
        }
        impl AsyncRead for WireSpy {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for WireSpy {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                match Pin::new(&mut self.inner).poll_write(cx, buf) {
                    Poll::Ready(Ok(n)) => {
                        self.captured.lock().unwrap().extend_from_slice(&buf[..n]);
                        Poll::Ready(Ok(n))
                    }
                    other => other,
                }
            }
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        fn make_tls_rec(ct: u8, body: &[u8]) -> Vec<u8> {
            let mut rec = Vec::with_capacity(5 + body.len());
            rec.extend_from_slice(&[ct, 0x03, 0x03]);
            rec.extend_from_slice(&(body.len() as u16).to_be_bytes());
            rec.extend_from_slice(body);
            rec
        }

        // Build synthetic TLS 1.3 ServerHello (0x16) + CCS (0x14) + EE (0x17) + Cert (0x17) + Fin (0x17)
        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&[0x03, 0x03]);
        sh_body.extend_from_slice(&[0x22u8; 32]);
        sh_body.push(32); // session_id len = 32
        sh_body.extend_from_slice(&[0x33u8; 32]);
        sh_body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        sh_body.push(0);
        let ext = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]; // supported_versions = TLS 1.3
        sh_body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        sh_body.extend_from_slice(&ext);

        let mut sh_hs = vec![0x02]; // ServerHello
        let sh_len = sh_body.len() as u32;
        sh_hs.extend_from_slice(&sh_len.to_be_bytes()[1..]);
        sh_hs.extend_from_slice(&sh_body);

        let mut first_flight = Vec::new();
        first_flight.extend_from_slice(&make_tls_rec(0x16, &sh_hs));
        first_flight.extend_from_slice(&make_tls_rec(0x14, &[0x01]));
        first_flight.extend_from_slice(&make_tls_rec(0x17, &[0xaa; 48])); // EncryptedExtensions
        first_flight.extend_from_slice(&make_tls_rec(0x17, &[0xbb; 1450])); // Certificate
        first_flight.extend_from_slice(&make_tls_rec(0x17, &[0xcc; 68])); // Finished

        let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (a, b) = tokio::io::duplex(256 * 1024);
        let uuid = [0x77u8; 16];
        let mut writer = wrap_vision_stream(
            Box::new(WireSpy {
                inner: a,
                captured: captured.clone(),
            }),
            uuid,
            false,
        );
        let mut reader = wrap_vision_stream(Box::new(b), uuid, false);

        // Write 1: Server first flight containing 0x16 + 0x14 + 0x17s in ONE write
        writer.write_all(&first_flight).await.unwrap();
        writer.flush().await.unwrap();

        let wire_after_flight1 = captured.lock().unwrap().clone();
        assert_eq!(&wire_after_flight1[..16], &uuid);
        let mut pos = 16usize;
        let mut flight1_content = Vec::new();
        while pos < wire_after_flight1.len() {
            let cmd = wire_after_flight1[pos];
            assert_eq!(
                cmd, VISION_CMD_CONTINUE,
                "Server TLS 1.3 first flight containing 0x16 ServerHello MUST stay 100% padded (CONTINUE), never switching to DIRECT/END!"
            );
            let clen = u16::from_be_bytes([wire_after_flight1[pos + 1], wire_after_flight1[pos + 2]])
                as usize;
            let plen = u16::from_be_bytes([wire_after_flight1[pos + 3], wire_after_flight1[pos + 4]])
                as usize;
            flight1_content
                .extend_from_slice(&wire_after_flight1[pos + 5..pos + 5 + clen]);
            pos += 5 + clen + plen;
        }
        assert_eq!(pos, wire_after_flight1.len());
        assert_eq!(flight1_content, first_flight);

        // Write 2: Pure 0x17 write [AppData1 0x17 + AppData2 0x17] (small total < 900B to verify long_pad!)
        let app1 = make_tls_rec(0x17, &[0xd1; 42]);
        let app2 = make_tls_rec(0x17, &[0xd2; 64]);
        let mut second_flight = Vec::new();
        second_flight.extend_from_slice(&app1);
        second_flight.extend_from_slice(&app2);

        writer.write_all(&second_flight).await.unwrap();
        writer.flush().await.unwrap();

        // Write 3: Subsequent raw AppData3 after DIRECT switch
        let app3 = make_tls_rec(0x17, &[0xd3; 128]);
        writer.write_all(&app3).await.unwrap();
        writer.shutdown().await.unwrap();

        let wire_all = captured.lock().unwrap().clone();
        // Inspect Write 2 starting at `pos`: must be ONE single VISION_CMD_DIRECT frame covering BOTH app1 + app2 with long_pad (900..1400B)!
        let cmd2 = wire_all[pos];
        assert_eq!(
            cmd2, VISION_CMD_DIRECT,
            "Pure 0x17 write after TLS 1.3 handshake must switch to VISION_CMD_DIRECT at the LAST 0x17 boundary (not split app1 and app2)"
        );
        let clen2 = u16::from_be_bytes([wire_all[pos + 1], wire_all[pos + 2]]) as usize;
        let plen2 = u16::from_be_bytes([wire_all[pos + 3], wire_all[pos + 4]]) as usize;
        assert_eq!(
            clen2,
            second_flight.len(),
            "VISION_CMD_DIRECT frame must coalesce all complete 0x17 records up to the LAST 0x17 boundary"
        );
        assert!(
            (VISION_LONG_PAD_MIN..VISION_LONG_PAD_MIN + VISION_LONG_PAD_SPAN)
                .contains(&(clen2 + plen2)),
            "Small completion VISION_CMD_DIRECT frame must apply long_pad (900..1400B), got clen={} + plen={} = {}",
            clen2,
            plen2,
            clen2 + plen2
        );
        assert_eq!(
            &wire_all[pos + 5..pos + 5 + clen2],
            second_flight.as_slice()
        );
        let raw_tail_pos = pos + 5 + clen2 + plen2;
        assert_eq!(
            &wire_all[raw_tail_pos..],
            app3.as_slice(),
            "AppData3 after VISION_CMD_DIRECT must pass through completely unframed!"
        );

        let mut decoded_all = Vec::new();
        reader.read_to_end(&mut decoded_all).await.unwrap();
        let mut expected_all = Vec::new();
        expected_all.extend_from_slice(&first_flight);
        expected_all.extend_from_slice(&second_flight);
        expected_all.extend_from_slice(&app3);
        assert_eq!(decoded_all, expected_all);
    }

    #[tokio::test]
    async fn vision_direct_activates_after_non_tls_reverse_preamble() {
        use super::super::reality::{
            reality_accept_stream, reality_connect_stream, RealityClientConfig, RealityReplayCache,
            RealityServerConfig,
        };
        use tokio::net::TcpListener;
        use x25519_dalek::{PublicKey, StaticSecret};

        // Inner TLS 1.3 cert
        let mut params =
            rcgen::CertificateParams::new(vec!["rev.inner.example".to_string()]).unwrap();
        params.is_ca = rcgen::IsCa::NoCa;
        let kp = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(kp.serialize_der()),
        );
        let provider = super::super::fast_crypto_provider();
        let inner_srv_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der.clone()], key_der)
                .unwrap(),
        );
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let inner_cli_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );

        // Outer REALITY server + raw TCP WireSpy proxy in between
        let srv_priv = [0x44u8; 32];
        let srv_pub = *PublicKey::from(&StaticSecret::from(srv_priv)).as_bytes();
        let r_srv_cfg = Arc::new(RealityServerConfig {
            private_key: srv_priv,
            short_ids: vec![(vec![0x12, 0x34, 0, 0, 0, 0, 0, 0], 2)],
            server_names: vec!["www.cloudflare.com".to_string()],
            dest: String::new(),
            max_time_diff_ms: 180_000,
            mldsa65_seed: String::new(),
            replay_cache: Arc::new(RealityReplayCache::new()),
        });
        let r_cli_cfg = RealityClientConfig {
            server_name: "www.cloudflare.com".to_string(),
            public_key: srv_pub,
            short_id: vec![0x12, 0x34],
            fingerprint: "chrome".to_string(),
            alpn: vec!["h2".to_string()],
            mldsa65_verify: String::new(),
            spider_x: String::new(),
            spider_y: Vec::new(),
        };

        let srv_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_ln.local_addr().unwrap();

        let spy_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let spy_addr = spy_ln.local_addr().unwrap();
        let raw_c2s = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let raw_s2c = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let c2s_clone = raw_c2s.clone();
        let s2c_clone = raw_s2c.clone();
        let spy_task = tokio::spawn(async move {
            let (c_tcp, _) = spy_ln.accept().await.unwrap();
            let s_tcp = TcpStream::connect(srv_addr).await.unwrap();
            let (mut cr, mut cw) = c_tcp.into_split();
            let (mut sr, mut sw) = s_tcp.into_split();
            let t1 = tokio::spawn(async move {
                let mut buf = [0u8; 16384];
                while let Ok(n) = cr.read(&mut buf).await {
                    if n == 0 {
                        let _ = sw.shutdown().await;
                        break;
                    }
                    c2s_clone.lock().unwrap().extend_from_slice(&buf[..n]);
                    if sw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
            let t2 = tokio::spawn(async move {
                let mut buf = [0u8; 16384];
                while let Ok(n) = sr.read(&mut buf).await {
                    if n == 0 {
                        let _ = cw.shutdown().await;
                        break;
                    }
                    s2c_clone.lock().unwrap().extend_from_slice(&buf[..n]);
                    if cw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
            let _ = tokio::join!(t1, t2);
        });

        // Wrapper capturing inner TLS ciphertext written into VisionStream so we can assert
        // those EXACT inner TLS records appear verbatim (not double-encrypted!) on raw TCP!
        struct InnerSpy {
            inner: BoxStream,
            written: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        }
        impl AsyncRead for InnerSpy {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for InnerSpy {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                match Pin::new(&mut self.inner).poll_write(cx, buf) {
                    Poll::Ready(Ok(n)) => {
                        self.written.lock().unwrap().push(buf[..n].to_vec());
                        Poll::Ready(Ok(n))
                    }
                    other => other,
                }
            }
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let uuid = [0x88u8; 16];
        let act_meta: &[u8] = &[
            0x02, 0x01, 0xbb, 0x09, b'1', b'2', b'7', b'.', b'0', b'.', b'0', b'.', b'1',
        ];
        let inner_srv_writes = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let inner_srv_writes_c = inner_srv_writes.clone();

        // Simulate Veilink Server (reverse gateway): sends [0x01] standby ack + act_meta, then relays visitor's inner TLS Client
        let srv_task = tokio::spawn(async move {
            let (tcp, _) = srv_ln.accept().await.unwrap();
            let r_stream = reality_accept_stream(tcp, &r_srv_cfg).await.unwrap().unwrap();
            let mut v_srv = wrap_vision_inner(VisionInner::Reality(Box::new(r_stream)), uuid, false);

            // Receive standby preface (26B non-TLS), reply with [0x01] standby ack, then send act_meta!
            let mut preface = [0u8; 26];
            v_srv.read_exact(&mut preface).await.unwrap();
            v_srv.write_all(&[0x01]).await.unwrap();
            v_srv.flush().await.unwrap();

            v_srv.write_all(act_meta).await.unwrap();
            v_srv.flush().await.unwrap();

            // Visitor runs inner TLS 1.3 client over the activated VisionStream!
            let connector = tokio_rustls::TlsConnector::from(inner_cli_cfg);
            let sni = ServerName::try_from("rev.inner.example".to_string()).unwrap();
            let mut inner_cli = connector
                .connect(
                    sni,
                    InnerSpy {
                        inner: v_srv,
                        written: inner_srv_writes_c,
                    },
                )
                .await
                .unwrap();

            // First small message triggers DIRECT switch; second 8 KiB message MUST travel raw without outer TLS!
            inner_cli.write_all(b"warmup-after-preamble").await.unwrap();
            inner_cli.flush().await.unwrap();
            let mut ack = [0u8; 21];
            inner_cli.read_exact(&mut ack).await.unwrap();
            assert_eq!(&ack, b"warmup-after-preamble");

            let bulk: Vec<u8> = (0..8192usize).map(|i| (i.wrapping_mul(37)) as u8).collect();
            inner_cli.write_all(&bulk).await.unwrap();
            inner_cli.flush().await.unwrap();
            let mut echoed = vec![0u8; bulk.len()];
            inner_cli.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, bulk);
            let _ = inner_cli.shutdown().await;
        });

        // Simulate Veilink Client (reverse node): writes 26B standby preface, reads [0x01] + act_meta, then accepts inner TLS 1.3 target
        let inner_cli_writes = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let tcp_cli = TcpStream::connect(spy_addr).await.unwrap();
        let r_cli = reality_connect_stream(tcp_cli, &r_cli_cfg).await.unwrap();
        let mut v_cli = wrap_vision_inner(VisionInner::Reality(Box::new(r_cli)), uuid, true);

        v_cli
            .write_all(super::super::mux_proto::APP_STANDBY_PREFACE)
            .await
            .unwrap();
        v_cli.flush().await.unwrap();
        let mut ack1 = [0u8; 1];
        v_cli.read_exact(&mut ack1).await.unwrap();
        assert_eq!(ack1, [0x01]);
        let mut got_meta = vec![0u8; act_meta.len()];
        v_cli.read_exact(&mut got_meta).await.unwrap();
        assert_eq!(got_meta, act_meta);

        let acceptor = tokio_rustls::TlsAcceptor::from(inner_srv_cfg);
        let mut inner_srv = acceptor
            .accept(InnerSpy {
                inner: v_cli,
                written: inner_cli_writes.clone(),
            })
            .await
            .unwrap();
        let mut wbuf = [0u8; 21];
        inner_srv.read_exact(&mut wbuf).await.unwrap();
        inner_srv.write_all(&wbuf).await.unwrap();
        inner_srv.flush().await.unwrap();

        let mut bbuf = vec![0u8; 8192];
        inner_srv.read_exact(&mut bbuf).await.unwrap();
        inner_srv.write_all(&bbuf).await.unwrap();
        inner_srv.flush().await.unwrap();
        let _ = inner_srv.shutdown().await;

        srv_task.await.unwrap();
        spy_task.await.unwrap();

        // The 8 KiB inner TLS 1.3 ciphertext record written by BOTH sides MUST appear byte-for-byte
        // verbatim on the raw TCP wire (proving VISION_CMD_DIRECT raw splice activated in BOTH directions!)
        let last_s2c_inner = inner_srv_writes
            .lock()
            .unwrap()
            .iter()
            .find(|w| w.len() >= 8192)
            .cloned()
            .expect("expected 8KiB inner TLS record from visitor");
        let last_c2s_inner = inner_cli_writes
            .lock()
            .unwrap()
            .iter()
            .find(|w| w.len() >= 8192)
            .cloned()
            .expect("expected 8KiB inner TLS record from target");

        let wire_s2c = raw_s2c.lock().unwrap().clone();
        let wire_c2s = raw_c2s.lock().unwrap().clone();
        assert!(
            wire_s2c
                .windows(last_s2c_inner.len())
                .any(|w| w == last_s2c_inner.as_slice()),
            "VISION_CMD_DIRECT failed to activate on server->client after non-TLS reverse preamble (inner TLS record was double-encrypted!)"
        );
        assert!(
            wire_c2s
                .windows(last_c2s_inner.len())
                .any(|w| w == last_c2s_inner.as_slice()),
            "VISION_CMD_DIRECT failed to activate on client->server after non-TLS reverse preamble (inner TLS record was double-encrypted!)"
        );
    }

    #[tokio::test]
    async fn vision_cross_write_partial_handshake_reshape_and_non_tls13_end() {
        use tokio::io::AsyncWriteExt as _;

        // 1. Cross-write partial 0x16 Handshake continuation MUST prevent DIRECT switch in the finishing write
        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&[0x03, 0x03]);
        sh_body.extend_from_slice(&[0x55u8; 32]);
        sh_body.push(0);
        sh_body.extend_from_slice(&[0x13, 0x01]);
        sh_body.push(0);
        let ext = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
        sh_body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        sh_body.extend_from_slice(&ext);

        let mut sh_rec = vec![0x16, 0x03, 0x03];
        sh_rec.extend_from_slice(&((sh_body.len() + 4) as u16).to_be_bytes());
        sh_rec.push(0x02);
        let sh_len = sh_body.len() as u32;
        sh_rec.extend_from_slice(&sh_len.to_be_bytes()[1..]);
        sh_rec.extend_from_slice(&sh_body);

        // Split ServerHello 0x16 record at byte 30: Write 1 gets [..30], Write 2 gets [30..] + CCS + AppData 0x17
        let (sh_part1, sh_part2) = sh_rec.split_at(30);
        let mut write2 = sh_part2.to_vec();
        write2.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        write2.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8]);

        let (end1, rem1, typ1) = tls_record_end(sh_part1, 0, 0);
        assert_eq!((end1, rem1, typ1), (0, sh_part2.len() as isize, 0x16));
        let (end2, rem2, typ2) = tls_record_end(&write2, rem1 as usize, typ1);
        assert_eq!(
            (end2, rem2, typ2),
            (0, 0, 0x17),
            "Write finishing a partial 0x16 record must return end=0 (no DIRECT switch!)"
        );

        // 2. ReshapeMultiBuffer: buffer >= 8171B splits at last [0x17, 0x03, 0x03] in 21..=8171, else 4096
        let captured = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        struct Cap(tokio::io::DuplexStream, Arc<std::sync::Mutex<Vec<u8>>>);
        impl AsyncRead for Cap {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for Cap {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                match Pin::new(&mut self.0).poll_write(cx, buf) {
                    Poll::Ready(Ok(n)) => {
                        self.1.lock().unwrap().extend_from_slice(&buf[..n]);
                        Poll::Ready(Ok(n))
                    }
                    other => other,
                }
            }
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_shutdown(cx)
            }
        }

        let (a, _b) = tokio::io::duplex(64 * 1024);
        let uuid = [0x33u8; 16];
        let mut vs = wrap_vision_stream(Box::new(Cap(a, captured.clone())), uuid, false);
        let mut big = vec![0x41u8; 8180];
        // Place [0x17, 0x03, 0x03] at exact offset 5123
        big[5123..5126].copy_from_slice(&[0x17, 0x03, 0x03]);
        vs.write_all(&big).await.unwrap();
        vs.flush().await.unwrap();
        let w = captured.lock().unwrap().clone();
        let first_clen = u16::from_be_bytes([w[16 + 1], w[16 + 2]]) as usize;
        assert_eq!(
            first_clen, 5123,
            "ReshapeMultiBuffer must split >=8171B buffer at last [0x17, 0x03, 0x03] header (5123)"
        );

        // 3. ClientHello sets is_tls=true ONLY (not is_tls12_or_above, no reset to 8), and non-TLS1.3 emits END at packets_to_filter <= 1
        let mut fs = VisionFilterState::new();
        fs.filter_packet(b"preamble-1");
        fs.filter_packet(b"preamble-2");
        assert_eq!(fs.packets_to_filter, 6);
        let ch = [0x16, 0x03, 0x01, 0x00, 0x10, 0x01, 0, 0, 0, 0];
        fs.filter_packet(&ch);
        assert!(fs.is_tls);
        assert!(
            !fs.is_tls12_or_above,
            "ClientHello must NOT set is_tls12_or_above"
        );
        assert_eq!(
            fs.packets_to_filter, 5,
            "ClientHello must NOT reset packets_to_filter back to 8"
        );
    }

    #[tokio::test]
    async fn rustls_splice_read_half_tls13_alert_hardening_and_broken_split_no_panic() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        let mut params = rcgen::CertificateParams::new(vec!["splice.example".to_string()]).unwrap();
        params.is_ca = rcgen::IsCa::NoCa;
        let kp = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(kp.serialize_der()),
        );
        let provider = super::super::fast_crypto_provider();
        let mut srv_cfg_raw = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        srv_cfg_raw.enable_secret_extraction = true;
        let srv_cfg = Arc::new(srv_cfg_raw);

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let mut cli_cfg_raw = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cli_cfg_raw.enable_secret_extraction = true;
        let cli_cfg = Arc::new(cli_cfg_raw);

        // Part A: into_split() after TLS state error must NOT panic with unreachable!() — returns BrokenPipe
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = ln.local_addr().unwrap();
            let scfg = srv_cfg.clone();
            let srv_jh = tokio::spawn(async move {
                let (tcp, _) = ln.accept().await.unwrap();
                let mut s = RustlsSpliceStream::accept(tcp, scfg).await.unwrap();
                let mut tmp = [0u8; 32];
                let _ = s.read(&mut tmp).await;
                // Flush queued alert so !wants_write() is true while internal TLS state is Err(...)
                let _ = s.flush().await;
                let (mut r, mut w) = s.into_split();
                let r_err = r.read(&mut tmp).await.unwrap_err();
                assert_eq!(r_err.kind(), io::ErrorKind::BrokenPipe);
                let w_err = w.write(b"x").await.unwrap_err();
                assert_eq!(w_err.kind(), io::ErrorKind::BrokenPipe);
            });
            let c_tcp = TcpStream::connect(addr).await.unwrap();
            let sni = ServerName::try_from("splice.example".to_string()).unwrap();
            let mut c_tls = RustlsSpliceStream::connect(c_tcp, cli_cfg.clone(), sni)
                .await
                .unwrap();
            c_tls.enable_raw_write();
            // Send bogus 20-byte TLS record body (header len = 0x0014 = 20) to corrupt server's rustls::Connection state before into_split()
            c_tls
                .write_all(&[
                    0x17, 0x03, 0x03, 0x00, 0x14, 0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 0,
                ])
                .await
                .unwrap();
            c_tls.flush().await.unwrap();
            drop(c_tls);
            srv_jh.await.unwrap();
        })
        .await
        .expect("Part A timed out");

        // Part B: Unencrypted outer 0x15 record post-handshake MUST be rejected with InvalidData (not clean EOF!)
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = ln.local_addr().unwrap();
            let scfg = srv_cfg.clone();
            let srv_jh = tokio::spawn(async move {
                let (tcp, _) = ln.accept().await.unwrap();
                let s = RustlsSpliceStream::accept(tcp, scfg).await.unwrap();
                let (mut r, _w) = s.into_split();
                let mut tmp = [0u8; 32];
                let err = r
                    .read(&mut tmp)
                    .await
                    .expect_err("unencrypted outer 0x15 record in TLS 1.3 must not yield clean EOF");
                assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            });
            let c_tcp = TcpStream::connect(addr).await.unwrap();
            let sni = ServerName::try_from("splice.example".to_string()).unwrap();
            let mut c_tls = RustlsSpliceStream::connect(c_tcp, cli_cfg.clone(), sni)
                .await
                .unwrap();
            c_tls.enable_raw_write();
            c_tls
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00])
                .await
                .unwrap();
            c_tls.flush().await.unwrap();
            drop(c_tls);
            srv_jh.await.unwrap();
        })
        .await
        .expect("Part B timed out");

        // Part C: Encrypted inner 0x15 user_canceled warnings (<=4) are ignored, and produced bytes
        // before a fatal alert are delivered first before surfacing ConnectionReset on the next read!
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = ln.local_addr().unwrap();
            let scfg = srv_cfg.clone();
            let srv_jh = tokio::spawn(async move {
                let (tcp, _) = ln.accept().await.unwrap();
                let s = RustlsSpliceStream::accept(tcp, scfg).await.unwrap();
                let (mut r, _w) = s.into_split();
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                let mut buf = [0u8; 64];
                let mut collected = Vec::new();
                while collected.len() < 10 {
                    let n = r
                        .read(&mut buf)
                        .await
                        .expect("must deliver produced plaintext before fatal alert");
                    assert!(n > 0);
                    collected.extend_from_slice(&buf[..n]);
                }
                assert_eq!(&collected, b"helloworld");
                let next_err = r
                    .read(&mut buf)
                    .await
                    .expect_err("next read after produced bytes must surface fatal alert");
                assert_eq!(next_err.kind(), io::ErrorKind::ConnectionReset);
            });

            let c_tcp = TcpStream::connect(addr).await.unwrap();
            let sni = ServerName::try_from("splice.example".to_string()).unwrap();
            let c_tls = RustlsSpliceStream::connect(c_tcp, cli_cfg.clone(), sni)
                .await
                .unwrap();
            let (_cr, mut cw) = c_tls.into_split();
            let RustlsWriteBackend::Tls13 { ref mut cipher, .. } = cw.backend else {
                panic!("expected extracted TLS 1.3 cipher");
            };
            let mut raw_flight = Vec::new();
            cipher.seal_record(0x17, b"hello", &mut raw_flight).unwrap();
            for _ in 0..4 {
                // RFC 8446 user_canceled warning alert: level=1 (warning), desc=0x5a (90)
                cipher
                    .seal_record(0x15, &[0x01, 0x5a], &mut raw_flight)
                    .unwrap();
            }
            cipher.seal_record(0x17, b"world", &mut raw_flight).unwrap();
            // Fatal handshake_failure alert: level=2 (fatal), desc=0x28 (40)
            cipher
                .seal_record(0x15, &[0x02, 0x28], &mut raw_flight)
                .unwrap();
            cw.enable_raw_write();
            cw.write_all(&raw_flight).await.unwrap();
            cw.flush().await.unwrap();
            drop(cw);
            srv_jh.await.unwrap();
        })
        .await
        .expect("Part C timed out");

        // Part D: Non-TLS preamble starting with [0x17, 0x03, 0x03, 0x10, 0x00] while !is_tls
        // must NOT poison record_remaining for the subsequent TLS 1.3 handshake!
        {
            let captured = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
            struct Spy(tokio::io::DuplexStream, Arc<std::sync::Mutex<Vec<u8>>>);
            impl AsyncRead for Spy {
                fn poll_read(
                    mut self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                    buf: &mut ReadBuf<'_>,
                ) -> Poll<io::Result<()>> {
                    Pin::new(&mut self.0).poll_read(cx, buf)
                }
            }
            impl AsyncWrite for Spy {
                fn poll_write(
                    mut self: Pin<&mut Self>,
                    cx: &mut Context<'_>,
                    buf: &[u8],
                ) -> Poll<io::Result<usize>> {
                    match Pin::new(&mut self.0).poll_write(cx, buf) {
                        Poll::Ready(Ok(n)) => {
                            self.1.lock().unwrap().extend_from_slice(&buf[..n]);
                            Poll::Ready(Ok(n))
                        }
                        other => other,
                    }
                }
                fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                    Pin::new(&mut self.0).poll_flush(cx)
                }
                fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                    Pin::new(&mut self.0).poll_shutdown(cx)
                }
            }

            let (a, _b) = tokio::io::duplex(64 * 1024);
            let uuid = [0x66u8; 16];
            let mut vs = wrap_vision_stream(Box::new(Spy(a, captured.clone())), uuid, false);
            // Non-TLS preamble that happens to begin with 0x17, 0x03, 0x03 and claims length 0x1000 (4096B)
            vs.write_all(&[0x17, 0x03, 0x03, 0x10, 0x00, 0xaa, 0xbb, 0xcc])
                .await
                .unwrap();
            vs.flush().await.unwrap();

            // Now send TLS 1.3 ServerHello + pure 0x17 AppData
            let mut sh_body = Vec::new();
            sh_body.extend_from_slice(&[0x03, 0x03]);
            sh_body.extend_from_slice(&[0x44u8; 32]);
            sh_body.push(0);
            sh_body.extend_from_slice(&[0x13, 0x01]);
            sh_body.push(0);
            let ext = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
            sh_body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
            sh_body.extend_from_slice(&ext);
            let mut sh_rec = vec![0x16, 0x03, 0x03];
            sh_rec.extend_from_slice(&((sh_body.len() + 4) as u16).to_be_bytes());
            sh_rec.push(0x02);
            let sh_len = sh_body.len() as u32;
            sh_rec.extend_from_slice(&sh_len.to_be_bytes()[1..]);
            sh_rec.extend_from_slice(&sh_body);
            vs.write_all(&sh_rec).await.unwrap();
            vs.flush().await.unwrap();

            let app = [0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5];
            vs.write_all(&app).await.unwrap();
            vs.flush().await.unwrap();

            let wire = captured.lock().unwrap().clone();
            let mut pos = 16usize;
            let mut saw_direct = false;
            while pos < wire.len() {
                let cmd = wire[pos];
                let clen = u16::from_be_bytes([wire[pos + 1], wire[pos + 2]]) as usize;
                let plen = u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]) as usize;
                pos += 5 + clen + plen;
                if cmd == VISION_CMD_DIRECT {
                    saw_direct = true;
                    break;
                }
            }
            assert!(
                saw_direct,
                "Non-TLS preamble bytes looking like 0x17 0x03 0x03 while !is_tls must not poison tls_record_end!"
            );
        }
    }
}
