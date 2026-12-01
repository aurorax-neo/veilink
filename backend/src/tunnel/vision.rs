use std::io::{self, Read as _, Write as _};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rand::RngCore;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use super::BoxStream;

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
    let mut b = [0u8; 2];
    rand::rng().fill_bytes(&mut b);
    let rnd = u16::from_be_bytes(b) as usize;
    let pad = if long_pad && content_len < VISION_LONG_PAD_MIN {
        let target = VISION_LONG_PAD_MIN + (rnd % VISION_LONG_PAD_SPAN);
        target.saturating_sub(content_len)
    } else {
        rnd % VISION_SHORT_PAD_MAX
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

/// Record-by-record outer TLS wrapper around `rustls::Connection` + `TcpStream`
/// that supports clean half-duplex transition to raw TCP for XTLS Vision `0x02` (`CommandPaddingDirect`).
pub struct RustlsSpliceStream {
    tcp: TcpStream,
    tls: rustls::Connection,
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
        let sc = rustls::ServerConnection::new(cfg)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let mut s = Self::new(tcp, rustls::Connection::Server(sc));
        s.complete_handshake().await?;
        Ok(s)
    }

    pub async fn connect(
        tcp: TcpStream,
        cfg: Arc<rustls::ClientConfig>,
        server_name: ServerName<'static>,
    ) -> io::Result<Self> {
        let cc = rustls::ClientConnection::new(cfg, server_name)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let mut s = Self::new(tcp, rustls::Connection::Client(cc));
        s.complete_handshake().await?;
        Ok(s)
    }

    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.tls.alpn_protocol()
    }

    fn new(tcp: TcpStream, tls: rustls::Connection) -> Self {
        Self {
            tcp,
            tls,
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
                let avail = state.plaintext_bytes_to_read();
                if avail > 0 {
                    let start = self.read_plain_buf.len();
                    self.read_plain_buf.resize(start + avail, 0);
                    let got = self.tls.reader().read(&mut self.read_plain_buf[start..])?;
                    self.read_plain_buf.truncate(start + got);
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
                        if plain_rem > 0 {
                            let start = this.read_plain_buf.len();
                            this.read_plain_buf.resize(start + plain_rem, 0);
                            let got = this.tls.reader().read(&mut this.read_plain_buf[start..])?;
                            this.read_plain_buf.truncate(start + got);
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

pub enum VisionInner {
    Boxed(BoxStream),
    Reality(Box<super::reality::RealityTlsStream<TcpStream>>),
    Rustls(Box<RustlsSpliceStream>),
}

impl VisionInner {
    pub fn into_box_stream(self) -> BoxStream {
        match self {
            Self::Boxed(s) => s,
            Self::Reality(s) => s,
            Self::Rustls(s) => s,
        }
    }

    fn supports_splice(&self) -> bool {
        matches!(self, Self::Reality(_) | Self::Rustls(_))
    }

    fn enable_raw_write(&mut self) {
        match self {
            Self::Boxed(_) => {}
            Self::Reality(s) => s.enable_raw_write(),
            Self::Rustls(s) => s.enable_raw_write(),
        }
    }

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

    fn poll_read_inner(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Boxed(s) => Pin::new(s).poll_read(cx, buf),
            Self::Reality(s) => Pin::new(s).poll_read(cx, buf),
            Self::Rustls(s) => Pin::new(s).poll_read(cx, buf),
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
            if (1..=3).contains(&data[2]) && data[5] == 0x01 {
                self.is_tls12_or_above = true;
                self.is_tls = true;
                self.packets_to_filter = VISION_PACKET_FILTER_COUNT;
            } else if data[2] == 0x03 && data[5] == 0x02 {
                self.is_tls12_or_above = true;
                self.is_tls = true;
                let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
                let target = (5 + rec_len).min(16389);
                self.server_hello_target_len = target;
                self.server_hello_buf.clear();
                let take = target.min(data.len());
                self.server_hello_buf.extend_from_slice(&data[..take]);
                self.try_parse_server_hello();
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
            self.packets_to_filter = 0;
        }
        self.server_hello_target_len = 0;
        self.server_hello_buf.clear();
    }
}

/// Tracks inner TLS record boundaries on the Vision write path so `VISION_CMD_DIRECT` (`0x02`)
/// and raw TCP splicing ONLY activate at the exact final byte of a complete inner TLS `0x17`
/// record — never splitting a >8,171-byte inner TLS record half-framed onto raw TCP.
#[derive(Default)]
struct VisionTlsWriteTracker {
    hdr_buf: [u8; 5],
    hdr_len: u8,
    body_rem: usize,
    seen_appdata: bool,
    invalid: bool,
}

impl VisionTlsWriteTracker {
    fn limit_chunk(&self, buf: &[u8], max_cap: usize) -> usize {
        let cap = buf.len().min(max_cap);
        if self.invalid || cap == 0 {
            return cap;
        }
        let mut hdr_buf = self.hdr_buf;
        let mut hdr_len = self.hdr_len;
        let mut body_rem = self.body_rem;
        let mut seen_appdata = self.seen_appdata;
        let mut pos = 0usize;
        while pos < cap {
            if hdr_len < 5 {
                let start_hdr = hdr_len as usize;
                let need = (5 - start_hdr).min(cap - pos);
                hdr_buf[start_hdr..start_hdr + need].copy_from_slice(&buf[pos..pos + need]);
                hdr_len += need as u8;
                pos += need;
                if hdr_len < 5 {
                    break;
                }
                let [ct, maj, min, hi, lo] = hdr_buf;
                let rlen = u16::from_be_bytes([hi, lo]) as usize;
                if maj != 0x03
                    || !(1..=3).contains(&min)
                    || !matches!(ct, 0x14..=0x17)
                    || rlen > 16640
                {
                    return cap;
                }
                if ct == 0x17 && !seen_appdata {
                    // If Handshake/CCS records precede the first ApplicationData record in `buf`,
                    // emit Handshake/CCS in their own CONTINUE frame first.
                    if start_hdr == 0 && pos > 5 {
                        return pos - 5;
                    }
                    seen_appdata = true;
                }
                body_rem = rlen;
                if body_rem == 0 {
                    hdr_len = 0;
                    if seen_appdata {
                        return pos;
                    }
                }
            } else {
                let step = body_rem.min(cap - pos);
                pos += step;
                body_rem -= step;
                if body_rem == 0 {
                    hdr_len = 0;
                    if seen_appdata {
                        return pos;
                    }
                }
            }
        }
        cap
    }

    fn advance(&mut self, buf: &[u8]) -> bool {
        if self.invalid {
            return false;
        }
        let mut pos = 0usize;
        while pos < buf.len() {
            if self.hdr_len < 5 {
                let start_hdr = self.hdr_len as usize;
                let need = (5 - start_hdr).min(buf.len() - pos);
                self.hdr_buf[start_hdr..start_hdr + need].copy_from_slice(&buf[pos..pos + need]);
                self.hdr_len += need as u8;
                pos += need;
                if self.hdr_len < 5 {
                    break;
                }
                let [ct, maj, min, hi, lo] = self.hdr_buf;
                let rlen = u16::from_be_bytes([hi, lo]) as usize;
                if maj != 0x03
                    || !(1..=3).contains(&min)
                    || !matches!(ct, 0x14..=0x17)
                    || rlen > 16640
                {
                    self.invalid = true;
                    return false;
                }
                if ct == 0x17 {
                    self.seen_appdata = true;
                }
                self.body_rem = rlen;
                if self.body_rem == 0 {
                    self.hdr_len = 0;
                }
            } else {
                let step = self.body_rem.min(buf.len() - pos);
                pos += step;
                self.body_rem -= step;
                if self.body_rem == 0 {
                    self.hdr_len = 0;
                }
            }
        }
        !self.invalid && self.seen_appdata && self.hdr_len == 0 && self.body_rem == 0
    }
}

pub struct VisionStream {
    inner: VisionInner,
    user_uuid: [u8; 16],
    wrote_uuid: bool,
    filter: VisionFilterState,
    tls_write_tracker: VisionTlsWriteTracker,
    write_direct: bool,
    pending_raw_write_switch: bool,
    write_buf: Vec<u8>,
    write_pos: usize,
    pending_write_len: usize,
    vless_resp_rem: u8,
    read_uuid: bool,
    read_direct: bool,
    read_raw_buf: Vec<u8>,
    read_raw_pos: usize,
    read_plain_buf: Vec<u8>,
    read_plain_pos: usize,
    eof: bool,
}

impl VisionStream {
    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match self
                .inner
                .poll_write_inner(cx, &self.write_buf[self.write_pos..])
            {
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
            self.inner.enable_raw_write();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for VisionStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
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

            if this.read_direct {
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
                return this.inner.poll_read_inner(cx, buf);
            }

            if this.eof {
                return Poll::Ready(Ok(()));
            }

            if this.vless_resp_rem > 0 {
                let raw_avail = this.read_raw_buf.len() - this.read_raw_pos;
                let need = this.vless_resp_rem as usize;
                if raw_avail >= need {
                    let resp_slice =
                        &this.read_raw_buf[this.read_raw_pos..this.read_raw_pos + need];
                    if resp_slice.iter().any(|&b| b != 0) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid vless response header",
                        )));
                    }
                    this.read_raw_pos += need;
                    this.vless_resp_rem = 0;
                    continue;
                }
            } else {
                let need_hdr = (if this.read_uuid { 0 } else { 16 }) + 5;
                let raw_avail = this.read_raw_buf.len() - this.read_raw_pos;
                if raw_avail >= need_hdr {
                    if !this.read_uuid
                        && this.read_raw_buf[this.read_raw_pos..this.read_raw_pos + 16]
                            != this.user_uuid
                    {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "vision user uuid mismatch",
                        )));
                    }
                    let hdr_off = this.read_raw_pos + if this.read_uuid { 0 } else { 16 };
                    let cmd = this.read_raw_buf[hdr_off];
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
                        this.read_raw_buf[hdr_off + 1],
                        this.read_raw_buf[hdr_off + 2],
                    ]) as usize;
                    let pad_len = u16::from_be_bytes([
                        this.read_raw_buf[hdr_off + 3],
                        this.read_raw_buf[hdr_off + 4],
                    ]) as usize;
                    let total_frame = need_hdr + content_len + pad_len;
                    if raw_avail >= total_frame {
                        this.read_uuid = true;
                        let content_start = hdr_off + 5;
                        let content_end = content_start + content_len;
                        this.read_raw_pos += total_frame;
                        if cmd == VISION_CMD_END {
                            this.read_direct = true;
                            this.inner.set_yield_per_record(false);
                        } else if cmd == VISION_CMD_DIRECT {
                            this.read_direct = true;
                            this.inner.set_yield_per_record(false);
                            this.inner.enable_raw_read();
                        }
                        if content_len > 0 {
                            let content_slice = &this.read_raw_buf[content_start..content_end];
                            this.filter.filter_packet(content_slice);
                            let direct = content_slice.len().min(buf.remaining());
                            if direct > 0 {
                                buf.put_slice(&content_slice[..direct]);
                            }
                            if direct < content_slice.len() {
                                this.read_plain_buf.clear();
                                this.read_plain_buf
                                    .extend_from_slice(&content_slice[direct..]);
                                this.read_plain_pos = 0;
                            }
                            if this.read_raw_pos == this.read_raw_buf.len() {
                                this.read_raw_buf.clear();
                                this.read_raw_pos = 0;
                                if this.read_raw_buf.capacity() > 256 * 1024 {
                                    this.read_raw_buf.shrink_to(65536);
                                }
                            }
                            if direct > 0 {
                                return Poll::Ready(Ok(()));
                            }
                        } else if this.read_raw_pos == this.read_raw_buf.len() {
                            this.read_raw_buf.clear();
                            this.read_raw_pos = 0;
                            if this.read_raw_buf.capacity() > 256 * 1024 {
                                this.read_raw_buf.shrink_to(65536);
                            }
                        }
                        continue;
                    }
                }
            }

            if this.read_raw_pos > 0 {
                this.read_raw_buf.copy_within(this.read_raw_pos.., 0);
                let rem = this.read_raw_buf.len() - this.read_raw_pos;
                this.read_raw_buf.truncate(rem);
                this.read_raw_pos = 0;
                if this.read_raw_buf.capacity() > 256 * 1024 && rem < 16384 {
                    this.read_raw_buf.shrink_to(65536);
                }
            }

            if this.read_raw_buf.capacity() - this.read_raw_buf.len() < 32832 {
                this.read_raw_buf.reserve(65664);
            }
            let prev_len = this.read_raw_buf.len();
            let mut rbuf = ReadBuf::uninit(this.read_raw_buf.spare_capacity_mut());
            match this.inner.poll_read_inner(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    if n == 0 {
                        this.eof = true;
                        if this.read_raw_pos == this.read_raw_buf.len() {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "vision frame truncated on EOF",
                        )));
                    }
                    // SAFETY: `rbuf.filled().len()` bytes were initialized by `poll_read_inner`.
                    unsafe {
                        this.read_raw_buf.set_len(prev_len + n);
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for VisionStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            match this.poll_drain_write(cx) {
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
        if this.write_direct {
            return this.inner.poll_write_inner(cx, buf);
        }

        let max_take = this.tls_write_tracker.limit_chunk(buf, VISION_MAX_CONTENT);
        let chunk = &buf[..max_take];
        this.filter.filter_packet(chunk);
        let at_complete_appdata_end = this.tls_write_tracker.advance(chunk);

        let cmd = if this.filter.is_tls && at_complete_appdata_end {
            this.write_direct = true;
            if this.filter.enable_xtls && this.inner.supports_splice() {
                this.pending_raw_write_switch = true;
                VISION_CMD_DIRECT
            } else {
                VISION_CMD_END
            }
        } else if this.filter.packets_to_filter == 0
            && (!this.filter.is_tls || this.tls_write_tracker.invalid)
        {
            this.write_direct = true;
            VISION_CMD_END
        } else {
            VISION_CMD_CONTINUE
        };

        let long_pad = this.filter.is_tls && cmd == VISION_CMD_CONTINUE;
        let pad_len = calc_vision_padding(max_take, long_pad);
        this.write_buf.clear();
        this.write_pos = 0;
        this.pending_write_len = max_take;
        build_vision_frame_into(
            &mut this.write_buf,
            &this.user_uuid,
            &mut this.wrote_uuid,
            chunk,
            cmd,
            pad_len,
        );
        match this.poll_drain_write(cx) {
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
        match this.poll_drain_write(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => {
                this.pending_write_len = 0;
                return Poll::Ready(Err(e));
            }
            Poll::Pending => return Poll::Pending,
        }
        this.pending_write_len = 0;
        this.inner.poll_flush_inner(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_write(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => {
                this.pending_write_len = 0;
                return Poll::Ready(Err(e));
            }
            Poll::Pending => return Poll::Pending,
        }
        this.pending_write_len = 0;
        this.inner.poll_shutdown_inner(cx)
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

pub fn wrap_vision_inner_started(inner: VisionInner, user_uuid: [u8; 16]) -> BoxStream {
    wrap_vision_inner_started_with_vless_resp(inner, user_uuid, 0)
}

pub fn wrap_vision_inner_started_deferred_vless_resp(
    inner: VisionInner,
    user_uuid: [u8; 16],
) -> BoxStream {
    wrap_vision_inner_started_with_vless_resp(inner, user_uuid, 2)
}

fn wrap_vision_inner_started_with_vless_resp(
    mut inner: VisionInner,
    user_uuid: [u8; 16],
    vless_resp_rem: u8,
) -> BoxStream {
    inner.set_yield_per_record(true);
    Box::new(VisionStream {
        inner,
        user_uuid,
        wrote_uuid: true,
        filter: VisionFilterState::new(),
        tls_write_tracker: VisionTlsWriteTracker::default(),
        write_direct: false,
        pending_raw_write_switch: false,
        write_buf: Vec::with_capacity(VISION_MAX_RECORD + 64),
        write_pos: 0,
        pending_write_len: 0,
        vless_resp_rem,
        read_uuid: false,
        read_direct: false,
        read_raw_buf: Vec::with_capacity(65664),
        read_raw_pos: 0,
        read_plain_buf: Vec::with_capacity(32768),
        read_plain_pos: 0,
        eof: false,
    })
}

pub fn wrap_vision_stream_started(inner: BoxStream, user_uuid: [u8; 16]) -> BoxStream {
    wrap_vision_inner_started(VisionInner::Boxed(inner), user_uuid)
}

pub fn wrap_vision_inner(
    mut inner: VisionInner,
    user_uuid: [u8; 16],
    send_initial_camouflage: bool,
) -> BoxStream {
    inner.set_yield_per_record(true);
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
    Box::new(VisionStream {
        inner,
        user_uuid,
        wrote_uuid,
        filter: VisionFilterState::new(),
        tls_write_tracker: VisionTlsWriteTracker::default(),
        write_direct: false,
        pending_raw_write_switch: false,
        write_buf,
        write_pos: 0,
        pending_write_len: 0,
        vless_resp_rem: 0,
        read_uuid: false,
        read_direct: false,
        read_raw_buf: Vec::with_capacity(65664),
        read_raw_pos: 0,
        read_plain_buf: Vec::new(),
        read_plain_pos: 0,
        eof: false,
    })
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
}
