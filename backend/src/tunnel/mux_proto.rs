use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

use super::BoxStream;
use crate::model::{MUX_TYPE_H2MUX, MUX_TYPE_SMUX, MUX_TYPE_YAMUX};

pub const PORT_CONTROL: u16 = 0;
pub const PORT_APPLICATION: u16 = 1;
pub const PORT_SING_MUX: u16 = 2;

pub const APP_STREAM_PREFACE: &[u8; 22] = b"veilink-application/3\0";
pub const APP_STANDBY_PREFACE: &[u8; 26] = b"veilink-app-standby/1\0\0\0\0\0";
pub const SING_MUX_PREFACE: &[u8; 19] = b"veilink-sing-mux/1\0";

// ============================================================================
// Genuine Xray-core XUDP Packet Framing (common/xudp + common/protocol)
// ============================================================================

pub const XUDP_STATUS_NEW: u8 = 0x01;
pub const XUDP_STATUS_KEEP: u8 = 0x02;
pub const XUDP_STATUS_END: u8 = 0x03;
pub const XUDP_STATUS_KEEPALIVE: u8 = 0x04;

pub const XUDP_OPT_DATA: u8 = 0x01;
pub const XUDP_OPT_ERROR: u8 = 0x02;

pub const XUDP_NET_TCP: u8 = 0x01;
pub const XUDP_NET_UDP: u8 = 0x02;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedXudpPacket<'a> {
    pub session_id: u16,
    pub status: u8,
    pub option: u8,
    pub target: Option<(String, u16)>,
    pub global_id: Option<[u8; 8]>,
    pub payload: &'a [u8],
    pub frame_len: usize,
}

pub fn compute_xudp_global_id(peer: SocketAddr, base_key: &[u8; 32]) -> [u8; 8] {
    let label = format!("udp:{}", peer);
    let hash = blake3::keyed_hash(base_key, label.as_bytes());
    let mut out = [0u8; 8];
    out.copy_from_slice(&hash.as_bytes()[..8]);
    out
}

fn append_xray_port_then_address(buf: &mut Vec<u8>, host: &str, port: u16) -> Result<(), String> {
    buf.extend_from_slice(&port.to_be_bytes());
    if let Some(ip) = crate::config::parse_ip_host(host) {
        match ip {
            IpAddr::V4(v4) => {
                buf.push(0x01);
                buf.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                buf.push(0x03);
                buf.extend_from_slice(&v6.octets());
            }
        }
    } else {
        if host.is_empty() || host.len() > 253 {
            return Err("invalid XUDP domain length".to_string());
        }
        buf.push(0x02);
        buf.push(host.len() as u8);
        buf.extend_from_slice(host.as_bytes());
    }
    Ok(())
}

fn parse_xray_port_then_address(buf: &[u8]) -> Result<(String, u16, usize), String> {
    if buf.len() < 4 {
        return Err("XUDP address truncated".to_string());
    }
    let port = u16::from_be_bytes([buf[0], buf[1]]);
    match buf[2] {
        0x01 => {
            if buf.len() < 7 {
                return Err("XUDP IPv4 address truncated".to_string());
            }
            let ip = IpAddr::from([buf[3], buf[4], buf[5], buf[6]]);
            Ok((ip.to_string(), port, 7))
        }
        0x02 => {
            let dlen = buf[3] as usize;
            if dlen == 0 || buf.len() < 4 + dlen {
                return Err("XUDP domain truncated".to_string());
            }
            let domain = std::str::from_utf8(&buf[4..4 + dlen])
                .map_err(|_| "invalid XUDP UTF-8 domain".to_string())?
                .to_string();
            Ok((domain, port, 4 + dlen))
        }
        0x03 => {
            if buf.len() < 19 {
                return Err("XUDP IPv6 address truncated".to_string());
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[3..19]);
            let ip = IpAddr::from(octets);
            Ok((ip.to_string(), port, 19))
        }
        other => Err(format!("invalid XUDP address family 0x{:02x}", other)),
    }
}

pub fn encode_xudp_new(
    session_id: u16,
    host: &str,
    port: u16,
    payload: &[u8],
    global_id: Option<[u8; 8]>,
) -> Result<Vec<u8>, String> {
    if payload.len() > u16::MAX as usize {
        return Err("XUDP payload exceeds 65535 bytes".to_string());
    }
    let mut meta = Vec::with_capacity(32 + host.len());
    meta.extend_from_slice(&session_id.to_be_bytes());
    meta.push(XUDP_STATUS_NEW);
    meta.push(XUDP_OPT_DATA);
    meta.push(XUDP_NET_UDP);
    append_xray_port_then_address(&mut meta, host, port)?;
    if let Some(gid) = global_id {
        meta.extend_from_slice(&gid);
    }
    if meta.len() > 267 {
        return Err("XUDP metadata exceeds 267 bytes".to_string());
    }
    let mut out = Vec::with_capacity(2 + meta.len() + 2 + payload.len());
    out.extend_from_slice(&(meta.len() as u16).to_be_bytes());
    out.extend_from_slice(&meta);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn encode_xudp_keep(session_id: u16, payload: &[u8]) -> Vec<u8> {
    let capped = if payload.len() > u16::MAX as usize {
        &payload[..u16::MAX as usize]
    } else {
        payload
    };
    let mut out = Vec::with_capacity(8 + capped.len());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.push(XUDP_STATUS_KEEP);
    out.push(XUDP_OPT_DATA);
    out.extend_from_slice(&(capped.len() as u16).to_be_bytes());
    out.extend_from_slice(capped);
    out
}

pub fn encode_xudp_end(session_id: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(6);
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.push(XUDP_STATUS_END);
    out.push(0x00);
    out
}

pub fn decode_xudp_packet(frame: &[u8]) -> Result<DecodedXudpPacket<'_>, String> {
    if frame.len() < 6 {
        return Err("XUDP frame shorter than 6 bytes".to_string());
    }
    let meta_len = u16::from_be_bytes([frame[0], frame[1]]) as usize;
    if !(4..=267).contains(&meta_len) {
        return Err(format!("invalid XUDP metadata length {}", meta_len));
    }
    if frame.len() < 2 + meta_len {
        return Err("XUDP metadata truncated".to_string());
    }
    let meta = &frame[2..2 + meta_len];
    let session_id = u16::from_be_bytes([meta[0], meta[1]]);
    let status = meta[2];
    let option = meta[3];
    if (option & XUDP_OPT_ERROR) != 0 {
        return Err("XUDP error option set".to_string());
    }

    let mut target = None;
    let mut global_id = None;
    match status {
        XUDP_STATUS_NEW => {
            if meta.len() < 5 {
                return Err("XUDP New metadata missing network".to_string());
            }
            let net = meta[4];
            if net != XUDP_NET_UDP && net != XUDP_NET_TCP {
                return Err(format!("unsupported XUDP network 0x{:02x}", net));
            }
            let (host, port, used) = parse_xray_port_then_address(&meta[5..])?;
            target = Some((host, port));
            let rem = &meta[5 + used..];
            if rem.len() >= 8 {
                let mut gid = [0u8; 8];
                gid.copy_from_slice(&rem[..8]);
                global_id = Some(gid);
            }
        }
        XUDP_STATUS_KEEP | XUDP_STATUS_END | XUDP_STATUS_KEEPALIVE => {
            if status == XUDP_STATUS_KEEP && meta.len() >= 9 && meta[4] == XUDP_NET_UDP {
                if let Ok((host, port, _)) = parse_xray_port_then_address(&meta[5..]) {
                    target = Some((host, port));
                }
            }
        }
        other => return Err(format!("unknown XUDP session status 0x{:02x}", other)),
    }

    let mut cursor = 2 + meta_len;
    let payload = if (option & XUDP_OPT_DATA) != 0 {
        if frame.len() < cursor + 2 {
            return Err("XUDP OptionData missing payload length".to_string());
        }
        let plen = u16::from_be_bytes([frame[cursor], frame[cursor + 1]]) as usize;
        cursor += 2;
        if frame.len() < cursor + plen {
            return Err("XUDP payload truncated".to_string());
        }
        let s = &frame[cursor..cursor + plen];
        cursor += plen;
        s
    } else {
        &[][..]
    };

    Ok(DecodedXudpPacket {
        session_id,
        status,
        option,
        target,
        global_id,
        payload,
        frame_len: cursor,
    })
}

// ============================================================================
// Genuine sing-mux Protocol & Sub-Stream Headers (smux v2 / yamux / h2mux)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SingMuxProto {
    Smux = 0,
    Yamux = 1,
    H2Mux = 2,
}

impl SingMuxProto {
    pub fn from_mux_type(s: &str) -> Option<Self> {
        match s {
            MUX_TYPE_SMUX => Some(Self::Smux),
            MUX_TYPE_YAMUX => Some(Self::Yamux),
            MUX_TYPE_H2MUX => Some(Self::H2Mux),
            _ => None,
        }
    }

    pub fn from_wire_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Smux),
            1 => Some(Self::Yamux),
            2 => Some(Self::H2Mux),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Smux => MUX_TYPE_SMUX,
            Self::Yamux => MUX_TYPE_YAMUX,
            Self::H2Mux => MUX_TYPE_H2MUX,
        }
    }
}

pub fn encode_sing_mux_stream_request_into(
    buf: &mut Vec<u8>,
    host: &str,
    port: u16,
    is_udp: bool,
) -> Result<(), String> {
    let flags: u16 = if is_udp { 0x0001 } else { 0x0000 };
    buf.extend_from_slice(&flags.to_be_bytes());
    if let Some(ip) = crate::config::parse_ip_host(host) {
        match ip {
            IpAddr::V4(v4) => {
                buf.push(0x01);
                buf.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                buf.push(0x04);
                buf.extend_from_slice(&v6.octets());
            }
        }
    } else {
        if host.is_empty() || host.len() > 253 {
            return Err("invalid sing-mux target host".to_string());
        }
        buf.push(0x03);
        buf.push(host.len() as u8);
        buf.extend_from_slice(host.as_bytes());
    }
    buf.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

#[allow(dead_code)]
pub async fn write_sing_mux_stream_request<W: AsyncWrite + Unpin>(
    w: &mut W,
    host: &str,
    port: u16,
    is_udp: bool,
) -> Result<(), String> {
    let mut buf = Vec::with_capacity(8 + host.len());
    encode_sing_mux_stream_request_into(&mut buf, host, port, is_udp)?;
    w.write_all(&buf).await.map_err(|e| e.to_string())?;
    w.flush().await.map_err(|e| e.to_string())
}

pub async fn read_sing_mux_stream_request<R: AsyncRead + Unpin>(
    r: &mut R,
) -> Result<(String, u16, bool), String> {
    let mut head = [0u8; 3];
    r.read_exact(&mut head).await.map_err(|e| e.to_string())?;
    let flags = u16::from_be_bytes([head[0], head[1]]);
    let is_udp = (flags & 0x0001) != 0;
    let host = match head[2] {
        0x01 => {
            let mut v4 = [0u8; 4];
            r.read_exact(&mut v4).await.map_err(|e| e.to_string())?;
            IpAddr::from(v4).to_string()
        }
        0x04 => {
            let mut v6 = [0u8; 16];
            r.read_exact(&mut v6).await.map_err(|e| e.to_string())?;
            IpAddr::from(v6).to_string()
        }
        0x03 => {
            let mut dlen = [0u8; 1];
            r.read_exact(&mut dlen).await.map_err(|e| e.to_string())?;
            let n = dlen[0] as usize;
            if n == 0 || n > 253 {
                return Err("invalid sing-mux domain length".to_string());
            }
            let mut dbuf = vec![0u8; n];
            r.read_exact(&mut dbuf).await.map_err(|e| e.to_string())?;
            String::from_utf8(dbuf).map_err(|_| "invalid sing-mux domain".to_string())?
        }
        other => return Err(format!("invalid sing-mux address type 0x{:02x}", other)),
    };
    let mut port_b = [0u8; 2];
    r.read_exact(&mut port_b).await.map_err(|e| e.to_string())?;
    let port = u16::from_be_bytes(port_b);
    Ok((host, port, is_udp))
}

pub async fn write_sing_mux_stream_response<W: AsyncWrite + Unpin>(
    w: &mut W,
    err_msg: Option<&str>,
) -> Result<(), String> {
    match err_msg {
        None => {
            w.write_all(&[0x00]).await.map_err(|e| e.to_string())?;
        }
        Some(msg) => {
            let mb = msg.as_bytes();
            let take = mb.len().min(1024);
            let mut out = Vec::with_capacity(3 + take);
            out.push(0x01);
            out.extend_from_slice(&(take as u16).to_be_bytes());
            out.extend_from_slice(&mb[..take]);
            w.write_all(&out).await.map_err(|e| e.to_string())?;
        }
    }
    w.flush().await.map_err(|e| e.to_string())
}

pub async fn read_sing_mux_stream_response<R: AsyncRead + Unpin>(r: &mut R) -> Result<(), String> {
    let mut status = [0u8; 1];
    r.read_exact(&mut status).await.map_err(|e| e.to_string())?;
    if status[0] == 0x00 {
        return Ok(());
    }
    let mut len_b = [0u8; 2];
    r.read_exact(&mut len_b).await.map_err(|e| e.to_string())?;
    let n = u16::from_be_bytes(len_b) as usize;
    if n > 4096 {
        return Err("sing-mux error message too long".to_string());
    }
    let mut msg = vec![0u8; n];
    if n > 0 {
        r.read_exact(&mut msg).await.map_err(|e| e.to_string())?;
    }
    Err(format!(
        "sing-mux rejected stream: {}",
        String::from_utf8_lossy(&msg)
    ))
}

// ============================================================================
// Genuine xtaci/smux v2 Wire Multiplexer
// Header: [ver:1B=2][cmd:1B][length:2B LE][stream_id:4B LE]
// cmdUPD payload (8B): [consumed:4B LE][window:4B LE]
// ============================================================================

const SMUX_VERSION: u8 = 2;
const SMUX_CMD_SYN: u8 = 0;
const SMUX_CMD_FIN: u8 = 1;
const SMUX_CMD_PSH: u8 = 2;
const SMUX_CMD_NOP: u8 = 3;
const SMUX_CMD_UPD: u8 = 4;
const SMUX_INIT_WINDOW: u32 = 16 * 1024 * 1024;
const SMUX_MAX_RECV_BUF: usize = 32 * 1024 * 1024;
const SMUX_MAX_FRAME_DATA: usize = 65520;
const H2_MAX_FRAME_SIZE: u32 = 65535;
const H2_MAX_SEND_BUF: usize = 4 * 1024 * 1024;

type SmuxFrame = (u8, u32, Bytes);
type SmuxPermitFut = Pin<
    Box<
        dyn Future<
                Output = Result<mpsc::OwnedPermit<SmuxFrame>, mpsc::error::SendError<()>>,
            > + Send,
    >,
>;

struct SmuxPeerWindow {
    sent_bytes: u32,
    peer_consumed: u32,
    peer_window: u32,
    closed: bool,
    write_waker: Option<std::task::Waker>,
}

impl SmuxPeerWindow {
    fn new() -> Self {
        Self {
            sent_bytes: 0,
            peer_consumed: 0,
            peer_window: SMUX_INIT_WINDOW,
            closed: false,
            write_waker: None,
        }
    }

    fn available(&self) -> usize {
        let inflight = self.sent_bytes.wrapping_sub(self.peer_consumed);
        self.peer_window.saturating_sub(inflight) as usize
    }
}

const SMUX_MAX_STREAMS: usize = 1024;

struct SmuxRecvState {
    chunks: VecDeque<Bytes>,
    queued_bytes: usize,
    eof: bool,
    reader_dropped: bool,
    read_waker: Option<std::task::Waker>,
}

impl SmuxRecvState {
    fn new() -> Self {
        Self {
            chunks: VecDeque::with_capacity(32),
            queued_bytes: 0,
            eof: false,
            reader_dropped: false,
            read_waker: None,
        }
    }
}

struct SmuxStreamEntry {
    recv: Arc<Mutex<SmuxRecvState>>,
    win: Arc<Mutex<SmuxPeerWindow>>,
    fin_sent: Arc<AtomicBool>,
    peer_fin: Arc<AtomicBool>,
}

pub(crate) struct SmuxSubStream {
    id: u32,
    ctrl_tx: mpsc::UnboundedSender<SmuxFrame>,
    data_tx: mpsc::Sender<SmuxFrame>,
    permit_fut: Option<SmuxPermitFut>,
    streams: Arc<Mutex<HashMap<u32, SmuxStreamEntry>>>,
    recv: Arc<Mutex<SmuxRecvState>>,
    win: Arc<Mutex<SmuxPeerWindow>>,
    cur_chunk: Bytes,
    local_consumed: u32,
    last_ack_consumed: u32,
    eof: bool,
    fin_sent: Arc<AtomicBool>,
    peer_fin: Arc<AtomicBool>,
    was_split: bool,
}

pub(crate) struct SmuxReadHalf {
    id: u32,
    ctrl_tx: mpsc::UnboundedSender<SmuxFrame>,
    streams: Arc<Mutex<HashMap<u32, SmuxStreamEntry>>>,
    recv: Arc<Mutex<SmuxRecvState>>,
    fin_sent: Arc<AtomicBool>,
    cur_chunk: Bytes,
    local_consumed: u32,
    last_ack_consumed: u32,
    eof: bool,
}

pub(crate) struct SmuxWriteHalf {
    id: u32,
    ctrl_tx: mpsc::UnboundedSender<SmuxFrame>,
    data_tx: mpsc::Sender<SmuxFrame>,
    permit_fut: Option<SmuxPermitFut>,
    streams: Arc<Mutex<HashMap<u32, SmuxStreamEntry>>>,
    win: Arc<Mutex<SmuxPeerWindow>>,
    fin_sent: Arc<AtomicBool>,
    peer_fin: Arc<AtomicBool>,
}

fn enqueue_smux_fin_ordered(
    id: u32,
    data_tx: &mpsc::Sender<SmuxFrame>,
    ctrl_tx: &mpsc::UnboundedSender<SmuxFrame>,
) {
    let fin_frame = (SMUX_CMD_FIN, id, Bytes::new());
    if let Err(mpsc::error::TrySendError::Full(frame)) = data_tx.try_send(fin_frame) {
        let _ = ctrl_tx.send(frame);
    }
}

impl Drop for SmuxReadHalf {
    fn drop(&mut self) {
        {
            let mut rg = self.recv.lock().unwrap();
            rg.reader_dropped = true;
            rg.chunks.clear();
            rg.queued_bytes = 0;
            rg.read_waker = None;
        }
        if self.fin_sent.load(Ordering::Acquire) {
            self.streams.lock().unwrap().remove(&self.id);
        }
    }
}

impl Drop for SmuxWriteHalf {
    fn drop(&mut self) {
        if !self.fin_sent.swap(true, Ordering::AcqRel) {
            enqueue_smux_fin_ordered(self.id, &self.data_tx, &self.ctrl_tx);
        }
        let reader_gone = self.recv_dropped_or_peer_fin();
        if reader_gone {
            self.streams.lock().unwrap().remove(&self.id);
        }
    }
}

impl SmuxWriteHalf {
    fn recv_dropped_or_peer_fin(&self) -> bool {
        if self.peer_fin.load(Ordering::Acquire) {
            return true;
        }
        self.streams
            .lock()
            .unwrap()
            .get(&self.id)
            .is_some_and(|e| e.recv.lock().unwrap().reader_dropped)
    }
}

impl Drop for SmuxSubStream {
    fn drop(&mut self) {
        if self.was_split {
            return;
        }
        {
            let mut rg = self.recv.lock().unwrap();
            rg.reader_dropped = true;
            rg.chunks.clear();
            rg.queued_bytes = 0;
            rg.read_waker = None;
        }
        if !self.fin_sent.swap(true, Ordering::AcqRel) {
            enqueue_smux_fin_ordered(self.id, &self.data_tx, &self.ctrl_tx);
        }
        self.streams.lock().unwrap().remove(&self.id);
    }
}

impl SmuxSubStream {
    pub(crate) fn into_split(mut self) -> (SmuxReadHalf, SmuxWriteHalf) {
        self.was_split = true;
        let permit_fut = self.permit_fut.take();
        let cur_chunk = std::mem::take(&mut self.cur_chunk);
        (
            SmuxReadHalf {
                id: self.id,
                ctrl_tx: self.ctrl_tx.clone(),
                streams: self.streams.clone(),
                recv: self.recv.clone(),
                fin_sent: self.fin_sent.clone(),
                cur_chunk,
                local_consumed: self.local_consumed,
                last_ack_consumed: self.last_ack_consumed,
                eof: self.eof,
            },
            SmuxWriteHalf {
                id: self.id,
                ctrl_tx: self.ctrl_tx.clone(),
                data_tx: self.data_tx.clone(),
                permit_fut,
                streams: self.streams.clone(),
                win: self.win.clone(),
                fin_sent: self.fin_sent.clone(),
                peer_fin: self.peer_fin.clone(),
            },
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn poll_smux_read_inner(
    id: u32,
    ctrl_tx: &mpsc::UnboundedSender<SmuxFrame>,
    recv: &Arc<Mutex<SmuxRecvState>>,
    cur_chunk: &mut Bytes,
    local_consumed: &mut u32,
    last_ack_consumed: &mut u32,
    eof: &mut bool,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    if buf.remaining() == 0 {
        return Poll::Ready(Ok(()));
    }
    let mut produced = false;
    loop {
        if !cur_chunk.is_empty() {
            let n = cur_chunk.len().min(buf.remaining());
            buf.put_slice(&cur_chunk.split_to(n));
            *local_consumed = local_consumed.wrapping_add(n as u32);
            produced = true;
            if local_consumed.wrapping_sub(*last_ack_consumed) >= (SMUX_INIT_WINDOW / 4) {
                let mut upd = [0u8; 8];
                upd[..4].copy_from_slice(&local_consumed.to_le_bytes());
                upd[4..].copy_from_slice(&SMUX_INIT_WINDOW.to_le_bytes());
                if ctrl_tx
                    .send((SMUX_CMD_UPD, id, Bytes::copy_from_slice(&upd)))
                    .is_ok()
                {
                    *last_ack_consumed = *local_consumed;
                }
            }
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
        }
        if *eof {
            return Poll::Ready(Ok(()));
        }
        let next_opt = {
            let mut g = recv.lock().unwrap();
            if let Some(ch) = g.chunks.pop_front() {
                g.queued_bytes = g.queued_bytes.saturating_sub(ch.len());
                Some(Some(ch))
            } else if g.eof {
                Some(None)
            } else {
                if !produced {
                    g.read_waker = Some(cx.waker().clone());
                }
                None
            }
        };
        match next_opt {
            Some(Some(ch)) => {
                if !ch.is_empty() {
                    *cur_chunk = ch;
                }
            }
            Some(None) => {
                *eof = true;
                return Poll::Ready(Ok(()));
            }
            None => {
                if produced {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Pending;
            }
        }
    }
}

fn poll_smux_write_inner(
    id: u32,
    data_tx: &mpsc::Sender<SmuxFrame>,
    permit_fut: &mut Option<SmuxPermitFut>,
    win: &Arc<Mutex<SmuxPeerWindow>>,
    fin_sent: &Arc<AtomicBool>,
    cx: &mut Context<'_>,
    buf: &[u8],
) -> Poll<io::Result<usize>> {
    if buf.is_empty() {
        return Poll::Ready(Ok(0));
    }
    if fin_sent.load(Ordering::Acquire) {
        return Poll::Ready(Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "smux stream closed",
        )));
    }

    loop {
        if let Some(ref mut fut) = permit_fut {
            match fut.as_mut().poll(cx) {
                Poll::Ready(Ok(permit)) => {
                    *permit_fut = None;
                    let chunk_cap = {
                        let mut g = win.lock().unwrap();
                        if g.closed {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "smux peer closed stream",
                            )));
                        }
                        let avail = g.available();
                        if avail == 0 {
                            g.write_waker = Some(cx.waker().clone());
                            return Poll::Pending;
                        }
                        let c = avail.min(SMUX_MAX_FRAME_DATA).min(buf.len());
                        g.sent_bytes = g.sent_bytes.wrapping_add(c as u32);
                        c
                    };
                    permit.send((
                        SMUX_CMD_PSH,
                        id,
                        Bytes::copy_from_slice(&buf[..chunk_cap]),
                    ));
                    return Poll::Ready(Ok(chunk_cap));
                }
                Poll::Ready(Err(_)) => {
                    *permit_fut = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "smux session closed",
                    )));
                }
                Poll::Pending => return Poll::Pending,
            }
        }

        match data_tx.try_reserve() {
            Ok(permit) => {
                let chunk_cap = {
                    let mut g = win.lock().unwrap();
                    if g.closed {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "smux peer closed stream",
                        )));
                    }
                    let avail = g.available();
                    if avail == 0 {
                        g.write_waker = Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                    let c = avail.min(SMUX_MAX_FRAME_DATA).min(buf.len());
                    g.sent_bytes = g.sent_bytes.wrapping_add(c as u32);
                    c
                };
                permit.send((
                    SMUX_CMD_PSH,
                    id,
                    Bytes::copy_from_slice(&buf[..chunk_cap]),
                ));
                return Poll::Ready(Ok(chunk_cap));
            }
            Err(mpsc::error::TrySendError::Full(())) => {
                *permit_fut = Some(Box::pin(data_tx.clone().reserve_owned()));
            }
            Err(mpsc::error::TrySendError::Closed(())) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "smux session closed",
                )));
            }
        }
    }
}

fn poll_smux_shutdown_inner(
    id: u32,
    data_tx: &mpsc::Sender<SmuxFrame>,
    permit_fut: &mut Option<SmuxPermitFut>,
    streams: &Arc<Mutex<HashMap<u32, SmuxStreamEntry>>>,
    fin_sent: &Arc<AtomicBool>,
    peer_fin: &Arc<AtomicBool>,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    if fin_sent.load(Ordering::Acquire) {
        return Poll::Ready(Ok(()));
    }
    if let Some(ref mut fut) = permit_fut {
        match fut.as_mut().poll(cx) {
            Poll::Ready(_) => {
                *permit_fut = None;
            }
            Poll::Pending => return Poll::Pending,
        }
    }
    match data_tx.try_send((SMUX_CMD_FIN, id, Bytes::new())) {
        Ok(()) => {
            fin_sent.store(true, Ordering::Release);
            if peer_fin.load(Ordering::Acquire) {
                streams.lock().unwrap().remove(&id);
            }
            Poll::Ready(Ok(()))
        }
        Err(mpsc::error::TrySendError::Full(_)) => {
            *permit_fut = Some(Box::pin(data_tx.clone().reserve_owned()));
            if let Some(ref mut fut) = permit_fut {
                if let Poll::Ready(Ok(permit)) = fut.as_mut().poll(cx) {
                    *permit_fut = None;
                    permit.send((SMUX_CMD_FIN, id, Bytes::new()));
                    fin_sent.store(true, Ordering::Release);
                    if peer_fin.load(Ordering::Acquire) {
                        streams.lock().unwrap().remove(&id);
                    }
                    return Poll::Ready(Ok(()));
                }
            }
            Poll::Pending
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            fin_sent.store(true, Ordering::Release);
            Poll::Ready(Ok(()))
        }
    }
}

impl AsyncRead for SmuxReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_smux_read_inner(
            this.id,
            &this.ctrl_tx,
            &this.recv,
            &mut this.cur_chunk,
            &mut this.local_consumed,
            &mut this.last_ack_consumed,
            &mut this.eof,
            cx,
            buf,
        )
    }
}

impl AsyncWrite for SmuxWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        poll_smux_write_inner(
            this.id,
            &this.data_tx,
            &mut this.permit_fut,
            &this.win,
            &this.fin_sent,
            cx,
            buf,
        )
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_smux_shutdown_inner(
            this.id,
            &this.data_tx,
            &mut this.permit_fut,
            &this.streams,
            &this.fin_sent,
            &this.peer_fin,
            cx,
        )
    }
}

impl AsyncRead for SmuxSubStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_smux_read_inner(
            this.id,
            &this.ctrl_tx,
            &this.recv,
            &mut this.cur_chunk,
            &mut this.local_consumed,
            &mut this.last_ack_consumed,
            &mut this.eof,
            cx,
            buf,
        )
    }
}

impl AsyncWrite for SmuxSubStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        poll_smux_write_inner(
            this.id,
            &this.data_tx,
            &mut this.permit_fut,
            &this.win,
            &this.fin_sent,
            cx,
            buf,
        )
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_smux_shutdown_inner(
            this.id,
            &this.data_tx,
            &mut this.permit_fut,
            &this.streams,
            &this.fin_sent,
            &this.peer_fin,
            cx,
        )
    }
}

fn build_smux_substream(
    id: u32,
    ctrl_tx: mpsc::UnboundedSender<SmuxFrame>,
    data_tx: mpsc::Sender<SmuxFrame>,
    streams: &Arc<Mutex<HashMap<u32, SmuxStreamEntry>>>,
    send_syn_first: bool,
) -> Result<BoxStream, String> {
    let recv = Arc::new(Mutex::new(SmuxRecvState::new()));
    let win = Arc::new(Mutex::new(SmuxPeerWindow::new()));
    let fin_sent = Arc::new(AtomicBool::new(false));
    let peer_fin = Arc::new(AtomicBool::new(false));
    streams.lock().unwrap().insert(
        id,
        SmuxStreamEntry {
            recv: recv.clone(),
            win: win.clone(),
            fin_sent: fin_sent.clone(),
            peer_fin: peer_fin.clone(),
        },
    );
    if send_syn_first && ctrl_tx.send((SMUX_CMD_SYN, id, Bytes::new())).is_err() {
        streams.lock().unwrap().remove(&id);
        return Err("smux SYN channel closed".to_string());
    }
    let mut init_upd = [0u8; 8];
    init_upd[..4].copy_from_slice(&0u32.to_le_bytes());
    init_upd[4..].copy_from_slice(&SMUX_INIT_WINDOW.to_le_bytes());
    let _ = ctrl_tx.send((SMUX_CMD_UPD, id, Bytes::copy_from_slice(&init_upd)));
    Ok(Box::new(SmuxSubStream {
        id,
        ctrl_tx,
        data_tx,
        permit_fut: None,
        streams: streams.clone(),
        recv,
        win,
        cur_chunk: Bytes::new(),
        local_consumed: 0,
        last_ack_consumed: 0,
        eof: false,
        fin_sent,
        peer_fin,
        was_split: false,
    }))
}

fn append_smux_frame(batch: &mut Vec<u8>, (cmd, sid, payload): SmuxFrame) {
    batch.push(SMUX_VERSION);
    batch.push(cmd);
    batch.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    batch.extend_from_slice(&sid.to_le_bytes());
    batch.extend_from_slice(&payload);
}

fn random_smux_nop_payload() -> Bytes {
    let mut rnd = [0u8; 96];
    rand::rng().fill_bytes(&mut rnd);
    let len = 16 + ((rnd[0] as usize) % 81); // 16..=96 bytes -> 24..=104B plain (>= 26B H2 min!)
    Bytes::copy_from_slice(&rnd[..len])
}

fn sample_smux_ka_delay() -> Duration {
    let mut b = [0u8; 2];
    rand::rng().fill_bytes(&mut b);
    Duration::from_millis(8500 + (u16::from_le_bytes(b) as u64 % 6000))
}

type SmuxEngineParts = (
    mpsc::UnboundedSender<SmuxFrame>,
    mpsc::Sender<SmuxFrame>,
    Arc<Mutex<HashMap<u32, SmuxStreamEntry>>>,
    Arc<AtomicBool>,
);

fn spawn_smux_engine(
    stream: BoxStream,
    accept_tx: Option<mpsc::Sender<BoxStream>>,
) -> SmuxEngineParts {
    let (mut rd, mut wr) = super::split_box_stream(stream);
    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<SmuxFrame>();
    let (data_tx, mut data_rx) = mpsc::channel::<SmuxFrame>(1024);
    let streams: Arc<Mutex<HashMap<u32, SmuxStreamEntry>>> = Arc::new(Mutex::new(HashMap::new()));
    let closed = Arc::new(AtomicBool::new(false));

    let closed_w = closed.clone();
    let streams_w = streams.clone();
    let write_task = tokio::spawn(async move {
        let mut batch = Vec::with_capacity(65536 + 1024);
        let mut deferred_fins: Vec<SmuxFrame> = Vec::new();
        loop {
            let (from_ctrl, first) = tokio::select! {
                biased;
                c = ctrl_rx.recv() => (true, c),
                d = data_rx.recv() => (false, d),
            };
            let Some(frame) = first else {
                break;
            };
            batch.clear();
            if from_ctrl && frame.0 == SMUX_CMD_FIN {
                deferred_fins.push(frame);
            } else {
                append_smux_frame(&mut batch, frame);
            }
            while batch.len() < 32768 {
                if let Ok(cf) = ctrl_rx.try_recv() {
                    if cf.0 == SMUX_CMD_FIN {
                        deferred_fins.push(cf);
                    } else {
                        append_smux_frame(&mut batch, cf);
                    }
                } else if let Ok(df) = data_rx.try_recv() {
                    append_smux_frame(&mut batch, df);
                } else {
                    break;
                }
            }
            while let Ok(cf) = ctrl_rx.try_recv() {
                if cf.0 == SMUX_CMD_FIN {
                    deferred_fins.push(cf);
                } else {
                    append_smux_frame(&mut batch, cf);
                    if batch.len() >= 98304 {
                        break;
                    }
                }
            }
            if !deferred_fins.is_empty() {
                let mut flush_err = false;
                while let Ok(df) = data_rx.try_recv() {
                    append_smux_frame(&mut batch, df);
                    if batch.len() >= 65536 {
                        if wr.write_all(&batch).await.is_err() || wr.flush().await.is_err() {
                            flush_err = true;
                            break;
                        }
                        batch.clear();
                    }
                }
                if flush_err {
                    break;
                }
                for fin in deferred_fins.drain(..) {
                    append_smux_frame(&mut batch, fin);
                }
            }
            if !batch.is_empty()
                && (wr.write_all(&batch).await.is_err() || wr.flush().await.is_err())
            {
                break;
            }
        }
        closed_w.store(true, Ordering::Relaxed);
        let entries: Vec<SmuxStreamEntry> =
            streams_w.lock().unwrap().drain().map(|(_, v)| v).collect();
        for e in entries {
            let wk = {
                let mut g = e.win.lock().unwrap();
                g.closed = true;
                g.write_waker.take()
            };
            if let Some(w) = wk {
                w.wake();
            }
            let rwk = {
                let mut rg = e.recv.lock().unwrap();
                rg.eof = true;
                rg.read_waker.take()
            };
            if let Some(w) = rwk {
                w.wake();
            }
        }
        let _ = wr.shutdown().await;
    });

    let ctrl_keep = ctrl_tx.clone();
    let closed_ka = closed.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(sample_smux_ka_delay()).await;
            if closed_ka.load(Ordering::Relaxed)
                || ctrl_keep
                    .send((SMUX_CMD_NOP, 0, random_smux_nop_payload()))
                    .is_err()
            {
                break;
            }
        }
    });

    let ctrl_r = ctrl_tx.clone();
    let data_r = data_tx.clone();
    let streams_r = streams.clone();
    let closed_r = closed.clone();
    let write_abort = write_task.abort_handle();
    tokio::spawn(async move {
        let mut rx_buf = BytesMut::with_capacity(131072);
        let idle_sleep = tokio::time::sleep(Duration::from_secs(75));
        tokio::pin!(idle_sleep);

        'read_loop: loop {
            while rx_buf.len() >= 8 {
                let ver = rx_buf[0];
                let cmd = rx_buf[1];
                let flen = u16::from_le_bytes([rx_buf[2], rx_buf[3]]) as usize;
                let sid = u32::from_le_bytes([rx_buf[4], rx_buf[5], rx_buf[6], rx_buf[7]]);
                if ver != SMUX_VERSION {
                    break 'read_loop;
                }
                if rx_buf.len() < 8 + flen {
                    break;
                }
                let _ = rx_buf.split_to(8);
                let body = rx_buf.split_to(flen).freeze();

                match cmd {
                    SMUX_CMD_SYN => {
                        if let Some(ref acc) = accept_tx {
                            let reject = {
                                let g = streams_r.lock().unwrap();
                                if sid == 0 || g.contains_key(&sid) {
                                    Some(false)
                                } else if g.len() >= SMUX_MAX_STREAMS {
                                    Some(true)
                                } else {
                                    None
                                }
                            };
                            match reject {
                                Some(send_fin) => {
                                    if send_fin {
                                        let _ = ctrl_r.send((SMUX_CMD_FIN, sid, Bytes::new()));
                                    }
                                }
                                None => {
                                    if let Ok(sub) = build_smux_substream(
                                        sid,
                                        ctrl_r.clone(),
                                        data_r.clone(),
                                        &streams_r,
                                        false,
                                    ) {
                                        if acc.send(sub).await.is_err() {
                                            break 'read_loop;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    SMUX_CMD_PSH => {
                        if !body.is_empty() {
                            let recv_opt =
                                streams_r.lock().unwrap().get(&sid).map(|e| e.recv.clone());
                            if let Some(recv_arc) = recv_opt {
                                let mut overflow = false;
                                let wk = {
                                    let mut rg = recv_arc.lock().unwrap();
                                    if rg.reader_dropped {
                                        None
                                    } else if rg.queued_bytes.saturating_add(body.len())
                                        > SMUX_MAX_RECV_BUF
                                    {
                                        rg.eof = true;
                                        overflow = true;
                                        rg.read_waker.take()
                                    } else {
                                        rg.queued_bytes += body.len();
                                        rg.chunks.push_back(body);
                                        rg.read_waker.take()
                                    }
                                };
                                if let Some(w) = wk {
                                    w.wake();
                                }
                                if overflow {
                                    streams_r.lock().unwrap().remove(&sid);
                                    let _ = ctrl_r.send((SMUX_CMD_FIN, sid, Bytes::new()));
                                }
                            }
                        }
                    }
                    SMUX_CMD_FIN => {
                        let recv_opt = {
                            let mut g = streams_r.lock().unwrap();
                            let mut remove_now = false;
                            let r = g.get(&sid).map(|e| {
                                e.peer_fin.store(true, Ordering::Release);
                                remove_now = e.fin_sent.load(Ordering::Acquire);
                                e.recv.clone()
                            });
                            if remove_now {
                                g.remove(&sid);
                            }
                            r
                        };
                        if let Some(recv_arc) = recv_opt {
                            let wk = {
                                let mut rg = recv_arc.lock().unwrap();
                                rg.eof = true;
                                rg.read_waker.take()
                            };
                            if let Some(w) = wk {
                                w.wake();
                            }
                        }
                    }
                    SMUX_CMD_UPD => {
                        if body.len() == 8 {
                            let consumed = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                            let window = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
                            let win_opt =
                                streams_r.lock().unwrap().get(&sid).map(|e| e.win.clone());
                            if let Some(w) = win_opt {
                                let wk = {
                                    let mut g = w.lock().unwrap();
                                    g.peer_consumed = consumed;
                                    g.peer_window = window.max(1024);
                                    g.write_waker.take()
                                };
                                if let Some(waker) = wk {
                                    waker.wake();
                                }
                            }
                        }
                    }
                    SMUX_CMD_NOP => {}
                    _ => break 'read_loop,
                }
            }

            if rx_buf.capacity() - rx_buf.len() < 32768 {
                rx_buf.reserve(65536);
            }
            idle_sleep
                .as_mut()
                .reset(tokio::time::Instant::now() + Duration::from_secs(75));
            let read_res = std::future::poll_fn(|cx| {
                match tokio_util::io::poll_read_buf(Pin::new(&mut rd), cx, &mut rx_buf) {
                    Poll::Ready(r) => Poll::Ready(Some(r)),
                    Poll::Pending => match idle_sleep.as_mut().poll(cx) {
                        Poll::Ready(()) => Poll::Ready(None),
                        Poll::Pending => Poll::Pending,
                    },
                }
            })
            .await;

            match read_res {
                Some(Ok(0)) | Some(Err(_)) | None => break,
                Some(Ok(_)) => {}
            }
        }
        closed_r.store(true, Ordering::Relaxed);
        write_abort.abort();
        let entries: Vec<SmuxStreamEntry> =
            streams_r.lock().unwrap().drain().map(|(_, v)| v).collect();
        for e in entries {
            let wk = {
                let mut g = e.win.lock().unwrap();
                g.closed = true;
                g.write_waker.take()
            };
            if let Some(w) = wk {
                w.wake();
            }
            let rwk = {
                let mut rg = e.recv.lock().unwrap();
                rg.eof = true;
                rg.read_waker.take()
            };
            if let Some(w) = rwk {
                w.wake();
            }
        }
    });

    (ctrl_tx, data_tx, streams, closed)
}

// ============================================================================
// Direct Zero-Duplex HTTP/2 Stream (shared by h2mux & XHTTP H2)
// ============================================================================

enum H2RxState {
    PendingResp(h2::client::ResponseFuture),
    Body(h2::RecvStream),
    Eof,
}

pub(crate) struct H2DirectStream {
    rx_state: H2RxState,
    cur_chunk: Bytes,
    send: Option<h2::SendStream<Bytes>>,
    end_sent: bool,
    keep: Option<Arc<dyn Send + Sync>>,
}

pub(crate) struct H2DirectReadHalf {
    rx_state: H2RxState,
    cur_chunk: Bytes,
    _keep: Option<Arc<dyn Send + Sync>>,
}

pub(crate) struct H2DirectWriteHalf {
    send: Option<h2::SendStream<Bytes>>,
    end_sent: bool,
    _keep: Option<Arc<dyn Send + Sync>>,
}

impl Drop for H2DirectStream {
    fn drop(&mut self) {
        if !self.end_sent {
            if let Some(ref mut s) = self.send {
                let _ = s.send_data(Bytes::new(), true);
            }
        }
    }
}

impl Drop for H2DirectWriteHalf {
    fn drop(&mut self) {
        if !self.end_sent {
            if let Some(ref mut s) = self.send {
                let _ = s.send_data(Bytes::new(), true);
            }
        }
    }
}

impl H2DirectStream {
    pub(crate) fn from_parts(
        recv: h2::RecvStream,
        send: h2::SendStream<Bytes>,
        keep: Option<Arc<dyn Send + Sync>>,
    ) -> Self {
        Self {
            rx_state: H2RxState::Body(recv),
            cur_chunk: Bytes::new(),
            send: Some(send),
            end_sent: false,
            keep,
        }
    }

    pub(crate) fn from_client_pending(
        resp_fut: h2::client::ResponseFuture,
        send: h2::SendStream<Bytes>,
        keep: Option<Arc<dyn Send + Sync>>,
    ) -> Self {
        Self {
            rx_state: H2RxState::PendingResp(resp_fut),
            cur_chunk: Bytes::new(),
            send: Some(send),
            end_sent: false,
            keep,
        }
    }

    pub(crate) fn into_split(mut self) -> (H2DirectReadHalf, H2DirectWriteHalf) {
        let rx_state = std::mem::replace(&mut self.rx_state, H2RxState::Eof);
        let cur_chunk = std::mem::take(&mut self.cur_chunk);
        let send = self.send.take();
        let end_sent = std::mem::replace(&mut self.end_sent, true);
        let keep = self.keep.take();
        (
            H2DirectReadHalf {
                rx_state,
                cur_chunk,
                _keep: keep.clone(),
            },
            H2DirectWriteHalf {
                send,
                end_sent,
                _keep: keep,
            },
        )
    }
}

fn poll_h2_read_inner(
    rx_state: &mut H2RxState,
    cur_chunk: &mut Bytes,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    if buf.remaining() == 0 {
        return Poll::Ready(Ok(()));
    }
    let mut produced = false;
    loop {
        if !cur_chunk.is_empty() {
            let n = cur_chunk.len().min(buf.remaining());
            buf.put_slice(&cur_chunk.split_to(n));
            produced = true;
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
        }
        match rx_state {
            H2RxState::Eof => return Poll::Ready(Ok(())),
            H2RxState::PendingResp(fut) => match Pin::new(fut).poll(cx) {
                Poll::Ready(Ok(resp)) => {
                    if resp.status().as_u16() != 200 {
                        *rx_state = H2RxState::Eof;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            format!("HTTP/2 stream rejected with status {}", resp.status()),
                        )));
                    }
                    *rx_state = H2RxState::Body(resp.into_body());
                }
                Poll::Ready(Err(e)) => {
                    *rx_state = H2RxState::Eof;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        e.to_string(),
                    )));
                }
                Poll::Pending => {
                    if produced {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                }
            },
            H2RxState::Body(recv) => match recv.poll_data(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    let _ = recv.flow_control().release_capacity(chunk.len());
                    if !chunk.is_empty() {
                        *cur_chunk = chunk;
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    *rx_state = H2RxState::Eof;
                    if produced {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        e.to_string(),
                    )));
                }
                Poll::Ready(None) => {
                    *rx_state = H2RxState::Eof;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => {
                    if produced {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                }
            },
        }
    }
}

fn poll_h2_write_inner(
    send_opt: &mut Option<h2::SendStream<Bytes>>,
    end_sent: &bool,
    cx: &mut Context<'_>,
    buf: &[u8],
) -> Poll<io::Result<usize>> {
    if buf.is_empty() {
        return Poll::Ready(Ok(0));
    }
    if *end_sent {
        return Poll::Ready(Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "HTTP/2 stream already shut down",
        )));
    }
    let Some(ref mut send) = send_opt else {
        return Poll::Ready(Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "HTTP/2 stream closed",
        )));
    };
    let want = buf.len().min(65535);
    if send.capacity() == 0 {
        send.reserve_capacity(want);
        match send.poll_capacity(cx) {
            Poll::Ready(Some(Ok(0))) | Poll::Pending => return Poll::Pending,
            Poll::Ready(Some(Ok(_))) => {}
            Poll::Ready(Some(Err(e))) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    e.to_string(),
                )));
            }
            Poll::Ready(None) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "HTTP/2 send stream closed",
                )));
            }
        }
    }
    let cap = send.capacity().min(buf.len()).min(65535);
    if cap == 0 {
        return Poll::Pending;
    }
    send.send_data(Bytes::copy_from_slice(&buf[..cap]), false)
        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
    Poll::Ready(Ok(cap))
}

fn poll_h2_shutdown_inner(
    send_opt: &mut Option<h2::SendStream<Bytes>>,
    end_sent: &mut bool,
) -> Poll<io::Result<()>> {
    if !*end_sent {
        *end_sent = true;
        if let Some(ref mut send) = send_opt {
            let _ = send.send_data(Bytes::new(), true);
        }
    }
    Poll::Ready(Ok(()))
}

impl AsyncRead for H2DirectStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_h2_read_inner(&mut this.rx_state, &mut this.cur_chunk, cx, buf)
    }
}

impl AsyncWrite for H2DirectStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        poll_h2_write_inner(&mut this.send, &this.end_sent, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_h2_shutdown_inner(&mut this.send, &mut this.end_sent)
    }
}

impl AsyncRead for H2DirectReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_h2_read_inner(&mut this.rx_state, &mut this.cur_chunk, cx, buf)
    }
}

impl AsyncWrite for H2DirectWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        poll_h2_write_inner(&mut this.send, &this.end_sent, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_h2_shutdown_inner(&mut this.send, &mut this.end_sent)
    }
}

fn wrap_h2mux_stream(recv: h2::RecvStream, send: h2::SendStream<Bytes>) -> BoxStream {
    Box::new(H2DirectStream::from_parts(recv, send, None))
}

fn wrap_h2mux_client_stream(
    resp_fut: h2::client::ResponseFuture,
    send: h2::SendStream<Bytes>,
) -> BoxStream {
    Box::new(H2DirectStream::from_client_pending(resp_fut, send, None))
}

pub(crate) fn spawn_h2_ping_keepalive(
    mut ping_pong: h2::PingPong,
    dead: Arc<AtomicBool>,
    period_secs: Option<u64>,
    last_rx_ms: Option<Arc<AtomicU64>>,
) {
    tokio::spawn(async move {
        loop {
            let idle_target = match period_secs {
                Some(s) if s > 0 => Duration::from_secs(s.clamp(5, 3600)),
                _ => {
                    let mut b = [0u8; 2];
                    rand::rng().fill_bytes(&mut b);
                    Duration::from_millis(45_000 + (u16::from_le_bytes(b) as u64 % 30_001))
                }
            };
            let target_ms = idle_target.as_millis() as u64;
            if let Some(ref rx_ts) = last_rx_ms {
                let elapsed = super::mono_now_ms().saturating_sub(rx_ts.load(Ordering::Relaxed));
                if elapsed < target_ms {
                    tokio::time::sleep(Duration::from_millis(target_ms - elapsed)).await;
                    if dead.load(Ordering::Relaxed) {
                        break;
                    }
                    let recheck =
                        super::mono_now_ms().saturating_sub(rx_ts.load(Ordering::Relaxed));
                    if recheck < target_ms {
                        continue;
                    }
                }
            } else {
                tokio::time::sleep(idle_target).await;
            }
            if dead.load(Ordering::Relaxed) {
                break;
            }
            match tokio::time::timeout(Duration::from_secs(15), ping_pong.ping(h2::Ping::opaque()))
                .await
            {
                Ok(Ok(_)) => {
                    if let Some(ref rx_ts) = last_rx_ms {
                        rx_ts.store(super::mono_now_ms(), Ordering::Relaxed);
                    }
                }
                _ => {
                    dead.store(true, Ordering::Relaxed);
                    break;
                }
            }
        }
    });
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SingMuxRespState {
    PendingStatus,
    Established,
}

pub struct MuxStreamGuard {
    active: Arc<AtomicUsize>,
    idle_waker: Arc<futures_util::task::AtomicWaker>,
}

impl Drop for MuxStreamGuard {
    fn drop(&mut self) {
        if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.idle_waker.wake();
        }
    }
}

/// 0-RTT sing-mux stream wrapper: lets the gateway immediately write visitor bytes right
/// behind `sing_mux_stream_request` in Flight 1, while stripping the 1-byte `0x00` status
/// (or surfacing `[0x01][u16 len][err]`) lazily on the first `poll_read`.
pub(crate) struct DeferredSingMuxStream {
    inner: BoxStream,
    state: SingMuxRespState,
    hdr_buf: Vec<u8>,
    _guard: MuxStreamGuard,
}

pub(crate) struct DeferredSingMuxReadHalf {
    inner: super::BoxRead,
    state: SingMuxRespState,
    hdr_buf: Vec<u8>,
    _guard: Arc<MuxStreamGuard>,
}

pub(crate) struct DeferredSingMuxWriteHalf {
    inner: super::BoxWrite,
    _guard: Arc<MuxStreamGuard>,
}

impl DeferredSingMuxStream {
    pub(crate) fn into_split(self) -> (DeferredSingMuxReadHalf, DeferredSingMuxWriteHalf) {
        let (r, w) = super::split_box_stream(self.inner);
        let g = Arc::new(self._guard);
        (
            DeferredSingMuxReadHalf {
                inner: r,
                state: self.state,
                hdr_buf: self.hdr_buf,
                _guard: g.clone(),
            },
            DeferredSingMuxWriteHalf {
                inner: w,
                _guard: g,
            },
        )
    }
}

fn poll_deferred_sing_mux_read(
    inner: &mut (dyn AsyncRead + Unpin + Send),
    state: &mut SingMuxRespState,
    hdr_buf: &mut Vec<u8>,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    if *state == SingMuxRespState::Established {
        if !hdr_buf.is_empty() {
            let n = hdr_buf.len().min(buf.remaining());
            buf.put_slice(&hdr_buf[..n]);
            hdr_buf.drain(..n);
            return Poll::Ready(Ok(()));
        }
        return Pin::new(inner).poll_read(cx, buf);
    }

    loop {
        if !hdr_buf.is_empty() {
            if hdr_buf[0] == 0x00 {
                hdr_buf.drain(..1);
                *state = SingMuxRespState::Established;
                if !hdr_buf.is_empty() && buf.remaining() > 0 {
                    let n = hdr_buf.len().min(buf.remaining());
                    buf.put_slice(&hdr_buf[..n]);
                    hdr_buf.drain(..n);
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(inner).poll_read(cx, buf);
            }
            if hdr_buf.len() >= 3 {
                let msg_len = u16::from_be_bytes([hdr_buf[1], hdr_buf[2]]) as usize;
                if msg_len > 4096 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "sing-mux error message too long",
                    )));
                }
                if hdr_buf.len() >= 3 + msg_len {
                    let msg = String::from_utf8_lossy(&hdr_buf[3..3 + msg_len]).to_string();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        format!("sing-mux rejected stream: {}", msg),
                    )));
                }
            }
        }

        let mut tmp = [0u8; 4096];
        let mut rbuf = ReadBuf::new(&mut tmp);
        match Pin::new(&mut *inner).poll_read(cx, &mut rbuf) {
            Poll::Ready(Ok(())) => {
                let filled = rbuf.filled();
                if filled.is_empty() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "sing-mux closed before stream response",
                    )));
                }
                hdr_buf.extend_from_slice(filled);
            }
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
    }
}

impl AsyncRead for DeferredSingMuxReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_deferred_sing_mux_read(
            &mut *this.inner,
            &mut this.state,
            &mut this.hdr_buf,
            cx,
            buf,
        )
    }
}

impl AsyncWrite for DeferredSingMuxWriteHalf {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncRead for DeferredSingMuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_deferred_sing_mux_read(
            &mut *this.inner,
            &mut this.state,
            &mut this.hdr_buf,
            cx,
            buf,
        )
    }
}

impl AsyncWrite for DeferredSingMuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ============================================================================
// Unified SingMuxOpener (Gateway) & Responder (Client)
// ============================================================================

enum SingMuxOpenerInner {
    Smux {
        ctrl_tx: mpsc::UnboundedSender<SmuxFrame>,
        data_tx: mpsc::Sender<SmuxFrame>,
        streams: Arc<Mutex<HashMap<u32, SmuxStreamEntry>>>,
        next_id: AtomicU32,
        closed: Arc<AtomicBool>,
    },
    Yamux {
        open_tx: mpsc::Sender<oneshot::Sender<Result<BoxStream, String>>>,
        closed: Arc<AtomicBool>,
    },
    H2Mux {
        sender: tokio::sync::Mutex<h2::client::SendRequest<Bytes>>,
        closed: Arc<AtomicBool>,
    },
}

pub struct SingMuxOpener {
    pub proto: SingMuxProto,
    pub active_streams: Arc<AtomicUsize>,
    pub last_data_ms: AtomicU64,
    idle_waker: Arc<futures_util::task::AtomicWaker>,
    inner: SingMuxOpenerInner,
}

impl SingMuxOpener {
    pub async fn new(stream: BoxStream, proto: SingMuxProto) -> Result<Arc<Self>, String> {
        let active_streams = Arc::new(AtomicUsize::new(0));
        let idle_waker = Arc::new(futures_util::task::AtomicWaker::new());
        let inner = match proto {
            SingMuxProto::Smux => {
                let (ctrl_tx, data_tx, streams, closed) = spawn_smux_engine(stream, None);
                SingMuxOpenerInner::Smux {
                    ctrl_tx,
                    data_tx,
                    streams,
                    next_id: AtomicU32::new(1),
                    closed,
                }
            }
            SingMuxProto::Yamux => {
                let mut cfg = yamux::Config::default();
                cfg.set_read_after_close(true);
                cfg.set_split_send_size(64 * 1024);
                let mut conn =
                    yamux::Connection::new(stream.compat(), cfg, yamux::Mode::Client);
                let (open_tx, mut open_rx) =
                    mpsc::channel::<oneshot::Sender<Result<BoxStream, String>>>(256);
                let closed = Arc::new(AtomicBool::new(false));
                let closed_c = closed.clone();
                let active_c = active_streams.clone();
                let idle_waker_c = idle_waker.clone();
                tokio::spawn(async move {
                    let mut pending_req: Option<oneshot::Sender<Result<BoxStream, String>>> = None;
                    let mut open_closed = false;
                    let mut closing = false;
                    let _ = std::future::poll_fn(|cx| -> Poll<()> {
                        idle_waker_c.register(cx.waker());
                        if closing {
                            return conn.poll_close(cx).map(|_| ());
                        }
                        loop {
                            let mut progressed = false;
                            if !open_closed {
                                loop {
                                    if pending_req.is_none() {
                                        match open_rx.poll_recv(cx) {
                                            Poll::Ready(Some(req)) => pending_req = Some(req),
                                            Poll::Ready(None) => {
                                                open_closed = true;
                                                break;
                                            }
                                            Poll::Pending => break,
                                        }
                                    }
                                    if let Some(reply) = pending_req.take() {
                                        match conn.poll_new_outbound(cx) {
                                            Poll::Ready(Ok(s)) => {
                                                progressed = true;
                                                let _ = reply.send(Ok(Box::new(s.compat())));
                                            }
                                            Poll::Ready(Err(e)) => {
                                                let _ = reply.send(Err(e.to_string()));
                                                return Poll::Ready(());
                                            }
                                            Poll::Pending => {
                                                pending_req = Some(reply);
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            loop {
                                match conn.poll_next_inbound(cx) {
                                    Poll::Ready(Some(Ok(_unexpected))) => {
                                        progressed = true;
                                        continue;
                                    }
                                    Poll::Ready(Some(Err(_))) | Poll::Ready(None) => {
                                        return Poll::Ready(());
                                    }
                                    Poll::Pending => break,
                                }
                            }
                            if !progressed {
                                break;
                            }
                        }
                        if open_closed && active_c.load(Ordering::Acquire) == 0 {
                            closing = true;
                            return conn.poll_close(cx).map(|_| ());
                        }
                        Poll::Pending
                    })
                    .await;
                    closed_c.store(true, Ordering::Relaxed);
                });
                SingMuxOpenerInner::Yamux { open_tx, closed }
            }
            SingMuxProto::H2Mux => {
                let mut builder = h2::client::Builder::new();
                builder
                    .initial_window_size(16 * 1024 * 1024)
                    .initial_connection_window_size(64 * 1024 * 1024)
                    .max_frame_size(H2_MAX_FRAME_SIZE)
                    .max_send_buffer_size(H2_MAX_SEND_BUF);
                let (sender, mut h2_conn) =
                    tokio::time::timeout(Duration::from_secs(10), builder.handshake(stream))
                        .await
                        .map_err(|_| "h2mux handshake timeout".to_string())?
                        .map_err(|e| format!("h2mux handshake: {}", e))?;
                let closed = Arc::new(AtomicBool::new(false));
                if let Some(ping_pong) = h2_conn.ping_pong() {
                    spawn_h2_ping_keepalive(ping_pong, closed.clone(), None, None);
                }
                let closed_c = closed.clone();
                tokio::spawn(async move {
                    let _ = h2_conn.await;
                    closed_c.store(true, Ordering::Relaxed);
                });
                SingMuxOpenerInner::H2Mux {
                    sender: tokio::sync::Mutex::new(sender),
                    closed,
                }
            }
        };
        Ok(Arc::new(Self {
            proto,
            active_streams,
            last_data_ms: AtomicU64::new(0),
            idle_waker,
            inner,
        }))
    }

    pub fn is_closed(&self) -> bool {
        match &self.inner {
            SingMuxOpenerInner::Smux {
                closed, data_tx, ..
            } => closed.load(Ordering::Relaxed) || data_tx.is_closed(),
            SingMuxOpenerInner::Yamux { closed, open_tx } => {
                closed.load(Ordering::Relaxed) || open_tx.is_closed()
            }
            SingMuxOpenerInner::H2Mux { closed, .. } => closed.load(Ordering::Relaxed),
        }
    }

    async fn open_raw_substream(&self) -> Result<BoxStream, String> {
        match &self.inner {
            SingMuxOpenerInner::Smux {
                ctrl_tx,
                data_tx,
                streams,
                next_id,
                closed,
            } => {
                if closed.load(Ordering::Relaxed) {
                    return Err("smux session closed".to_string());
                }
                let sid = next_id.fetch_add(2, Ordering::Relaxed);
                build_smux_substream(sid, ctrl_tx.clone(), data_tx.clone(), streams, true)
            }
            SingMuxOpenerInner::Yamux { open_tx, closed } => {
                if closed.load(Ordering::Relaxed) {
                    return Err("yamux session closed".to_string());
                }
                let (tx, rx) = oneshot::channel();
                open_tx
                    .send(tx)
                    .await
                    .map_err(|_| "yamux driver closed".to_string())?;
                tokio::time::timeout(Duration::from_secs(8), rx)
                    .await
                    .map_err(|_| "yamux open outbound timeout".to_string())?
                    .map_err(|_| "yamux open outbound cancelled".to_string())?
            }
            SingMuxOpenerInner::H2Mux { sender, closed } => {
                if closed.load(Ordering::Relaxed) {
                    return Err("h2mux session closed".to_string());
                }
                let ready = {
                    let g = sender.lock().await;
                    g.clone()
                }
                .ready()
                .await
                .map_err(|e| format!("h2mux ready: {}", e))?;
                let req = http::Request::builder()
                    .method("POST")
                    .uri("http://sing-mux/")
                    .body(())
                    .map_err(|e| e.to_string())?;
                let mut ready_mut = ready;
                let (resp_fut, send_body) = ready_mut
                    .send_request(req, false)
                    .map_err(|e| format!("h2mux send_request: {}", e))?;
                {
                    let mut g = sender.lock().await;
                    *g = ready_mut;
                }
                Ok(wrap_h2mux_client_stream(resp_fut, send_body))
            }
        }
    }

    #[inline]
    pub fn reserve_stream(&self) -> MuxStreamGuard {
        self.active_streams.fetch_add(1, Ordering::Relaxed);
        MuxStreamGuard {
            active: self.active_streams.clone(),
            idle_waker: self.idle_waker.clone(),
        }
    }

    pub async fn open_tcp_substream(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<BoxStream, String> {
        let guard = self.reserve_stream();
        self.open_tcp_substream_with_guard(target_host, target_port, &[], guard)
            .await
    }

    pub async fn open_tcp_substream_with_guard(
        &self,
        target_host: &str,
        target_port: u16,
        initial_payload: &[u8],
        guard: MuxStreamGuard,
    ) -> Result<BoxStream, String> {
        let mut sub = self.open_raw_substream().await?;
        let mut first_flight = Vec::with_capacity(12 + target_host.len() + initial_payload.len());
        encode_sing_mux_stream_request_into(&mut first_flight, target_host, target_port, false)?;
        if !initial_payload.is_empty() {
            first_flight.extend_from_slice(initial_payload);
        }
        sub.write_all(&first_flight)
            .await
            .map_err(|e| e.to_string())?;
        sub.flush().await.map_err(|e| e.to_string())?;
        self.last_data_ms
            .store(super::mono_now_ms(), Ordering::Relaxed);
        Ok(Box::new(DeferredSingMuxStream {
            inner: sub,
            state: SingMuxRespState::PendingStatus,
            hdr_buf: Vec::new(),
            _guard: guard,
        }))
    }
}

pub async fn serve_sing_mux_responder<F>(
    stream: BoxStream,
    proto: SingMuxProto,
    on_substream: F,
) where
    F: Fn(BoxStream) + Send + Sync + 'static,
{
    let on_substream = Arc::new(on_substream);
    match proto {
        SingMuxProto::Smux => {
            let (acc_tx, mut acc_rx) = mpsc::channel::<BoxStream>(256);
            let (_ctrl_tx, _data_tx, _streams, _closed) = spawn_smux_engine(stream, Some(acc_tx));
            while let Some(sub) = acc_rx.recv().await {
                let cb = on_substream.clone();
                cb(sub);
            }
        }
        SingMuxProto::Yamux => {
            let mut cfg = yamux::Config::default();
            cfg.set_read_after_close(true);
            cfg.set_split_send_size(64 * 1024);
            let mut conn =
                yamux::Connection::new(stream.compat(), cfg, yamux::Mode::Server);
            while let Some(Ok(y_stream)) =
                std::future::poll_fn(|cx| conn.poll_next_inbound(cx)).await
            {
                let cb = on_substream.clone();
                cb(Box::new(y_stream.compat()));
            }
        }
        SingMuxProto::H2Mux => {
            let mut builder = h2::server::Builder::new();
            builder
                .initial_window_size(16 * 1024 * 1024)
                .initial_connection_window_size(64 * 1024 * 1024)
                .max_frame_size(H2_MAX_FRAME_SIZE)
                .max_send_buffer_size(H2_MAX_SEND_BUF)
                .max_concurrent_streams(1024);
            let Ok(Ok(mut h2_conn)) =
                tokio::time::timeout(Duration::from_secs(10), builder.handshake(stream)).await
            else {
                return;
            };
            let dead = Arc::new(AtomicBool::new(false));
            if let Some(ping_pong) = h2_conn.ping_pong() {
                spawn_h2_ping_keepalive(ping_pong, dead.clone(), None, None);
            }
            while let Some(Ok((req, mut respond))) = h2_conn.accept().await {
                let cb = on_substream.clone();
                tokio::spawn(async move {
                    let Ok(resp) = http::Response::builder().status(200).body(()) else {
                        return;
                    };
                    let Ok(send_body) = respond.send_response(resp, false) else {
                        return;
                    };
                    let sub = wrap_h2mux_stream(req.into_body(), send_body);
                    cb(sub);
                });
            }
            dead.store(true, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xudp_new_keep_end_roundtrip_and_strict_validation() {
        let gid = compute_xudp_global_id("192.0.2.10:54321".parse().unwrap(), &[0x42; 32]);
        let new_pkt = encode_xudp_new(7, "dns.google", 53, b"query-1", Some(gid)).unwrap();
        let dec1 = decode_xudp_packet(&new_pkt).unwrap();
        assert_eq!(dec1.session_id, 7);
        assert_eq!(dec1.status, XUDP_STATUS_NEW);
        assert_eq!(dec1.option, XUDP_OPT_DATA);
        assert_eq!(dec1.target, Some(("dns.google".to_string(), 53)));
        assert_eq!(dec1.global_id, Some(gid));
        assert_eq!(dec1.payload, b"query-1");

        let keep_pkt = encode_xudp_keep(7, b"query-2");
        let dec2 = decode_xudp_packet(&keep_pkt).unwrap();
        assert_eq!(dec2.session_id, 7);
        assert_eq!(dec2.status, XUDP_STATUS_KEEP);
        assert_eq!(dec2.payload, b"query-2");

        let end_pkt = encode_xudp_end(7);
        let dec3 = decode_xudp_packet(&end_pkt).unwrap();
        assert_eq!(dec3.status, XUDP_STATUS_END);
        assert!(dec3.payload.is_empty());

        // Invalid OptionError (0x02) must be rejected instead of returning raw unparsed bytes
        assert!(decode_xudp_packet(&[0x00, 0x04, 0x00, 0x01, 0x02, 0x02, 0x00, 0x01, 0xff]).is_err());
    }

    #[tokio::test]
    async fn genuine_smux_yamux_and_h2mux_multiplex_concurrent_streams() {
        for proto in [SingMuxProto::Smux, SingMuxProto::Yamux, SingMuxProto::H2Mux] {
            let (srv_carrier, cli_carrier) = tokio::io::duplex(256 * 1024);
            let responder = tokio::spawn(async move {
                serve_sing_mux_responder(Box::new(cli_carrier), proto, |mut sub| {
                    tokio::spawn(async move {
                        let (host, port, is_udp) =
                            read_sing_mux_stream_request(&mut sub).await.unwrap();
                        assert!(!is_udp);
                        assert_eq!(host, "internal.service.local");
                        assert_eq!(port, 8080);
                        write_sing_mux_stream_response(&mut sub, None).await.unwrap();
                        let (mut r, mut w) = tokio::io::split(sub);
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                        let _ = w.shutdown().await;
                    });
                })
                .await;
            });

            let opener = SingMuxOpener::new(Box::new(srv_carrier), proto)
                .await
                .unwrap();

            let mut handles = Vec::new();
            for i in 0..8usize {
                let op = opener.clone();
                handles.push(tokio::spawn(async move {
                    let s = op
                        .open_tcp_substream("internal.service.local", 8080)
                        .await
                        .unwrap();
                    let msg: Vec<u8> = (0..(3 * 1024 * 1024 + i * 4096))
                        .map(|k| ((k + i) % 251) as u8)
                        .collect();
                    let expected = msg.clone();
                    let (mut rd, mut wr) = tokio::io::split(s);
                    let w_jh = tokio::spawn(async move {
                        wr.write_all(&msg).await.unwrap();
                        wr.shutdown().await.unwrap();
                    });
                    let mut got = Vec::with_capacity(expected.len());
                    rd.read_to_end(&mut got).await.unwrap();
                    w_jh.await.unwrap();
                    assert_eq!(got.len(), expected.len(), "len mismatch on {:?}", proto);
                    assert_eq!(got, expected, "mismatch on {:?}", proto);
                }));
            }
            for h in handles {
                h.await.unwrap();
            }
            drop(opener);
            let _ = tokio::time::timeout(Duration::from_secs(2), responder).await;
        }
    }

    #[tokio::test]
    async fn yamux_opener_drop_preserves_active_substream_and_smux_isolates_slow_reader() {
        // 1. Yamux: dropping SingMuxOpener (e.g. pool eviction) while an SSH substream is open
        // must NOT tear down the underlying Yamux connection until the active substream finishes!
        {
            let (srv_carrier, cli_carrier) = tokio::io::duplex(256 * 1024);
            let responder = tokio::spawn(async move {
                serve_sing_mux_responder(Box::new(cli_carrier), SingMuxProto::Yamux, |mut sub| {
                    tokio::spawn(async move {
                        let (host, port, is_udp) =
                            read_sing_mux_stream_request(&mut sub).await.unwrap();
                        assert!(!is_udp && host == "ssh.internal" && port == 22);
                        write_sing_mux_stream_response(&mut sub, None).await.unwrap();
                        let (mut r, mut w) = crate::tunnel::split_box_stream(sub);
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                        let _ = w.shutdown().await;
                    });
                })
                .await;
            });

            let opener = SingMuxOpener::new(Box::new(srv_carrier), SingMuxProto::Yamux)
                .await
                .unwrap();
            let ssh_sub = opener.open_tcp_substream("ssh.internal", 22).await.unwrap();
            let (mut rd, mut wr) = crate::tunnel::split_box_stream(ssh_sub);

            wr.write_all(b"round-1\n").await.unwrap();
            wr.flush().await.unwrap();
            let mut out = [0u8; 8];
            rd.read_exact(&mut out).await.unwrap();
            assert_eq!(&out, b"round-1\n");

            // Drop the opener while `ssh_sub` is still active!
            drop(opener);
            tokio::time::sleep(Duration::from_millis(50)).await;

            for i in 2..=5 {
                let line = format!("round-{i}\n");
                wr.write_all(line.as_bytes()).await.unwrap();
                wr.flush().await.unwrap();
                rd.read_exact(&mut out).await.unwrap();
                assert_eq!(&out, line.as_bytes());
            }
            wr.shutdown().await.unwrap();
            let mut eof_buf = Vec::new();
            rd.read_to_end(&mut eof_buf).await.unwrap();
            assert!(eof_buf.is_empty());
            drop((rd, wr));
            tokio::time::timeout(Duration::from_secs(2), responder)
                .await
                .expect("yamux driver must exit cleanly once last substream closes")
                .unwrap();
        }

        // 2. Smux: >1024 small frames queued on unread substream #1 must NEVER block substream #2!
        {
            let (srv_carrier, cli_carrier) = tokio::io::duplex(512 * 1024);
            let responder = tokio::spawn(async move {
                serve_sing_mux_responder(Box::new(cli_carrier), SingMuxProto::Smux, |mut sub| {
                    tokio::spawn(async move {
                        let (_host, port, _) =
                            read_sing_mux_stream_request(&mut sub).await.unwrap();
                        write_sing_mux_stream_response(&mut sub, None).await.unwrap();
                        if port == 9001 {
                            // Blast 1200 individual small frames (previously >512 deadlocked reader!)
                            for i in 0..1200u32 {
                                let msg = format!("burst-{i:04}");
                                if sub.write_all(msg.as_bytes()).await.is_err() {
                                    break;
                                }
                                let _ = sub.flush().await;
                            }
                            tokio::time::sleep(Duration::from_millis(400)).await;
                        } else {
                            let (mut r, mut w) = crate::tunnel::split_box_stream(sub);
                            let _ = tokio::io::copy(&mut r, &mut w).await;
                            let _ = w.shutdown().await;
                        }
                    });
                })
                .await;
            });

            let opener = SingMuxOpener::new(Box::new(srv_carrier), SingMuxProto::Smux)
                .await
                .unwrap();
            let mut stalled_sub = opener.open_tcp_substream("slow.local", 9001).await.unwrap();
            // Trigger responder without reading from `stalled_sub`
            stalled_sub.write_all(b"go").await.unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;

            // Open interactive substream #2 while substream #1 has 1200 unread frames queued
            let fast_res = tokio::time::timeout(Duration::from_millis(500), async {
                let mut sub2 = opener.open_tcp_substream("ssh.local", 22).await.unwrap();
                sub2.write_all(b"ssh-keepalive-ok").await.unwrap();
                sub2.shutdown().await.unwrap();
                let mut echo = Vec::new();
                sub2.read_to_end(&mut echo).await.unwrap();
                echo
            })
            .await
            .expect("smux substream #2 must never suffer HOL deadlock behind unread substream #1");
            assert_eq!(fast_res, b"ssh-keepalive-ok");
            drop(stalled_sub);
            drop(opener);
            responder.abort();
        }
    }

    #[tokio::test]
    async fn smux_abrupt_drop_never_truncates_queued_psh_frames() {
        let (srv_carrier, cli_carrier) = tokio::io::duplex(256 * 1024);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<usize>();
        let done_slot = Arc::new(Mutex::new(Some(done_tx)));

        let responder = tokio::spawn(async move {
            let slot = done_slot.clone();
            serve_sing_mux_responder(Box::new(cli_carrier), SingMuxProto::Smux, move |mut sub| {
                let slot_c = slot.clone();
                tokio::spawn(async move {
                    let _ = read_sing_mux_stream_request(&mut sub).await.unwrap();
                    write_sing_mux_stream_response(&mut sub, None).await.unwrap();
                    let mut received = Vec::new();
                    sub.read_to_end(&mut received).await.unwrap();
                    if let Some(tx) = slot_c.lock().unwrap().take() {
                        let _ = tx.send(received.len());
                    }
                });
            })
            .await;
        });

        let opener = SingMuxOpener::new(Box::new(srv_carrier), SingMuxProto::Smux)
            .await
            .unwrap();
        let mut sub = opener.open_tcp_substream("bulk.local", 8080).await.unwrap();
        let chunk = vec![0x5au8; 8192];
        let total_expected = 8192 * 16;
        for _ in 0..16 {
            sub.write_all(&chunk).await.unwrap();
        }
        // Drop immediately WITHOUT calling `sub.shutdown().await`: FIN must not overtake queued PSH!
        drop(sub);

        let got_len = tokio::time::timeout(Duration::from_secs(3), done_rx)
            .await
            .expect("smux stream EOF timeout")
            .unwrap();
        assert_eq!(
            got_len, total_expected,
            "SMUX_CMD_FIN from Drop must never overtake queued SMUX_CMD_PSH data frames"
        );
        drop(opener);
        responder.abort();
    }
}
