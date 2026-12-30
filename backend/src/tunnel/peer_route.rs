use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use crate::model::{Mapping, RouteHopSpec, MAX_ROUTE_HOPS};

pub const PORT_PEER_ROUTE: u16 = 3;
pub const FRAME_PEER_ROUTE: u8 = 9;
pub const MAGIC_V1: [u8; 3] = *b"VP\x01";

pub const FLAG_HAS_UDP_FLOW_ID: u8 = 0x02;
pub const MAX_HEADER_LEN: usize = 2048;
pub const MAX_IDENTIFIER_LEN: usize = 128;
pub const MAX_DOMAIN_LEN: usize = 253;

const ADDR_TYPE_IPV4: u8 = 0x01;
const ADDR_TYPE_DOMAIN: u8 = 0x02;
const ADDR_TYPE_IPV6: u8 = 0x03;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerChannelKind {
    L4Tcp = 0x01,
    L4Udp = 0x02,
    L3IpPacket = 0x10,
    PeerRouteAnnounce = 0x11,
}

impl PeerChannelKind {
    pub fn from_byte(b: u8) -> Result<Self, String> {
        match b {
            0x01 => Ok(Self::L4Tcp),
            0x02 => Ok(Self::L4Udp),
            0x10 => Ok(Self::L3IpPacket),
            0x11 => Ok(Self::PeerRouteAnnounce),
            other => Err(format!("unknown peer route channel kind 0x{other:02x}")),
        }
    }

    pub fn as_byte(self) -> u8 {
        self as u8
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HopDirection {
    Forward = 0x00,
    Reverse = 0x01,
}

impl HopDirection {
    pub fn from_byte(b: u8) -> Result<Self, String> {
        match b {
            0x00 => Ok(Self::Forward),
            0x01 => Ok(Self::Reverse),
            other => Err(format!("unknown peer route hop direction 0x{other:02x}")),
        }
    }

    pub fn as_byte(self) -> u8 {
        self as u8
    }

    pub fn from_mode_str(s: &str) -> Result<Self, String> {
        match s {
            "forward" => Ok(Self::Forward),
            "reverse" => Ok(Self::Reverse),
            other => Err(format!("invalid hop direction {other:?}")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Forward => "forward",
            Self::Reverse => "reverse",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextHopEntry {
    pub next_peer_id: String,
    pub binding_id: String,
    pub direction: HopDirection,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    Ipv4([u8; 4], u16),
    Ipv6([u8; 16], u16),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn from_host_port(host: &str, port: u16) -> Result<Self, String> {
        let trimmed = host.trim();
        if let Some(ip) = crate::config::parse_ip_host(trimmed) {
            return Ok(match ip {
                IpAddr::V4(v4) => Self::Ipv4(v4.octets(), port),
                IpAddr::V6(v6) => Self::Ipv6(v6.octets(), port),
            });
        }
        validate_domain(trimmed)?;
        Ok(Self::Domain(trimmed.to_string(), port))
    }

    pub fn to_host_port_string(&self) -> (String, u16) {
        match self {
            Self::Ipv4(octets, port) => (Ipv4Addr::from(*octets).to_string(), *port),
            Self::Ipv6(octets, port) => (Ipv6Addr::from(*octets).to_string(), *port),
            Self::Domain(domain, port) => (domain.clone(), *port),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Ipv4(_, port) | Self::Ipv6(_, port) | Self::Domain(_, port) => *port,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerRouteHeader {
    pub channel: PeerChannelKind,
    pub ttl: u8,
    pub route_id: String,
    pub udp_flow_id: u32,
    pub remaining_hops: Vec<NextHopEntry>,
    pub final_target: TargetAddr,
}

fn validate_identifier(field: &str, value: &str) -> Result<(), String> {
    if value.len() > MAX_IDENTIFIER_LEN {
        return Err(format!(
            "peer route {field} exceeds {MAX_IDENTIFIER_LEN} bytes"
        ));
    }
    if value.bytes().any(|b| b.is_ascii_control()) {
        return Err(format!("peer route {field} contains control characters"));
    }
    Ok(())
}

fn validate_domain(domain: &str) -> Result<(), String> {
    if domain.is_empty() || domain.len() > MAX_DOMAIN_LEN {
        return Err(format!(
            "peer route target domain must be 1..={MAX_DOMAIN_LEN} bytes"
        ));
    }
    if domain
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        || domain.contains(['[', ']'])
    {
        return Err("peer route target domain contains invalid characters".to_string());
    }
    Ok(())
}

fn write_len_prefixed_str(out: &mut Vec<u8>, s: &str) {
    out.push(s.len() as u8);
    out.extend_from_slice(s.as_bytes());
}

impl PeerRouteHeader {
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        self.encode_with_payload(&[])
    }

    pub fn encode_with_payload(&self, initial_payload: &[u8]) -> Result<Vec<u8>, String> {
        if self.remaining_hops.len() > MAX_ROUTE_HOPS {
            return Err(format!(
                "peer route remaining_hops ({}) exceeds MAX_ROUTE_HOPS ({MAX_ROUTE_HOPS})",
                self.remaining_hops.len()
            ));
        }
        validate_identifier("route_id", &self.route_id)?;
        for hop in &self.remaining_hops {
            validate_identifier("next_peer_id", &hop.next_peer_id)?;
            validate_identifier("binding_id", &hop.binding_id)?;
        }
        if let TargetAddr::Domain(ref domain, _) = self.final_target {
            validate_domain(domain)?;
        }

        let has_udp_flow_id = self.channel == PeerChannelKind::L4Udp || self.udp_flow_id != 0;
        let flags = if has_udp_flow_id {
            FLAG_HAS_UDP_FLOW_ID
        } else {
            0
        };

        let mut out = Vec::with_capacity(64 + initial_payload.len());
        out.extend_from_slice(&MAGIC_V1);
        out.push(self.channel.as_byte());
        out.push(self.ttl);
        out.push(flags);
        write_len_prefixed_str(&mut out, &self.route_id);
        if has_udp_flow_id {
            out.extend_from_slice(&self.udp_flow_id.to_be_bytes());
        }
        out.push(self.remaining_hops.len() as u8);
        for hop in &self.remaining_hops {
            write_len_prefixed_str(&mut out, &hop.next_peer_id);
            write_len_prefixed_str(&mut out, &hop.binding_id);
            out.push(hop.direction.as_byte());
        }
        match self.final_target {
            TargetAddr::Ipv4(octets, port) => {
                out.push(ADDR_TYPE_IPV4);
                out.extend_from_slice(&octets);
                out.extend_from_slice(&port.to_be_bytes());
            }
            TargetAddr::Domain(ref domain, port) => {
                out.push(ADDR_TYPE_DOMAIN);
                write_len_prefixed_str(&mut out, domain);
                out.extend_from_slice(&port.to_be_bytes());
            }
            TargetAddr::Ipv6(octets, port) => {
                out.push(ADDR_TYPE_IPV6);
                out.extend_from_slice(&octets);
                out.extend_from_slice(&port.to_be_bytes());
            }
        }

        if out.len() > MAX_HEADER_LEN {
            return Err(format!(
                "peer route header ({}) exceeds {MAX_HEADER_LEN} bytes",
                out.len()
            ));
        }

        out.extend_from_slice(initial_payload);
        Ok(out)
    }

    pub fn decode_slice(buf: &[u8]) -> Result<(Self, usize), String> {
        let mut pos = 0usize;
        let mut take = |n: usize| -> Result<&[u8], String> {
            let end = pos
                .checked_add(n)
                .ok_or_else(|| "peer route header length overflow".to_string())?;
            if end > MAX_HEADER_LEN {
                return Err(format!(
                    "peer route header exceeds {MAX_HEADER_LEN} bytes"
                ));
            }
            if end > buf.len() {
                return Err("peer route header truncated".to_string());
            }
            let slice = &buf[pos..end];
            pos = end;
            Ok(slice)
        };

        let prefix = take(7)?;
        if prefix[0..3] != MAGIC_V1 {
            return Err("invalid peer route header magic".to_string());
        }
        let channel = PeerChannelKind::from_byte(prefix[3])?;
        let ttl = prefix[4];
        let flags = prefix[5];
        if (flags & !FLAG_HAS_UDP_FLOW_ID) != 0 {
            return Err(format!("unsupported peer route header flags 0x{flags:02x}"));
        }
        let route_id_len = prefix[6] as usize;
        if route_id_len > MAX_IDENTIFIER_LEN {
            return Err(format!(
                "peer route route_id exceeds {MAX_IDENTIFIER_LEN} bytes"
            ));
        }
        let route_id = std::str::from_utf8(take(route_id_len)?)
            .map_err(|_| "invalid UTF-8 in peer route route_id".to_string())?
            .to_string();
        validate_identifier("route_id", &route_id)?;

        let udp_flow_id = if (flags & FLAG_HAS_UDP_FLOW_ID) != 0 {
            let raw = take(4)?;
            u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])
        } else {
            0
        };

        let hop_count = take(1)?[0] as usize;
        if hop_count > MAX_ROUTE_HOPS {
            return Err(format!(
                "peer route remaining_hops ({hop_count}) exceeds MAX_ROUTE_HOPS ({MAX_ROUTE_HOPS})"
            ));
        }
        let mut remaining_hops = Vec::with_capacity(hop_count);
        for _ in 0..hop_count {
            let peer_len = take(1)?[0] as usize;
            if peer_len > MAX_IDENTIFIER_LEN {
                return Err(format!(
                    "peer route next_peer_id exceeds {MAX_IDENTIFIER_LEN} bytes"
                ));
            }
            let next_peer_id = std::str::from_utf8(take(peer_len)?)
                .map_err(|_| "invalid UTF-8 in peer route next_peer_id".to_string())?
                .to_string();
            validate_identifier("next_peer_id", &next_peer_id)?;

            let bind_len = take(1)?[0] as usize;
            if bind_len > MAX_IDENTIFIER_LEN {
                return Err(format!(
                    "peer route binding_id exceeds {MAX_IDENTIFIER_LEN} bytes"
                ));
            }
            let binding_id = std::str::from_utf8(take(bind_len)?)
                .map_err(|_| "invalid UTF-8 in peer route binding_id".to_string())?
                .to_string();
            validate_identifier("binding_id", &binding_id)?;

            let direction = HopDirection::from_byte(take(1)?[0])?;
            remaining_hops.push(NextHopEntry {
                next_peer_id,
                binding_id,
                direction,
            });
        }

        let addr_type = take(1)?[0];
        let final_target = match addr_type {
            ADDR_TYPE_IPV4 => {
                let raw = take(6)?;
                let octets = [raw[0], raw[1], raw[2], raw[3]];
                let port = u16::from_be_bytes([raw[4], raw[5]]);
                TargetAddr::Ipv4(octets, port)
            }
            ADDR_TYPE_DOMAIN => {
                let dlen = take(1)?[0] as usize;
                if dlen == 0 || dlen > MAX_DOMAIN_LEN {
                    return Err(format!(
                        "peer route target domain must be 1..={MAX_DOMAIN_LEN} bytes"
                    ));
                }
                let domain = std::str::from_utf8(take(dlen)?)
                    .map_err(|_| "invalid UTF-8 in peer route target domain".to_string())?
                    .to_string();
                validate_domain(&domain)?;
                let port_raw = take(2)?;
                let port = u16::from_be_bytes([port_raw[0], port_raw[1]]);
                TargetAddr::Domain(domain, port)
            }
            ADDR_TYPE_IPV6 => {
                let raw = take(18)?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&raw[..16]);
                let port = u16::from_be_bytes([raw[16], raw[17]]);
                TargetAddr::Ipv6(octets, port)
            }
            other => {
                return Err(format!(
                    "unknown peer route target address type 0x{other:02x}"
                ));
            }
        };

        Ok((
            Self {
                channel,
                ttl,
                route_id,
                udp_flow_id,
                remaining_hops,
                final_target,
            },
            pos,
        ))
    }

    pub async fn read_from_stream<R: AsyncRead + Unpin>(r: &mut R) -> Result<Self, String> {
        let mut total_read = 0usize;

        async fn read_checked<R: AsyncRead + Unpin>(
            r: &mut R,
            total_read: &mut usize,
            buf: &mut [u8],
        ) -> Result<(), String> {
            let next_total = total_read
                .checked_add(buf.len())
                .ok_or_else(|| "peer route header length overflow".to_string())?;
            if next_total > MAX_HEADER_LEN {
                return Err(format!(
                    "peer route header exceeds {MAX_HEADER_LEN} bytes"
                ));
            }
            r.read_exact(buf)
                .await
                .map_err(|e| format!("failed reading peer route header: {e}"))?;
            *total_read = next_total;
            Ok(())
        }

        async fn read_u8<R: AsyncRead + Unpin>(
            r: &mut R,
            total_read: &mut usize,
        ) -> Result<u8, String> {
            let mut b = [0u8; 1];
            read_checked(r, total_read, &mut b).await?;
            Ok(b[0])
        }

        async fn read_id_str<R: AsyncRead + Unpin>(
            r: &mut R,
            total_read: &mut usize,
            field: &str,
            len: usize,
        ) -> Result<String, String> {
            if len > MAX_IDENTIFIER_LEN {
                return Err(format!(
                    "peer route {field} exceeds {MAX_IDENTIFIER_LEN} bytes"
                ));
            }
            let mut raw = vec![0u8; len];
            if len > 0 {
                read_checked(r, total_read, &mut raw).await?;
            }
            let s = String::from_utf8(raw)
                .map_err(|_| format!("invalid UTF-8 in peer route {field}"))?;
            validate_identifier(field, &s)?;
            Ok(s)
        }

        let mut prefix = [0u8; 7];
        read_checked(r, &mut total_read, &mut prefix).await?;
        if prefix[0..3] != MAGIC_V1 {
            return Err("invalid peer route header magic".to_string());
        }
        let channel = PeerChannelKind::from_byte(prefix[3])?;
        let ttl = prefix[4];
        let flags = prefix[5];
        if (flags & !FLAG_HAS_UDP_FLOW_ID) != 0 {
            return Err(format!("unsupported peer route header flags 0x{flags:02x}"));
        }
        let route_id =
            read_id_str(r, &mut total_read, "route_id", prefix[6] as usize).await?;

        let udp_flow_id = if (flags & FLAG_HAS_UDP_FLOW_ID) != 0 {
            let mut raw = [0u8; 4];
            read_checked(r, &mut total_read, &mut raw).await?;
            u32::from_be_bytes(raw)
        } else {
            0
        };

        let hop_count = read_u8(r, &mut total_read).await? as usize;
        if hop_count > MAX_ROUTE_HOPS {
            return Err(format!(
                "peer route remaining_hops ({hop_count}) exceeds MAX_ROUTE_HOPS ({MAX_ROUTE_HOPS})"
            ));
        }
        let mut remaining_hops = Vec::with_capacity(hop_count);
        for _ in 0..hop_count {
            let peer_len = read_u8(r, &mut total_read).await? as usize;
            let next_peer_id =
                read_id_str(r, &mut total_read, "next_peer_id", peer_len).await?;
            let bind_len = read_u8(r, &mut total_read).await? as usize;
            let binding_id =
                read_id_str(r, &mut total_read, "binding_id", bind_len).await?;
            let direction = HopDirection::from_byte(read_u8(r, &mut total_read).await?)?;
            remaining_hops.push(NextHopEntry {
                next_peer_id,
                binding_id,
                direction,
            });
        }

        let addr_type = read_u8(r, &mut total_read).await?;
        let final_target = match addr_type {
            ADDR_TYPE_IPV4 => {
                let mut raw = [0u8; 6];
                read_checked(r, &mut total_read, &mut raw).await?;
                let octets = [raw[0], raw[1], raw[2], raw[3]];
                let port = u16::from_be_bytes([raw[4], raw[5]]);
                TargetAddr::Ipv4(octets, port)
            }
            ADDR_TYPE_DOMAIN => {
                let dlen = read_u8(r, &mut total_read).await? as usize;
                if dlen == 0 || dlen > MAX_DOMAIN_LEN {
                    return Err(format!(
                        "peer route target domain must be 1..={MAX_DOMAIN_LEN} bytes"
                    ));
                }
                let mut raw_domain = vec![0u8; dlen];
                read_checked(r, &mut total_read, &mut raw_domain).await?;
                let domain = String::from_utf8(raw_domain)
                    .map_err(|_| "invalid UTF-8 in peer route target domain".to_string())?;
                validate_domain(&domain)?;
                let mut port_raw = [0u8; 2];
                read_checked(r, &mut total_read, &mut port_raw).await?;
                let port = u16::from_be_bytes(port_raw);
                TargetAddr::Domain(domain, port)
            }
            ADDR_TYPE_IPV6 => {
                let mut raw = [0u8; 18];
                read_checked(r, &mut total_read, &mut raw).await?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&raw[..16]);
                let port = u16::from_be_bytes([raw[16], raw[17]]);
                TargetAddr::Ipv6(octets, port)
            }
            other => {
                return Err(format!(
                    "unknown peer route target address type 0x{other:02x}"
                ));
            }
        };

        Ok(Self {
            channel,
            ttl,
            route_id,
            udp_flow_id,
            remaining_hops,
            final_target,
        })
    }

    pub fn pop_next_hop(&mut self) -> Result<Option<NextHopEntry>, String> {
        if self.ttl == 0 {
            return Err("peer route TTL expired".to_string());
        }
        self.ttl -= 1;
        if self.remaining_hops.is_empty() {
            Ok(None)
        } else {
            Ok(Some(self.remaining_hops.remove(0)))
        }
    }
}

pub fn effective_hop_direction(hop: &RouteHopSpec) -> HopDirection {
    if hop.resolved_direction == "forward" {
        HopDirection::Forward
    } else if hop.resolved_direction == "reverse" {
        HopDirection::Reverse
    } else if hop.dial_mode == "forward" {
        HopDirection::Forward
    } else {
        HopDirection::Reverse
    }
}

pub fn build_ingress_route_header(
    m: &Mapping,
    channel: PeerChannelKind,
    udp_flow_id: u32,
) -> Result<(RouteHopSpec, HopDirection, PeerRouteHeader), String> {
    let hops = m.effective_hops();
    if hops.is_empty() || hops.len() > MAX_ROUTE_HOPS {
        return Err(format!("invalid mapping hop count {}", hops.len()));
    }
    let first_hop = hops[0].clone();
    let first_dir = effective_hop_direction(&first_hop);
    let remaining_hops = hops[1..]
        .iter()
        .map(|h| NextHopEntry {
            next_peer_id: h.next_node_id.clone(),
            binding_id: h.binding_id.clone(),
            direction: effective_hop_direction(h),
        })
        .collect::<Vec<_>>();
    let ttl = hops.len() as u8;
    let final_target = TargetAddr::from_host_port(&m.target_host, m.target_port as u16)?;
    Ok((
        first_hop,
        first_dir,
        PeerRouteHeader {
            channel,
            ttl,
            route_id: m.id.clone(),
            udp_flow_id,
            remaining_hops,
            final_target,
        },
    ))
}

#[derive(Debug, Clone)]
pub enum AuthorizedRouteAction {
    Relay {
        mapping: Mapping,
        next_hop: NextHopEntry,
        forwarded_header: PeerRouteHeader,
    },
    Egress {
        mapping: Mapping,
        target_host: String,
        target_port: u16,
    },
}

fn target_matches_mapping(target: &TargetAddr, m: &Mapping) -> bool {
    let (req_host, req_port) = target.to_host_port_string();
    if m.target_port != req_port as i64 {
        return false;
    }
    let norm_m = crate::config::normalize_ip_host(&m.target_host);
    let norm_req = crate::config::normalize_ip_host(&req_host);
    match (
        crate::config::parse_ip_host(&norm_m),
        crate::config::parse_ip_host(&norm_req),
    ) {
        (Some(a), Some(b)) => a == b,
        _ => norm_m.eq_ignore_ascii_case(&norm_req),
    }
}

pub fn authorize_peer_route_hop(
    self_node_id: &str,
    mappings: &[Mapping],
    incoming_binding_id: &str,
    mut header: PeerRouteHeader,
) -> Result<AuthorizedRouteAction, String> {
    let popped = header.pop_next_hop()?;
    let m = mappings
        .iter()
        .find(|m| m.enabled && m.id == header.route_id)
        .ok_or_else(|| format!("unauthorized peer route_id {:?}", header.route_id))?;

    let is_udp_map = m.network == "udp";
    match header.channel {
        PeerChannelKind::L4Tcp if !is_udp_map => {}
        PeerChannelKind::L4Udp if is_udp_map => {}
        _ => {
            return Err("peer route channel does not match authorized mapping network".to_string())
        }
    }

    if !target_matches_mapping(&header.final_target, m) {
        return Err("peer route final_target does not match authorized mapping".to_string());
    }

    let eff_hops = m.effective_hops();
    let idx = eff_hops
        .iter()
        .position(|h| h.next_node_id == self_node_id)
        .ok_or_else(|| "current peer is not an authorized hop for route".to_string())?;
    if eff_hops[idx].binding_id != incoming_binding_id {
        return Err("incoming binding_id does not match authorized upstream hop".to_string());
    }

    match popped {
        Some(next_hop) => {
            if usize::from(header.ttl) <= header.remaining_hops.len() {
                return Err("insufficient peer route TTL for remaining hops".to_string());
            }
            if idx + 1 >= eff_hops.len() {
                return Err("unexpected remaining hop at egress node".to_string());
            }
            if header.remaining_hops.len() != eff_hops.len() - (idx + 2) {
                return Err("remaining hop count does not match authorized route".to_string());
            }
            let expected = &eff_hops[idx + 1];
            if next_hop.binding_id != expected.binding_id
                || next_hop.next_peer_id != expected.next_node_id
                || next_hop.direction != effective_hop_direction(expected)
            {
                return Err("next_hop does not match authorized downstream hop".to_string());
            }
            for (k, rem) in header.remaining_hops.iter().enumerate() {
                let exp_rem = &eff_hops[idx + 2 + k];
                if rem.binding_id != exp_rem.binding_id
                    || rem.next_peer_id != exp_rem.next_node_id
                    || rem.direction != effective_hop_direction(exp_rem)
                {
                    return Err("trailing hop does not match authorized route".to_string());
                }
            }
            Ok(AuthorizedRouteAction::Relay {
                mapping: m.clone(),
                next_hop,
                forwarded_header: header,
            })
        }
        None => {
            if idx + 1 != eff_hops.len() || m.effective_egress_id() != self_node_id {
                return Err("premature route termination before authorized egress".to_string());
            }
            let (target_host, target_port) = header.final_target.to_host_port_string();
            Ok(AuthorizedRouteAction::Egress {
                mapping: m.clone(),
                target_host,
                target_port,
            })
        }
    }
}

pub fn authorize_direct_vision_forward(
    self_node_id: &str,
    mappings: &[Mapping],
    incoming_binding_id: &str,
    host: &str,
    port: u16,
) -> Option<Mapping> {
    let target = TargetAddr::from_host_port(host, port).ok()?;
    mappings
        .iter()
        .find(|m| {
            if !m.enabled
                || m.network == "udp"
                || !m.effective_mux_type().unwrap_or_default().is_empty()
                || m.effective_egress_id() != self_node_id
                || !target_matches_mapping(&target, m)
            {
                return false;
            }
            let hops = m.effective_hops();
            hops.len() == 1
                && hops[0].binding_id == incoming_binding_id
                && hops[0].next_node_id == self_node_id
                && effective_hop_direction(&hops[0]) == HopDirection::Forward
        })
        .cloned()
}

pub const PEER_UDP_FLOW_HIGH_BIT: u32 = 0x8000_0000;

type UdpFlowTable = HashMap<String, HashMap<u32, (u64, mpsc::Sender<Vec<u8>>)>>;

pub struct UdpFlowRegistry {
    flows: Arc<Mutex<UdpFlowTable>>,
    next_forward: AtomicU32,
    next_reverse: AtomicU32,
    next_generation: AtomicU64,
}

pub struct UdpFlowGuard {
    flows: Arc<Mutex<UdpFlowTable>>,
    binding_id: String,
    flow_id: u32,
    generation: u64,
}

impl Drop for UdpFlowGuard {
    fn drop(&mut self) {
        let mut g = self.flows.lock().unwrap();
        let mut remove_binding = false;
        if let Some(bucket) = g.get_mut(&self.binding_id) {
            if bucket
                .get(&self.flow_id)
                .is_some_and(|(entry_gen, _)| *entry_gen == self.generation)
            {
                bucket.remove(&self.flow_id);
            }
            remove_binding = bucket.is_empty();
        }
        if remove_binding {
            g.remove(&self.binding_id);
        }
    }
}

impl Default for UdpFlowRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpFlowRegistry {
    pub fn new() -> Self {
        Self {
            flows: Arc::new(Mutex::new(HashMap::new())),
            next_forward: AtomicU32::new(0),
            next_reverse: AtomicU32::new(0),
            next_generation: AtomicU64::new(0),
        }
    }

    pub fn alloc_flow_id(&self, direction: HopDirection) -> u32 {
        match direction {
            HopDirection::Forward => {
                let seq = self.next_forward.fetch_add(1, Ordering::Relaxed);
                let odd = ((seq % 0x3fff_ffff) << 1) + 1;
                PEER_UDP_FLOW_HIGH_BIT | odd
            }
            HopDirection::Reverse => {
                let seq = self.next_reverse.fetch_add(1, Ordering::Relaxed);
                let even = ((seq % 0x3fff_ffff) + 1) << 1;
                PEER_UDP_FLOW_HIGH_BIT | even
            }
        }
    }

    pub fn register(
        &self,
        binding_id: String,
        flow_id: u32,
        tx: mpsc::Sender<Vec<u8>>,
    ) -> UdpFlowGuard {
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed) + 1;
        self.flows
            .lock()
            .unwrap()
            .entry(binding_id.clone())
            .or_default()
            .insert(flow_id, (generation, tx));
        UdpFlowGuard {
            flows: self.flows.clone(),
            binding_id,
            flow_id,
            generation,
        }
    }

    pub fn try_register(
        &self,
        binding_id: String,
        flow_id: u32,
        tx: mpsc::Sender<Vec<u8>>,
    ) -> Option<UdpFlowGuard> {
        let mut g = self.flows.lock().unwrap();
        let bucket = g.entry(binding_id.clone()).or_default();
        if bucket.contains_key(&flow_id) {
            return None;
        }
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed) + 1;
        bucket.insert(flow_id, (generation, tx));
        Some(UdpFlowGuard {
            flows: self.flows.clone(),
            binding_id,
            flow_id,
            generation,
        })
    }

    #[inline]
    pub fn dispatch(&self, binding_id: &str, flow_id: u32, payload: &[u8]) -> bool {
        if (flow_id & PEER_UDP_FLOW_HIGH_BIT) == 0 {
            return false;
        }
        let tx_opt = self
            .flows
            .lock()
            .unwrap()
            .get(binding_id)
            .and_then(|b| b.get(&flow_id))
            .map(|(_, tx)| tx.clone());
        if let Some(tx) = tx_opt {
            let _ = tx.try_send(payload.to_vec());
        }
        true
    }

    #[cfg(test)]
    pub fn active_flow_count(&self) -> usize {
        self.flows.lock().unwrap().values().map(|b| b.len()).sum()
    }
}

pub async fn read_xudp_datagram_from_stream<R: AsyncRead + Unpin + ?Sized>(
    r: &mut R,
) -> Result<Option<Vec<u8>>, String> {
    loop {
        let mut first = [0u8; 1];
        match r.read(&mut first).await {
            Ok(0) => return Ok(None),
            Ok(_) => {}
            Err(e) => return Err(e.to_string()),
        }
        let mut second = [0u8; 1];
        r.read_exact(&mut second).await.map_err(|e| e.to_string())?;
        let meta_len = u16::from_be_bytes([first[0], second[0]]) as usize;
        if !(4..=267).contains(&meta_len) {
            return Err(format!("invalid XUDP metadata length {meta_len}"));
        }
        let mut meta = vec![0u8; meta_len];
        r.read_exact(&mut meta).await.map_err(|e| e.to_string())?;
        let status = meta[2];
        let option = meta[3];
        if (option & super::mux_proto::XUDP_OPT_ERROR) != 0 {
            return Err("XUDP error option set".to_string());
        }
        let payload = if (option & super::mux_proto::XUDP_OPT_DATA) != 0 {
            let mut plen_b = [0u8; 2];
            r.read_exact(&mut plen_b).await.map_err(|e| e.to_string())?;
            let plen = u16::from_be_bytes(plen_b) as usize;
            let mut p = vec![0u8; plen];
            if plen > 0 {
                r.read_exact(&mut p).await.map_err(|e| e.to_string())?;
            }
            p
        } else {
            Vec::new()
        };
        match status {
            super::mux_proto::XUDP_STATUS_END => return Ok(None),
            super::mux_proto::XUDP_STATUS_KEEPALIVE if payload.is_empty() => continue,
            super::mux_proto::XUDP_STATUS_NEW
            | super::mux_proto::XUDP_STATUS_KEEP
            | super::mux_proto::XUDP_STATUS_KEEPALIVE => {
                if !payload.is_empty() {
                    return Ok(Some(payload));
                }
            }
            other => return Err(format!("unknown XUDP status 0x{other:02x}")),
        }
    }
}

pub async fn try_drain_ready_bytes<R: AsyncRead + Unpin + ?Sized>(
    rd: &mut R,
    max_len: usize,
) -> (Vec<u8>, bool) {
    let cap = max_len.clamp(1, 16384);
    let mut buf = vec![0u8; cap];
    std::future::poll_fn(|cx| {
        let mut rbuf = ReadBuf::new(&mut buf);
        match Pin::new(&mut *rd).poll_read(cx, &mut rbuf) {
            Poll::Ready(Ok(())) => {
                let n = rbuf.filled().len();
                if n == 0 {
                    Poll::Ready((Vec::new(), true))
                } else {
                    buf.truncate(n);
                    Poll::Ready((std::mem::take(&mut buf), false))
                }
            }
            Poll::Ready(Err(_)) | Poll::Pending => Poll::Ready((Vec::new(), false)),
        }
    })
    .await
}

type CtrlFrameItem = (u8, u32, Vec<u8>);
type CtrlDataPermitFut = Pin<
    Box<
        dyn Future<
                Output = Result<mpsc::OwnedPermit<CtrlFrameItem>, mpsc::error::SendError<()>>,
            > + Send,
    >,
>;

struct ControlMuxShared {
    stream_id: u32,
    ctrl_tx: mpsc::Sender<CtrlFrameItem>,
    streams_map: Arc<Mutex<HashMap<u32, mpsc::Sender<(u8, Vec<u8>)>>>>,
    active_streams: Option<Arc<AtomicUsize>>,
    half_sent: AtomicBool,
    peer_ended: AtomicBool,
}

impl Drop for ControlMuxShared {
    fn drop(&mut self) {
        {
            let mut map = self.streams_map.lock().unwrap();
            map.remove(&self.stream_id);
            if let Some(ref cnt) = self.active_streams {
                cnt.store(map.len(), Ordering::Relaxed);
            }
        }
        if !self.half_sent.load(Ordering::Acquire) || !self.peer_ended.load(Ordering::Acquire) {
            let item = (super::FRAME_RESET, self.stream_id, Vec::new());
            if let Err(mpsc::error::TrySendError::Full(deferred)) = self.ctrl_tx.try_send(item) {
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    let tx = self.ctrl_tx.clone();
                    rt.spawn(async move {
                        let _ = tx.send(deferred).await;
                    });
                }
            }
        }
    }
}

pub(crate) struct ControlMuxReadHalf {
    rx: mpsc::Receiver<(u8, Vec<u8>)>,
    cur_chunk: Bytes,
    eof: bool,
    pending_reset: bool,
    shared: Arc<ControlMuxShared>,
}

pub(crate) struct ControlMuxWriteHalf {
    data_tx: mpsc::Sender<CtrlFrameItem>,
    permit_fut: Option<CtrlDataPermitFut>,
    shutdown_fut: Option<CtrlDataPermitFut>,
    shared: Arc<ControlMuxShared>,
}

pub(crate) struct ControlMuxStream {
    rd: Option<ControlMuxReadHalf>,
    wr: Option<ControlMuxWriteHalf>,
}

impl ControlMuxStream {
    pub(crate) fn new(
        stream_id: u32,
        rx: mpsc::Receiver<(u8, Vec<u8>)>,
        ctrl_tx: mpsc::Sender<CtrlFrameItem>,
        data_tx: mpsc::Sender<CtrlFrameItem>,
        streams_map: Arc<Mutex<HashMap<u32, mpsc::Sender<(u8, Vec<u8>)>>>>,
        active_streams: Option<Arc<AtomicUsize>>,
        initial_prefix: Bytes,
    ) -> Self {
        let shared = Arc::new(ControlMuxShared {
            stream_id,
            ctrl_tx,
            streams_map,
            active_streams,
            half_sent: AtomicBool::new(false),
            peer_ended: AtomicBool::new(false),
        });
        Self {
            rd: Some(ControlMuxReadHalf {
                rx,
                cur_chunk: initial_prefix,
                eof: false,
                pending_reset: false,
                shared: shared.clone(),
            }),
            wr: Some(ControlMuxWriteHalf {
                data_tx,
                permit_fut: None,
                shutdown_fut: None,
                shared,
            }),
        }
    }

    pub(crate) fn into_split(mut self) -> (ControlMuxReadHalf, ControlMuxWriteHalf) {
        (
            self.rd.take().expect("ControlMuxStream rd"),
            self.wr.take().expect("ControlMuxStream wr"),
        )
    }
}

impl AsyncRead for ControlMuxReadHalf {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pending_reset {
            self.pending_reset = false;
            self.eof = true;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "peer route stream reset",
            )));
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut produced = false;
        loop {
            if !self.cur_chunk.is_empty() {
                let n = self.cur_chunk.len().min(buf.remaining());
                buf.put_slice(&self.cur_chunk.split_to(n));
                produced = true;
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some((kind, data))) => match kind {
                    super::FRAME_DATA => {
                        if !data.is_empty() {
                            self.cur_chunk = Bytes::from(data);
                        }
                    }
                    super::FRAME_HALF => {
                        self.eof = true;
                        self.shared.peer_ended.store(true, Ordering::Release);
                        return Poll::Ready(Ok(()));
                    }
                    super::FRAME_RESET => {
                        self.shared.peer_ended.store(true, Ordering::Release);
                        if produced {
                            self.pending_reset = true;
                            return Poll::Ready(Ok(()));
                        }
                        self.eof = true;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            "peer route stream reset",
                        )));
                    }
                    _ => {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                },
                Poll::Ready(None) => {
                    if produced {
                        return Poll::Ready(Ok(()));
                    }
                    self.eof = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "control session closed",
                    )));
                }
                Poll::Pending => {
                    if produced {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

impl AsyncWrite for ControlMuxWriteHalf {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.shared.half_sent.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "control mux stream half-closed",
            )));
        }
        let max_chunk = super::OPTIMAL_DATA_CHUNK;
        loop {
            if let Some(ref mut fut) = self.permit_fut {
                match fut.as_mut().poll(cx) {
                    Poll::Ready(Ok(permit)) => {
                        self.permit_fut = None;
                        let take = buf.len().min(max_chunk);
                        permit.send((
                            super::FRAME_DATA,
                            self.shared.stream_id,
                            buf[..take].to_vec(),
                        ));
                        return Poll::Ready(Ok(take));
                    }
                    Poll::Ready(Err(_)) => {
                        self.permit_fut = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "control session closed",
                        )));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            let tx = self.data_tx.clone();
            match tx.try_reserve_owned() {
                Ok(permit) => {
                    let take = buf.len().min(max_chunk);
                    permit.send((
                        super::FRAME_DATA,
                        self.shared.stream_id,
                        buf[..take].to_vec(),
                    ));
                    return Poll::Ready(Ok(take));
                }
                Err(mpsc::error::TrySendError::Full(tx)) => {
                    self.permit_fut = Some(Box::pin(tx.reserve_owned()));
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "control session closed",
                    )));
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shared.half_sent.load(Ordering::Acquire) && self.shutdown_fut.is_none() {
            return Poll::Ready(Ok(()));
        }
        loop {
            if let Some(ref mut fut) = self.shutdown_fut {
                match fut.as_mut().poll(cx) {
                    Poll::Ready(Ok(permit)) => {
                        self.shutdown_fut = None;
                        self.shared.half_sent.store(true, Ordering::Release);
                        permit.send((super::FRAME_HALF, self.shared.stream_id, Vec::new()));
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Err(_)) => {
                        self.shutdown_fut = None;
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            let tx = self.data_tx.clone();
            match tx.try_reserve_owned() {
                Ok(permit) => {
                    self.shared.half_sent.store(true, Ordering::Release);
                    permit.send((super::FRAME_HALF, self.shared.stream_id, Vec::new()));
                    return Poll::Ready(Ok(()));
                }
                Err(mpsc::error::TrySendError::Full(tx)) => {
                    self.shutdown_fut = Some(Box::pin(tx.reserve_owned()));
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.shared.half_sent.store(true, Ordering::Release);
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncRead for ControlMuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.rd.as_mut() {
            Some(rd) => Pin::new(rd).poll_read(cx, buf),
            None => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for ControlMuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.wr.as_mut() {
            Some(wr) => Pin::new(wr).poll_write(cx, buf),
            None => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "control mux stream split",
            ))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.wr.as_mut() {
            Some(wr) => Pin::new(wr).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.wr.as_mut() {
            Some(wr) => Pin::new(wr).poll_shutdown(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::model::MAX_ROUTE_HOPS;

    #[tokio::test]
    async fn roundtrip_multi_hop_header_with_coalesced_payload_and_ttl_guard() {
        assert_eq!(PORT_PEER_ROUTE, 3);
        assert_eq!(FRAME_PEER_ROUTE, 9);
        assert_eq!(MAGIC_V1, *b"VP\x01");

        let v6_target = TargetAddr::from_host_port("[2001:db8::42]", 8443).expect("ipv6 target");
        assert_eq!(
            v6_target.to_host_port_string(),
            ("2001:db8::42".to_string(), 8443)
        );
        assert_eq!(v6_target.port(), 8443);
        let domain_target =
            TargetAddr::from_host_port("api.internal.example", 443).expect("domain target");
        assert_eq!(
            domain_target.to_host_port_string(),
            ("api.internal.example".to_string(), 443)
        );
        let v4_target = TargetAddr::from_host_port("10.0.0.8", 8080).expect("ipv4 target");
        assert_eq!(
            v4_target.to_host_port_string(),
            ("10.0.0.8".to_string(), 8080)
        );

        assert_eq!(
            HopDirection::from_mode_str("forward").unwrap().as_str(),
            "forward"
        );
        assert_eq!(
            HopDirection::from_mode_str("reverse").unwrap().as_str(),
            "reverse"
        );
        assert!(HopDirection::from_mode_str("auto").is_err());

        let payload = b"GET / HTTP/1.1\r\n";
        for target in [v6_target, domain_target, v4_target] {
            let hdr = PeerRouteHeader {
                channel: PeerChannelKind::L4Tcp,
                ttl: 3,
                route_id: "map-1".to_string(),
                udp_flow_id: 0,
                remaining_hops: vec![
                    NextHopEntry {
                        next_peer_id: "peer-b".to_string(),
                        binding_id: "bind-ab".to_string(),
                        direction: HopDirection::Forward,
                    },
                    NextHopEntry {
                        next_peer_id: "peer-c".to_string(),
                        binding_id: "bind-bc".to_string(),
                        direction: HopDirection::Reverse,
                    },
                ],
                final_target: target.clone(),
            };

            let wire = hdr
                .encode_with_payload(payload)
                .expect("encode multi-hop header with payload");
            let (slice_decoded, consumed) =
                PeerRouteHeader::decode_slice(&wire).expect("decode_slice");
            assert_eq!(slice_decoded, hdr);
            assert_eq!(&wire[consumed..], payload);

            let (mut rx, mut tx) = tokio::io::simplex(8);
            let wire_clone = wire.clone();
            let writer = tokio::spawn(async move {
                let mut offset = 0usize;
                let steps = [1usize, 2, 3, 1, 5, 4, 2, 7];
                let mut step_idx = 0usize;
                while offset < wire_clone.len() {
                    let take = steps[step_idx % steps.len()].min(wire_clone.len() - offset);
                    tx.write_all(&wire_clone[offset..offset + take])
                        .await
                        .unwrap();
                    offset += take;
                    step_idx += 1;
                }
                tx.shutdown().await.unwrap();
            });

            let mut stream_decoded = PeerRouteHeader::read_from_stream(&mut rx)
                .await
                .expect("read_from_stream on chunked simplex");
            assert_eq!(stream_decoded, hdr);

            let mut trailing = Vec::new();
            rx.read_to_end(&mut trailing).await.unwrap();
            writer.await.unwrap();
            assert_eq!(trailing.as_slice(), payload);

            let hop1 = stream_decoded
                .pop_next_hop()
                .expect("first hop pop")
                .expect("hop 1 present");
            assert_eq!(hop1.next_peer_id, "peer-b");
            assert_eq!(hop1.binding_id, "bind-ab");
            assert_eq!(hop1.direction, HopDirection::Forward);
            assert_eq!(stream_decoded.ttl, 2);

            let hop2 = stream_decoded
                .pop_next_hop()
                .expect("second hop pop")
                .expect("hop 2 present");
            assert_eq!(hop2.next_peer_id, "peer-c");
            assert_eq!(hop2.binding_id, "bind-bc");
            assert_eq!(hop2.direction, HopDirection::Reverse);
            assert_eq!(stream_decoded.ttl, 1);

            let egress_end = stream_decoded
                .pop_next_hop()
                .expect("egress pop with ttl=1");
            assert_eq!(egress_end, None);
            assert_eq!(stream_decoded.ttl, 0);

            assert!(
                stream_decoded.pop_next_hop().is_err(),
                "ttl == 0 must reject further pops"
            );
        }

        // Also test ttl=2 exhausted directly after 2 hop pops
        let mut short_ttl = PeerRouteHeader {
            channel: PeerChannelKind::L4Tcp,
            ttl: 2,
            route_id: "map-1".to_string(),
            udp_flow_id: 0,
            remaining_hops: vec![
                NextHopEntry {
                    next_peer_id: "peer-b".to_string(),
                    binding_id: "bind-ab".to_string(),
                    direction: HopDirection::Forward,
                },
                NextHopEntry {
                    next_peer_id: "peer-c".to_string(),
                    binding_id: "bind-bc".to_string(),
                    direction: HopDirection::Forward,
                },
            ],
            final_target: TargetAddr::Ipv4([127, 0, 0, 1], 80),
        };
        assert!(short_ttl.pop_next_hop().unwrap().is_some());
        assert!(short_ttl.pop_next_hop().unwrap().is_some());
        assert_eq!(short_ttl.ttl, 0);
        assert!(short_ttl.pop_next_hop().is_err());
    }

    #[tokio::test]
    async fn udp_channel_encodes_flow_id_flag_and_reserved_overlay_channels_roundtrip() {
        let udp_hdr = PeerRouteHeader {
            channel: PeerChannelKind::L4Udp,
            ttl: 4,
            route_id: "udp-route-1".to_string(),
            udp_flow_id: 0xdead_beef,
            remaining_hops: vec![NextHopEntry {
                next_peer_id: "peer-relay".to_string(),
                binding_id: "b-udp".to_string(),
                direction: HopDirection::Forward,
            }],
            final_target: TargetAddr::Ipv4([192, 168, 1, 50], 53),
        };
        let encoded = udp_hdr.encode_with_payload(b"dns-query").unwrap();
        assert_ne!(
            encoded[5] & FLAG_HAS_UDP_FLOW_ID,
            0,
            "L4Udp must set flag bit 0x02"
        );
        let (decoded, used) = PeerRouteHeader::decode_slice(&encoded).unwrap();
        assert_eq!(decoded, udp_hdr);
        assert_eq!(&encoded[used..], b"dns-query");

        let (mut rx, mut tx) = tokio::io::simplex(64);
        tokio::spawn(async move {
            tx.write_all(&encoded).await.unwrap();
            tx.shutdown().await.unwrap();
        });
        let stream_decoded = PeerRouteHeader::read_from_stream(&mut rx).await.unwrap();
        assert_eq!(stream_decoded, udp_hdr);

        for kind in [
            PeerChannelKind::L3IpPacket,
            PeerChannelKind::PeerRouteAnnounce,
        ] {
            let overlay_hdr = PeerRouteHeader {
                channel: kind,
                ttl: 6,
                route_id: "overlay-net".to_string(),
                udp_flow_id: 0,
                remaining_hops: Vec::new(),
                final_target: TargetAddr::Ipv4([10, 144, 144, 2], 0),
            };
            let bytes = overlay_hdr.encode().unwrap();
            let (dec, n) = PeerRouteHeader::decode_slice(&bytes).unwrap();
            assert_eq!(n, bytes.len());
            assert_eq!(dec, overlay_hdr);
        }
    }

    #[tokio::test]
    async fn enforces_hop_identifier_domain_and_header_size_bounds() {
        let too_many_hops = (0..=MAX_ROUTE_HOPS)
            .map(|i| NextHopEntry {
                next_peer_id: format!("peer-{i}"),
                binding_id: format!("bind-{i}"),
                direction: HopDirection::Forward,
            })
            .collect::<Vec<_>>();
        let bad_hops = PeerRouteHeader {
            channel: PeerChannelKind::L4Tcp,
            ttl: 6,
            route_id: "m1".to_string(),
            udp_flow_id: 0,
            remaining_hops: too_many_hops,
            final_target: TargetAddr::Ipv4([127, 0, 0, 1], 80),
        };
        assert!(bad_hops.encode_with_payload(&[]).is_err());

        let long_id = "x".repeat(129);
        let bad_route_id = PeerRouteHeader {
            channel: PeerChannelKind::L4Tcp,
            ttl: 3,
            route_id: long_id.clone(),
            udp_flow_id: 0,
            remaining_hops: Vec::new(),
            final_target: TargetAddr::Ipv4([127, 0, 0, 1], 80),
        };
        assert!(bad_route_id.encode_with_payload(&[]).is_err());

        let bad_hop_id = PeerRouteHeader {
            channel: PeerChannelKind::L4Tcp,
            ttl: 3,
            route_id: "m1".to_string(),
            udp_flow_id: 0,
            remaining_hops: vec![NextHopEntry {
                next_peer_id: long_id,
                binding_id: "b1".to_string(),
                direction: HopDirection::Forward,
            }],
            final_target: TargetAddr::Ipv4([127, 0, 0, 1], 80),
        };
        assert!(bad_hop_id.encode_with_payload(&[]).is_err());

        assert!(TargetAddr::from_host_port("", 80).is_err());
        assert!(TargetAddr::from_host_port(&"a".repeat(254), 80).is_err());

        let bad_domain = PeerRouteHeader {
            channel: PeerChannelKind::L4Tcp,
            ttl: 3,
            route_id: "m1".to_string(),
            udp_flow_id: 0,
            remaining_hops: Vec::new(),
            final_target: TargetAddr::Domain("a".repeat(254), 80),
        };
        assert!(bad_domain.encode_with_payload(&[]).is_err());

        // Malformed wire frames must error cleanly on both slice and stream decoders
        for bad_frame in [
            &b"XX\x01\x01\x02\x00\x00\x00\x01\x7f\x00\x00\x01\x00\x50"[..],
            &b"VP\x01"[..],
            &b"VP\x01\xff\x02\x00\x00\x00\x01\x7f\x00\x00\x01\x00\x50"[..],
            &b"VP\x01\x01\x02\x80\x00\x00\x01\x7f\x00\x00\x01\x00\x50"[..],
            &b"VP\x01\x01\x02\x00\x00\x05\x01\x7f\x00\x00\x01\x00\x50"[..],
            &b"VP\x01\x01\x02\x00\x81"[..],
        ] {
            assert!(PeerRouteHeader::decode_slice(bad_frame).is_err());
            let mut cursor = std::io::Cursor::new(bad_frame);
            assert!(PeerRouteHeader::read_from_stream(&mut cursor)
                .await
                .is_err());
        }
    }

    #[tokio::test]
    async fn control_mux_stream_preserves_buffered_prefix_before_frame_reset() {
        // Case 1: `initial_prefix` followed immediately by `FRAME_RESET` in the same poll
        {
            let (in_tx, in_rx) = mpsc::channel(8);
            let (ctrl_tx, _ctrl_rx) = mpsc::channel(8);
            let (data_tx, _data_rx) = mpsc::channel(8);
            let streams_map = Arc::new(Mutex::new(HashMap::new()));
            streams_map.lock().unwrap().insert(7, in_tx.clone());
            let active = Arc::new(AtomicUsize::new(1));

            in_tx
                .send((super::super::FRAME_RESET, Vec::new()))
                .await
                .unwrap();

            let mut stream = ControlMuxStream::new(
                7,
                in_rx,
                ctrl_tx,
                data_tx,
                streams_map,
                Some(active.clone()),
                Bytes::from_static(b"initial-prefix"),
            );

            let mut buf = [0u8; 64];
            let n = tokio::time::timeout(std::time::Duration::from_secs(1), stream.read(&mut buf))
                .await
                .expect("first read must return buffered initial_prefix immediately")
                .expect("first read must succeed with initial_prefix");
            assert_eq!(&buf[..n], b"initial-prefix");

            let err =
                tokio::time::timeout(std::time::Duration::from_secs(1), stream.read(&mut buf))
                    .await
                    .expect("second read must surface deferred FRAME_RESET without hanging")
                    .expect_err("second read must return ConnectionReset");
            assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        }

        // Case 2: `FRAME_DATA` + `FRAME_RESET` coalesced in the channel within one poll
        {
            let (in_tx, in_rx) = mpsc::channel(8);
            let (ctrl_tx, _ctrl_rx) = mpsc::channel(8);
            let (data_tx, _data_rx) = mpsc::channel(8);
            let streams_map = Arc::new(Mutex::new(HashMap::new()));
            streams_map.lock().unwrap().insert(9, in_tx.clone());

            in_tx
                .send((super::super::FRAME_DATA, b"chunk-1".to_vec()))
                .await
                .unwrap();
            in_tx
                .send((super::super::FRAME_RESET, Vec::new()))
                .await
                .unwrap();

            let mut stream = ControlMuxStream::new(
                9,
                in_rx,
                ctrl_tx,
                data_tx,
                streams_map,
                None,
                Bytes::new(),
            );

            let mut buf = [0u8; 64];
            let n = tokio::time::timeout(std::time::Duration::from_secs(1), stream.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], b"chunk-1");

            let err =
                tokio::time::timeout(std::time::Duration::from_secs(1), stream.read(&mut buf))
                    .await
                    .expect("second read after coalesced FRAME_DATA + FRAME_RESET must not hang")
                    .expect_err("second read must return ConnectionReset");
            assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        }
    }

    #[test]
    fn udp_flow_registry_generation_prevents_stale_drop_eviction_and_relay_validates_remaining_ttl() {
        // 1. Stale UdpFlowGuard::drop must never evict a newer registration for the same (binding_id, flow_id)
        let reg = UdpFlowRegistry::new();
        let fid = reg.alloc_flow_id(HopDirection::Forward);
        let (tx1, mut rx1) = mpsc::channel(4);
        let (tx2, mut rx2) = mpsc::channel(4);
        let (tx_dup, _rx_dup) = mpsc::channel(4);
        let guard1 = reg.register("bind-1".to_string(), fid, tx1);
        assert!(
            reg.try_register("bind-1".to_string(), fid, tx_dup).is_none(),
            "try_register must reject duplicate active (binding_id, flow_id) registration"
        );
        let guard2 = reg.register("bind-1".to_string(), fid, tx2);
        drop(guard1);

        assert_eq!(
            reg.active_flow_count(),
            1,
            "dropping older UdpFlowGuard must NOT evict newer active flow registration"
        );
        assert!(reg.dispatch("bind-1", fid, b"still-alive"));
        assert!(rx1.try_recv().is_err());
        assert_eq!(
            rx2.try_recv().expect("newer flow channel must receive packet after stale guard drop"),
            b"still-alive"
        );
        drop(guard2);
        assert_eq!(reg.active_flow_count(), 0);

        // 2. authorize_peer_route_hop must reject insufficient TTL at Relay hops before dialing downstream
        let route_3hop = Mapping {
            id: "m-3hop".to_string(),
            name: "3-hop-chain".to_string(),
            ingress_node_id: "peer-a".to_string(),
            egress_node_id: "peer-d".to_string(),
            server_id: "peer-a".to_string(),
            client_id: "peer-d".to_string(),
            binding_id: "b-ab".to_string(),
            hops: vec![
                RouteHopSpec {
                    next_node_id: "peer-b".to_string(),
                    dial_mode: "forward".to_string(),
                    binding_id: "b-ab".to_string(),
                    resolved_direction: "forward".to_string(),
                    ..Default::default()
                },
                RouteHopSpec {
                    next_node_id: "peer-c".to_string(),
                    dial_mode: "forward".to_string(),
                    binding_id: "b-bc".to_string(),
                    resolved_direction: "forward".to_string(),
                    ..Default::default()
                },
                RouteHopSpec {
                    next_node_id: "peer-d".to_string(),
                    dial_mode: "reverse".to_string(),
                    binding_id: "b-cd".to_string(),
                    resolved_direction: "reverse".to_string(),
                    ..Default::default()
                },
            ],
            listen_host: "127.0.0.1".to_string(),
            listen_port: 19000,
            target_host: "127.0.0.1".to_string(),
            target_port: 80,
            network: "tcp".to_string(),
            pool: 1,
            enabled: true,
            ..Default::default()
        };

        let (_, _, mut hdr_at_a) =
            build_ingress_route_header(&route_3hop, PeerChannelKind::L4Tcp, 0).unwrap();
        assert_eq!(hdr_at_a.ttl, 3);

        // Short TTL = 1 at first relay peer-b (pop decrements to 0, leaving 2 downstream hops) -> must fail!
        let mut short_ttl_1 = hdr_at_a.clone();
        short_ttl_1.ttl = 1;
        assert!(
            authorize_peer_route_hop(
                "peer-b",
                std::slice::from_ref(&route_3hop),
                "b-ab",
                short_ttl_1,
            )
            .is_err(),
            "Relay hop must reject header when post-pop ttl == 0"
        );

        // Short TTL = 2 at first relay peer-b (pop decrements to 1, but 2 hops C and D still remain!) -> must fail!
        hdr_at_a.ttl = 2;
        assert!(
            authorize_peer_route_hop(
                "peer-b",
                std::slice::from_ref(&route_3hop),
                "b-ab",
                hdr_at_a.clone(),
            )
            .is_err(),
            "Relay hop must reject header when post-pop ttl <= remaining_hops.len()"
        );

        // Exact TTL = 3 succeeds at peer-b -> peer-c -> peer-d
        hdr_at_a.ttl = 3;
        let AuthorizedRouteAction::Relay {
            forwarded_header: hdr_to_c,
            ..
        } = authorize_peer_route_hop(
            "peer-b",
            std::slice::from_ref(&route_3hop),
            "b-ab",
            hdr_at_a,
        )
        .expect("valid TTL=3 must authorize at relay peer-b")
        else {
            panic!("expected Relay at peer-b");
        };
        assert_eq!(hdr_to_c.ttl, 2);
    }
}
