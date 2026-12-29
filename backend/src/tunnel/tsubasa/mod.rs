use std::net::IpAddr;

pub mod crypto;
pub mod fec;
pub mod mimic_quic;
pub mod obfs;
pub mod path;
pub mod session;
pub mod stream;

use crate::config;
use crate::model::{bandwidth_bytes, LocalTLS};
use crate::store;

fn valid_look_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 {
        return false;
    }
    if config::parse_ip_host(domain).is_some() {
        return false;
    }
    if !store::host_ok(domain) {
        return false;
    }
    domain.contains('.')
}

pub fn parse_fallback_site(raw: &str, look_domain: &str) -> Result<Option<(String, u16)>, String> {
    let s = raw.trim();
    if s == "none" {
        return Ok(None);
    }
    if s.is_empty() {
        let ld = look_domain.trim();
        if ld.is_empty() {
            return Ok(None);
        }
        return Ok(Some((ld.to_string(), 443)));
    }
    let is_bracketed = s.starts_with('[');
    let (host, port_str) = config::split_host_port(s)
        .map_err(|_| "tsubasa fallback_site must be none, host:port or [ipv6]:port".to_string())?;
    if host.is_empty() || host.trim() != host {
        return Err("tsubasa fallback_site host must not be empty or padded".to_string());
    }
    if is_bracketed {
        if !matches!(config::parse_ip_host(&host), Some(IpAddr::V6(_))) {
            return Err("tsubasa fallback_site bracketed host must be an IPv6 address".to_string());
        }
    } else if !store::host_ok(&host) {
        return Err("tsubasa fallback_site host is invalid".to_string());
    }
    if (port_str.len() > 1 && port_str.starts_with('0'))
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("tsubasa fallback_site port must be 1-65535".to_string());
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| "tsubasa fallback_site port must be 1-65535".to_string())?;
    if port == 0 {
        return Err("tsubasa fallback_site port must be 1-65535".to_string());
    }
    Ok(Some((config::normalize_ip_host(&host), port)))
}

pub fn validate_tsubasa_config(role: &str, local: &LocalTLS) -> Result<(), String> {
    let t = &local.tsubasa;
    if !local.protocol.is_empty() && local.protocol != "tsubasa" {
        if !t.is_default() {
            return Err(format!("{} cannot contain tsubasa settings", local.protocol));
        }
        return Ok(());
    }
    if !t.enabled() {
        if local.protocol == "tsubasa" || !t.is_default() {
            return Err("tsubasa requires a password".to_string());
        }
        return Ok(());
    }
    if t.password.len() > 128 {
        return Err("tsubasa password must be at most 128 bytes".to_string());
    }
    if local.reality.enabled() {
        return Err("REALITY and Tsubasa cannot both be set".to_string());
    }
    if local.hysteria2.enabled() {
        return Err("Hysteria2 and Tsubasa cannot both be set".to_string());
    }
    if local.xhttp.enabled() {
        return Err("Tsubasa cannot use XHTTP".to_string());
    }
    if !local.cert_pem.is_empty() || !local.key_pem.is_empty() || !local.ca_pem.is_empty() {
        return Err("Tsubasa cannot be combined with certificate PEM".to_string());
    }
    if !local.flow.trim().is_empty() && local.flow.trim() != "none" {
        return Err("Tsubasa cannot use Vision flow".to_string());
    }
    if !local.transport_security.is_empty() {
        return Err("Tsubasa cannot be combined with transport_security".to_string());
    }
    if !local.encryption.is_empty() || !local.decryption.is_empty() {
        return Err("Tsubasa cannot use VLESS encryption/decryption".to_string());
    }
    // Validate raw bounds before calling effective_port_count() / effective_paths().
    if !(0..=16).contains(&t.port_count) {
        return Err("tsubasa port_count must be between 0 and 16".to_string());
    }
    if !(0..=16).contains(&t.paths) {
        return Err("tsubasa paths must be between 0 and 16".to_string());
    }
    if !matches!(t.look.as_str(), "" | "obfs" | "quic") {
        return Err("tsubasa look must be obfs or quic".to_string());
    }
    if !matches!(t.obfs_prefix.as_str(), "" | "plain" | "tls") {
        return Err("tsubasa obfs_prefix must be plain or tls".to_string());
    }
    if role == "client" && !t.fallback_site.is_empty() {
        return Err("client tsubasa config cannot contain fallback_site".to_string());
    }
    match t.effective_look() {
        "quic" => {
            if !valid_look_domain(&t.look_domain) {
                return Err(
                    "tsubasa quic look_domain must be a lowercase DNS hostname with at least two labels"
                        .to_string(),
                );
            }
            if !t.obfs_prefix.is_empty() {
                return Err("tsubasa quic mode cannot set obfs_prefix".to_string());
            }
            parse_fallback_site(&t.fallback_site, &t.look_domain)?;
        }
        _ => {
            if !t.look_domain.is_empty() {
                return Err("tsubasa obfs mode cannot set look_domain".to_string());
            }
            if !t.fallback_site.is_empty() {
                return Err("tsubasa obfs mode cannot set fallback_site".to_string());
            }
        }
    }
    if !t.max_rate.is_empty() {
        bandwidth_bytes(&t.max_rate)?;
    }
    if role == "server" && local.listen_port > 0 {
        let eff_count = i64::from(t.effective_port_count());
        if local.listen_port.saturating_add(eff_count) - 1 > 65535 {
            return Err("tsubasa listen port range exceeds 65535".to_string());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_site_rejects_leading_zero_port_and_padded_bracket_host() {
        assert!(
            parse_fallback_site("cloudflare.com:0443", "cloudflare.com").is_err(),
            "leading-zero port 0443 must be rejected"
        );
        assert!(
            parse_fallback_site("[ ::1 ]:443", "cloudflare.com").is_err(),
            "inner whitespace inside bracketed IPv6 host must be rejected"
        );
        assert_eq!(
            parse_fallback_site("[::1]:443", "cloudflare.com").unwrap(),
            Some(("::1".to_string(), 443))
        );
    }
}
