use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bytes::{BufMut as _, Bytes, BytesMut};
use chrono::TimeZone as _;
use parking_lot::Mutex;
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::mpsc;

use super::vless_enc::TaskedDuplex;
use super::{xhttp_effective_mode, BoxRead, BoxStream, BoxWrite};
use crate::model::{Binding, LocalTLS, XHTTP};

const MAX_XHTTP_SESSIONS: usize = 1024;
const MAX_XHTTP_REORDER_WINDOW: usize = 256;
const CLIENT_PACKET_UP_MAX_SPAN: u64 = 24;
const MAX_XHTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_MAX_EACH_POST_BYTES: usize = 1_000_000;
const CHROMIUM_H2_HEADER_TABLE_SIZE: u32 = 65_536;
const CHROMIUM_H2_STREAM_WINDOW: u32 = 6_291_456;
const CHROMIUM_H2_CONN_WINDOW: u32 = 15_728_640;
const CHROMIUM_H2_MAX_HEADER_LIST_SIZE: u32 = 262_144;
const GO_H2_SERVER_MAX_CONCURRENT_STREAMS: u32 = 250;
const GO_H2_SERVER_INITIAL_WINDOW: u32 = 1_048_576;
const GO_H2_SERVER_CONN_WINDOW: u32 = 1_048_576;
const GO_H2_SERVER_MAX_FRAME_SIZE: u32 = 1_048_576;
const H2_MAX_SEND_BUF: usize = 1024 * 1024;
const H1_READ_HEADER_TIMEOUT_SECS: u64 = 4;
const H1_IDLE_KEEPALIVE_TIMEOUT_SECS: u64 = 60;
const XHTTP_SESSION_SWEEP_INTERVAL_MS: u64 = 5_000;
const XHTTP_HALF_CLOSE_DRAIN_MS: u64 = 750;
const XHTTP_ACTIVE_SESSION_IDLE_MS: u64 = 86_400_000;
const XHTTP_PENDING_SESSION_IDLE_MS: u64 = 30_000;
const PACKET_UP_RETRY_BACKOFF_MS: [u64; 5] = [50, 150, 400, 900, 1800];
pub const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";

const BASE62_CHARS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

pub fn xhttp_alpn_protocols(x: &XHTTP, reality_enabled: bool) -> &'static [&'static str] {
    if !reality_enabled && x.http_version.trim() == "1.1" {
        &["http/1.1"]
    } else {
        &["h2", "http/1.1"]
    }
}

pub fn xhttp_effective_http_version(x: &XHTTP, reality_enabled: bool) -> &'static str {
    match x.http_version.trim() {
        "1.1" => "1.1",
        "2" => "2",
        "3" => "3",
        _ => {
            let mode = xhttp_effective_mode(x, reality_enabled);
            if mode == "packet-up" {
                "1.1"
            } else {
                "2"
            }
        }
    }
}

fn effective_uplink_method(local: &LocalTLS) -> &'static str {
    match local.xhttp.uplink_http_method.as_str() {
        "PUT" => "PUT",
        "OPTIONS" => "OPTIONS",
        _ => "POST",
    }
}

fn effective_request_timeout(local: &LocalTLS) -> Duration {
    if (5..=60).contains(&local.xhttp.request_timeout_seconds) {
        Duration::from_secs(local.xhttp.request_timeout_seconds as u64)
    } else {
        Duration::from_secs(15)
    }
}

fn downlink_content_type(local: &LocalTLS) -> Option<&'static str> {
    if local.xhttp.no_sse_header {
        None
    } else {
        Some("text/event-stream")
    }
}

fn stream_uplink_content_type(local: &LocalTLS) -> Option<&'static str> {
    if local.xhttp.no_grpc_header {
        None
    } else {
        Some("application/grpc")
    }
}

fn effective_padding_bounds(x: &XHTTP) -> (usize, usize) {
    let min_l = if x.padding_bytes > 0 {
        x.padding_bytes as usize
    } else {
        100
    };
    let max_l = if x.padding_max_bytes > 0 && (x.padding_max_bytes as usize) >= min_l {
        x.padding_max_bytes as usize
    } else if x.padding_bytes > 0 {
        min_l
    } else {
        1000
    };
    (min_l, max_l)
}

fn generate_xhttp_padding(x: &XHTTP) -> String {
    let (min_l, max_l) = effective_padding_bounds(x);
    let n = if max_l <= min_l {
        min_l
    } else {
        let mut b = [0u8; 4];
        rand::rng().fill_bytes(&mut b);
        min_l + (u32::from_be_bytes(b) as usize % (max_l - min_l + 1))
    };
    if x.padding_obfs_mode && x.padding_method == "tokenish" {
        let mut raw = vec![0u8; n];
        rand::rng().fill_bytes(&mut raw);
        raw.into_iter()
            .map(|v| BASE62_CHARS[(v as usize) % BASE62_CHARS.len()] as char)
            .collect()
    } else {
        "X".repeat(n)
    }
}

fn xhttp_meta_placement(value: &str) -> &str {
    if value.is_empty() {
        "path"
    } else {
        value
    }
}

fn xhttp_session_key(x: &XHTTP) -> &str {
    if !x.session_id_key.is_empty() {
        &x.session_id_key
    } else if xhttp_meta_placement(&x.session_id_placement) == "header" {
        "X-Session"
    } else {
        "x_session"
    }
}

fn xhttp_seq_key(x: &XHTTP) -> &str {
    if !x.seq_key.is_empty() {
        &x.seq_key
    } else if xhttp_meta_placement(&x.seq_placement) == "header" {
        "X-Seq"
    } else {
        "x_seq"
    }
}

fn xhttp_padding_placement(x: &XHTTP) -> &str {
    if x.padding_placement.is_empty() {
        "query_in_header"
    } else {
        &x.padding_placement
    }
}

fn xhttp_padding_key(x: &XHTTP) -> &str {
    if x.padding_key.is_empty() {
        "x_padding"
    } else {
        &x.padding_key
    }
}

fn xhttp_padding_header(x: &XHTTP) -> &str {
    if !x.padding_header.is_empty() {
        &x.padding_header
    } else if xhttp_padding_placement(x) == "query_in_header" {
        "Referer"
    } else {
        "X-Padding"
    }
}

fn xhttp_data_placement(x: &XHTTP) -> &str {
    if x.uplink_data_placement.is_empty() {
        "body"
    } else {
        &x.uplink_data_placement
    }
}

fn xhttp_data_key(x: &XHTTP) -> &str {
    if !x.uplink_data_key.is_empty() {
        &x.uplink_data_key
    } else if xhttp_data_placement(x) == "header" {
        "X-Payload-Data"
    } else {
        "x_data"
    }
}

fn xhttp_data_chunk_size(x: &XHTTP) -> usize {
    if x.uplink_chunk_size > 0 {
        x.uplink_chunk_size as usize
    } else if xhttp_data_placement(x) == "header" {
        4096
    } else if xhttp_data_placement(x) == "cookie" {
        3072
    } else {
        DEFAULT_MAX_EACH_POST_BYTES
    }
}

fn generate_session_id(x: &XHTTP) -> String {
    if x.session_id_table.is_empty() && x.session_id_length == 0 {
        return uuid::Uuid::new_v4().to_string();
    }
    let table: &[u8] = match x.session_id_table.as_str() {
        "ALPHABET" => b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "Alphabet" => b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "BASE36" => b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "Base62" | "base62" => BASE62_CHARS,
        "HEX" => b"0123456789ABCDEF",
        "alphabet" => b"abcdefghijklmnopqrstuvwxyz",
        "base36" => b"0123456789abcdefghijklmnopqrstuvwxyz",
        "hex" => b"0123456789abcdef",
        "number" => b"0123456789",
        other => other.as_bytes(),
    };
    if table.is_empty() {
        return uuid::Uuid::new_v4().to_string();
    }
    let len = (x.session_id_length as usize).clamp(24, 64);
    let mut rnd = vec![0u8; len];
    rand::rng().fill_bytes(&mut rnd);
    rnd.into_iter()
        .map(|b| table[(b as usize) % table.len()] as char)
        .collect()
}

fn effective_upload_cap(local: &LocalTLS) -> usize {
    let configured_body_max = if local.xhttp.post_bytes_max > 0 {
        (local.xhttp.post_bytes_max as usize).clamp(1024, MAX_XHTTP_BODY_BYTES)
    } else if local.xhttp.max_each_post_bytes > 0 {
        (local.xhttp.max_each_post_bytes as usize).clamp(1024, MAX_XHTTP_BODY_BYTES)
    } else {
        DEFAULT_MAX_EACH_POST_BYTES
    };
    if xhttp_data_placement(&local.xhttp) == "body" {
        return configured_body_max;
    }
    let hdr_limit = if local.xhttp.server_max_header_bytes > 0 {
        local.xhttp.server_max_header_bytes as isize
    } else {
        8192
    };
    let (_, max_pad) = effective_padding_bounds(&local.xhttp);
    let mut budget = hdr_limit - 2048 - max_pad as isize;
    if let Ok(entries) = local.xhttp.headers.entries() {
        for (k, v) in entries {
            budget -= (k.len() + v.len() + 36) as isize;
        }
    }
    let csize = xhttp_data_chunk_size(&local.xhttp);
    if csize == 0 || budget <= 0 {
        return 1024;
    }
    let dkey_len = xhttp_data_key(&local.xhttp).len();
    let max_p = configured_body_max;
    let (mut low, mut high) = (0usize, max_p);
    while low < high {
        let n = low + (high - low).div_ceil(2);
        let encoded = (n * 4).div_ceil(3);
        let chunks = encoded.div_ceil(csize);
        let cost = encoded + chunks * (dkey_len + 40);
        if chunks <= 32 && (cost as isize) <= budget {
            low = n;
        } else {
            high = n - 1;
        }
    }
    low.max(256)
}

fn sample_post_size(local: &LocalTLS) -> usize {
    let cap = effective_upload_cap(local);
    let min_b = if local.xhttp.max_each_post_bytes > 0 {
        (local.xhttp.max_each_post_bytes as usize).clamp(256, cap)
    } else {
        cap
    };
    let max_b = if local.xhttp.post_bytes_max > 0 {
        (local.xhttp.post_bytes_max as usize).clamp(min_b, cap)
    } else {
        min_b
    };
    if max_b <= min_b {
        return min_b;
    }
    let mut b = [0u8; 4];
    rand::rng().fill_bytes(&mut b);
    min_b + (u32::from_be_bytes(b) as usize % (max_b - min_b + 1))
}

fn sample_post_interval_ms(local: &LocalTLS) -> u64 {
    let min_ms = local.xhttp.min_posts_interval_ms.max(0) as u64;
    if min_ms == 0 {
        return 0;
    }
    let max_ms = if local.xhttp.max_posts_interval_ms > 0 {
        (local.xhttp.max_posts_interval_ms as u64).max(min_ms)
    } else {
        min_ms
    };
    if max_ms <= min_ms {
        return min_ms;
    }
    let mut b = [0u8; 4];
    rand::rng().fill_bytes(&mut b);
    min_ms + (u32::from_be_bytes(b) as u64 % (max_ms - min_ms + 1))
}

fn sample_stream_up_keepalive(x: &XHTTP) -> Option<Duration> {
    if x.stream_up_server_secs < 0 {
        return None;
    }
    let (min_s, max_s) = if x.stream_up_server_secs == 0 {
        (20u64, 80u64)
    } else {
        let min_v = x.stream_up_server_secs as u64;
        let max_v = if x.stream_up_server_max_secs >= x.stream_up_server_secs {
            x.stream_up_server_max_secs as u64
        } else {
            min_v
        };
        (min_v, max_v)
    };
    if max_s <= min_s {
        return Some(Duration::from_secs(min_s));
    }
    let mut b = [0u8; 4];
    rand::rng().fill_bytes(&mut b);
    Some(Duration::from_secs(
        min_s + (u32::from_be_bytes(b) as u64 % (max_s - min_s + 1)),
    ))
}

fn anchored_browser_late() -> f64 {
    static LATE: std::sync::OnceLock<f64> = std::sync::OnceLock::new();
    *LATE.get_or_init(|| {
        let mut b = [0u8; 8];
        rand::rng().fill_bytes(&mut b);
        (u64::from_le_bytes(b) >> 11) as f64 / ((1u64 << 53) as f64)
    })
}

fn two_week_browser_version(base_version: u32, released_unix: i64, now_unix: i64, late: f64) -> u32 {
    let elapsed_days = (now_unix - released_unix) / 86_400;
    let days = elapsed_days - 7 - ((late * late * 42.0) as i64);
    base_version + (days.max(0) / 16) as u32
}

fn rolling_chrome_version_at(now_unix: i64, late: f64) -> u32 {
    // Chrome 153 released 2026-09-08 00:00:00 UTC (1_788_825_600)
    two_week_browser_version(153, 1_788_825_600, now_unix, late)
}

fn rolling_firefox_version_at(now_unix: i64, late: f64) -> u32 {
    // Firefox 155 released 2026-09-01 00:00:00 UTC (1_788_220_800)
    two_week_browser_version(155, 1_788_220_800, now_unix, late)
}

fn rolling_safari_version_at(now_unix: i64, late: f64) -> String {
    const SAFARI_MINOR_MAP: [u32; 25] = [
        0, 0, 0, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 4, 4, 4, 5, 5, 5, 5, 5, 6, 6, 6, 6,
    ];
    let min_release = 1_796_083_200i64; // 2026-12-01 00:00:00 UTC
    let anchored = now_unix.max(min_release);
    let dt = chrono::Utc
        .timestamp_opt(anchored, 0)
        .single()
        .unwrap_or_else(chrono::Utc::now);
    let mut release_year = chrono::Datelike::year(&dt);
    let delayed_days = (late * late * late * 75.0).floor() as i64;
    let sep23 = |yr: i32| -> i64 {
        chrono::Utc
            .with_ymd_and_hms(yr, 9, 23, 0, 0, 0)
            .single()
            .map(|t| t.timestamp())
            .unwrap_or(min_release)
            + delayed_days * 86_400
    };
    let mut split_point = sep23(release_year);
    if anchored < split_point {
        release_year -= 1;
        split_point = sep23(release_year);
    }
    let idx = (((anchored - split_point) / 1_296_000).clamp(0, 24)) as usize;
    format!("{}.{}", release_year - 1999, SAFARI_MINOR_MAP[idx])
}

fn rolling_curl_version_at(now_unix: i64, late: f64) -> String {
    let time_current = now_unix / 86_400;
    let time_start = 1_679_270_400i64 / 86_400; // 2023-03-20 UTC
    let time_diff = (time_current - time_start - 60) - ((late * late * 165.0).floor() as i64);
    let minor = (time_diff / 57).max(0);
    format!("8.{}.0", minor)
}

fn greased_sec_ch_ua(major_version: u32, fork_name: &str) -> String {
    const GREASE_NA: [&str; 11] = [" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"];
    const VERSION_NA: [&str; 3] = ["8", "99", "24"];
    const SHUFFLE3: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let seed = major_version as usize;
    let invalid_brand = format!(
        "\"Not{}A{}Brand\";v=\"{}\"",
        GREASE_NA[seed % GREASE_NA.len()],
        GREASE_NA[(seed + 1) % GREASE_NA.len()],
        VERSION_NA[seed % VERSION_NA.len()]
    );
    let chromium = format!("\"Chromium\";v=\"{}\"", major_version);
    let brand_3 = match fork_name {
        "edge" => Some(format!("\"Microsoft Edge\";v=\"{}\"", major_version)),
        "chrome" => Some(format!("\"Google Chrome\";v=\"{}\"", major_version)),
        _ => None,
    };
    if let Some(b3) = brand_3 {
        let ungreased = [invalid_brand, chromium, b3];
        let map = SHUFFLE3[seed % SHUFFLE3.len()];
        let mut shuffled = [String::new(), String::new(), String::new()];
        for (i, &dst) in map.iter().enumerate() {
            shuffled[dst] = ungreased[i].clone();
        }
        shuffled.join(", ")
    } else {
        let ungreased = [invalid_brand, chromium];
        if seed.is_multiple_of(2) {
            format!("{}, {}", ungreased[0], ungreased[1])
        } else {
            format!("{}, {}", ungreased[1], ungreased[0])
        }
    }
}

fn http_gmt_date_header() -> String {
    chrono::Utc::now()
        .format("%a, %d %b %Y %H:%M:%S GMT")
        .to_string()
}

fn extract_origin_host(origin_or_url: &str) -> Option<&str> {
    let after_scheme = origin_or_url
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(origin_or_url);
    let authority = after_scheme.split('/').next()?.trim();
    if authority.is_empty() {
        return None;
    }
    if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split(']').next()
    } else {
        authority.split(':').next()
    }
}

fn is_reserved_custom_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "host"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            | "te"
            | "trailer"
    )
}

fn xhttp_uses_tls(local: &LocalTLS) -> bool {
    local.xhttp.tls || local.transport_security == "tls"
}

fn is_browser_profile_keyword(ua: &str) -> Option<&'static str> {
    match ua.trim().to_ascii_lowercase().as_str() {
        "chrome" => Some("chrome"),
        "firefox" => Some("firefox"),
        "safari" => Some("safari"),
        "edge" => Some("edge"),
        "curl" => Some("curl"),
        "golang" => Some("golang"),
        _ => None,
    }
}

fn collect_xhttp_header_pairs_for_host(local: &LocalTLS, target_host: &str) -> Vec<(String, String)> {
    let custom_entries = local.xhttp.headers.entries().unwrap_or_default();
    let mut ua_keyword: Option<&'static str> = None;
    let mut has_custom_non_keyword_ua = false;
    let mut custom_origin: Option<&str> = None;
    for (k, v) in &custom_entries {
        if k.eq_ignore_ascii_case("user-agent") {
            ua_keyword = is_browser_profile_keyword(v);
            if ua_keyword.is_none() {
                has_custom_non_keyword_ua = true;
            }
        } else if k.eq_ignore_ascii_case("origin") {
            custom_origin = Some(v.as_str());
        }
    }

    if has_custom_non_keyword_ua {
        let mut custom_pairs: Vec<(String, String)> = Vec::with_capacity(custom_entries.len());
        for (k, v) in &custom_entries {
            if k.eq_ignore_ascii_case("user-agent") {
                custom_pairs.push((k.clone(), v.clone()));
            }
        }
        for (k, v) in custom_entries {
            if is_reserved_custom_header(&k) || k.eq_ignore_ascii_case("user-agent") {
                continue;
            }
            custom_pairs.push((k, v));
        }
        return custom_pairs;
    }

    let browser = if let Some(kw) = ua_keyword {
        kw
    } else {
        match local.reality.fingerprint.trim().to_ascii_lowercase().as_str() {
            "firefox" => "firefox",
            "safari" | "ios" => "safari",
            "edge" => "edge",
            _ => "chrome",
        }
    };

    let clean_target_host = target_host
        .strip_prefix('[')
        .and_then(|s| s.split(']').next())
        .unwrap_or_else(|| target_host.split(':').next().unwrap_or(target_host));
    let sec_fetch_site = if let Some(orig) = custom_origin {
        match extract_origin_host(orig) {
            Some(oh) if !clean_target_host.is_empty() && !oh.eq_ignore_ascii_case(clean_target_host) => {
                "cross-site"
            }
            _ => "same-origin",
        }
    } else {
        "same-origin"
    };

    let now_unix = chrono::Utc::now().timestamp().max(1_796_083_200);
    let late = anchored_browser_late();
    let mut pairs: Vec<(String, String)> = Vec::with_capacity(16);

    match browser {
        "chrome" | "edge" => {
            let ver = rolling_chrome_version_at(now_unix, late);
            let mut ua = format!(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{}.0.0.0 Safari/537.36",
                ver
            );
            if browser == "edge" {
                ua.push_str(&format!(" Edg/{}.0.0.0", ver));
            }
            let ch_ua = greased_sec_ch_ua(ver, browser);
            pairs.push(("Pragma".to_string(), "no-cache".to_string()));
            pairs.push(("Cache-Control".to_string(), "no-cache".to_string()));
            pairs.push(("Sec-CH-UA".to_string(), ch_ua));
            pairs.push(("Sec-CH-UA-Mobile".to_string(), "?0".to_string()));
            pairs.push(("Sec-CH-UA-Platform".to_string(), "\"Windows\"".to_string()));
            pairs.push(("DNT".to_string(), "1".to_string()));
            pairs.push(("User-Agent".to_string(), ua));
            pairs.push(("Accept".to_string(), "*/*".to_string()));
            pairs.push(("Sec-Fetch-Site".to_string(), sec_fetch_site.to_string()));
            pairs.push(("Sec-Fetch-Mode".to_string(), "cors".to_string()));
            pairs.push(("Sec-Fetch-Dest".to_string(), "empty".to_string()));
            pairs.push(("Accept-Language".to_string(), "en-US,en;q=0.9".to_string()));
            pairs.push(("Priority".to_string(), "u=1, i".to_string()));
        }
        "firefox" => {
            let ver = rolling_firefox_version_at(now_unix, late);
            let ua = format!(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{}.0) Gecko/20100101 Firefox/{}.0",
                ver, ver
            );
            pairs.push(("User-Agent".to_string(), ua));
            pairs.push(("Accept".to_string(), "*/*".to_string()));
            pairs.push(("Accept-Language".to_string(), "en-US,en;q=0.9".to_string()));
            pairs.push(("Pragma".to_string(), "no-cache".to_string()));
            pairs.push(("Cache-Control".to_string(), "no-cache".to_string()));
            pairs.push(("Sec-Fetch-Dest".to_string(), "empty".to_string()));
            pairs.push(("Sec-Fetch-Mode".to_string(), "cors".to_string()));
            pairs.push(("Sec-Fetch-Site".to_string(), sec_fetch_site.to_string()));
        }
        "safari" => {
            let ver = rolling_safari_version_at(now_unix, late);
            let ua = format!(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{} Safari/605.1.15",
                ver
            );
            pairs.push(("Pragma".to_string(), "no-cache".to_string()));
            pairs.push(("Cache-Control".to_string(), "no-cache".to_string()));
            pairs.push(("Accept".to_string(), "*/*".to_string()));
            pairs.push(("Sec-Fetch-Site".to_string(), sec_fetch_site.to_string()));
            pairs.push(("User-Agent".to_string(), ua));
            pairs.push(("Accept-Language".to_string(), "en-US,en;q=0.9".to_string()));
            pairs.push(("Sec-Fetch-Mode".to_string(), "cors".to_string()));
            pairs.push(("Sec-Fetch-Dest".to_string(), "empty".to_string()));
            pairs.push(("Priority".to_string(), "u=3, i".to_string()));
        }
        "curl" => {
            pairs.push((
                "User-Agent".to_string(),
                format!("curl/{}", rolling_curl_version_at(now_unix, late)),
            ));
        }
        "golang" => {}
        _ => {}
    }

    for (k, v) in custom_entries {
        if is_reserved_custom_header(&k) {
            continue;
        }
        if k.eq_ignore_ascii_case("user-agent") && ua_keyword.is_some() {
            continue;
        }
        if let Some(existing) = pairs.iter_mut().find(|(ek, _)| ek.eq_ignore_ascii_case(&k)) {
            existing.1 = v;
        } else if let Some(sfs_pos) = pairs
            .iter()
            .position(|(ek, _)| ek.eq_ignore_ascii_case("sec-fetch-site"))
        {
            pairs.insert(sfs_pos, (k, v));
        } else {
            pairs.push((k, v));
        }
    }
    pairs
}

#[cfg(test)]
fn collect_xhttp_header_pairs(local: &LocalTLS) -> Vec<(String, String)> {
    collect_xhttp_header_pairs_for_host(local, &local.xhttp.host)
}

#[cfg(test)]
fn format_xhttp_headers(local: &LocalTLS) -> String {
    let mut out = String::new();
    for (k, v) in collect_xhttp_header_pairs(local) {
        out.push_str(&k);
        out.push_str(": ");
        out.push_str(&v);
        out.push_str("\r\n");
    }
    out
}

pub fn normalize_xhttp_path(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        return "/".to_string();
    }
    if t.starts_with('/') {
        t.to_string()
    } else {
        format!("/{}", t)
    }
}

fn join_xhttp_subpath(base: &str, segments: &[String]) -> String {
    if segments.is_empty() {
        return if base.ends_with('/') {
            base.to_string()
        } else {
            format!("{}/", base)
        };
    }
    let joined = segments.join("/");
    if base == "/" {
        format!("/{}", joined)
    } else if base.ends_with('/') {
        format!("{}{}", base, joined)
    } else {
        format!("{}/{}", base, joined)
    }
}

fn extract_xhttp_subpath<'a>(path_only: &'a str, base_path: &str) -> Option<&'a str> {
    let base_trimmed = base_path.trim_end_matches('/');
    if base_trimmed.is_empty() {
        return Some(path_only.trim_start_matches('/').trim_end_matches('/'));
    }
    let rest = path_only.strip_prefix(base_trimmed)?;
    if rest.is_empty() || rest == "/" {
        return Some("");
    }
    let after = rest.strip_prefix('/')?;
    Some(after.trim_end_matches('/'))
}

struct BuiltClientReqParts {
    uri_path_and_query: String,
    headers: Vec<(String, String)>,
    body: Bytes,
    has_fixed_body: bool,
}

fn insert_header_before(
    headers: &mut Vec<(String, String)>,
    key: String,
    val: String,
    before_names_lc: &[&str],
) {
    if let Some(existing) = headers.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(&key)) {
        existing.1 = val;
        return;
    }
    if let Some(idx) = headers.iter().position(|(k, _)| {
        let kl = k.to_ascii_lowercase();
        before_names_lc.contains(&kl.as_str())
    }) {
        headers.insert(idx, (key, val));
    } else {
        headers.push((key, val));
    }
}

#[allow(clippy::too_many_arguments)]
fn build_client_req_parts(
    scheme: &str,
    host: &str,
    base_path: &str,
    local: &LocalTLS,
    sid: Option<&str>,
    seq: Option<u64>,
    uplink_payload: Option<&[u8]>,
    _is_eof: bool,
    explicit_content_type: Option<&str>,
) -> BuiltClientReqParts {
    build_client_req_parts_bytes(
        scheme,
        host,
        base_path,
        local,
        sid,
        seq,
        uplink_payload.map(Bytes::copy_from_slice),
        explicit_content_type,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_client_req_parts_bytes(
    scheme: &str,
    host: &str,
    base_path: &str,
    local: &LocalTLS,
    sid: Option<&str>,
    seq: Option<u64>,
    uplink_payload: Option<Bytes>,
    explicit_content_type: Option<&str>,
) -> BuiltClientReqParts {
    let x = &local.xhttp;
    let mut path_segs: Vec<String> = Vec::new();
    let mut query_pairs: Vec<(String, String)> = Vec::new();
    let mut headers = collect_xhttp_header_pairs_for_host(local, host);
    let mut cookies: Vec<(String, String)> = Vec::new();
    let mut extra_meta_headers: Vec<(String, String)> = Vec::new();

    if let Some(s) = sid {
        match xhttp_meta_placement(&x.session_id_placement) {
            "query" => query_pairs.push((xhttp_session_key(x).to_string(), s.to_string())),
            "header" => extra_meta_headers.push((xhttp_session_key(x).to_string(), s.to_string())),
            "cookie" => cookies.push((xhttp_session_key(x).to_string(), s.to_string())),
            _ => path_segs.push(s.to_string()),
        }
    }

    if let Some(q) = seq {
        let qs = q.to_string();
        match xhttp_meta_placement(&x.seq_placement) {
            "query" => query_pairs.push((xhttp_seq_key(x).to_string(), qs)),
            "header" => extra_meta_headers.push((xhttp_seq_key(x).to_string(), qs)),
            "cookie" => cookies.push((xhttp_seq_key(x).to_string(), qs)),
            _ => path_segs.push(qs),
        }
    }

    let mut body = Bytes::new();
    let mut has_fixed_body = false;
    let mut final_ct = explicit_content_type.map(|s| s.to_string());
    if let Some(data) = uplink_payload {
        has_fixed_body = true;
        match xhttp_data_placement(x) {
            "header" => {
                if !data.is_empty() {
                    let encoded = URL_SAFE_NO_PAD.encode(&data);
                    let csize = xhttp_data_chunk_size(x);
                    let key_prefix = xhttp_data_key(x);
                    for (idx, chunk) in encoded.as_bytes().chunks(csize).enumerate() {
                        extra_meta_headers.push((
                            format!("{}-{}", key_prefix, idx),
                            String::from_utf8_lossy(chunk).into_owned(),
                        ));
                    }
                }
                final_ct = None;
            }
            "cookie" => {
                if !data.is_empty() {
                    let encoded = URL_SAFE_NO_PAD.encode(&data);
                    let csize = xhttp_data_chunk_size(x);
                    let key_prefix = xhttp_data_key(x);
                    for (idx, chunk) in encoded.as_bytes().chunks(csize).enumerate() {
                        cookies.push((
                            format!("{}_{}", key_prefix, idx),
                            String::from_utf8_lossy(chunk).into_owned(),
                        ));
                    }
                }
                final_ct = None;
            }
            _ => {
                body = data;
            }
        }
    }

    let pad = generate_xhttp_padding(x);
    if x.padding_obfs_mode {
        match xhttp_padding_placement(x) {
            "query" => query_pairs.push((xhttp_padding_key(x).to_string(), pad.clone())),
            "header" => extra_meta_headers.push((xhttp_padding_header(x).to_string(), pad.clone())),
            "cookie" => cookies.push((xhttp_padding_key(x).to_string(), pad.clone())),
            _ => {}
        }
    }

    let base_for_referer = join_xhttp_subpath(base_path, &[]);
    let path_str = join_xhttp_subpath(base_path, &path_segs);
    let uri_path_and_query = if query_pairs.is_empty() {
        path_str
    } else {
        let qs: Vec<String> = query_pairs
            .iter()
            .map(|(k, v)| format!("{}={}", k, v))
            .collect();
        format!("{}?{}", path_str, qs.join("&"))
    };

    if let Some(ct) = final_ct {
        insert_header_before(
            &mut headers,
            "Content-Type".to_string(),
            ct,
            &["accept", "sec-fetch-site", "accept-language", "priority"],
        );
    }

    for (mk, mv) in extra_meta_headers {
        insert_header_before(
            &mut headers,
            mk,
            mv,
            &["sec-fetch-site", "accept-language", "priority"],
        );
    }

    // Default Xray non-obfs mode AND `query_in_header` obfs mode place `?x_padding=...` in `Referer`
    // using the normalized base path WITHOUT `/sid/seq` appended (matching upstream FillPacketRequest).
    if !x.padding_obfs_mode || xhttp_padding_placement(x) == "query_in_header" {
        let hdr_name = if x.padding_obfs_mode {
            xhttp_padding_header(x)
        } else {
            "Referer"
        };
        let pkey = if x.padding_obfs_mode {
            xhttp_padding_key(x)
        } else {
            "x_padding"
        };
        let sep = if base_for_referer.contains('?') {
            '&'
        } else {
            '?'
        };
        let val = if hdr_name.eq_ignore_ascii_case("referer") {
            format!(
                "{}://{}{}{}{}={}",
                scheme, host, base_for_referer, sep, pkey, pad
            )
        } else {
            format!("?{}={}", pkey, pad)
        };
        insert_header_before(
            &mut headers,
            hdr_name.to_string(),
            val,
            &["accept-language", "cookie", "priority"],
        );
    }

    if !cookies.is_empty() {
        let joined: Vec<String> = cookies
            .into_iter()
            .map(|(k, v)| format!("{}={}", k, v))
            .collect();
        insert_header_before(
            &mut headers,
            "Cookie".to_string(),
            joined.join("; "),
            &["priority"],
        );
    }

    BuiltClientReqParts {
        uri_path_and_query,
        headers,
        body,
        has_fixed_body,
    }
}

fn parse_query_map(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    map
}

fn parse_cookie_map(headers: &HashMap<String, String>) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if let Some(raw) = headers.get("cookie") {
        for part in raw.split(';') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                out.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }
    out
}

fn canonical_h1_header_name(raw: &str) -> String {
    raw.split('-')
        .map(|seg| {
            let mut chars = seg.chars();
            match chars.next() {
                None => String::new(),
                Some(first) => {
                    let mut out = String::with_capacity(seg.len());
                    out.push(first.to_ascii_uppercase());
                    for c in chars {
                        out.push(c.to_ascii_lowercase());
                    }
                    out
                }
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

fn server_response_padding_header(local: &LocalTLS) -> (String, String) {
    server_response_padding_header_cased(local, false)
}

fn server_response_padding_header_cased(local: &LocalTLS, h1_canonical: bool) -> (String, String) {
    let x = &local.xhttp;
    let pad = generate_xhttp_padding(x);
    if x.padding_obfs_mode && xhttp_padding_placement(x) == "cookie" {
        (
            if h1_canonical {
                "Set-Cookie".to_string()
            } else {
                "set-cookie".to_string()
            },
            format!("{}={}; Path=/; HttpOnly", xhttp_padding_key(x), pad),
        )
    } else if x.padding_obfs_mode && xhttp_padding_placement(x) == "header" {
        let h = xhttp_padding_header(x);
        (
            if h1_canonical {
                canonical_h1_header_name(h)
            } else {
                h.to_ascii_lowercase()
            },
            pad,
        )
    } else {
        (
            if h1_canonical {
                "X-Padding".to_string()
            } else {
                "x-padding".to_string()
            },
            pad,
        )
    }
}

fn validate_incoming_padding(
    x: &XHTTP,
    query_map: &HashMap<String, String>,
    cookies: &HashMap<String, String>,
    headers: &HashMap<String, String>,
) -> bool {
    let (min_l, max_l) = effective_padding_bounds(x);
    let check_len = |s: &str| s.len() >= min_l && s.len() <= max_l;

    let extract_query_in_hdr = |hdr_name: &str, pkey: &str| -> Option<String> {
        let hv = headers.get(&hdr_name.to_ascii_lowercase())?;
        let q = hv.split_once('?').map(|(_, q)| q).unwrap_or(hv.as_str());
        parse_query_map(q).remove(pkey)
    };

    if x.padding_obfs_mode {
        let pkey = xhttp_padding_key(x);
        match xhttp_padding_placement(x) {
            "query" => query_map.get(pkey).is_some_and(|v| check_len(v)),
            "cookie" => cookies.get(pkey).is_some_and(|v| check_len(v)),
            "header" => headers
                .get(&xhttp_padding_header(x).to_ascii_lowercase())
                .is_some_and(|v| check_len(v)),
            _ => extract_query_in_hdr(xhttp_padding_header(x), pkey)
                .is_some_and(|v| check_len(&v)),
        }
    } else {
        if let Some(v) = extract_query_in_hdr("referer", "x_padding") {
            return check_len(&v);
        }
        if let Some(v) = query_map.get("x_padding") {
            return check_len(v);
        }
        if let Some(v) = headers.get("x-padding") {
            return check_len(v);
        }
        false
    }
}

fn format_http_authority_host(h: &str) -> String {
    let clean = crate::config::normalize_ip_host(h);
    if clean.contains(':') && !clean.starts_with('[') {
        format!("[{}]", clean)
    } else {
        clean
    }
}

fn validate_request_host_and_headers(
    local: &LocalTLS,
    req_host: &str,
    req_headers: &HashMap<String, String>,
    is_options_preflight: bool,
) -> bool {
    let expected_host = crate::config::normalize_ip_host(&local.xhttp.host);
    if !expected_host.is_empty() {
        let clean_host = if let Some(stripped) = req_host.strip_prefix('[') {
            stripped.split(']').next().unwrap_or(req_host)
        } else {
            req_host.split(':').next().unwrap_or(req_host)
        };
        if !clean_host.eq_ignore_ascii_case(&expected_host) {
            return false;
        }
    }
    if !is_options_preflight {
        if let Ok(entries) = local.xhttp.headers.entries() {
            for (k, v) in entries {
                if is_reserved_custom_header(&k) || k.eq_ignore_ascii_case("user-agent") {
                    continue;
                }
                let key_lc = k.to_ascii_lowercase();
                if req_headers.get(&key_lc).map(|s| s.as_str()) != Some(v.as_str()) {
                    return false;
                }
            }
        }
    }
    true
}

fn path_matches_xhttp_base(raw_uri: &str, local: &LocalTLS) -> bool {
    let path_only = raw_uri.split_once('?').map(|(p, _)| p).unwrap_or(raw_uri);
    let base_path = normalize_xhttp_path(&local.xhttp.path);
    extract_xhttp_subpath(path_only, &base_path).is_some()
}

enum ParsedXhttpRoute {
    StreamOne,
    DownlinkGet { sid: String },
    StreamUp { sid: String },
    PacketUp {
        sid: String,
        seq: u64,
        header_or_cookie_data: Option<Vec<u8>>,
        explicit_eof: bool,
    },
}

fn parse_xhttp_route(
    method: &str,
    raw_uri: &str,
    headers: &HashMap<String, String>,
    local: &LocalTLS,
) -> Result<ParsedXhttpRoute, u16> {
    let x = &local.xhttp;
    let (path_only, query_str) = raw_uri.split_once('?').unwrap_or((raw_uri, ""));
    let base_path = normalize_xhttp_path(&x.path);
    let Some(sub) = extract_xhttp_subpath(path_only, &base_path) else {
        return Err(404);
    };

    let query_map = parse_query_map(query_str);
    let cookies = parse_cookie_map(headers);
    if !validate_incoming_padding(x, &query_map, &cookies, headers) {
        return Err(400);
    }

    let mut path_parts: VecDeque<&str> = if sub.is_empty() {
        VecDeque::new()
    } else {
        sub.split('/').collect()
    };

    let eff_mode = xhttp_effective_mode(x, local.reality.enabled());
    let expected_method = effective_uplink_method(local);

    if eff_mode == "stream-one" && method == expected_method && path_parts.is_empty() {
        return Ok(ParsedXhttpRoute::StreamOne);
    }

    let sid_opt: Option<String> = match xhttp_meta_placement(&x.session_id_placement) {
        "query" => query_map.get(xhttp_session_key(x)).cloned(),
        "header" => headers
            .get(&xhttp_session_key(x).to_ascii_lowercase())
            .or_else(|| {
                x.session_id_key
                    .is_empty()
                    .then(|| headers.get("x-session-id"))
                    .flatten()
            })
            .cloned(),
        "cookie" => cookies.get(xhttp_session_key(x)).cloned(),
        _ => path_parts.pop_front().map(|s| s.to_string()),
    };

    if method == "GET" {
        let sid = sid_opt.ok_or(400u16)?;
        if !path_parts.is_empty() || !is_valid_xhttp_sid(&sid) {
            return Err(400);
        }
        return Ok(ParsedXhttpRoute::DownlinkGet { sid });
    }

    if method != expected_method {
        return Err(400);
    }

    if sid_opt.is_none() && path_parts.is_empty() {
        return Ok(ParsedXhttpRoute::StreamOne);
    }
    let sid = sid_opt.ok_or(400u16)?;
    if !is_valid_xhttp_sid(&sid) {
        return Err(400);
    }

    let seq_raw_opt: Option<String> = match xhttp_meta_placement(&x.seq_placement) {
        "query" => query_map.get(xhttp_seq_key(x)).cloned(),
        "header" => headers
            .get(&xhttp_seq_key(x).to_ascii_lowercase())
            .or_else(|| {
                x.seq_key
                    .is_empty()
                    .then(|| headers.get("x-request-seq"))
                    .flatten()
            })
            .cloned(),
        "cookie" => cookies.get(xhttp_seq_key(x)).cloned(),
        _ => path_parts.pop_front().map(|s| s.to_string()),
    };

    if !path_parts.is_empty() {
        return Err(400);
    }

    if let Some(seq_str) = seq_raw_opt {
        let seq = seq_str.parse::<u64>().map_err(|_| 400u16)?;
        let explicit_eof = headers
            .get("x-veilink-eof")
            .is_some_and(|v| v.trim() == "1");
        let header_or_cookie_data = match xhttp_data_placement(x) {
            "header" => {
                let prefix = xhttp_data_key(x).to_ascii_lowercase();
                let mut b64 = String::new();
                for idx in 0..32 {
                    let key = format!("{}-{}", prefix, idx);
                    if let Some(chunk) = headers.get(&key) {
                        b64.push_str(chunk.trim());
                    } else {
                        break;
                    }
                }
                let decoded = if b64.is_empty() {
                    Vec::new()
                } else {
                    URL_SAFE_NO_PAD.decode(b64.as_bytes()).map_err(|_| 400u16)?
                };
                Some(decoded)
            }
            "cookie" => {
                let prefix = xhttp_data_key(x);
                let mut b64 = String::new();
                for idx in 0..32 {
                    let key = format!("{}_{}", prefix, idx);
                    if let Some(chunk) = cookies.get(&key) {
                        b64.push_str(chunk.trim());
                    } else {
                        break;
                    }
                }
                let decoded = if b64.is_empty() {
                    Vec::new()
                } else {
                    URL_SAFE_NO_PAD.decode(b64.as_bytes()).map_err(|_| 400u16)?
                };
                Some(decoded)
            }
            _ => None,
        };
        Ok(ParsedXhttpRoute::PacketUp {
            sid,
            seq,
            header_or_cookie_data,
            explicit_eof,
        })
    } else {
        Ok(ParsedXhttpRoute::StreamUp { sid })
    }
}

pub fn is_valid_xhttp_sid(sid: &str) -> bool {
    !sid.is_empty()
        && sid.len() <= 128
        && sid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub struct XhttpServerState {
    sessions: Mutex<HashMap<String, Arc<XhttpSession>>>,
    epoch: Instant,
    last_sweep_ms: AtomicU64,
}

struct XhttpSession {
    up_tx: mpsc::Sender<SessionPacket>,
    dn_rx: tokio::sync::Mutex<Option<tokio::io::ReadHalf<DuplexStream>>>,
    dn_taken: AtomicBool,
    up_done: AtomicBool,
    dn_done: AtomicBool,
    active_posts: AtomicUsize,
    dn_done_notify: tokio::sync::Notify,
    last_active_ms: AtomicU64,
}

struct ActivePostGuard<'a>(&'a AtomicUsize);
impl Drop for ActivePostGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

enum SessionPacket {
    SeqData(u64, Bytes),
    SeqEof(u64),
    StreamData(Bytes),
    StreamEof,
}

impl XhttpSession {
    fn touch(&self, epoch: &Instant) {
        let ms = epoch.elapsed().as_millis() as u64;
        self.last_active_ms.store(ms, Ordering::Relaxed);
    }

    fn enter_post(&self) -> ActivePostGuard<'_> {
        self.active_posts.fetch_add(1, Ordering::AcqRel);
        ActivePostGuard(&self.active_posts)
    }

    fn max_idle_ms(&self) -> u64 {
        if self.dn_taken.load(Ordering::Relaxed) {
            if !self.dn_done.load(Ordering::Relaxed) {
                XHTTP_ACTIVE_SESSION_IDLE_MS
            } else if self.active_posts.load(Ordering::Acquire) > 0 {
                XHTTP_PENDING_SESSION_IDLE_MS
            } else {
                XHTTP_HALF_CLOSE_DRAIN_MS
            }
        } else {
            XHTTP_PENDING_SESSION_IDLE_MS
        }
    }
}

struct XhttpSessionStreamGuard {
    inner: tokio::io::DuplexStream,
    wrote_downlink: Arc<AtomicBool>,
    _drop_tx: tokio::sync::oneshot::Sender<()>,
}

impl AsyncRead for XhttpSessionStreamGuard {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for XhttpSessionStreamGuard {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(res, Poll::Ready(Ok(n)) if n > 0) {
            self.wrote_downlink.store(true, Ordering::Relaxed);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl XhttpServerState {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            sessions: Mutex::new(HashMap::new()),
            epoch: Instant::now(),
            last_sweep_ms: AtomicU64::new(0),
        })
    }

    fn get_or_create_session<F>(
        self: &Arc<Self>,
        sid: &str,
        reorder_window: usize,
        on_new_stream: F,
    ) -> Option<Arc<XhttpSession>>
    where
        F: FnOnce(BoxStream),
    {
        if !is_valid_xhttp_sid(sid) {
            return None;
        }
        let reorder_cap = reorder_window.clamp(96, MAX_XHTTP_REORDER_WINDOW);
        let now_ms = self.epoch.elapsed().as_millis() as u64;
        let mut map = self.sessions.lock();
        if map.len() >= 16 {
            let last_sweep = self.last_sweep_ms.load(Ordering::Relaxed);
            if now_ms.saturating_sub(last_sweep) >= XHTTP_SESSION_SWEEP_INTERVAL_MS
                && self
                    .last_sweep_ms
                    .compare_exchange(
                        last_sweep,
                        now_ms,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    )
                    .is_ok()
            {
                map.retain(|_, s| {
                    !s.up_tx.is_closed()
                        && now_ms.saturating_sub(s.last_active_ms.load(Ordering::Relaxed))
                            < s.max_idle_ms()
                });
            }
        }
        if let Some(existing) = map.get(sid) {
            existing.touch(&self.epoch);
            return Some(existing.clone());
        }
        if map.len() >= MAX_XHTTP_SESSIONS {
            self.last_sweep_ms.store(now_ms, Ordering::Relaxed);
            map.retain(|_, s| {
                !s.up_tx.is_closed()
                    && now_ms.saturating_sub(s.last_active_ms.load(Ordering::Relaxed))
                        < s.max_idle_ms()
            });
            if map.len() >= MAX_XHTTP_SESSIONS {
                // Evict one unauthenticated pending session (`!dn_taken`) if present before rejecting
                if let Some(evict_sid) = map
                    .iter()
                    .find(|(_, s)| !s.dn_taken.load(Ordering::Relaxed))
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&evict_sid);
                }
            }
            if map.len() >= MAX_XHTTP_SESSIONS {
                return None;
            }
        }

        let (server_stream, bridge_stream) = tokio::io::duplex(256 * 1024);
        let (peer_drop_tx, mut peer_drop_rx) = tokio::sync::oneshot::channel::<()>();
        let wrote_downlink = Arc::new(AtomicBool::new(false));
        let guarded_server_stream = XhttpSessionStreamGuard {
            inner: server_stream,
            wrote_downlink: wrote_downlink.clone(),
            _drop_tx: peer_drop_tx,
        };
        let (dn_read, mut up_write) = tokio::io::split(bridge_stream);
        let (up_tx, mut up_rx) = mpsc::channel::<SessionPacket>(64);
        let state_weak = Arc::downgrade(self);
        let sid_owned = sid.to_string();
        let sess = Arc::new(XhttpSession {
            up_tx,
            dn_rx: tokio::sync::Mutex::new(Some(dn_read)),
            dn_taken: AtomicBool::new(false),
            up_done: AtomicBool::new(false),
            dn_done: AtomicBool::new(false),
            active_posts: AtomicUsize::new(0),
            dn_done_notify: tokio::sync::Notify::new(),
            last_active_ms: AtomicU64::new(now_ms),
        });
        let sess_weak = Arc::downgrade(&sess);

        tokio::spawn(async move {
            let mut next_seq = 0u64;
            let mut pending: BTreeMap<u64, Bytes> = BTreeMap::new();
            let mut eof_seq: Option<u64> = None;
            let mut abort_session = false;
            loop {
                let (poll_dur, dn_notify) = if let Some(s) = sess_weak.upgrade() {
                    let dur = if s.dn_done.load(Ordering::Relaxed) {
                        Duration::from_millis(200)
                    } else {
                        Duration::from_secs(15)
                    };
                    (dur, Some(s))
                } else {
                    (Duration::from_millis(200), None)
                };
                let pkt = tokio::select! {
                    _ = &mut peer_drop_rx => {
                        abort_session = !wrote_downlink.load(Ordering::Relaxed);
                        break;
                    }
                    _ = async {
                        match &dn_notify {
                            Some(s) if !s.dn_done.load(Ordering::Relaxed) => {
                                s.dn_done_notify.notified().await;
                            }
                            _ => std::future::pending::<()>().await,
                        }
                    } => {
                        continue;
                    }
                    recv_res = tokio::time::timeout(poll_dur, up_rx.recv()) => {
                        match recv_res {
                            Ok(Some(p)) => p,
                            Ok(None) => break,
                            Err(_) => {
                                if let (Some(st), Some(s)) = (state_weak.upgrade(), sess_weak.upgrade()) {
                                    let now = st.epoch.elapsed().as_millis() as u64;
                                    if now.saturating_sub(s.last_active_ms.load(Ordering::Relaxed))
                                        >= s.max_idle_ms()
                                    {
                                        abort_session = !s.dn_done.load(Ordering::Relaxed);
                                        break;
                                    }
                                    continue;
                                } else {
                                    abort_session = true;
                                    break;
                                }
                            }
                        }
                    }
                };
                match pkt {
                    SessionPacket::StreamData(data) => {
                        if up_write.write_all(&data).await.is_err() {
                            abort_session = true;
                            break;
                        }
                    }
                    SessionPacket::SeqData(seq, data) => {
                        if seq < next_seq {
                            continue;
                        }
                        if seq.saturating_sub(next_seq) >= reorder_cap as u64
                            || pending.len() >= reorder_cap
                        {
                            abort_session = true;
                            break;
                        }
                        pending.insert(seq, data);
                        while let Some(chunk) = pending.remove(&next_seq) {
                            next_seq += 1;
                            if up_write.write_all(&chunk).await.is_err() {
                                abort_session = true;
                                break;
                            }
                        }
                        if abort_session {
                            break;
                        }
                        if eof_seq == Some(next_seq) {
                            let _ = up_write.shutdown().await;
                            break;
                        }
                    }
                    SessionPacket::SeqEof(at_seq) => {
                        eof_seq = Some(at_seq);
                        if eof_seq == Some(next_seq) {
                            let _ = up_write.shutdown().await;
                            break;
                        }
                    }
                    SessionPacket::StreamEof => {
                        while let Ok(rem) = up_rx.try_recv() {
                            match rem {
                                SessionPacket::StreamData(data) => {
                                    if up_write.write_all(&data).await.is_err() {
                                        abort_session = true;
                                        break;
                                    }
                                }
                                SessionPacket::SeqData(seq, data) => {
                                    if seq < next_seq {
                                        continue;
                                    }
                                    if seq.saturating_sub(next_seq) >= reorder_cap as u64
                                        || pending.len() >= reorder_cap
                                    {
                                        abort_session = true;
                                        break;
                                    }
                                    pending.insert(seq, data);
                                    while let Some(chunk) = pending.remove(&next_seq) {
                                        next_seq += 1;
                                        if up_write.write_all(&chunk).await.is_err() {
                                            abort_session = true;
                                            break;
                                        }
                                    }
                                    if abort_session {
                                        break;
                                    }
                                }
                                SessionPacket::SeqEof(_) | SessionPacket::StreamEof => {}
                            }
                        }
                        let _ = up_write.shutdown().await;
                        break;
                    }
                }
            }
            let _ = up_write.shutdown().await;
            if let (Some(st), Some(s)) = (state_weak.upgrade(), sess_weak.upgrade()) {
                s.up_done.store(true, Ordering::SeqCst);
                let dn_taken = s.dn_taken.load(Ordering::SeqCst);
                let dn_done = s.dn_done.load(Ordering::SeqCst);
                if abort_session || dn_done {
                    st.remove_session_arc(&sid_owned, &s);
                } else if !dn_taken {
                    if wrote_downlink.load(Ordering::Relaxed) {
                        let st_delayed = st.clone();
                        let s_delayed = s.clone();
                        let sid_delayed = sid_owned.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                            if !s_delayed.dn_taken.load(Ordering::SeqCst)
                                || s_delayed.dn_done.load(Ordering::SeqCst)
                            {
                                st_delayed.remove_session_arc(&sid_delayed, &s_delayed);
                            }
                        });
                    } else {
                        st.remove_session_arc(&sid_owned, &s);
                    }
                }
            }
        });

        map.insert(sid.to_string(), sess.clone());
        drop(map);

        on_new_stream(Box::new(guarded_server_stream));
        Some(sess)
    }

    fn remove_session(&self, sid: &str) {
        self.sessions.lock().remove(sid);
    }

    fn remove_session_arc(&self, sid: &str, sess: &Arc<XhttpSession>) {
        let mut map = self.sessions.lock();
        if map.get(sid).is_some_and(|cur| Arc::ptr_eq(cur, sess)) {
            map.remove(sid);
        }
    }

    fn finish_downlink(&self, sid: &str, sess: &Arc<XhttpSession>, force_abort: bool) {
        sess.touch(&self.epoch);
        sess.dn_done.store(true, Ordering::SeqCst);
        sess.dn_done_notify.notify_waiters();
        if force_abort || sess.up_done.load(Ordering::SeqCst) {
            self.remove_session_arc(sid, sess);
        }
    }

    #[cfg(test)]
    pub fn session_count(&self) -> usize {
        self.sessions.lock().len()
    }
}

pub(crate) struct PrefixedStream {
    prefix: Vec<u8>,
    pos: usize,
    inner: BoxStream,
}

pub(crate) struct PrefixedReadHalf {
    prefix: Vec<u8>,
    pos: usize,
    inner: BoxRead,
}

impl PrefixedStream {
    pub(crate) fn new(prefix: Vec<u8>, inner: BoxStream) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }

    pub(crate) fn into_split(self) -> (PrefixedReadHalf, BoxWrite) {
        let (r, w) = super::split_box_stream(self.inner);
        (
            PrefixedReadHalf {
                prefix: self.prefix,
                pos: self.pos,
                inner: r,
            },
            w,
        )
    }
}

impl AsyncRead for PrefixedReadHalf {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rem = &self.prefix[self.pos..];
            let n = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..n]);
            self.pos += n;
            if self.pos >= self.prefix.len() {
                self.prefix.clear();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rem = &self.prefix[self.pos..];
            let n = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..n]);
            self.pos += n;
            if self.pos >= self.prefix.len() {
                self.prefix.clear();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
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

async fn h2_send_chunk(send: &mut h2::SendStream<Bytes>, mut data: Bytes) -> io::Result<()> {
    while !data.is_empty() {
        let want = data.len().min(65536);
        send.reserve_capacity(want);
        let cap = match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
            Some(Ok(c)) if c > 0 => c.min(data.len()),
            _ => return Err(io::Error::new(io::ErrorKind::BrokenPipe, "h2 send closed")),
        };
        let chunk = data.split_to(cap);
        send.send_data(chunk, false)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
    }
    Ok(())
}

async fn write_h1_not_found<W: AsyncWrite + Unpin>(wr: &mut W, keep_alive: bool) -> io::Result<()> {
    let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
    let resp = format!(
        "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nDate: {}\r\nContent-Length: 19\r\nConnection: {}\r\n\r\n404 page not found\n",
        http_gmt_date_header(),
        conn_hdr
    );
    wr.write_all(resp.as_bytes()).await?;
    wr.flush().await
}

async fn write_h1_bad_request<W: AsyncWrite + Unpin>(wr: &mut W) {
    let _ = wr
        .write_all(
            b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request",
        )
        .await;
    let _ = wr.flush().await;
}

pub async fn handle_xhttp_server_conn<F>(
    mut conn: BoxStream,
    local: LocalTLS,
    state: Arc<XhttpServerState>,
    on_tunnel_stream: F,
) where
    F: Fn(BoxStream) + Send + Sync + 'static,
{
    let mut peek4 = [0u8; 4];
    let first_n = match tokio::time::timeout(
        Duration::from_secs(H1_READ_HEADER_TIMEOUT_SECS),
        conn.read(&mut peek4),
    )
    .await
    {
        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
        Ok(Ok(n)) => n,
    };
    let mut init_buf = peek4[..first_n].to_vec();
    while init_buf.len() < 4 && b"PRI "[..init_buf.len()] == init_buf[..] {
        let mut one = [0u8; 4];
        let need = 4 - init_buf.len();
        match tokio::time::timeout(
            Duration::from_secs(H1_READ_HEADER_TIMEOUT_SECS),
            conn.read(&mut one[..need]),
        )
        .await
        {
            Ok(Ok(n)) if n > 0 => init_buf.extend_from_slice(&one[..n]),
            _ => return,
        }
    }

    let on_tunnel_stream = Arc::new(on_tunnel_stream);
    let max_header_bytes = if (8192..=32768).contains(&local.xhttp.server_max_header_bytes) {
        local.xhttp.server_max_header_bytes as usize
    } else {
        8192
    };

    if init_buf.starts_with(b"PRI ") {
        let prefixed = PrefixedStream {
            prefix: init_buf,
            pos: 0,
            inner: conn,
        };
        let mut builder = h2::server::Builder::new();
        builder
            .initial_window_size(GO_H2_SERVER_INITIAL_WINDOW)
            .initial_connection_window_size(GO_H2_SERVER_CONN_WINDOW)
            .max_frame_size(GO_H2_SERVER_MAX_FRAME_SIZE)
            .max_send_buffer_size(H2_MAX_SEND_BUF)
            .max_concurrent_streams(GO_H2_SERVER_MAX_CONCURRENT_STREAMS)
            .max_header_list_size((max_header_bytes as u32).saturating_add(320));
        let Ok(Ok(mut h2_conn)) =
            tokio::time::timeout(Duration::from_secs(15), builder.handshake(prefixed)).await
        else {
            return;
        };
        while let Some(Ok((req, respond))) = h2_conn.accept().await {
            let local_c = local.clone();
            let state_c = state.clone();
            let cb_c = on_tunnel_stream.clone();
            tokio::spawn(async move {
                handle_xhttp_h2_stream(req, respond, local_c, state_c, cb_c).await;
            });
        }
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            std::future::poll_fn(|cx| h2_conn.poll_closed(cx)),
        )
        .await;
        return;
    }

    let reorder_win = if local.xhttp.max_buffered_posts > 0 {
        (local.xhttp.max_buffered_posts as usize).max(32)
    } else {
        MAX_XHTTP_REORDER_WINDOW
    };
    let dn_ctype = downlink_content_type(&local);
    let (mut rd, mut wr) = super::split_box_stream(conn);
    let mut read_buf: Vec<u8> = Vec::with_capacity(8192);
    read_buf.extend_from_slice(&init_buf);
    let mut first_req = true;

    loop {
        if !first_req && read_buf.is_empty() {
            let mut one = [0u8; 4096];
            match tokio::time::timeout(
                Duration::from_secs(H1_IDLE_KEEPALIVE_TIMEOUT_SECS),
                rd.read(&mut one),
            )
            .await
            {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => read_buf.extend_from_slice(&one[..n]),
            }
        }
        first_req = false;

        let req = match tokio::time::timeout(
            Duration::from_secs(H1_READ_HEADER_TIMEOUT_SECS),
            read_http_request_head(&mut rd, &mut read_buf, max_header_bytes),
        )
        .await
        {
            Ok(Ok(Some(r))) => r,
            Ok(Ok(None)) => break,
            Ok(Err(_)) => {
                write_h1_bad_request(&mut wr).await;
                break;
            }
            Err(_) => break,
        };

        let client_wants_close = req
            .headers
            .get("connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"));
        let can_keepalive_on_404 =
            !client_wants_close && !req.chunked && req.content_length <= 65536;

        let is_cors_options =
            req.method == "OPTIONS" && req.headers.contains_key("access-control-request-method");
        if !validate_request_host_and_headers(&local, &req.host, &req.headers, is_cors_options) {
            if can_keepalive_on_404
                && req.content_length > 0
                && tokio::time::timeout(
                    Duration::from_secs(H1_READ_HEADER_TIMEOUT_SECS),
                    read_exact_with_buf(&mut rd, &mut read_buf, req.content_length),
                )
                .await
                .map_or(true, |r| r.is_err())
            {
                break;
            }
            if write_h1_not_found(&mut wr, can_keepalive_on_404)
                .await
                .is_err()
                || !can_keepalive_on_404
            {
                break;
            }
            continue;
        }

        let cors_origin = req
            .headers
            .get("origin")
            .map(|s| s.as_str())
            .unwrap_or("*");

        if is_cors_options {
            if !path_matches_xhttp_base(&req.path, &local) {
                if can_keepalive_on_404
                    && req.content_length > 0
                    && tokio::time::timeout(
                        Duration::from_secs(H1_READ_HEADER_TIMEOUT_SECS),
                        read_exact_with_buf(&mut rd, &mut read_buf, req.content_length),
                    )
                    .await
                    .map_or(true, |r| r.is_err())
                {
                    break;
                }
                if write_h1_not_found(&mut wr, can_keepalive_on_404)
                    .await
                    .is_err()
                    || !can_keepalive_on_404
                {
                    break;
                }
                continue;
            }
            let acrm = req
                .headers
                .get("access-control-request-method")
                .map(|s| s.as_str())
                .unwrap_or("*");
            let acrh = req
                .headers
                .get("access-control-request-headers")
                .map(|s| s.as_str())
                .unwrap_or("*");
            let preflight = format!(
                "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: {}\r\nAccess-Control-Allow-Methods: {}\r\nAccess-Control-Allow-Headers: {}\r\nCache-Control: no-store\r\nDate: {}\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                cors_origin,
                acrm,
                acrh,
                http_gmt_date_header()
            );
            if wr.write_all(preflight.as_bytes()).await.is_err() || wr.flush().await.is_err() {
                break;
            }
            continue;
        }

        let route = match parse_xhttp_route(&req.method, &req.path, &req.headers, &local) {
            Ok(r) => r,
            Err(_) => {
                if can_keepalive_on_404
                    && req.content_length > 0
                    && tokio::time::timeout(
                        Duration::from_secs(H1_READ_HEADER_TIMEOUT_SECS),
                        read_exact_with_buf(&mut rd, &mut read_buf, req.content_length),
                    )
                    .await
                    .map_or(true, |r| r.is_err())
                {
                    break;
                }
                if write_h1_not_found(&mut wr, can_keepalive_on_404)
                    .await
                    .is_err()
                    || !can_keepalive_on_404
                {
                    break;
                }
                continue;
            }
        };

        let (pad_hdr_k, pad_hdr_v) = server_response_padding_header_cased(&local, true);
        let date_hdr = http_gmt_date_header();
        let ct_line = dn_ctype
            .map(|ct| format!("Content-Type: {}\r\n", ct))
            .unwrap_or_default();

        match route {
            ParsedXhttpRoute::StreamOne => {
                let resp_hdr = format!(
                    "HTTP/1.1 200 OK\r\n{}Transfer-Encoding: chunked\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: {}\r\nX-Accel-Buffering: no\r\nDate: {}\r\n{}: {}\r\n\r\n",
                    ct_line, cors_origin, date_hdr, pad_hdr_k, pad_hdr_v
                );
                if wr.write_all(resp_hdr.as_bytes()).await.is_err() || wr.flush().await.is_err() {
                    break;
                }
                let stream = wrap_chunked_duplex(rd, wr, read_buf);
                on_tunnel_stream(stream);
                return;
            }
            ParsedXhttpRoute::DownlinkGet { sid } => {
                let cb = on_tunnel_stream.clone();
                let Some(sess) = state.get_or_create_session(&sid, reorder_win, move |s| cb(s))
                else {
                    let _ = wr
                        .write_all(
                            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    break;
                };
                let mut dn_guard = sess.dn_rx.lock().await;
                let Some(mut dn_reader) = dn_guard.take() else {
                    let _ = wr
                        .write_all(b"HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    break;
                };
                sess.dn_taken.store(true, Ordering::SeqCst);
                drop(dn_guard);

                let resp_hdr = format!(
                    "HTTP/1.1 200 OK\r\n{}Transfer-Encoding: chunked\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: {}\r\nX-Accel-Buffering: no\r\nDate: {}\r\n{}: {}\r\n\r\n",
                    ct_line, cors_origin, date_hdr, pad_hdr_k, pad_hdr_v
                );
                if wr.write_all(resp_hdr.as_bytes()).await.is_err() || wr.flush().await.is_err() {
                    state.finish_downlink(&sid, &sess, true);
                    break;
                }
                let mut chunk_buf = vec![0u8; 65520];
                let mut scratch = Vec::with_capacity(65536);
                let mut eof_probe = [0u8; 1];
                let mut dn_errored = false;
                let mut peer_closed_get = false;
                loop {
                    tokio::select! {
                        dn_res = dn_reader.read(&mut chunk_buf) => {
                            match dn_res {
                                Ok(0) => {
                                    if wr.write_all(b"0\r\n\r\n").await.is_err() || wr.flush().await.is_err()
                                    {
                                        dn_errored = true;
                                    }
                                    break;
                                }
                                Ok(n) => {
                                    sess.touch(&state.epoch);
                                    if write_http_chunk(&mut wr, &chunk_buf[..n], &mut scratch)
                                        .await
                                        .is_err()
                                    {
                                        dn_errored = true;
                                        break;
                                    }
                                }
                                Err(_) => {
                                    dn_errored = true;
                                    break;
                                }
                            }
                        }
                        peer_res = rd.read(&mut eof_probe), if read_buf.is_empty() => {
                            match peer_res {
                                Ok(0) | Err(_) => {
                                    peer_closed_get = true;
                                    dn_errored = true;
                                    let _ = sess.up_tx.try_send(SessionPacket::StreamEof);
                                    break;
                                }
                                Ok(_) => {}
                            }
                        }
                    }
                }
                state.finish_downlink(&sid, &sess, dn_errored);
                if !dn_errored
                    && !peer_closed_get
                    && !sess.up_done.load(Ordering::Relaxed)
                    && read_buf.is_empty()
                {
                    if let Ok(Ok(0) | Err(_)) = tokio::time::timeout(
                        Duration::from_millis(XHTTP_HALF_CLOSE_DRAIN_MS),
                        rd.read(&mut eof_probe),
                    )
                    .await
                    {
                        let _ = sess.up_tx.try_send(SessionPacket::StreamEof);
                    }
                }
                break;
            }
            ParsedXhttpRoute::StreamUp { sid } => {
                let cb = on_tunnel_stream.clone();
                let Some(sess) = state.get_or_create_session(&sid, reorder_win, move |s| cb(s))
                else {
                    let _ = wr
                        .write_all(
                            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    break;
                };
                // Send 200 OK immediately so HTTP/1.1 proxies and clients never stall waiting for headers.
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: {}\r\nX-Accel-Buffering: no\r\nDate: {}\r\n{}: {}\r\n\r\n",
                    cors_origin, date_hdr, pad_hdr_k, pad_hdr_v
                );
                if wr.write_all(resp.as_bytes()).await.is_err() || wr.flush().await.is_err() {
                    break;
                }

                let mut scratch = Vec::with_capacity(2048);
                if req.chunked {
                    loop {
                        let ka_opt = sample_stream_up_keepalive(&local.xhttp);
                        tokio::select! {
                            chunk_res = read_http_chunk(&mut rd, &mut read_buf) => {
                                match chunk_res {
                                    Ok(Some(chunk)) => {
                                        sess.touch(&state.epoch);
                                        if sess.up_tx.send(SessionPacket::StreamData(Bytes::from(chunk))).await.is_err() {
                                            break;
                                        }
                                    }
                                    _ => break,
                                }
                            }
                            _ = async {
                                match ka_opt {
                                    Some(d) => tokio::time::sleep(d).await,
                                    None => std::future::pending::<()>().await,
                                }
                            } => {
                                sess.touch(&state.epoch);
                                let ka_pad = generate_xhttp_padding(&local.xhttp);
                                if write_http_chunk(&mut wr, ka_pad.as_bytes(), &mut scratch).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                } else if req.content_length > 0 {
                    if let Ok(body) =
                        read_exact_with_buf(&mut rd, &mut read_buf, req.content_length).await
                    {
                        sess.touch(&state.epoch);
                        let _ = sess.up_tx.send(SessionPacket::StreamData(Bytes::from(body))).await;
                    }
                }
                let _ = sess.up_tx.send(SessionPacket::StreamEof).await;
                let _ = wr.write_all(b"0\r\n\r\n").await;
                let _ = wr.flush().await;
                break;
            }
            ParsedXhttpRoute::PacketUp {
                sid,
                seq,
                header_or_cookie_data,
                explicit_eof,
            } => {
                let cb = on_tunnel_stream.clone();
                let Some(sess) = state.get_or_create_session(&sid, reorder_win, move |s| cb(s))
                else {
                    let _ = wr
                        .write_all(
                            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    break;
                };
                let _post_guard = sess.enter_post();
                let body = if req.chunked {
                    let mut all = Vec::new();
                    let mut over_limit = false;
                    while let Ok(Some(c)) = read_http_chunk(&mut rd, &mut read_buf).await {
                        sess.touch(&state.epoch);
                        if all.len().saturating_add(c.len()) > MAX_XHTTP_BODY_BYTES {
                            over_limit = true;
                            break;
                        }
                        all.extend_from_slice(&c);
                    }
                    if over_limit {
                        state.remove_session(&sid);
                        break;
                    }
                    all
                } else if req.content_length > 0 {
                    match read_exact_with_buf(&mut rd, &mut read_buf, req.content_length).await {
                        Ok(b) => b,
                        Err(_) => break,
                    }
                } else {
                    Vec::new()
                };

                let payload = Bytes::from(header_or_cookie_data.unwrap_or(body));
                if explicit_eof || payload.is_empty() {
                    if !payload.is_empty() {
                        sess.touch(&state.epoch);
                        if sess
                            .up_tx
                            .send(SessionPacket::SeqData(seq, payload))
                            .await
                            .is_err()
                        {
                            break;
                        }
                        let _ = sess.up_tx.send(SessionPacket::SeqEof(seq + 1)).await;
                    } else {
                        let _ = sess.up_tx.send(SessionPacket::SeqEof(seq)).await;
                    }
                } else {
                    sess.touch(&state.epoch);
                    if sess
                        .up_tx
                        .send(SessionPacket::SeqData(seq, payload))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: {}\r\nDate: {}\r\nContent-Length: 0\r\nConnection: keep-alive\r\n{}: {}\r\n\r\n",
                    cors_origin, date_hdr, pad_hdr_k, pad_hdr_v
                );
                if wr.write_all(resp.as_bytes()).await.is_err() || wr.flush().await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), wr.shutdown()).await;
}

async fn handle_xhttp_h2_stream<F>(
    req: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    local: LocalTLS,
    state: Arc<XhttpServerState>,
    on_tunnel_stream: Arc<F>,
) where
    F: Fn(BoxStream) + Send + Sync + 'static,
{
    let send_empty_status = |respond: &mut h2::server::SendResponse<Bytes>, status: u16| {
        if let Ok(r) = http::Response::builder()
            .status(status)
            .header("content-length", "0")
            .header("date", http_gmt_date_header())
            .body(())
        {
            let _ = respond.send_response(r, true);
        }
    };

    let mut hdr_map: HashMap<String, String> = HashMap::new();
    for (k, v) in req.headers() {
        if let Ok(s) = v.to_str() {
            let key = k.as_str().to_ascii_lowercase();
            if key == "cookie" {
                if let Some(prev) = hdr_map.get_mut(&key) {
                    prev.push_str("; ");
                    prev.push_str(s);
                    continue;
                }
            }
            hdr_map.insert(key, s.to_string());
        }
    }
    let req_host = req
        .uri()
        .authority()
        .map(|a| a.as_str())
        .or_else(|| hdr_map.get("host").map(|s| s.as_str()))
        .unwrap_or("");
    let method = req.method().as_str().to_ascii_uppercase();
    let is_cors_options = method == "OPTIONS" && hdr_map.contains_key("access-control-request-method");
    if !validate_request_host_and_headers(&local, req_host, &hdr_map, is_cors_options) {
        send_empty_status(&mut respond, 404);
        return;
    }

    let raw_uri = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());

    let cors_origin = hdr_map
        .get("origin")
        .cloned()
        .unwrap_or_else(|| "*".to_string());
    if is_cors_options {
        if !path_matches_xhttp_base(&raw_uri, &local) {
            send_empty_status(&mut respond, 404);
            return;
        }
        let acrm = hdr_map
            .get("access-control-request-method")
            .cloned()
            .unwrap_or_else(|| "*".to_string());
        let acrh = hdr_map
            .get("access-control-request-headers")
            .cloned()
            .unwrap_or_else(|| "*".to_string());
        if let Ok(resp) = http::Response::builder()
            .status(200)
            .header("access-control-allow-origin", cors_origin)
            .header("access-control-allow-methods", acrm)
            .header("access-control-allow-headers", acrh)
            .header("cache-control", "no-store")
            .header("content-length", "0")
            .header("date", http_gmt_date_header())
            .body(())
        {
            let _ = respond.send_response(resp, true);
        }
        return;
    }

    let route = match parse_xhttp_route(&method, &raw_uri, &hdr_map, &local) {
        Ok(r) => r,
        Err(_) => {
            send_empty_status(&mut respond, 404);
            return;
        }
    };

    let reorder_win = if local.xhttp.max_buffered_posts > 0 {
        (local.xhttp.max_buffered_posts as usize).max(32)
    } else {
        MAX_XHTTP_REORDER_WINDOW
    };
    let dn_ctype = downlink_content_type(&local);
    let (pad_hdr_k, pad_hdr_v) = server_response_padding_header(&local);
    let date_hdr = http_gmt_date_header();
    let mut recv_body = req.into_body();

    match route {
        ParsedXhttpRoute::StreamOne => {
            let mut b = http::Response::builder()
                .status(200)
                .header("cache-control", "no-store")
                .header("access-control-allow-origin", cors_origin)
                .header("x-accel-buffering", "no")
                .header("date", date_hdr)
                .header(pad_hdr_k.as_str(), pad_hdr_v.as_str());
            if let Some(ct) = dn_ctype {
                b = b.header("content-type", ct);
            }
            let Ok(resp) = b.body(()) else { return };
            let Ok(send_body) = respond.send_response(resp, false) else {
                return;
            };
            on_tunnel_stream(wrap_h2_duplex(recv_body, send_body));
        }
        ParsedXhttpRoute::DownlinkGet { sid } => {
            let cb = on_tunnel_stream.clone();
            let Some(sess) = state.get_or_create_session(&sid, reorder_win, move |s| cb(s)) else {
                send_empty_status(&mut respond, 503);
                return;
            };
            let mut dn_guard = sess.dn_rx.lock().await;
            let Some(mut dn_reader) = dn_guard.take() else {
                send_empty_status(&mut respond, 409);
                return;
            };
            sess.dn_taken.store(true, Ordering::SeqCst);
            drop(dn_guard);

            let mut b = http::Response::builder()
                .status(200)
                .header("cache-control", "no-store")
                .header("access-control-allow-origin", cors_origin)
                .header("x-accel-buffering", "no")
                .header("date", date_hdr)
                .header(pad_hdr_k.as_str(), pad_hdr_v.as_str());
            if let Some(ct) = dn_ctype {
                b = b.header("content-type", ct);
            }
            let Ok(resp) = b.body(()) else {
                state.finish_downlink(&sid, &sess, true);
                return;
            };
            let Ok(mut send_body) = respond.send_response(resp, false) else {
                state.finish_downlink(&sid, &sess, true);
                return;
            };
            let mut chunk_buf = vec![0u8; 65536];
            let mut dn_errored = false;
            loop {
                tokio::select! {
                    dn_res = dn_reader.read(&mut chunk_buf) => {
                        match dn_res {
                            Ok(0) => {
                                if send_body.send_data(Bytes::new(), true).is_err() {
                                    dn_errored = true;
                                }
                                break;
                            }
                            Ok(n) => {
                                sess.touch(&state.epoch);
                                if h2_send_chunk(&mut send_body, Bytes::copy_from_slice(&chunk_buf[..n])).await.is_err() {
                                    dn_errored = true;
                                    break;
                                }
                            }
                            Err(_) => {
                                dn_errored = true;
                                break;
                            }
                        }
                    }
                    _ = std::future::poll_fn(|cx| send_body.poll_reset(cx)) => {
                        dn_errored = true;
                        let _ = sess.up_tx.try_send(SessionPacket::StreamEof);
                        break;
                    }
                }
            }
            state.finish_downlink(&sid, &sess, dn_errored);
        }
        ParsedXhttpRoute::StreamUp { sid } => {
            let cb = on_tunnel_stream.clone();
            let Some(sess) = state.get_or_create_session(&sid, reorder_win, move |s| cb(s)) else {
                send_empty_status(&mut respond, 503);
                return;
            };
            let mut maybe_send_body = http::Response::builder()
                .status(200)
                .header("cache-control", "no-store")
                .header("access-control-allow-origin", cors_origin)
                .header("x-accel-buffering", "no")
                .header("date", date_hdr)
                .header(pad_hdr_k.as_str(), pad_hdr_v.as_str())
                .body(())
                .ok()
                .and_then(|r| respond.send_response(r, false).ok());

            loop {
                let ka_opt = sample_stream_up_keepalive(&local.xhttp);
                tokio::select! {
                    chunk_opt = recv_body.data() => {
                        match chunk_opt {
                            Some(Ok(chunk)) => {
                                let _ = recv_body.flow_control().release_capacity(chunk.len());
                                if !chunk.is_empty() {
                                    sess.touch(&state.epoch);
                                    if sess
                                        .up_tx
                                        .send(SessionPacket::StreamData(chunk))
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                            _ => break,
                        }
                    }
                    _ = async {
                        match ka_opt {
                            Some(d) => tokio::time::sleep(d).await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        sess.touch(&state.epoch);
                        if let Some(ref mut sb) = maybe_send_body {
                            let ka = generate_xhttp_padding(&local.xhttp);
                            if h2_send_chunk(sb, Bytes::from(ka.into_bytes())).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
            let _ = sess.up_tx.send(SessionPacket::StreamEof).await;
            if let Some(mut sb) = maybe_send_body {
                let _ = sb.send_data(Bytes::new(), true);
            }
        }
        ParsedXhttpRoute::PacketUp {
            sid,
            seq,
            header_or_cookie_data,
            explicit_eof,
        } => {
            let cb = on_tunnel_stream.clone();
            let Some(sess) = state.get_or_create_session(&sid, reorder_win, move |s| cb(s)) else {
                send_empty_status(&mut respond, 503);
                return;
            };
            let _post_guard = sess.enter_post();
            let mut all = Vec::new();
            while let Some(Ok(chunk)) = recv_body.data().await {
                sess.touch(&state.epoch);
                let _ = recv_body.flow_control().release_capacity(chunk.len());
                if all.len().saturating_add(chunk.len()) > MAX_XHTTP_BODY_BYTES {
                    state.remove_session(&sid);
                    send_empty_status(&mut respond, 413);
                    return;
                }
                all.extend_from_slice(&chunk);
            }
            let payload = Bytes::from(header_or_cookie_data.unwrap_or(all));
            if explicit_eof || payload.is_empty() {
                if !payload.is_empty() {
                    sess.touch(&state.epoch);
                    if sess
                        .up_tx
                        .send(SessionPacket::SeqData(seq, payload))
                        .await
                        .is_err()
                    {
                        send_empty_status(&mut respond, 500);
                        return;
                    }
                    let _ = sess.up_tx.send(SessionPacket::SeqEof(seq + 1)).await;
                } else {
                    let _ = sess.up_tx.send(SessionPacket::SeqEof(seq)).await;
                }
            } else {
                sess.touch(&state.epoch);
                if sess
                    .up_tx
                    .send(SessionPacket::SeqData(seq, payload))
                    .await
                    .is_err()
                {
                    send_empty_status(&mut respond, 500);
                    return;
                }
            }
            if let Ok(resp) = http::Response::builder()
                .status(200)
                .header("cache-control", "no-store")
                .header("access-control-allow-origin", cors_origin)
                .header("content-length", "0")
                .header("date", date_hdr)
                .header(pad_hdr_k.as_str(), pad_hdr_v.as_str())
                .body(())
            {
                let _ = respond.send_response(resp, true);
            }
        }
    }
}

struct ReadActivityStream {
    inner: BoxStream,
    last_rx_ms: Arc<AtomicU64>,
}

impl AsyncRead for ReadActivityStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.last_rx_ms
                .store(super::mono_now_ms(), Ordering::Relaxed);
        }
        res
    }
}

impl AsyncWrite for ReadActivityStream {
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

async fn dial_h2_client(
    conn: BoxStream,
    timeout_dur: Duration,
    keep_alive_secs: Option<u64>,
) -> Result<(h2::client::SendRequest<Bytes>, Arc<AtomicBool>), String> {
    let last_rx_ms = Arc::new(AtomicU64::new(super::mono_now_ms()));
    let tracked = ReadActivityStream {
        inner: conn,
        last_rx_ms: last_rx_ms.clone(),
    };
    let mut builder = h2::client::Builder::new();
    builder
        .header_table_size(CHROMIUM_H2_HEADER_TABLE_SIZE)
        .enable_push(false)
        .initial_window_size(CHROMIUM_H2_STREAM_WINDOW)
        .initial_connection_window_size(CHROMIUM_H2_CONN_WINDOW)
        .max_header_list_size(CHROMIUM_H2_MAX_HEADER_LIST_SIZE)
        .max_send_buffer_size(H2_MAX_SEND_BUF)
        .chromium_headers_priority(true);
    let (sender, mut h2_conn) = tokio::time::timeout(timeout_dur, builder.handshake(tracked))
        .await
        .map_err(|_| "xhttp h2 handshake timeout".to_string())?
        .map_err(|e| format!("xhttp h2 handshake: {}", e))?;
    let dead = Arc::new(AtomicBool::new(false));
    if let Some(pp) = h2_conn.ping_pong() {
        super::mux_proto::spawn_h2_ping_keepalive(
            pp,
            dead.clone(),
            keep_alive_secs,
            Some(last_rx_ms),
        );
    }
    let dead_c = dead.clone();
    tokio::spawn(async move {
        let _ = h2_conn.await;
        dead_c.store(true, Ordering::Relaxed);
    });
    Ok((sender, dead))
}

struct PooledH2Conn {
    sender: h2::client::SendRequest<Bytes>,
    dead: Arc<AtomicBool>,
    created_at: Instant,
    default_max_lifetime: Duration,
    default_max_requests: u64,
    requests: AtomicU64,
    active_streams: Arc<AtomicUsize>,
}

impl PooledH2Conn {
    fn sample_rotation_limits() -> (u64, Duration) {
        let mut b = [0u8; 8];
        rand::rng().fill_bytes(&mut b);
        let r1 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64;
        let r2 = u32::from_le_bytes([b[4], b[5], b[6], b[7]]) as u64;
        let max_reqs = 600 + (r1 % 301); // 600..=900
        let max_life = Duration::from_secs(1800 + (r2 % 1201)); // 1800..=3000s
        (max_reqs, max_life)
    }

    fn is_retired(&self, local: &LocalTLS) -> bool {
        if self.dead.load(Ordering::Relaxed) {
            return true;
        }
        let m = &local.xhttp.xmux;
        let max_life = if m.h_max_reusable_secs > 0 {
            Duration::from_secs(m.h_max_reusable_secs as u64)
        } else {
            self.default_max_lifetime
        };
        if self.created_at.elapsed() >= max_life {
            return true;
        }
        let max_reqs = if m.h_max_request_times > 0 {
            m.h_max_request_times as u64
        } else if m.c_max_reuse_times > 0 {
            m.c_max_reuse_times as u64
        } else {
            self.default_max_requests
        };
        self.requests.load(Ordering::Relaxed) >= max_reqs
    }

    fn has_capacity(&self, local: &LocalTLS) -> bool {
        let m = &local.xhttp.xmux;
        m.max_concurrency <= 0
            || self.active_streams.load(Ordering::Relaxed) < m.max_concurrency as usize
    }
}

enum XmuxAcquireOutcome {
    H2(h2::client::SendRequest<Bytes>, super::hysteria2::ActiveStreamGuard),
    FallbackH1(BoxStream),
}

struct H2XmuxPool {
    conns: Mutex<Vec<Arc<PooledH2Conn>>>,
    dialing: AtomicUsize,
    dial_notify: tokio::sync::Notify,
}

impl H2XmuxPool {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            conns: Mutex::new(Vec::new()),
            dialing: AtomicUsize::new(0),
            dial_notify: tokio::sync::Notify::new(),
        })
    }

    fn shared(addr: SocketAddr, local: &LocalTLS, binding: &Binding) -> Arc<Self> {
        type Key = (SocketAddr, [u8; 32]);
        static POOLS: std::sync::OnceLock<Mutex<HashMap<Key, Arc<H2XmuxPool>>>> =
            std::sync::OnceLock::new();
        let mut hasher = blake3::Hasher::new();
        hasher.update(binding.id.as_bytes());
        hasher.update(b"\0");
        hasher.update(binding.domain.as_bytes());
        hasher.update(b"\0");
        hasher.update(local.transport_security.as_bytes());
        hasher.update(b"\0");
        hasher.update(local.ca_pem.trim().as_bytes());
        hasher.update(b"\0");
        hasher.update(local.reality.public_key.as_bytes());
        hasher.update(b"\0");
        hasher.update(local.reality.short_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(local.reality.server_names.as_bytes());
        hasher.update(b"\0");
        hasher.update(local.reality.dest.as_bytes());
        hasher.update(b"\0");
        hasher.update(&[u8::from(local.xhttp.tls)]);
        hasher.update(local.xhttp.host.as_bytes());
        hasher.update(b"\0");
        hasher.update(local.xhttp.path.as_bytes());
        let key: Key = (addr, *hasher.finalize().as_bytes());

        let map_lock = POOLS.get_or_init(|| Mutex::new(HashMap::new()));
        let mut g = map_lock.lock();
        if g.len() >= 128 && !g.contains_key(&key) {
            g.retain(|_, p| {
                let mut cg = p.conns.lock();
                cg.retain(|c| !c.dead.load(Ordering::Relaxed));
                !cg.is_empty() || p.dialing.load(Ordering::Relaxed) > 0
            });
        }
        g.entry(key)
            .or_insert_with(H2XmuxPool::new)
            .clone()
    }

    #[cfg(test)]
    async fn acquire<F, Fut>(
        &self,
        addr: SocketAddr,
        local: &LocalTLS,
        binding: &Binding,
        timeout_dur: Duration,
        connect_transport: &F,
    ) -> Result<(h2::client::SendRequest<Bytes>, super::hysteria2::ActiveStreamGuard), String>
    where
        F: Fn(SocketAddr, LocalTLS, Binding) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<BoxStream, String>> + Send + 'static,
    {
        match self
            .acquire_with_alpn(
                addr,
                local,
                binding,
                timeout_dur,
                &move |sa, lc, b| {
                    let fut = connect_transport(sa, lc, b);
                    async move { fut.await.map(|s| (s, Some(b"h2".to_vec()))) }
                },
            )
            .await?
        {
            XmuxAcquireOutcome::H2(s, g) => Ok((s, g)),
            XmuxAcquireOutcome::FallbackH1(_) => Err("unexpected h1 fallback".to_string()),
        }
    }

    async fn acquire_with_alpn<F, Fut>(
        &self,
        addr: SocketAddr,
        local: &LocalTLS,
        binding: &Binding,
        timeout_dur: Duration,
        connect_transport: &F,
    ) -> Result<XmuxAcquireOutcome, String>
    where
        F: Fn(SocketAddr, LocalTLS, Binding) -> Fut + Send + Sync,
        Fut: std::future::Future<Output = Result<(BoxStream, Option<Vec<u8>>), String>> + Send,
    {
        let m = &local.xhttp.xmux;
        let max_conns = if m.max_connections > 0 {
            (m.max_connections as usize).clamp(1, 32)
        } else if m.max_concurrency > 0 {
            32
        } else {
            3
        };

        enum PoolDecision {
            Reuse(Arc<PooledH2Conn>, super::hysteria2::ActiveStreamGuard),
            Dial,
            Wait,
        }

        loop {
            let notified = self.dial_notify.notified();
            let decision = {
                let mut guard = self.conns.lock();
                guard.retain(|c| {
                    !c.dead.load(Ordering::Relaxed)
                        && !(c.active_streams.load(Ordering::Relaxed) == 0 && c.is_retired(local))
                });
                let mut non_retired: Vec<usize> = Vec::with_capacity(guard.len());
                let mut available: Vec<usize> = Vec::with_capacity(guard.len());
                for (i, c) in guard.iter().enumerate() {
                    if !c.is_retired(local) {
                        non_retired.push(i);
                        if c.has_capacity(local) {
                            available.push(i);
                        }
                    }
                }
                let cur_dialing = self.dialing.load(Ordering::SeqCst);
                let total_slots = non_retired.len() + cur_dialing;

                if !available.is_empty() {
                    let should_scale_out = total_slots < max_conns
                        && (m.max_connections > 0
                            || (m.max_concurrency <= 0
                                && available
                                    .iter()
                                    .all(|&i| guard[i].active_streams.load(Ordering::Relaxed) >= 4)));
                    if should_scale_out {
                        self.dialing.fetch_add(1, Ordering::SeqCst);
                        PoolDecision::Dial
                    } else {
                        let pick_idx = if available.len() == 1 {
                            available[0]
                        } else {
                            let mut rb = [0u8; 4];
                            rand::rng().fill_bytes(&mut rb);
                            available[(u32::from_le_bytes(rb) as usize) % available.len()]
                        };
                        let entry = guard[pick_idx].clone();
                        entry.requests.fetch_add(1, Ordering::Relaxed);
                        entry.active_streams.fetch_add(1, Ordering::Relaxed);
                        let sg =
                            super::hysteria2::ActiveStreamGuard(entry.active_streams.clone());
                        PoolDecision::Reuse(entry, sg)
                    }
                } else if total_slots < max_conns {
                    self.dialing.fetch_add(1, Ordering::SeqCst);
                    PoolDecision::Dial
                } else if let Some(least_idx) = non_retired
                    .into_iter()
                    .min_by_key(|&i| guard[i].active_streams.load(Ordering::Relaxed))
                {
                    let entry = guard[least_idx].clone();
                    entry.requests.fetch_add(1, Ordering::Relaxed);
                    entry.active_streams.fetch_add(1, Ordering::Relaxed);
                    let sg = super::hysteria2::ActiveStreamGuard(entry.active_streams.clone());
                    PoolDecision::Reuse(entry, sg)
                } else {
                    PoolDecision::Wait
                }
            };

            match decision {
                PoolDecision::Reuse(entry, stream_guard) => {
                    if let Ok(ready) = entry.sender.clone().ready().await {
                        return Ok(XmuxAcquireOutcome::H2(ready, stream_guard));
                    }
                    entry.dead.store(true, Ordering::Relaxed);
                }
                PoolDecision::Wait => {
                    tokio::time::timeout(timeout_dur, notified)
                        .await
                        .map_err(|_| "xhttp h2 pool wait timeout".to_string())?;
                }
                PoolDecision::Dial => break,
            }
        }

        struct DialSlotGuard<'a> {
            dialing: &'a AtomicUsize,
            notify: &'a tokio::sync::Notify,
        }
        impl Drop for DialSlotGuard<'_> {
            fn drop(&mut self) {
                self.dialing.fetch_sub(1, Ordering::SeqCst);
                self.notify.notify_waiters();
            }
        }
        let _dial_slot = DialSlotGuard {
            dialing: &self.dialing,
            notify: &self.dial_notify,
        };

        let (raw, negotiated_alpn) =
            connect_transport(addr, local.clone(), binding.clone()).await?;
        let ver_trimmed = local.xhttp.http_version.trim();
        let auto_ver = ver_trimmed.is_empty() || ver_trimmed == "auto";
        let uses_tls = xhttp_uses_tls(local);
        if ver_trimmed == "2"
            && !local.reality.enabled()
            && uses_tls
            && negotiated_alpn.as_deref() != Some(&b"h2"[..])
        {
            return Err("xhttp http_version=2 requires h2 ALPN from TLS server".to_string());
        }
        if auto_ver
            && ((!local.reality.enabled()
                && uses_tls
                && negotiated_alpn.as_deref() != Some(&b"h2"[..]))
                || (local.reality.enabled()
                    && negotiated_alpn.as_deref() == Some(&b"http/1.1"[..])))
        {
            return Ok(XmuxAcquireOutcome::FallbackH1(raw));
        }

        let ka_secs = (local.xhttp.xmux.keep_alive_period > 0)
            .then_some(local.xhttp.xmux.keep_alive_period as u64);
        let (mut sender, dead) = dial_h2_client(raw, timeout_dur, ka_secs).await?;
        sender = sender.ready().await.map_err(|e| e.to_string())?;
        let active_streams = Arc::new(AtomicUsize::new(1));
        let active_guard = super::hysteria2::ActiveStreamGuard(active_streams.clone());
        let (default_max_requests, default_max_lifetime) =
            PooledH2Conn::sample_rotation_limits();
        let entry = Arc::new(PooledH2Conn {
            sender: sender.clone(),
            dead,
            created_at: Instant::now(),
            default_max_lifetime,
            default_max_requests,
            requests: AtomicU64::new(1),
            active_streams,
        });
        {
            let mut guard = self.conns.lock();
            guard.retain(|c| !c.dead.load(Ordering::Relaxed));
            while guard.len() >= max_conns {
                if let Some(idle_idx) = guard
                    .iter()
                    .position(|c| c.active_streams.load(Ordering::Relaxed) == 0)
                {
                    guard.remove(idle_idx);
                } else {
                    break;
                }
            }
            guard.push(entry);
        }
        Ok(XmuxAcquireOutcome::H2(sender, active_guard))
    }
}

fn build_h2_request_from_parts(
    method: &str,
    scheme: &str,
    authority: &str,
    parts: &BuiltClientReqParts,
) -> Result<http::Request<()>, String> {
    let uri = format!("{}://{}{}", scheme, authority, parts.uri_path_and_query);
    let mut b = http::Request::builder().method(method).uri(&uri);
    if parts.has_fixed_body {
        let cl = parts.body.len().to_string();
        b = b.header("content-length", cl.as_str());
    }
    for (k, v) in &parts.headers {
        b = b.header(k.as_str(), v.as_str());
    }
    b.body(()).map_err(|e| e.to_string())
}

fn build_h3_headers_from_parts(
    method: &str,
    authority: &str,
    parts: &BuiltClientReqParts,
) -> Vec<(String, String)> {
    let mut hdrs = Vec::with_capacity(5 + parts.headers.len());
    hdrs.push((":method".to_string(), method.to_string()));
    hdrs.push((":authority".to_string(), authority.to_string()));
    hdrs.push((":scheme".to_string(), "https".to_string()));
    hdrs.push((":path".to_string(), parts.uri_path_and_query.clone()));
    if parts.has_fixed_body {
        hdrs.push(("content-length".to_string(), parts.body.len().to_string()));
    }
    for (k, v) in &parts.headers {
        hdrs.push((k.to_ascii_lowercase(), v.clone()));
    }
    hdrs
}

async fn write_h3_hdr_pairs(
    send: &mut quinn::SendStream,
    pairs: &[(String, String)],
) -> Result<(), String> {
    let refs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    super::hysteria2::write_h3_headers_frame(send, &refs).await
}

async fn send_h3_empty_status(send: &mut quinn::SendStream, status: &str) {
    let date = http_gmt_date_header();
    let _ = super::hysteria2::write_h3_headers_frame(
        send,
        &[
            (":status", status),
            ("date", date.as_str()),
            ("content-length", "0"),
        ],
    )
    .await;
    let _ = send.finish();
}

pub async fn handle_xhttp_h3_stream<F>(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    conn: quinn::Connection,
    local: LocalTLS,
    state: Arc<XhttpServerState>,
    on_tunnel_stream: F,
) where
    F: Fn(BoxStream) + Send + Sync + 'static,
{
    let Ok(Ok(raw_hdrs)) = tokio::time::timeout(
        Duration::from_secs(15),
        super::hysteria2::read_h3_headers_decoded(&mut recv),
    )
    .await
    else {
        return;
    };

    let mut method = String::new();
    let mut raw_path = String::from("/");
    let mut authority = String::new();
    let mut hdr_map: HashMap<String, String> = HashMap::new();
    for (k, v) in raw_hdrs {
        match k.as_str() {
            ":method" => method = v.to_ascii_uppercase(),
            ":path" => raw_path = v,
            ":authority" => authority = v,
            _ => {
                if k == "cookie" {
                    if let Some(prev) = hdr_map.get_mut("cookie") {
                        prev.push_str("; ");
                        prev.push_str(&v);
                        continue;
                    }
                }
                hdr_map.insert(k, v);
            }
        }
    }
    let req_host = if !authority.is_empty() {
        authority.as_str()
    } else {
        hdr_map.get("host").map(|s| s.as_str()).unwrap_or("")
    };

    let is_cors_options =
        method == "OPTIONS" && hdr_map.contains_key("access-control-request-method");
    if !validate_request_host_and_headers(&local, req_host, &hdr_map, is_cors_options) {
        send_h3_empty_status(&mut send, "404").await;
        return;
    }

    let cors_origin = hdr_map
        .get("origin")
        .map(|s| s.as_str())
        .unwrap_or("*")
        .to_string();

    if is_cors_options {
        if !path_matches_xhttp_base(&raw_path, &local) {
            send_h3_empty_status(&mut send, "404").await;
            return;
        }
        let acrm = hdr_map
            .get("access-control-request-method")
            .map(|s| s.as_str())
            .unwrap_or("*");
        let acrh = hdr_map
            .get("access-control-request-headers")
            .map(|s| s.as_str())
            .unwrap_or("*");
        let _ = super::hysteria2::write_h3_headers_frame(
            &mut send,
            &[
                (":status", "200"),
                ("access-control-allow-origin", &cors_origin),
                ("access-control-allow-methods", acrm),
                ("access-control-allow-headers", acrh),
                ("cache-control", "no-store"),
            ],
        )
        .await;
        let _ = send.finish();
        return;
    }

    let route = match parse_xhttp_route(&method, &raw_path, &hdr_map, &local) {
        Ok(r) => r,
        Err(_) => {
            send_h3_empty_status(&mut send, "404").await;
            return;
        }
    };

    let reorder_win = if local.xhttp.max_buffered_posts > 0 {
        (local.xhttp.max_buffered_posts as usize).max(32)
    } else {
        MAX_XHTTP_REORDER_WINDOW
    };
    let dn_ctype = downlink_content_type(&local);
    let (pad_hdr_k, pad_hdr_v) = server_response_padding_header(&local);
    let on_tunnel_stream = Arc::new(on_tunnel_stream);

    let build_dn_resp_hdrs = || -> Vec<(String, String)> {
        let mut h = vec![
            (":status".to_string(), "200".to_string()),
            ("cache-control".to_string(), "no-store".to_string()),
            ("access-control-allow-origin".to_string(), cors_origin.clone()),
            ("x-accel-buffering".to_string(), "no".to_string()),
            (pad_hdr_k.clone(), pad_hdr_v.clone()),
        ];
        if let Some(ct) = dn_ctype {
            h.insert(1, ("content-type".to_string(), ct.to_string()));
        }
        h
    };

    match route {
        ParsedXhttpRoute::StreamOne => {
            let hdrs = build_dn_resp_hdrs();
            if write_h3_hdr_pairs(&mut send, &hdrs).await.is_err() {
                return;
            }
            on_tunnel_stream(Box::new(super::hysteria2::H3BodyStream::new(
                Some(send),
                recv,
                conn,
                None,
            )));
        }
        ParsedXhttpRoute::DownlinkGet { sid } => {
            let cb = on_tunnel_stream.clone();
            let Some(sess) = state.get_or_create_session(&sid, reorder_win, move |s| cb(s)) else {
                send_h3_empty_status(&mut send, "503").await;
                return;
            };
            let mut dn_guard = sess.dn_rx.lock().await;
            let Some(mut dn_reader) = dn_guard.take() else {
                send_h3_empty_status(&mut send, "409").await;
                return;
            };
            sess.dn_taken.store(true, Ordering::SeqCst);
            drop(dn_guard);

            let hdrs = build_dn_resp_hdrs();
            if write_h3_hdr_pairs(&mut send, &hdrs).await.is_err() {
                state.finish_downlink(&sid, &sess, true);
                return;
            }
            let mut chunk_buf = vec![0u8; 65520];
            let mut dn_errored = false;
            loop {
                tokio::select! {
                    dn_res = dn_reader.read(&mut chunk_buf) => {
                        match dn_res {
                            Ok(0) => {
                                if send.finish().is_err() {
                                    dn_errored = true;
                                }
                                break;
                            }
                            Ok(n) => {
                                sess.touch(&state.epoch);
                                if super::hysteria2::write_h3_data_frame(&mut send, &chunk_buf[..n])
                                    .await
                                    .is_err()
                                {
                                    dn_errored = true;
                                    break;
                                }
                            }
                            Err(_) => {
                                dn_errored = true;
                                break;
                            }
                        }
                    }
                    _ = send.stopped() => {
                        dn_errored = true;
                        let _ = sess.up_tx.try_send(SessionPacket::StreamEof);
                        break;
                    }
                }
            }
            state.finish_downlink(&sid, &sess, dn_errored);
        }
        ParsedXhttpRoute::StreamUp { sid } => {
            let cb = on_tunnel_stream.clone();
            let Some(sess) = state.get_or_create_session(&sid, reorder_win, move |s| cb(s)) else {
                send_h3_empty_status(&mut send, "503").await;
                return;
            };
            let _ = super::hysteria2::write_h3_headers_frame(
                &mut send,
                &[
                    (":status", "200"),
                    ("cache-control", "no-store"),
                    ("access-control-allow-origin", &cors_origin),
                    (&pad_hdr_k, &pad_hdr_v),
                ],
            )
            .await;
            loop {
                let ka_opt = sample_stream_up_keepalive(&local.xhttp);
                tokio::select! {
                    chunk_res = super::hysteria2::read_h3_data_frame(&mut recv) => {
                        match chunk_res {
                            Ok(Some(chunk)) => {
                                sess.touch(&state.epoch);
                                if sess
                                    .up_tx
                                    .send(SessionPacket::StreamData(Bytes::from(chunk)))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }
                    _ = async {
                        match ka_opt {
                            Some(d) => tokio::time::sleep(d).await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        sess.touch(&state.epoch);
                        let ka = generate_xhttp_padding(&local.xhttp);
                        if super::hysteria2::write_h3_data_frame(&mut send, ka.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = sess.up_tx.send(SessionPacket::StreamEof).await;
            let _ = send.finish();
        }
        ParsedXhttpRoute::PacketUp {
            sid,
            seq,
            header_or_cookie_data,
            explicit_eof,
        } => {
            let cb = on_tunnel_stream.clone();
            let Some(sess) = state.get_or_create_session(&sid, reorder_win, move |s| cb(s)) else {
                send_h3_empty_status(&mut send, "503").await;
                return;
            };
            let _post_guard = sess.enter_post();
            let mut all = Vec::new();
            while let Ok(Some(chunk)) = super::hysteria2::read_h3_data_frame(&mut recv).await {
                sess.touch(&state.epoch);
                if all.len().saturating_add(chunk.len()) > MAX_XHTTP_BODY_BYTES {
                    state.remove_session(&sid);
                    send_h3_empty_status(&mut send, "413").await;
                    return;
                }
                all.extend_from_slice(&chunk);
            }
            let payload = Bytes::from(header_or_cookie_data.unwrap_or(all));
            if explicit_eof || payload.is_empty() {
                if !payload.is_empty() {
                    sess.touch(&state.epoch);
                    if sess
                        .up_tx
                        .send(SessionPacket::SeqData(seq, payload))
                        .await
                        .is_err()
                    {
                        send_h3_empty_status(&mut send, "500").await;
                        return;
                    }
                    let _ = sess.up_tx.send(SessionPacket::SeqEof(seq + 1)).await;
                } else {
                    let _ = sess.up_tx.send(SessionPacket::SeqEof(seq)).await;
                }
            } else {
                sess.touch(&state.epoch);
                if sess
                    .up_tx
                    .send(SessionPacket::SeqData(seq, payload))
                    .await
                    .is_err()
                {
                    send_h3_empty_status(&mut send, "500").await;
                    return;
                }
            }
            let _ = super::hysteria2::write_h3_headers_frame(
                &mut send,
                &[
                    (":status", "200"),
                    ("cache-control", "no-store"),
                    ("access-control-allow-origin", &cors_origin),
                    (&pad_hdr_k, &pad_hdr_v),
                ],
            )
            .await;
            let _ = send.finish();
        }
    }
}

fn format_h1_request_head(method: &str, host: &str, parts: &BuiltClientReqParts, extra_lines: &str) -> Vec<u8> {
    use std::io::Write as _;
    let mut out = Vec::with_capacity(512 + parts.body.len());
    let _ = write!(
        out,
        "{} {} HTTP/1.1\r\nHost: {}\r\n",
        method, parts.uri_path_and_query, host
    );
    for (k, v) in &parts.headers {
        let _ = write!(out, "{}: {}\r\n", k, v);
    }
    out.extend_from_slice(extra_lines.as_bytes());
    out.extend_from_slice(b"\r\n");
    if !parts.body.is_empty() {
        out.extend_from_slice(&parts.body);
    }
    out
}

async fn drain_ready_uplink_bytes<R: AsyncRead + Unpin>(
    rd: &mut R,
    buf: &mut BytesMut,
    cap: usize,
) {
    if buf.len() < cap {
        tokio::task::yield_now().await;
        std::future::poll_fn(|cx| {
            while buf.len() < cap {
                let rem = cap - buf.len();
                if buf.capacity() == buf.len() {
                    buf.reserve(rem.min(65536));
                }
                let mut limited = (&mut *buf).limit(rem);
                match tokio_util::io::poll_read_buf(Pin::new(&mut *rd), cx, &mut limited) {
                    Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) | Poll::Pending => break,
                    Poll::Ready(Ok(_)) => {}
                }
            }
            Poll::Ready(())
        })
        .await;
    }
}

async fn read_coalesced_uplink_chunk<R: AsyncRead + Unpin>(
    rd: &mut R,
    target_cap: usize,
) -> io::Result<Option<Bytes>> {
    let cap = target_cap.max(256);
    let init_cap = cap.min(65536);
    let mut buf = BytesMut::with_capacity(init_cap);
    let n = {
        let mut limited = (&mut buf).limit(cap);
        rd.read_buf(&mut limited).await?
    };
    if n == 0 {
        return Ok(None);
    }
    drain_ready_uplink_bytes(rd, &mut buf, cap).await;
    Ok(Some(buf.freeze()))
}

pub async fn xhttp_client_connect<F, Fut>(
    up_addr: SocketAddr,
    local: &LocalTLS,
    dn_target: Option<(SocketAddr, LocalTLS)>,
    binding: &Binding,
    gw_addr: &str,
    connect_transport: F,
) -> Result<BoxStream, String>
where
    F: Fn(SocketAddr, LocalTLS, Binding) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<BoxStream, String>> + Send + 'static,
{
    xhttp_client_connect_with_alpn(
        up_addr,
        local,
        dn_target,
        binding,
        gw_addr,
        move |sa, lc, b| {
            let fut = connect_transport(sa, lc, b);
            async move { fut.await.map(|s| (s, None)) }
        },
    )
    .await
}

pub async fn xhttp_client_connect_with_alpn<F, Fut>(
    up_addr: SocketAddr,
    local: &LocalTLS,
    dn_target: Option<(SocketAddr, LocalTLS)>,
    binding: &Binding,
    gw_addr: &str,
    connect_transport: F,
) -> Result<BoxStream, String>
where
    F: Fn(SocketAddr, LocalTLS, Binding) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<(BoxStream, Option<Vec<u8>>), String>>
        + Send
        + 'static,
{
    let eff_mode = xhttp_effective_mode(&local.xhttp, local.reality.enabled());
    let req_timeout = effective_request_timeout(local);
    let up_method = effective_uplink_method(local);
    let up_base = normalize_xhttp_path(&local.xhttp.path);
    let up_host = if !local.xhttp.host.trim().is_empty() {
        format_http_authority_host(&local.xhttp.host)
    } else if !binding.domain.trim().is_empty() {
        format_http_authority_host(&binding.domain)
    } else {
        "localhost".to_string()
    };

    let ver_trimmed = local.xhttp.http_version.trim();
    if ver_trimmed == "3" {
        return xhttp_client_connect_h3(
            up_addr,
            local,
            dn_target,
            binding,
            gw_addr,
            eff_mode,
            req_timeout,
            up_method,
            &up_base,
            &up_host,
        )
        .await;
    }

    let connect_transport = Arc::new(connect_transport);
    let auto_ver = ver_trimmed.is_empty() || ver_trimmed == "auto";
    let uses_tls = xhttp_uses_tls(local);
    if ver_trimmed == "2"
        || (auto_ver && (uses_tls || local.reality.enabled()))
    {
        return xhttp_client_connect_h2(
            up_addr,
            local,
            dn_target,
            binding,
            connect_transport,
            eff_mode,
            req_timeout,
            up_method,
            &up_base,
            &up_host,
        )
        .await;
    }

    xhttp_client_connect_h1(
        up_addr,
        local,
        dn_target,
        binding,
        connect_transport,
        None,
        eff_mode,
        req_timeout,
        up_method,
        &up_base,
        &up_host,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn xhttp_client_connect_h1<F, Fut>(
    up_addr: SocketAddr,
    local: &LocalTLS,
    dn_target: Option<(SocketAddr, LocalTLS)>,
    binding: &Binding,
    connect_transport: Arc<F>,
    preconnected_first: Option<BoxStream>,
    eff_mode: &'static str,
    req_timeout: Duration,
    up_method: &'static str,
    up_base: &str,
    up_host: &str,
) -> Result<BoxStream, String>
where
    F: Fn(SocketAddr, LocalTLS, Binding) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<(BoxStream, Option<Vec<u8>>), String>>
        + Send
        + 'static,
{
    let scheme = if xhttp_uses_tls(local) || local.reality.enabled() {
        "https"
    } else {
        "http"
    };
    let stream_ct = stream_uplink_content_type(local);
    let mut preconn = preconnected_first;

    if eff_mode == "stream-one" {
        let conn = match preconn.take() {
            Some(c) => c,
            None => connect_transport(up_addr, local.clone(), binding.clone()).await?.0,
        };
        let (mut rd, mut wr) = super::split_box_stream(conn);
        let parts = build_client_req_parts(
            scheme,
            up_host,
            up_base,
            local,
            None,
            None,
            None,
            false,
            stream_ct,
        );
        let req_bytes = format_h1_request_head(
            up_method,
            up_host,
            &parts,
            "Transfer-Encoding: chunked\r\n",
        );
        wr.write_all(&req_bytes).await.map_err(|e| e.to_string())?;
        wr.flush().await.map_err(|e| e.to_string())?;

        let mut read_buf = Vec::with_capacity(4096);
        let status =
            tokio::time::timeout(req_timeout, read_http_response_head(&mut rd, &mut read_buf))
                .await
                .map_err(|_| "xhttp stream-one response timeout".to_string())??;
        if status != 200 {
            return Err(format!("xhttp stream-one unexpected status {}", status));
        }
        return Ok(wrap_chunked_duplex(rd, wr, read_buf));
    }

    let sid = generate_session_id(&local.xhttp);
    let (dn_addr, dn_ep) = dn_target.unwrap_or_else(|| (up_addr, local.clone()));
    let dn_scheme = if xhttp_uses_tls(&dn_ep) || dn_ep.reality.enabled() {
        "https"
    } else {
        "http"
    };
    let dn_base = normalize_xhttp_path(&dn_ep.xhttp.path);
    let dn_host = if !dn_ep.xhttp.host.trim().is_empty() {
        format_http_authority_host(&dn_ep.xhttp.host)
    } else if !binding.domain.trim().is_empty() {
        format_http_authority_host(&binding.domain)
    } else {
        "localhost".to_string()
    };

    // In non-stream-one branches, `preconn` always originated from dialing `dn_addr`.
    let dn_conn = match preconn.take() {
        Some(c) => c,
        None => connect_transport(dn_addr, dn_ep.clone(), binding.clone()).await?.0,
    };
    let (mut dn_rd, mut dn_wr) = super::split_box_stream(dn_conn);
    let get_parts = build_client_req_parts(
        dn_scheme,
        &dn_host,
        &dn_base,
        &dn_ep,
        Some(&sid),
        None,
        None,
        false,
        None,
    );
    let get_bytes = format_h1_request_head("GET", &dn_host, &get_parts, "");
    dn_wr
        .write_all(&get_bytes)
        .await
        .map_err(|e| e.to_string())?;
    dn_wr.flush().await.map_err(|e| e.to_string())?;

    if eff_mode == "stream-up" {
        let up_conn = connect_transport(up_addr, local.clone(), binding.clone()).await?.0;
        let (mut up_rd, mut up_wr) = super::split_box_stream(up_conn);
        let post_parts = build_client_req_parts(
            scheme,
            up_host,
            up_base,
            local,
            Some(&sid),
            None,
            None,
            false,
            stream_ct,
        );
        let post_bytes = format_h1_request_head(
            up_method,
            up_host,
            &post_parts,
            "Transfer-Encoding: chunked\r\n",
        );
        up_wr
            .write_all(&post_bytes)
            .await
            .map_err(|e| e.to_string())?;
        up_wr.flush().await.map_err(|e| e.to_string())?;

        tokio::spawn(async move {
            let mut discard = [0u8; 4096];
            while let Ok(n) = up_rd.read(&mut discard).await {
                if n == 0 {
                    break;
                }
            }
        });

        let mut dn_buf = Vec::with_capacity(4096);
        let status =
            tokio::time::timeout(req_timeout, read_http_response_head(&mut dn_rd, &mut dn_buf))
                .await
                .map_err(|_| "xhttp stream-up GET response timeout".to_string())??;
        if status != 200 {
            return Err(format!("xhttp stream-up GET unexpected status {}", status));
        }
        return Ok(wrap_chunked_duplex_keep(dn_rd, up_wr, dn_buf, dn_wr));
    }

    let mut dn_buf = Vec::with_capacity(4096);
    let dn_status =
        tokio::time::timeout(req_timeout, read_http_response_head(&mut dn_rd, &mut dn_buf))
            .await
            .map_err(|_| "xhttp packet-up GET response timeout".to_string())??;
    if dn_status != 200 {
        return Err(format!(
            "xhttp packet-up GET unexpected status {}",
            dn_status
        ));
    }

    let up_conn = connect_transport(up_addr, local.clone(), binding.clone()).await?.0;
    let (mut up_rd, mut up_wr) = super::split_box_stream(up_conn);

    let (local_stream, peer_stream) = tokio::io::duplex(1024 * 1024);
    let (mut peer_rd, mut peer_wr) = tokio::io::split(peer_stream);

    let max_buf_cap = effective_upload_cap(local).clamp(256, MAX_XHTTP_BODY_BYTES);
    let max_in_flight = if local.xhttp.max_concurrent_posts > 0 {
        (local.xhttp.max_concurrent_posts as usize).clamp(1, 8)
    } else {
        8
    };
    let ep_clone = local.clone();
    let binding_clone = binding.clone();
    let connect_up = Arc::clone(&connect_transport);
    let up_base_owned = up_base.to_string();
    let up_host_owned = up_host.to_string();
    let (write_failed_tx, mut write_failed_rx) = tokio::sync::watch::channel(false);
    let (uplink_eof_tx, mut uplink_eof_rx) = tokio::sync::watch::channel(false);
    let dn_rd_slot = Arc::new(tokio::sync::Mutex::new(Some(dn_rd)));
    let dn_wr_slot = Arc::new(tokio::sync::Mutex::new(Some(dn_wr)));
    let mut dn_hold_for_writer = Some((dn_rd_slot.clone(), dn_wr_slot.clone()));

    let write_task = tokio::spawn(async move {
        let mut seq = 0u64;
        let mut up_resp_buf = Vec::with_capacity(4096);
        let mut unacked: VecDeque<(u64, Bytes)> = VecDeque::with_capacity(max_in_flight);
        let mut peer_eof = false;

        let build_h1_post = |pkt_seq: u64, data: Bytes| -> Vec<u8> {
            let parts = build_client_req_parts_bytes(
                scheme,
                &up_host_owned,
                &up_base_owned,
                &ep_clone,
                Some(&sid),
                Some(pkt_seq),
                Some(data),
                None,
            );
            let extra = format!("Content-Length: {}\r\n", parts.body.len());
            format_h1_request_head(up_method, &up_host_owned, &parts, &extra)
        };

        let mut pending_buf = BytesMut::with_capacity(max_buf_cap.min(65536));
        loop {
            if peer_eof && unacked.is_empty() {
                break;
            }
            let chunk_target = sample_post_size(&ep_clone).min(max_buf_cap).max(256);
            if pending_buf.capacity() == 0 {
                pending_buf.reserve(chunk_target.min(65536));
            }
            let mut need_reconnect = false;
            tokio::select! {
                read_res = async {
                    let mut limited = (&mut pending_buf).limit(chunk_target);
                    peer_rd.read_buf(&mut limited).await
                }, if !peer_eof && unacked.len() < max_in_flight => {
                    match read_res {
                        Ok(0) => {
                            peer_eof = true;
                        }
                        Ok(_) => {
                            drain_ready_uplink_bytes(&mut peer_rd, &mut pending_buf, chunk_target).await;
                            let payload = pending_buf.split().freeze();
                            let pkt_seq = seq;
                            seq += 1;
                            let wire = build_h1_post(pkt_seq, payload.clone());
                            unacked.push_back((pkt_seq, payload));
                            if tokio::time::timeout(req_timeout, async {
                                up_wr.write_all(&wire).await?;
                                up_wr.flush().await
                            })
                            .await
                            .map_or(true, |r| r.is_err())
                            {
                                need_reconnect = true;
                            } else {
                                let interval_ms = sample_post_interval_ms(&ep_clone);
                                if interval_ms > 0 {
                                    tokio::time::sleep(Duration::from_millis(interval_ms)).await;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                resp_res = tokio::time::timeout(req_timeout, read_http_response_head(&mut up_rd, &mut up_resp_buf)), if !unacked.is_empty() => {
                    match resp_res {
                        Ok(Ok(200)) => {
                            unacked.pop_front();
                        }
                        _ => {
                            need_reconnect = true;
                        }
                    }
                }
            }

            if need_reconnect {
                if unacked.is_empty() && peer_eof {
                    break;
                }
                let mut reconnected = false;
                for attempt in 0..=PACKET_UP_RETRY_BACKOFF_MS.len() {
                    if attempt > 0 {
                        tokio::time::sleep(Duration::from_millis(
                            PACKET_UP_RETRY_BACKOFF_MS[attempt - 1],
                        ))
                        .await;
                    }
                    if let Ok((new_conn, _)) =
                        connect_up(up_addr, ep_clone.clone(), binding_clone.clone()).await
                    {
                        let (new_rd, mut new_wr) = super::split_box_stream(new_conn);
                        let mut replay_ok = true;
                        for (pkt_seq, payload) in &unacked {
                            let wire = build_h1_post(*pkt_seq, payload.clone());
                            if tokio::time::timeout(req_timeout, async {
                                new_wr.write_all(&wire).await?;
                                new_wr.flush().await
                            })
                            .await
                            .map_or(true, |r| r.is_err())
                            {
                                replay_ok = false;
                                break;
                            }
                        }
                        if replay_ok {
                            up_rd = new_rd;
                            up_wr = new_wr;
                            up_resp_buf.clear();
                            reconnected = true;
                            break;
                        }
                    }
                }
                if !reconnected {
                    break;
                }
            }
        }
        let clean_done = peer_eof && unacked.is_empty();
        if !clean_done {
            let _ = write_failed_tx.send(true);
        }
        if let Some((rd_s, wr_s)) = dn_hold_for_writer.take() {
            if uplink_eof_tx.is_closed() {
                if let Some(mut wr) = wr_s.lock().await.take() {
                    let _ = tokio::time::timeout(Duration::from_secs(1), wr.shutdown()).await;
                }
                let _ = rd_s.lock().await.take();
            } else if clean_done {
                drop((rd_s, wr_s));
                let _ = uplink_eof_tx.send(true);
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), up_wr.shutdown()).await;
    });

    let write_abort = write_task.abort_handle();
    let read_task = tokio::spawn(async move {
        let mut dn_rd_guard = dn_rd_slot.lock().await;
        let mut read_errored = false;
        let mut drain_deadline: Option<tokio::time::Instant> = (*uplink_eof_rx.borrow()).then(|| {
            tokio::time::Instant::now() + Duration::from_millis(XHTTP_HALF_CLOSE_DRAIN_MS)
        });
        loop {
            let Some(ref mut rd_half) = *dn_rd_guard else {
                break;
            };
            tokio::select! {
                _ = write_failed_rx.changed() => {
                    if *write_failed_rx.borrow() {
                        read_errored = true;
                        break;
                    }
                }
                _ = uplink_eof_rx.changed(), if drain_deadline.is_none() => {
                    if *uplink_eof_rx.borrow() {
                        drain_deadline = Some(
                            tokio::time::Instant::now()
                                + Duration::from_millis(XHTTP_HALF_CLOSE_DRAIN_MS),
                        );
                    }
                }
                _ = async {
                    match drain_deadline {
                        Some(dl) => tokio::time::sleep_until(dl).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    break;
                }
                chunk_res = read_http_chunk(rd_half, &mut dn_buf) => {
                    match chunk_res {
                        Ok(Some(chunk)) => {
                            if drain_deadline.is_some() {
                                drain_deadline = Some(
                                    tokio::time::Instant::now()
                                        + Duration::from_millis(XHTTP_HALF_CLOSE_DRAIN_MS),
                                );
                            }
                            if peer_wr.write_all(&chunk).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(_) => {
                            read_errored = true;
                            break;
                        }
                    }
                }
            }
        }
        let close_dn_now = *uplink_eof_rx.borrow() || read_errored;
        if close_dn_now {
            if let Some(mut wr) = dn_wr_slot.lock().await.take() {
                let _ = tokio::time::timeout(Duration::from_secs(1), wr.shutdown()).await;
            }
            *dn_rd_guard = None;
        }
        drop(dn_rd_guard);
        if read_errored {
            write_abort.abort();
        }
        let _ = peer_wr.shutdown().await;
    });

    Ok(Box::new(TaskedDuplex::new(
        local_stream,
        vec![write_task, read_task],
    )))
}

#[allow(clippy::too_many_arguments)]
async fn xhttp_client_connect_h3(
    up_addr: SocketAddr,
    local: &LocalTLS,
    dn_target: Option<(SocketAddr, LocalTLS)>,
    binding: &Binding,
    gw_addr: &str,
    eff_mode: &'static str,
    req_timeout: Duration,
    up_method: &'static str,
    up_base: &str,
    up_host: &str,
) -> Result<BoxStream, String> {
    let sni = if !gw_addr.trim().is_empty() {
        crate::config::normalize_ip_host(gw_addr)
    } else if !binding.domain.trim().is_empty() {
        crate::config::normalize_ip_host(&binding.domain)
    } else {
        "localhost".to_string()
    };
    let stream_ct = stream_uplink_content_type(local);

    if eff_mode == "stream-one" {
        let (mut send, mut recv, conn, guard) =
            super::hysteria2::xhttp_h3_open_bi(up_addr, local, &sni).await?;
        let parts = build_client_req_parts(
            "https",
            up_host,
            up_base,
            local,
            None,
            None,
            None,
            false,
            stream_ct,
        );
        let req_hdrs = build_h3_headers_from_parts(up_method, up_host, &parts);
        write_h3_hdr_pairs(&mut send, &req_hdrs).await?;
        let resp_hdrs = tokio::time::timeout(
            req_timeout,
            super::hysteria2::read_h3_headers_decoded(&mut recv),
        )
        .await
        .map_err(|_| "xhttp h3 stream-one response timeout".to_string())??;
        let status = resp_hdrs
            .iter()
            .find(|(k, _)| k == ":status")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        if status != "200" {
            return Err(format!("xhttp h3 stream-one unexpected status {:?}", status));
        }
        return Ok(Box::new(super::hysteria2::H3BodyStream::new(
            Some(send),
            recv,
            conn,
            Some(Box::new(guard)),
        )));
    }

    let sid = generate_session_id(&local.xhttp);
    let (dn_addr, dn_ep) = dn_target.unwrap_or_else(|| (up_addr, local.clone()));
    let dn_base = normalize_xhttp_path(&dn_ep.xhttp.path);
    let dn_host = if !dn_ep.xhttp.host.trim().is_empty() {
        format_http_authority_host(&dn_ep.xhttp.host)
    } else if !binding.domain.trim().is_empty() {
        format_http_authority_host(&binding.domain)
    } else {
        "localhost".to_string()
    };

    let (mut dn_send, mut dn_recv, dn_conn, dn_guard) =
        super::hysteria2::xhttp_h3_open_bi(dn_addr, &dn_ep, &sni).await?;
    let get_parts = build_client_req_parts(
        "https",
        &dn_host,
        &dn_base,
        &dn_ep,
        Some(&sid),
        None,
        None,
        false,
        None,
    );
    let get_hdrs = build_h3_headers_from_parts("GET", &dn_host, &get_parts);
    write_h3_hdr_pairs(&mut dn_send, &get_hdrs).await?;
    let _ = dn_send.finish();

    if eff_mode == "stream-up" {
        let (mut up_send, mut up_recv, up_conn, up_guard) =
            super::hysteria2::xhttp_h3_open_bi(up_addr, local, &sni).await?;
        let post_parts = build_client_req_parts(
            "https",
            up_host,
            up_base,
            local,
            Some(&sid),
            None,
            None,
            false,
            stream_ct,
        );
        let post_hdrs = build_h3_headers_from_parts(up_method, up_host, &post_parts);
        write_h3_hdr_pairs(&mut up_send, &post_hdrs).await?;
        tokio::spawn(async move {
            let _ = super::hysteria2::read_h3_headers_decoded(&mut up_recv).await;
            while let Ok(Some(_)) = super::hysteria2::read_h3_data_frame(&mut up_recv).await {}
        });

        let dn_resp_hdrs = tokio::time::timeout(
            req_timeout,
            super::hysteria2::read_h3_headers_decoded(&mut dn_recv),
        )
        .await
        .map_err(|_| "xhttp h3 stream-up GET response timeout".to_string())??;
        let status = dn_resp_hdrs
            .iter()
            .find(|(k, _)| k == ":status")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        if status != "200" {
            return Err(format!(
                "xhttp h3 stream-up GET unexpected status {:?}",
                status
            ));
        }
        return Ok(Box::new(super::hysteria2::H3BodyStream::new(
            Some(up_send),
            dn_recv,
            dn_conn,
            Some(Box::new((up_conn, dn_guard, up_guard))),
        )));
    }

    let dn_resp_hdrs = tokio::time::timeout(
        req_timeout,
        super::hysteria2::read_h3_headers_decoded(&mut dn_recv),
    )
    .await
    .map_err(|_| "xhttp h3 packet-up GET response timeout".to_string())??;
    let status = dn_resp_hdrs
        .iter()
        .find(|(k, _)| k == ":status")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    if status != "200" {
        return Err(format!(
            "xhttp h3 packet-up GET unexpected status {:?}",
            status
        ));
    }

    let (local_stream, peer_stream) = tokio::io::duplex(1024 * 1024);
    let (mut peer_rd, mut peer_wr) = tokio::io::split(peer_stream);
    let max_buf_cap = effective_upload_cap(local).clamp(256, MAX_XHTTP_BODY_BYTES);
    let max_conc = if local.xhttp.max_concurrent_posts > 0 {
        (local.xhttp.max_concurrent_posts as usize).clamp(1, 8)
    } else {
        4
    };
    let ep_arc = Arc::new(local.clone());
    let up_base_arc: Arc<str> = Arc::from(up_base);
    let up_host_arc: Arc<str> = Arc::from(up_host);
    let sid_arc: Arc<str> = Arc::from(sid.as_str());
    let sni_arc: Arc<str> = Arc::from(sni.as_str());
    let (write_failed_tx, mut write_failed_rx) = tokio::sync::watch::channel(false);
    let (uplink_eof_tx, mut uplink_eof_rx) = tokio::sync::watch::channel(false);
    let dn_h3_slot = Arc::new(tokio::sync::Mutex::new(Some((dn_recv, dn_conn, dn_guard))));
    let mut dn_hold_for_writer = Some(dn_h3_slot.clone());

    let write_task = tokio::spawn(async move {
        let mut seq = 0u64;
        let sem = Arc::new(tokio::sync::Semaphore::new(max_conc));
        let seq_win = PacketSeqWindow::new();
        let mut in_flight = tokio::task::JoinSet::new();

        loop {
            while in_flight.try_join_next().is_some() {}
            let Ok(permit) = sem.clone().acquire_owned().await else {
                break;
            };
            let chunk_target = sample_post_size(&ep_arc).min(max_buf_cap);
            let payload = match read_coalesced_uplink_chunk(&mut peer_rd, chunk_target).await {
                Ok(Some(p)) => p,
                Ok(None) => {
                    drop(permit);
                    let mut all_ok = true;
                    while let Some(res) = in_flight.join_next().await {
                        if !res.unwrap_or(false) {
                            all_ok = false;
                        }
                    }
                    drop(dn_hold_for_writer.take());
                    if all_ok && !*write_failed_tx.borrow() {
                        let _ = uplink_eof_tx.send(true);
                    }
                    break;
                }
                Err(_) => {
                    drop(permit);
                    let _ = write_failed_tx.send(true);
                    break;
                }
            };
            let pkt_seq = seq;
            seq += 1;

            let seq_guard = seq_win.acquire(pkt_seq, CLIENT_PACKET_UP_MAX_SPAN).await;
            let ep_p = Arc::clone(&ep_arc);
            let base_p = Arc::clone(&up_base_arc);
            let host_p = Arc::clone(&up_host_arc);
            let sid_p = Arc::clone(&sid_arc);
            let sni_p = Arc::clone(&sni_arc);
            let wf_tx = write_failed_tx.clone();

            in_flight.spawn(async move {
                let _seq_guard = seq_guard;
                let _permit = permit;
                let mut delivered = false;
                for attempt in 0..=PACKET_UP_RETRY_BACKOFF_MS.len() {
                    if attempt > 0 {
                        tokio::time::sleep(Duration::from_millis(
                            PACKET_UP_RETRY_BACKOFF_MS[attempt - 1],
                        ))
                        .await;
                    }
                    let Ok((mut send, mut recv, _c, _g)) =
                        super::hysteria2::xhttp_h3_open_bi(up_addr, &ep_p, &sni_p).await
                    else {
                        continue;
                    };
                    let parts = build_client_req_parts_bytes(
                        "https",
                        &host_p,
                        &base_p,
                        &ep_p,
                        Some(&sid_p),
                        Some(pkt_seq),
                        Some(payload.clone()),
                        None,
                    );
                    let hdrs = build_h3_headers_from_parts(up_method, &host_p, &parts);
                    if write_h3_hdr_pairs(&mut send, &hdrs).await.is_err() {
                        continue;
                    }
                    if !parts.body.is_empty()
                        && super::hysteria2::write_h3_data_frame(&mut send, &parts.body)
                            .await
                            .is_err()
                    {
                        continue;
                    }
                    let _ = send.finish();
                    if let Ok(Ok(rh)) = tokio::time::timeout(
                        req_timeout,
                        super::hysteria2::read_h3_headers_decoded(&mut recv),
                    )
                    .await
                    {
                        if rh.iter().any(|(k, v)| k == ":status" && v == "200") {
                            delivered = true;
                            break;
                        }
                    }
                }
                if !delivered {
                    let _ = wf_tx.send(true);
                }
                delivered
            });

            if *write_failed_tx.borrow() {
                break;
            }
            let interval_ms = sample_post_interval_ms(&ep_arc);
            if interval_ms > 0 {
                tokio::time::sleep(Duration::from_millis(interval_ms)).await;
            }
        }
        drop(dn_hold_for_writer);
    });

    let write_abort = write_task.abort_handle();
    let read_task = tokio::spawn(async move {
        let mut dn_guard_lock = dn_h3_slot.lock().await;
        let mut read_errored = false;
        let mut drain_deadline: Option<tokio::time::Instant> = (*uplink_eof_rx.borrow()).then(|| {
            tokio::time::Instant::now() + Duration::from_millis(XHTTP_HALF_CLOSE_DRAIN_MS)
        });
        loop {
            let Some((ref mut recv_h3, _, _)) = *dn_guard_lock else {
                break;
            };
            tokio::select! {
                _ = write_failed_rx.changed() => {
                    if *write_failed_rx.borrow() {
                        read_errored = true;
                        break;
                    }
                }
                _ = uplink_eof_rx.changed(), if drain_deadline.is_none() => {
                    if *uplink_eof_rx.borrow() {
                        drain_deadline = Some(
                            tokio::time::Instant::now()
                                + Duration::from_millis(XHTTP_HALF_CLOSE_DRAIN_MS),
                        );
                    }
                }
                _ = async {
                    match drain_deadline {
                        Some(dl) => tokio::time::sleep_until(dl).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    break;
                }
                chunk_res = super::hysteria2::read_h3_data_frame(recv_h3) => {
                    match chunk_res {
                        Ok(Some(chunk)) => {
                            if !chunk.is_empty() {
                                if drain_deadline.is_some() {
                                    drain_deadline = Some(
                                        tokio::time::Instant::now()
                                            + Duration::from_millis(XHTTP_HALF_CLOSE_DRAIN_MS),
                                    );
                                }
                                if peer_wr.write_all(&chunk).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Ok(None) => break,
                        Err(_) => {
                            read_errored = true;
                            break;
                        }
                    }
                }
            }
        }
        if *uplink_eof_rx.borrow() || read_errored {
            *dn_guard_lock = None;
        }
        drop(dn_guard_lock);
        if read_errored {
            write_abort.abort();
        }
        let _ = peer_wr.shutdown().await;
    });

    Ok(Box::new(TaskedDuplex::new(
        local_stream,
        vec![write_task, read_task],
    )))
}

#[allow(clippy::too_many_arguments)]
async fn xhttp_client_connect_h2<F, Fut>(
    up_addr: SocketAddr,
    local: &LocalTLS,
    dn_target: Option<(SocketAddr, LocalTLS)>,
    binding: &Binding,
    connect_transport: Arc<F>,
    eff_mode: &'static str,
    req_timeout: Duration,
    up_method: &'static str,
    up_base: &str,
    up_host: &str,
) -> Result<BoxStream, String>
where
    F: Fn(SocketAddr, LocalTLS, Binding) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<(BoxStream, Option<Vec<u8>>), String>>
        + Send
        + 'static,
{
    let scheme = if xhttp_uses_tls(local) || local.reality.enabled() {
        "https"
    } else {
        "http"
    };
    let stream_ct = stream_uplink_content_type(local);
    let up_pool = H2XmuxPool::shared(up_addr, local, binding);

    if eff_mode == "stream-one" {
        let (mut h2_sender, guard) = match up_pool
            .acquire_with_alpn(up_addr, local, binding, req_timeout, &*connect_transport)
            .await?
        {
            XmuxAcquireOutcome::H2(s, g) => (s, g),
            XmuxAcquireOutcome::FallbackH1(raw) => {
                return xhttp_client_connect_h1(
                    up_addr,
                    local,
                    dn_target,
                    binding,
                    connect_transport,
                    Some(raw),
                    eff_mode,
                    req_timeout,
                    up_method,
                    up_base,
                    up_host,
                )
                .await;
            }
        };
        let parts = build_client_req_parts(
            scheme,
            up_host,
            up_base,
            local,
            None,
            None,
            None,
            false,
            stream_ct,
        );
        let req = build_h2_request_from_parts(up_method, scheme, up_host, &parts)?;
        let (resp_fut, send_body) = h2_sender
            .send_request(req, false)
            .map_err(|e| e.to_string())?;
        let resp = tokio::time::timeout(req_timeout, resp_fut)
            .await
            .map_err(|_| "xhttp h2 stream-one response timeout".to_string())?
            .map_err(|e| e.to_string())?;
        if resp.status().as_u16() != 200 {
            return Err(format!(
                "xhttp h2 stream-one unexpected status {}",
                resp.status()
            ));
        }
        return Ok(wrap_h2_duplex_keep(resp.into_body(), send_body, guard));
    }

    let sid = generate_session_id(&local.xhttp);
    let shared_ep = dn_target.is_none();
    let (dn_addr, dn_ep) = dn_target.clone().unwrap_or_else(|| (up_addr, local.clone()));
    let dn_scheme = if xhttp_uses_tls(&dn_ep) || dn_ep.reality.enabled() {
        "https"
    } else {
        "http"
    };
    let dn_base = normalize_xhttp_path(&dn_ep.xhttp.path);
    let dn_host = if !dn_ep.xhttp.host.trim().is_empty() {
        format_http_authority_host(&dn_ep.xhttp.host)
    } else if !binding.domain.trim().is_empty() {
        format_http_authority_host(&binding.domain)
    } else {
        "localhost".to_string()
    };

    let dn_pool = if shared_ep {
        up_pool.clone()
    } else {
        H2XmuxPool::shared(dn_addr, &dn_ep, binding)
    };

    let (mut dn_sender, dn_guard) = match dn_pool
        .acquire_with_alpn(dn_addr, &dn_ep, binding, req_timeout, &*connect_transport)
        .await?
    {
        XmuxAcquireOutcome::H2(s, g) => (s, g),
        XmuxAcquireOutcome::FallbackH1(raw) => {
            return xhttp_client_connect_h1(
                up_addr,
                local,
                dn_target,
                binding,
                connect_transport,
                Some(raw),
                eff_mode,
                req_timeout,
                up_method,
                up_base,
                up_host,
            )
            .await;
        }
    };
    let get_parts = build_client_req_parts(
        dn_scheme,
        &dn_host,
        &dn_base,
        &dn_ep,
        Some(&sid),
        None,
        None,
        false,
        None,
    );
    let get_req = build_h2_request_from_parts("GET", dn_scheme, &dn_host, &get_parts)?;
    let (get_resp_fut, _get_send) = dn_sender
        .send_request(get_req, true)
        .map_err(|e| e.to_string())?;

    if eff_mode == "stream-up" {
        let (mut up_sender, up_guard) = match up_pool
            .acquire_with_alpn(up_addr, local, binding, req_timeout, &*connect_transport)
            .await?
        {
            XmuxAcquireOutcome::H2(s, g) => (s, g),
            XmuxAcquireOutcome::FallbackH1(_) => {
                return Err("xhttp stream-up mismatched ALPN between downlink and uplink".to_string())
            }
        };
        let post_parts = build_client_req_parts(
            scheme,
            up_host,
            up_base,
            local,
            Some(&sid),
            None,
            None,
            false,
            stream_ct,
        );
        let post_req = build_h2_request_from_parts(up_method, scheme, up_host, &post_parts)?;
        let (up_resp_fut, up_send_body) = up_sender
            .send_request(post_req, false)
            .map_err(|e| e.to_string())?;
        tokio::spawn(async move {
            if let Ok(resp) = up_resp_fut.await {
                let mut b = resp.into_body();
                while let Some(Ok(c)) = b.data().await {
                    let _ = b.flow_control().release_capacity(c.len());
                }
            }
        });

        let get_resp = tokio::time::timeout(req_timeout, get_resp_fut)
            .await
            .map_err(|_| "xhttp h2 stream-up GET response timeout".to_string())?
            .map_err(|e| e.to_string())?;
        if get_resp.status().as_u16() != 200 {
            return Err(format!(
                "xhttp h2 stream-up GET unexpected status {}",
                get_resp.status()
            ));
        }
        return Ok(wrap_h2_duplex_keep(
            get_resp.into_body(),
            up_send_body,
            (dn_guard, up_guard, dn_pool, up_pool),
        ));
    }

    let get_resp = tokio::time::timeout(req_timeout, get_resp_fut)
        .await
        .map_err(|_| "xhttp h2 packet-up GET response timeout".to_string())?
        .map_err(|e| e.to_string())?;
    if get_resp.status().as_u16() != 200 {
        return Err(format!(
            "xhttp h2 packet-up GET unexpected status {}",
            get_resp.status()
        ));
    }
    let dn_recv_body = get_resp.into_body();

    let (local_stream, peer_stream) = tokio::io::duplex(1024 * 1024);
    let (mut peer_rd, mut peer_wr) = tokio::io::split(peer_stream);
    let max_buf_cap = effective_upload_cap(local).clamp(256, MAX_XHTTP_BODY_BYTES);
    let max_conc = if local.xhttp.max_concurrent_posts > 0 {
        (local.xhttp.max_concurrent_posts as usize).clamp(1, 8)
    } else {
        4
    };
    let ep_arc = Arc::new(local.clone());
    let bind_arc = Arc::new(binding.clone());
    let connect_up = Arc::clone(&connect_transport);
    let up_base_arc: Arc<str> = Arc::from(up_base);
    let up_host_arc: Arc<str> = Arc::from(up_host);
    let sid_arc: Arc<str> = Arc::from(sid.as_str());
    let up_pool_writer = up_pool.clone();
    let (write_failed_tx, mut write_failed_rx) = tokio::sync::watch::channel(false);
    let (uplink_eof_tx, mut uplink_eof_rx) = tokio::sync::watch::channel(false);
    let dn_h2_slot = Arc::new(tokio::sync::Mutex::new(Some((
        dn_recv_body,
        dn_sender,
        dn_guard,
        dn_pool,
    ))));
    let mut dn_hold_for_writer = Some(dn_h2_slot.clone());

    let write_task = tokio::spawn(async move {
        let mut seq = 0u64;
        let sem = Arc::new(tokio::sync::Semaphore::new(max_conc));
        let seq_win = PacketSeqWindow::new();
        let mut in_flight = tokio::task::JoinSet::new();

        loop {
            while in_flight.try_join_next().is_some() {}
            let Ok(permit) = sem.clone().acquire_owned().await else {
                break;
            };
            let chunk_target = sample_post_size(&ep_arc).min(max_buf_cap);
            let payload = match read_coalesced_uplink_chunk(&mut peer_rd, chunk_target).await {
                Ok(Some(p)) => p,
                Ok(None) => {
                    drop(permit);
                    let mut all_ok = true;
                    while let Some(res) = in_flight.join_next().await {
                        if !res.unwrap_or(false) {
                            all_ok = false;
                        }
                    }
                    drop(dn_hold_for_writer.take());
                    if all_ok && !*write_failed_tx.borrow() {
                        let _ = uplink_eof_tx.send(true);
                    }
                    break;
                }
                Err(_) => {
                    drop(permit);
                    let _ = write_failed_tx.send(true);
                    break;
                }
            };
            let pkt_seq = seq;
            seq += 1;

            let seq_guard = seq_win.acquire(pkt_seq, CLIENT_PACKET_UP_MAX_SPAN).await;
            let ep_p = Arc::clone(&ep_arc);
            let bind_p = Arc::clone(&bind_arc);
            let base_p = Arc::clone(&up_base_arc);
            let host_p = Arc::clone(&up_host_arc);
            let sid_p = Arc::clone(&sid_arc);
            let pool_p = up_pool_writer.clone();
            let conn_fn = connect_up.clone();
            let wf_tx = write_failed_tx.clone();

            in_flight.spawn(async move {
                let _seq_guard = seq_guard;
                let _permit = permit;
                let mut delivered = false;
                for attempt in 0..=PACKET_UP_RETRY_BACKOFF_MS.len() {
                    if attempt > 0 {
                        tokio::time::sleep(Duration::from_millis(
                            PACKET_UP_RETRY_BACKOFF_MS[attempt - 1],
                        ))
                        .await;
                    }
                    let Ok(XmuxAcquireOutcome::H2(mut sender, _g)) = pool_p
                        .acquire_with_alpn(up_addr, &ep_p, &bind_p, req_timeout, &*conn_fn)
                        .await
                    else {
                        continue;
                    };
                    let parts = build_client_req_parts_bytes(
                        scheme,
                        &host_p,
                        &base_p,
                        &ep_p,
                        Some(&sid_p),
                        Some(pkt_seq),
                        Some(payload.clone()),
                        None,
                    );
                    let Ok(req) = build_h2_request_from_parts(up_method, scheme, &host_p, &parts)
                    else {
                        break;
                    };
                    if parts.body.is_empty() {
                        if let Ok((rf, _)) = sender.send_request(req, true) {
                            if let Ok(Ok(r)) = tokio::time::timeout(req_timeout, rf).await {
                                if r.status().as_u16() == 200 {
                                    delivered = true;
                                    break;
                                }
                            }
                        }
                    } else if let Ok((rf, mut sb)) = sender.send_request(req, false) {
                        if h2_send_chunk(&mut sb, parts.body.clone()).await.is_ok()
                            && sb.send_data(Bytes::new(), true).is_ok()
                        {
                            if let Ok(Ok(r)) = tokio::time::timeout(req_timeout, rf).await {
                                if r.status().as_u16() == 200 {
                                    delivered = true;
                                    break;
                                }
                            }
                        }
                    }
                }
                if !delivered {
                    let _ = wf_tx.send(true);
                }
                delivered
            });

            if *write_failed_tx.borrow() {
                break;
            }
            let interval_ms = sample_post_interval_ms(&ep_arc);
            if interval_ms > 0 {
                tokio::time::sleep(Duration::from_millis(interval_ms)).await;
            }
        }
        drop(dn_hold_for_writer);
    });

    let write_abort = write_task.abort_handle();
    let read_task = tokio::spawn(async move {
        let mut dn_guard_lock = dn_h2_slot.lock().await;
        let mut read_errored = false;
        let mut drain_deadline: Option<tokio::time::Instant> = (*uplink_eof_rx.borrow()).then(|| {
            tokio::time::Instant::now() + Duration::from_millis(XHTTP_HALF_CLOSE_DRAIN_MS)
        });
        loop {
            let Some((ref mut recv_body, _, _, _)) = *dn_guard_lock else {
                break;
            };
            tokio::select! {
                _ = write_failed_rx.changed() => {
                    if *write_failed_rx.borrow() {
                        read_errored = true;
                        break;
                    }
                }
                _ = uplink_eof_rx.changed(), if drain_deadline.is_none() => {
                    if *uplink_eof_rx.borrow() {
                        drain_deadline = Some(
                            tokio::time::Instant::now()
                                + Duration::from_millis(XHTTP_HALF_CLOSE_DRAIN_MS),
                        );
                    }
                }
                _ = async {
                    match drain_deadline {
                        Some(dl) => tokio::time::sleep_until(dl).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    break;
                }
                chunk_res = recv_body.data() => {
                    match chunk_res {
                        Some(Ok(chunk)) => {
                            let _ = recv_body.flow_control().release_capacity(chunk.len());
                            if !chunk.is_empty() {
                                if drain_deadline.is_some() {
                                    drain_deadline = Some(
                                        tokio::time::Instant::now()
                                            + Duration::from_millis(XHTTP_HALF_CLOSE_DRAIN_MS),
                                    );
                                }
                                if peer_wr.write_all(&chunk).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Some(Err(_)) => {
                            read_errored = true;
                            break;
                        }
                        None => break,
                    }
                }
            }
        }
        if *uplink_eof_rx.borrow() || read_errored {
            *dn_guard_lock = None;
        }
        drop(dn_guard_lock);
        if read_errored {
            write_abort.abort();
        }
        let _ = peer_wr.shutdown().await;
    });

    Ok(Box::new(TaskedDuplex::new(
        local_stream,
        vec![write_task, read_task],
    )))
}

struct PacketSeqWindow {
    in_flight: Mutex<std::collections::BTreeSet<u64>>,
    notify: tokio::sync::Notify,
}

struct PacketSeqGuard {
    win: Arc<PacketSeqWindow>,
    seq: u64,
}

impl Drop for PacketSeqGuard {
    fn drop(&mut self) {
        let mut g = self.win.in_flight.lock();
        g.remove(&self.seq);
        drop(g);
        self.win.notify.notify_waiters();
    }
}

impl PacketSeqWindow {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            in_flight: Mutex::new(std::collections::BTreeSet::new()),
            notify: tokio::sync::Notify::new(),
        })
    }

    async fn acquire(self: &Arc<Self>, seq: u64, max_span: u64) -> PacketSeqGuard {
        loop {
            let notified = self.notify.notified();
            {
                let mut g = self.in_flight.lock();
                let oldest = g.iter().next().copied().unwrap_or(seq);
                if seq.saturating_sub(oldest) < max_span {
                    g.insert(seq);
                    return PacketSeqGuard {
                        win: Arc::clone(self),
                        seq,
                    };
                }
            }
            notified.await;
        }
    }
}

fn wrap_h2_duplex(recv_body: h2::RecvStream, send_body: h2::SendStream<Bytes>) -> BoxStream {
    Box::new(super::mux_proto::H2DirectStream::from_parts(
        recv_body, send_body, None,
    ))
}

fn wrap_h2_duplex_keep<K>(
    recv_body: h2::RecvStream,
    send_body: h2::SendStream<Bytes>,
    keep: K,
) -> BoxStream
where
    K: Send + 'static,
{
    Box::new(super::mux_proto::H2DirectStream::from_parts(
        recv_body,
        send_body,
        Some(Arc::new(Mutex::new(keep))),
    ))
}

fn wrap_chunked_duplex<R, W>(rd: R, wr: W, read_buf: Vec<u8>) -> BoxStream
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    wrap_chunked_duplex_keep(rd, wr, read_buf, ())
}

fn wrap_chunked_duplex_keep<R, W, K>(
    mut rd: R,
    mut wr: W,
    mut read_buf: Vec<u8>,
    keep: K,
) -> BoxStream
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
    K: Send + 'static,
{
    let keep = Arc::new(Mutex::new(keep));
    let keep_w = keep.clone();
    let (local_stream, peer_stream) = tokio::io::duplex(256 * 1024);
    let (mut peer_rd, mut peer_wr) = tokio::io::split(peer_stream);
    let (write_failed_tx, mut write_failed_rx) = tokio::sync::watch::channel(false);

    let write_task = tokio::spawn(async move {
        let _keep = keep_w;
        let mut buf = vec![0u8; 65520];
        let mut scratch = Vec::with_capacity(65536);
        let mut clean_eof = false;
        loop {
            match peer_rd.read(&mut buf).await {
                Ok(0) => {
                    clean_eof = true;
                    let _ = tokio::time::timeout(Duration::from_secs(2), async {
                        wr.write_all(b"0\r\n\r\n").await?;
                        wr.flush().await
                    })
                    .await;
                    break;
                }
                Ok(n) => {
                    if write_http_chunk(&mut wr, &buf[..n], &mut scratch)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        if !clean_eof {
            let _ = write_failed_tx.send(true);
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), wr.shutdown()).await;
    });

    let write_abort = write_task.abort_handle();
    let read_task = tokio::spawn(async move {
        let _keep = keep;
        let mut read_errored = false;
        loop {
            tokio::select! {
                _ = write_failed_rx.changed() => {
                    if *write_failed_rx.borrow() {
                        read_errored = true;
                        break;
                    }
                }
                chunk_res = read_http_chunk(&mut rd, &mut read_buf) => {
                    match chunk_res {
                        Ok(Some(chunk)) => {
                            if peer_wr.write_all(&chunk).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(_) => {
                            read_errored = true;
                            break;
                        }
                    }
                }
            }
        }
        if read_errored {
            write_abort.abort();
        }
        let _ = peer_wr.shutdown().await;
    });

    Box::new(TaskedDuplex::new(local_stream, vec![write_task, read_task]))
}

struct HttpReqHead {
    method: String,
    path: String,
    host: String,
    content_length: usize,
    chunked: bool,
    headers: HashMap<String, String>,
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

async fn read_http_request_head<R: AsyncRead + Unpin>(
    rd: &mut R,
    buf: &mut Vec<u8>,
    max_header_bytes: usize,
) -> io::Result<Option<HttpReqHead>> {
    let header_end = loop {
        if let Some(pos) = find_crlf_crlf(buf) {
            break pos;
        }
        if buf.len() > max_header_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP request header too large",
            ));
        }
        let mut tmp = [0u8; 4096];
        let n = rd.read(&mut tmp).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Incomplete HTTP request header",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let consumed = header_end + 4;
    let rem = buf.len() - consumed;
    if rem > 0 {
        buf.copy_within(consumed.., 0);
    }
    buf.truncate(rem);
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    if req_line
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid control characters in HTTP request line",
        ));
    }
    let mut parts = req_line.split(' ');
    let (Some(raw_method), Some(raw_path), Some(raw_ver), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Malformed HTTP request line",
        ));
    };
    let method = raw_method.to_ascii_uppercase();
    let path = raw_path.to_string();
    if method.is_empty()
        || !method.bytes().all(is_http_tchar)
        || path.is_empty()
        || (!path.starts_with('/') && path != "*")
        || (raw_ver != "HTTP/1.1" && raw_ver != "HTTP/1.0")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid HTTP request line",
        ));
    }

    let mut content_length = 0usize;
    let mut chunked = false;
    let mut host = String::new();
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid control characters in HTTP header",
            ));
        }
        let Some((raw_k, raw_v)) = line.split_once(':') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Malformed HTTP header line",
            ));
        };
        if raw_k.is_empty() || !raw_k.bytes().all(is_http_tchar) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid HTTP header name",
            ));
        }
        let k = raw_k.to_ascii_lowercase();
        let v = raw_v.trim();
        if k == "host" {
            host = v.to_string();
        } else if k == "content-length" {
            let parsed = v.parse::<usize>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid Content-Length")
            })?;
            if parsed > MAX_XHTTP_BODY_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Content-Length exceeds limit",
                ));
            }
            content_length = parsed;
        } else if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
            chunked = true;
        }
        if k == "cookie" {
            if let Some(prev) = headers.get_mut("cookie") {
                prev.push_str("; ");
                prev.push_str(v);
                continue;
            }
        }
        headers.insert(k, v.to_string());
    }
    if raw_ver == "HTTP/1.1" && !headers.contains_key("host") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Missing required Host header",
        ));
    }

    Ok(Some(HttpReqHead {
        method,
        path,
        host,
        content_length,
        chunked,
        headers,
    }))
}

async fn read_http_response_head<R: AsyncRead + Unpin>(
    rd: &mut R,
    buf: &mut Vec<u8>,
) -> Result<u16, String> {
    let header_end = loop {
        if let Some(pos) = find_crlf_crlf(buf) {
            break pos;
        }
        if buf.len() > 32 * 1024 {
            return Err("HTTP response header too large".to_string());
        }
        let mut tmp = [0u8; 4096];
        let n = rd.read(&mut tmp).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("EOF reading HTTP response header".to_string());
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head_str = String::from_utf8_lossy(&buf[..header_end]);
    let status_line = head_str.lines().next().unwrap_or("").to_string();
    drop(head_str);
    let consumed = header_end + 4;
    let rem = buf.len() - consumed;
    if rem > 0 {
        buf.copy_within(consumed.., 0);
    }
    buf.truncate(rem);
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    Ok(status)
}

async fn write_http_chunk<W: AsyncWrite + Unpin>(
    wr: &mut W,
    data: &[u8],
    scratch: &mut Vec<u8>,
) -> io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    use std::io::Write as _;
    scratch.clear();
    let _ = write!(scratch, "{:x}\r\n", data.len());
    scratch.extend_from_slice(data);
    scratch.extend_from_slice(b"\r\n");
    wr.write_all(scratch).await?;
    wr.flush().await
}

async fn read_http_chunk<R: AsyncRead + Unpin>(
    rd: &mut R,
    buf: &mut Vec<u8>,
) -> io::Result<Option<Vec<u8>>> {
    let line_end = loop {
        if let Some(pos) = find_crlf(buf) {
            break pos;
        }
        if buf.len() > 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP chunk header line too long",
            ));
        }
        let mut tmp = [0u8; 32768];
        let n = rd.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let size_hex = String::from_utf8_lossy(&buf[..line_end])
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    let consumed = line_end + 2;
    let rem = buf.len() - consumed;
    if rem > 0 {
        buf.copy_within(consumed.., 0);
    }
    buf.truncate(rem);
    let chunk_size = usize::from_str_radix(&size_hex, 16)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;

    if chunk_size == 0 {
        let _ = read_exact_with_buf(rd, buf, 2).await;
        return Ok(None);
    }
    if chunk_size > MAX_XHTTP_BODY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "chunk size too large",
        ));
    }
    let mut data = read_exact_with_buf(rd, buf, chunk_size + 2).await?;
    data.truncate(chunk_size);
    Ok(Some(data))
}

async fn read_exact_with_buf<R: AsyncRead + Unpin>(
    rd: &mut R,
    buf: &mut Vec<u8>,
    n: usize,
) -> io::Result<Vec<u8>> {
    if buf.len() < n && n <= MAX_XHTTP_BODY_BYTES {
        buf.reserve(n - buf.len());
    }
    let mut tmp = [0u8; 16384];
    while buf.len() < n {
        let got = rd.read(&mut tmp).await?;
        if got == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF in HTTP body",
            ));
        }
        buf.extend_from_slice(&tmp[..got]);
    }
    if buf.len() == n && buf.capacity() <= 256 * 1024 {
        return Ok(std::mem::take(buf));
    }
    let out = buf[..n].to_vec();
    let rem = buf.len() - n;
    if rem > 0 {
        buf.copy_within(n.., 0);
    }
    buf.truncate(rem);
    if buf.capacity() > 256 * 1024 && buf.len() < 16384 {
        buf.shrink_to(65536);
    }
    Ok(out)
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::XHTTPHeaders;

    #[test]
    fn format_xhttp_headers_uses_default_user_agent_and_respects_override() {
        let mut local = LocalTLS::default();
        let default_hdrs = format_xhttp_headers(&local);
        assert!(
            default_hdrs.contains("User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/15"),
            "default headers must contain rolling Chrome User-Agent, got: {}",
            default_hdrs
        );
        assert!(default_hdrs.contains("Sec-CH-UA: "));
        assert!(!default_hdrs.contains("veilink/1.0"));

        local.xhttp.headers = XHTTPHeaders::parse_raw(
            br#"{"User-Agent":"CustomClient/2.0","X-Custom-Route":"east"}"#,
        )
        .expect("valid custom headers");
        let custom_hdrs = format_xhttp_headers(&local);
        assert!(
            custom_hdrs.contains("User-Agent: CustomClient/2.0\r\n")
                && custom_hdrs.contains("X-Custom-Route: east\r\n")
                && !custom_hdrs.contains("Chrome/"),
            "custom User-Agent and header must replace in-place, got: {}",
            custom_hdrs
        );
    }

    #[test]
    fn xhttp_referer_padding_and_obfs_placements_roundtrip() {
        // 1. Default non-obfs mode places x_padding in Referer query and preserves trailing `/`
        let mut local = LocalTLS::default();
        local.xhttp.path = "/veilink/".to_string();
        local.xhttp.mode = "stream-one".to_string();
        let parts = build_client_req_parts(
            "https",
            "cdn.example.com",
            &normalize_xhttp_path(&local.xhttp.path),
            &local,
            None,
            None,
            None,
            false,
            Some("application/grpc"),
        );
        assert_eq!(parts.uri_path_and_query, "/veilink/");
        let mut hmap = HashMap::new();
        for (k, v) in &parts.headers {
            hmap.insert(k.to_ascii_lowercase(), v.clone());
        }
        let referer = hmap.get("referer").expect("Referer header must carry x_padding");
        assert!(referer.starts_with("https://cdn.example.com/veilink/?x_padding=X"));
        assert!(!hmap.contains_key("x-padding"));
        assert!(matches!(
            parse_xhttp_route("POST", &parts.uri_path_and_query, &hmap, &local),
            Ok(ParsedXhttpRoute::StreamOne)
        ));

        // 2. Obfs mode with cookie session_id, header seq, tokenish query padding, and cookie uplink data
        local.xhttp.mode = "packet-up".to_string();
        local.xhttp.session_id_placement = "cookie".to_string();
        local.xhttp.session_id_key = "x_sid".to_string();
        local.xhttp.session_id_table = "base62".to_string();
        local.xhttp.session_id_length = 32;
        local.xhttp.seq_placement = "header".to_string();
        local.xhttp.seq_key = "X-Veilink-Seq".to_string();
        local.xhttp.uplink_data_placement = "cookie".to_string();
        local.xhttp.uplink_data_key = "x_payload".to_string();
        local.xhttp.uplink_chunk_size = 64;
        local.xhttp.padding_obfs_mode = true;
        local.xhttp.padding_placement = "query".to_string();
        local.xhttp.padding_key = "p_tok".to_string();
        local.xhttp.padding_method = "tokenish".to_string();
        local.xhttp.padding_bytes = 120;
        local.xhttp.padding_max_bytes = 180;

        let sid = generate_session_id(&local.xhttp);
        assert_eq!(sid.len(), 32);
        let raw_payload = b"hello xhttp cookie chunked uplink payload 0123456789abcdef!";
        let obfs_parts = build_client_req_parts(
            "https",
            "cdn.example.com",
            &normalize_xhttp_path(&local.xhttp.path),
            &local,
            Some(&sid),
            Some(7),
            Some(raw_payload),
            false,
            None,
        );
        assert!(obfs_parts.body.is_empty());
        assert!(obfs_parts.uri_path_and_query.starts_with("/veilink/?p_tok="));
        let mut obfs_hmap = HashMap::new();
        for (k, v) in &obfs_parts.headers {
            obfs_hmap.insert(k.to_ascii_lowercase(), v.clone());
        }
        match parse_xhttp_route("POST", &obfs_parts.uri_path_and_query, &obfs_hmap, &local) {
            Ok(ParsedXhttpRoute::PacketUp {
                sid: got_sid,
                seq: got_seq,
                header_or_cookie_data: Some(got_data),
                explicit_eof,
            }) => {
                assert_eq!(got_sid, sid);
                assert_eq!(got_seq, 7);
                assert_eq!(got_data, raw_payload);
                assert!(!explicit_eof);
            }
            other => panic!("unexpected route parse result: {:?}", other.err()),
        }
    }

    #[tokio::test]
    async fn packet_seq_window_bounds_out_of_order_span_until_lagging_post_completes() {
        let win = PacketSeqWindow::new();
        let g0 = win.acquire(0, 4).await;
        let _g1 = win.acquire(1, 4).await;
        drop(_g1);
        let _g3 = win.acquire(3, 4).await;
        drop(_g3);

        // seq=4 exceeds max_span=4 while seq=0 is still unacknowledged
        assert!(
            tokio::time::timeout(Duration::from_millis(20), win.acquire(4, 4))
                .await
                .is_err(),
            "seq=4 must backpressure while lagging seq=0 is still unacked"
        );

        let w2 = Arc::clone(&win);
        let waiter = tokio::spawn(async move { w2.acquire(4, 4).await });
        tokio::task::yield_now().await;
        drop(g0);

        let _g4 = tokio::time::timeout(Duration::from_millis(200), waiter)
            .await
            .expect("seq=4 must unblock immediately once seq=0 completes")
            .unwrap();
    }

    #[tokio::test]
    async fn xhttp_rejects_bare_lf_header_injection_and_evicts_rejected_sessions_immediately() {
        // 1. Bare LF / CR inside an HTTP header value must be rejected to prevent response splitting
        let injected = b"OPTIONS /xhttp/ HTTP/1.1\r\nHost: example.com\r\nOrigin: https://evil.test\nSet-Cookie: pwn=1\r\n\r\n";
        let (mut cli, mut srv) = tokio::io::duplex(4096);
        cli.write_all(injected).await.unwrap();
        let mut buf = Vec::new();
        let err = read_http_request_head(&mut srv, &mut buf, 8192).await;
        assert!(err.is_err(), "bare LF inside HTTP header must be rejected");

        // 2. Unauthenticated XHTTP session whose downstream stream is rejected & dropped without downlink writes must evict in <50ms
        let state = XhttpServerState::new();
        let sid = "11111111-2222-3333-4444-555555555555";
        let sess = state
            .get_or_create_session(sid, 96, |stream| {
                // Simulate immediate VLESS rejection dropping `stream`
                drop(stream);
            })
            .expect("session created");
        drop(sess);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            state.session_count(),
            0,
            "rejected unauthenticated XHTTP session must be evicted immediately instead of lingering 30s"
        );
    }

    #[test]
    fn rolling_chrome_headers_include_client_hints_and_fetch_order() {
        let mut local = LocalTLS::default();
        local.xhttp.path = "/vlk/".to_string();
        local.xhttp.mode = "packet-up".to_string();

        let pairs = collect_xhttp_header_pairs(&local);
        let names_lc: Vec<String> = pairs.iter().map(|(k, _)| k.to_ascii_lowercase()).collect();
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();

        let ua = map.get("user-agent").expect("User-Agent must be present");
        let chrome_ver: u32 = ua
            .split("Chrome/")
            .nth(1)
            .and_then(|s| s.split('.').next())
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        assert!(
            chrome_ver >= 156,
            "expected rolling Chrome version >= 156 at 2026-12-29, got UA: {}",
            ua
        );

        let sec_ch_ua = map.get("sec-ch-ua").expect("Sec-CH-UA must be present");
        assert!(
            sec_ch_ua.contains(&format!("\"Chromium\";v=\"{}\"", chrome_ver))
                && sec_ch_ua.contains(&format!("\"Google Chrome\";v=\"{}\"", chrome_ver))
                && sec_ch_ua.contains("Brand\";v=\""),
            "Sec-CH-UA must include GREASE brand + Chromium + Google Chrome matching {}, got: {}",
            chrome_ver,
            sec_ch_ua
        );
        assert_eq!(
            map.get("sec-ch-ua-mobile").map(String::as_str),
            Some("?0")
        );
        assert_eq!(
            map.get("sec-ch-ua-platform").map(String::as_str),
            Some("\"Windows\"")
        );
        assert_eq!(map.get("accept").map(String::as_str), Some("*/*"));
        assert_eq!(
            map.get("sec-fetch-site").map(String::as_str),
            Some("same-origin")
        );
        assert_eq!(
            map.get("sec-fetch-mode").map(String::as_str),
            Some("cors")
        );
        assert_eq!(
            map.get("sec-fetch-dest").map(String::as_str),
            Some("empty")
        );
        assert_eq!(
            map.get("accept-language").map(String::as_str),
            Some("en-US,en;q=0.9")
        );
        assert_eq!(map.get("priority").map(String::as_str), Some("u=1, i"));

        // Verify canonical Chromium fetch() header ordering: Sec-CH-UA before User-Agent before Accept before Sec-Fetch-* before Accept-Language before Priority
        let pos = |name: &str| {
            names_lc
                .iter()
                .position(|n| n == name)
                .unwrap_or_else(|| panic!("missing header {}", name))
        };
        assert!(pos("sec-ch-ua") < pos("user-agent"));
        assert!(pos("user-agent") < pos("accept"));
        assert!(pos("accept") < pos("sec-fetch-site"));
        assert!(pos("sec-fetch-site") < pos("sec-fetch-mode"));
        assert!(pos("sec-fetch-mode") < pos("sec-fetch-dest"));
        assert!(pos("sec-fetch-dest") < pos("accept-language"));
        assert!(pos("accept-language") < pos("priority"));

        // Verify case-insensitive custom override preserves ordering and packet-up omits Content-Type
        local.xhttp.headers = XHTTPHeaders::parse_raw(
            br#"{"accept-language":"zh-CN,zh;q=0.9","X-Custom-Edge":"tokyo"}"#,
        )
        .unwrap();
        let pkt_parts = build_client_req_parts(
            "https",
            "cdn.example.com",
            "/vlk/",
            &local,
            Some("sid123"),
            Some(0),
            Some(b"payload"),
            false,
            None,
        );
        let pkt_names_lc: Vec<String> = pkt_parts
            .headers
            .iter()
            .map(|(k, _)| k.to_ascii_lowercase())
            .collect();
        assert!(
            !pkt_names_lc.contains(&"content-type".to_string()),
            "packet-up POST must omit Content-Type"
        );
        assert_eq!(
            pkt_names_lc.iter().filter(|n| n.as_str() == "accept-language").count(),
            1,
            "case-insensitive custom header override must replace in-place without duplicating"
        );
        let al_idx = pkt_names_lc
            .iter()
            .position(|n| n == "accept-language")
            .unwrap();
        let pri_idx = pkt_names_lc.iter().position(|n| n == "priority").unwrap();
        assert!(al_idx < pri_idx, "in-place override must preserve canonical order");
        assert_eq!(pkt_parts.headers[al_idx].1, "zh-CN,zh;q=0.9");

        // Verify Firefox & Safari fingerprints emit matching non-Chromium UAs without Sec-CH-UA
        let mut ff_local = LocalTLS::default();
        ff_local.reality.fingerprint = "firefox".to_string();
        let ff_pairs = collect_xhttp_header_pairs(&ff_local);
        let ff_map: HashMap<String, String> = ff_pairs
            .into_iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v))
            .collect();
        assert!(
            ff_map.get("user-agent").unwrap().contains("Firefox/"),
            "firefox fingerprint must emit rolling Firefox UA"
        );
        assert!(!ff_map.contains_key("sec-ch-ua"));
    }

    #[tokio::test]
    async fn chromium_h2_preface_emits_exact_settings_and_15663105_window_update() {
        let (cli_io, srv_io) = tokio::io::duplex(256 * 1024);
        let (mut srv_rd, srv_wr) = tokio::io::split(srv_io);

        let srv_capture = tokio::spawn(async move {
            // Read 24-byte HTTP/2 client connection preface magic
            let mut magic = [0u8; 24];
            tokio::time::timeout(Duration::from_secs(5), srv_rd.read_exact(&mut magic))
                .await
                .expect("magic timeout")
                .expect("magic read");
            assert_eq!(&magic, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

            // Frame 1: SETTINGS (9-byte frame header + payload)
            let mut fh1 = [0u8; 9];
            tokio::time::timeout(Duration::from_secs(5), srv_rd.read_exact(&mut fh1))
                .await
                .expect("settings header timeout")
                .expect("settings header read");
            let len1 = ((fh1[0] as usize) << 16) | ((fh1[1] as usize) << 8) | (fh1[2] as usize);
            assert_eq!(fh1[3], 0x04, "first frame must be SETTINGS (0x04)");
            assert_eq!(fh1[4], 0x00, "initial SETTINGS flags must be 0");
            let sid1 = u32::from_be_bytes([fh1[5] & 0x7f, fh1[6], fh1[7], fh1[8]]);
            assert_eq!(sid1, 0);

            let mut payload1 = vec![0u8; len1];
            tokio::time::timeout(Duration::from_secs(5), srv_rd.read_exact(&mut payload1))
                .await
                .expect("settings payload timeout")
                .expect("settings payload read");
            let mut settings = Vec::new();
            for &chunk in payload1.as_chunks::<6>().0 {
                let id = u16::from_be_bytes([chunk[0], chunk[1]]);
                let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
                settings.push((id, val));
            }

            // Frame 2: connection WINDOW_UPDATE (9-byte frame header + 4-byte increment)
            let mut fh2 = [0u8; 9];
            tokio::time::timeout(Duration::from_secs(5), srv_rd.read_exact(&mut fh2))
                .await
                .expect("window_update header timeout")
                .expect("window_update header read");
            let len2 = ((fh2[0] as usize) << 16) | ((fh2[1] as usize) << 8) | (fh2[2] as usize);
            assert_eq!(fh2[3], 0x08, "second frame must be WINDOW_UPDATE (0x08)");
            assert_eq!(len2, 4);
            let sid2 = u32::from_be_bytes([fh2[5] & 0x7f, fh2[6], fh2[7], fh2[8]]);
            assert_eq!(sid2, 0);
            let mut wu_buf = [0u8; 4];
            tokio::time::timeout(Duration::from_secs(5), srv_rd.read_exact(&mut wu_buf))
                .await
                .expect("window_update payload timeout")
                .expect("window_update payload read");
            let window_update = u32::from_be_bytes(wu_buf) & 0x7fff_ffff;

            // Replay captured bytes into a real h2::server to verify full RFC 9113 roundtrip
            let mut replay = Vec::with_capacity(24 + 9 + len1 + 9 + 4);
            replay.extend_from_slice(&magic);
            replay.extend_from_slice(&fh1);
            replay.extend_from_slice(&payload1);
            replay.extend_from_slice(&fh2);
            replay.extend_from_slice(&wu_buf);

            let reunited = srv_rd.unsplit(srv_wr);
            let prefixed = PrefixedStream {
                prefix: replay,
                pos: 0,
                inner: Box::new(reunited),
            };
            let mut h2_srv = tokio::time::timeout(
                Duration::from_secs(5),
                h2::server::Builder::new().handshake::<_, Bytes>(prefixed),
            )
            .await
            .expect("h2 server handshake timeout")
            .expect("h2 server handshake ok");

            if let Some(Ok((req, mut respond))) =
                tokio::time::timeout(Duration::from_secs(5), h2_srv.accept())
                    .await
                    .expect("h2 server accept timeout")
            {
                assert_eq!(req.uri().path(), "/vlk/");
                let resp = http::Response::builder().status(200).body(()).unwrap();
                let mut send = respond.send_response(resp, false).unwrap();
                send.send_data(Bytes::from_static(b"pong"), true).unwrap();
            }
            let _ = tokio::time::timeout(
                Duration::from_secs(5),
                std::future::poll_fn(|cx| h2_srv.poll_closed(cx)),
            )
            .await;

            (settings, window_update)
        });

        let (sender, _dead) = tokio::time::timeout(
            Duration::from_secs(5),
            dial_h2_client(Box::new(cli_io), Duration::from_secs(4), None),
        )
        .await
        .expect("dial_h2_client timeout")
        .expect("dial_h2_client ok");

        let mut ready_sender = tokio::time::timeout(Duration::from_secs(5), sender.ready())
            .await
            .expect("ready timeout")
            .expect("ready ok");
        let req = http::Request::builder()
            .method("GET")
            .uri("https://cdn.example.com/vlk/")
            .body(())
            .unwrap();
        let (resp_fut, _) = ready_sender.send_request(req, true).unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
            .await
            .expect("resp timeout")
            .expect("resp ok");
        assert_eq!(resp.status().as_u16(), 200);
        let mut body = resp.into_body();
        let chunk = tokio::time::timeout(Duration::from_secs(5), body.data())
            .await
            .expect("body timeout")
            .unwrap()
            .unwrap();
        assert_eq!(&chunk[..], b"pong");
        drop(body);
        drop(ready_sender);

        let (settings, window_update) = tokio::time::timeout(Duration::from_secs(5), srv_capture)
            .await
            .expect("srv_capture timeout")
            .expect("srv_capture join");

        assert_eq!(
            settings,
            vec![(1, 65536), (2, 0), (4, 6_291_456), (6, 262_144)],
            "H2 client SETTINGS must match Chromium exact order & values"
        );
        assert_eq!(
            window_update, 15_663_105,
            "H2 client connection WINDOW_UPDATE must equal Chromium 15_663_105"
        );
    }

    #[test]
    fn stream_one_normalizes_trailing_slash_and_referer_strips_sid_seq() {
        let mut local = LocalTLS::default();
        local.xhttp.path = "/vlk".to_string();
        local.xhttp.mode = "stream-one".to_string();

        let s1_parts = build_client_req_parts(
            "https",
            "cdn.example.com",
            &normalize_xhttp_path(&local.xhttp.path),
            &local,
            None,
            None,
            None,
            false,
            Some("application/grpc"),
        );
        assert_eq!(
            s1_parts.uri_path_and_query, "/vlk/",
            "stream-one request path must normalize trailing slash"
        );

        local.xhttp.mode = "packet-up".to_string();
        let pkt_parts = build_client_req_parts(
            "https",
            "cdn.example.com",
            &normalize_xhttp_path(&local.xhttp.path),
            &local,
            Some("session-abc"),
            Some(42),
            Some(b"hello"),
            false,
            None,
        );
        assert_eq!(pkt_parts.uri_path_and_query, "/vlk/session-abc/42");
        let referer = pkt_parts
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("referer"))
            .map(|(_, v)| v.as_str())
            .expect("Referer header must be present");
        assert!(
            referer.starts_with("https://cdn.example.com/vlk/?x_padding="),
            "packet-up Referer must use base path /vlk/?x_padding=... without /sid/seq, got: {}",
            referer
        );
        assert!(!referer.contains("session-abc"));
        assert!(!referer.contains("/42"));
    }

    #[tokio::test]
    async fn packet_up_default_cap_is_1mb_and_coalesces_bulk_writes() {
        let mut local = LocalTLS::default();
        local.xhttp.path = "/vlk/".to_string();
        local.xhttp.mode = "packet-up".to_string();
        local.xhttp.http_version = "1.1".to_string();
        assert_eq!(
            effective_upload_cap(&local),
            1_000_000,
            "default packet-up upload cap must be 1_000_000 bytes (1 MB)"
        );

        let ln = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::TcpListener::bind("127.0.0.1:0"),
        )
        .await
        .unwrap()
        .unwrap();
        let srv_addr = ln.local_addr().unwrap();
        let post_sizes: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(Vec::new()));
        let post_sizes_srv = post_sizes.clone();
        let srv_local = local.clone();
        let srv_state = XhttpServerState::new();

        // Intercept raw HTTP/1.1 POST Content-Lengths before forwarding to handle_xhttp_server_conn
        let srv_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = ln.accept().await {
                let (mut tr, mut tw) = tcp.into_split();
                let (cli_dup, srv_dup) = tokio::io::duplex(2 * 1024 * 1024);
                let (mut dr, mut dw) = tokio::io::split(cli_dup);
                let sizes_c = post_sizes_srv.clone();
                tokio::spawn(async move {
                    let mut inspect_buf = Vec::new();
                    let mut body_skip = 0usize;
                    let mut tmp = vec![0u8; 65536];
                    while let Ok(n) = tr.read(&mut tmp).await {
                        if n == 0 {
                            let _ = dw.shutdown().await;
                            break;
                        }
                        if dw.write_all(&tmp[..n]).await.is_err() {
                            break;
                        }
                        inspect_buf.extend_from_slice(&tmp[..n]);
                        loop {
                            if body_skip > 0 {
                                let take = body_skip.min(inspect_buf.len());
                                inspect_buf.drain(..take);
                                body_skip -= take;
                                if body_skip > 0 {
                                    break;
                                }
                            }
                            let Some(end) = find_crlf_crlf(&inspect_buf) else {
                                break;
                            };
                            let head = String::from_utf8_lossy(&inspect_buf[..end]).into_owned();
                            inspect_buf.drain(..end + 4);
                            if head.starts_with("POST ") {
                                let cl = head
                                    .lines()
                                    .find_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        k.trim()
                                            .eq_ignore_ascii_case("content-length")
                                            .then(|| v.trim().parse::<usize>().ok())
                                            .flatten()
                                    })
                                    .unwrap_or(0);
                                sizes_c.lock().push(cl);
                                body_skip = cl;
                            }
                        }
                    }
                });
                tokio::spawn(async move {
                    let mut tmp = vec![0u8; 65536];
                    while let Ok(n) = dr.read(&mut tmp).await {
                        if n == 0 {
                            let _ = tw.shutdown().await;
                            break;
                        }
                        if tw.write_all(&tmp[..n]).await.is_err() {
                            break;
                        }
                    }
                });
                let lc = srv_local.clone();
                let st = srv_state.clone();
                tokio::spawn(async move {
                    handle_xhttp_server_conn(Box::new(srv_dup), lc, st, |mut tunnel_s| {
                        tokio::spawn(async move {
                            let (mut r, mut w) = tokio::io::split(&mut tunnel_s);
                            let _ = tokio::io::copy(&mut r, &mut w).await;
                            let _ = w.shutdown().await;
                        });
                    })
                    .await;
                });
            }
        });

        let binding = Binding {
            id: "b-coalesce".to_string(),
            domain: "localhost".to_string(),
            ..Default::default()
        };
        let mut client_stream = tokio::time::timeout(
            Duration::from_secs(5),
            xhttp_client_connect(
                srv_addr,
                &local,
                None,
                &binding,
                "localhost",
                |sa, _, _| async move {
                    let s = tokio::net::TcpStream::connect(sa)
                        .await
                        .map_err(|e| e.to_string())?;
                    let _ = s.set_nodelay(true);
                    Ok(Box::new(s) as BoxStream)
                },
            ),
        )
        .await
        .expect("connect timeout")
        .expect("connect ok");

        // 1. Single 64B ping must flush immediately without a 30ms stall
        let ping = [0x5au8; 64];
        let t0 = Instant::now();
        tokio::time::timeout(Duration::from_secs(5), client_stream.write_all(&ping))
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), client_stream.flush())
            .await
            .unwrap()
            .unwrap();
        let mut pong = [0u8; 64];
        tokio::time::timeout(Duration::from_secs(5), client_stream.read_exact(&mut pong))
            .await
            .unwrap()
            .unwrap();
        let ping_rtt = t0.elapsed();
        assert_eq!(pong, ping);
        assert!(
            ping_rtt < Duration::from_millis(25),
            "single 64B ping must flush immediately without 30ms stall, took {:?}",
            ping_rtt
        );

        // 2. Bulk writes (8 x 32 KiB = 256 KiB) must coalesce into > 64 KiB POST body
        let block = vec![0xa5u8; 32 * 1024];
        for _ in 0..8 {
            tokio::time::timeout(Duration::from_secs(5), client_stream.write_all(&block))
                .await
                .unwrap()
                .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(5), client_stream.flush())
            .await
            .unwrap()
            .unwrap();
        let mut echoed_bulk = vec![0u8; 8 * 32 * 1024];
        tokio::time::timeout(
            Duration::from_secs(5),
            client_stream.read_exact(&mut echoed_bulk),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(echoed_bulk.iter().all(|&b| b == 0xa5));

        drop(client_stream);
        tokio::time::sleep(Duration::from_millis(40)).await;
        srv_task.abort();

        let recorded = post_sizes.lock().clone();
        assert!(
            recorded.iter().any(|&sz| sz > 64 * 1024),
            "bulk 256 KiB writes must coalesce into > 64 KiB POST bodies, got POST sizes: {:?}",
            recorded
        );
        assert!(
            !recorded.contains(&0),
            "packet-up must NOT send a Veilink-only 0-byte empty EOF POST on close, got: {:?}",
            recorded
        );
    }

    #[tokio::test]
    async fn h1_server_prober_returns_keepalive_404_with_date_and_400_on_garbage() {
        let mut local = LocalTLS::default();
        local.xhttp.path = "/secret-vlk/".to_string();
        local.xhttp.mode = "packet-up".to_string();

        let (mut probe_cli, probe_srv) = tokio::io::duplex(65536);
        let state = XhttpServerState::new();
        let srv_handle = tokio::spawn(async move {
            handle_xhttp_server_conn(Box::new(probe_srv), local, state, |_| {}).await;
        });

        // 1. First unmatched path request -> 404 Not Found with Date header, Go 19-byte body, keep-alive
        tokio::time::timeout(
            Duration::from_secs(5),
            probe_cli.write_all(b"GET /wrong HTTP/1.1\r\nHost: example.com\r\n\r\n"),
        )
        .await
        .unwrap()
        .unwrap();

        let mut buf = vec![0u8; 4096];
        let n1 = tokio::time::timeout(Duration::from_secs(5), probe_cli.read(&mut buf))
            .await
            .expect("first 404 read timeout")
            .unwrap();
        let resp1 = String::from_utf8_lossy(&buf[..n1]).into_owned();
        assert!(resp1.starts_with("HTTP/1.1 404 Not Found\r\n"), "got: {}", resp1);
        let resp1_lc = resp1.to_ascii_lowercase();
        assert!(resp1_lc.contains("\r\ndate: "), "404 must include Date header: {}", resp1);
        assert!(
            resp1_lc.contains("\r\ncontent-type: text/plain; charset=utf-8\r\n"),
            "404 must include text/plain content-type: {}",
            resp1
        );
        assert!(
            resp1_lc.contains("\r\ncontent-length: 19\r\n"),
            "404 must include Content-Length: 19: {}",
            resp1
        );
        assert!(
            resp1.ends_with("\r\n\r\n404 page not found\n"),
            "404 must end with Go standard body, got: {}",
            resp1
        );

        // 2. Connection must remain open (keep-alive) for a second request!
        tokio::time::timeout(
            Duration::from_secs(5),
            probe_cli.write_all(b"GET /second-wrong HTTP/1.1\r\nHost: example.com\r\n\r\n"),
        )
        .await
        .unwrap()
        .unwrap();
        let n2 = tokio::time::timeout(Duration::from_secs(5), probe_cli.read(&mut buf))
            .await
            .expect("second keep-alive 404 read timeout")
            .unwrap();
        assert!(
            n2 > 0 && String::from_utf8_lossy(&buf[..n2]).starts_with("HTTP/1.1 404 Not Found\r\n"),
            "H1 connection must stay open for second request, got n2={}",
            n2
        );

        // 3. Malformed HTTP/1.1 request line on same (or new) connection -> 400 Bad Request
        tokio::time::timeout(
            Duration::from_secs(5),
            probe_cli.write_all(b"GARBAGE\r\n\r\n"),
        )
        .await
        .unwrap()
        .unwrap();
        let n3 = tokio::time::timeout(Duration::from_secs(5), probe_cli.read(&mut buf))
            .await
            .expect("400 read timeout")
            .unwrap();
        let resp3 = String::from_utf8_lossy(&buf[..n3]);
        assert!(
            resp3.starts_with("HTTP/1.1 400 Bad Request\r\n") && resp3.ends_with("400 Bad Request"),
            "malformed request must return 400 Bad Request, got: {:?}",
            resp3
        );

        let _ = tokio::time::timeout(Duration::from_secs(5), srv_handle).await;
    }

    #[tokio::test]
    async fn xmux_pool_caps_at_3_connections_and_16mib_post_limit_validates() {
        // 1. 1 MB and 16 MiB max_each_post_bytes must pass transport security validation
        let (dec, _, _, _) = crate::tunnel::generate_vless_enc().unwrap();
        let mut v_local = LocalTLS {
            protocol: "vless".to_string(),
            transport_security: "plain".to_string(),
            decryption: dec,
            listen_port: 18443,
            xhttp: XHTTP {
                path: "/vlk/".to_string(),
                mode: "packet-up".to_string(),
                max_each_post_bytes: 1_000_000,
                post_bytes_max: 16_777_216,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(
            crate::tunnel::check_transport_security(&v_local).is_ok(),
            "1MB..16MiB packet-up post sizes must validate: {:?}",
            crate::tunnel::check_transport_security(&v_local)
        );
        v_local.xhttp.post_bytes_max = 16_777_217;
        assert!(crate::tunnel::check_transport_security(&v_local).is_err());

        // 2. Concurrent cold-start stream-one burst on H2XmuxPool must dial <= 3 connections (default max_connections = 3)
        let pool = H2XmuxPool::new();
        let dialed = Arc::new(AtomicUsize::new(0));
        let mut s_local = LocalTLS::default();
        s_local.xhttp.path = "/vlk/".to_string();
        s_local.xhttp.mode = "stream-one".to_string();
        s_local.xhttp.http_version = "2".to_string();
        let binding = Binding {
            id: "b-xmux-3".to_string(),
            domain: "cdn.example.com".to_string(),
            ..Default::default()
        };
        let fake_addr: SocketAddr = "127.0.0.1:443".parse().unwrap();

        let mut tasks = Vec::new();
        for _ in 0..12 {
            let p = pool.clone();
            let d = dialed.clone();
            let lc = s_local.clone();
            let bc = binding.clone();
            tasks.push(tokio::spawn(async move {
                let (mut sender, guard) = tokio::time::timeout(
                    Duration::from_secs(5),
                    p.acquire(
                        fake_addr,
                        &lc,
                        &bc,
                        Duration::from_secs(4),
                        &move |_, srv_lc, _| {
                            let d_in = d.clone();
                            async move {
                                d_in.fetch_add(1, Ordering::SeqCst);
                                // Small artificial handshake delay to expose any cold-start stampede bug!
                                tokio::time::sleep(Duration::from_millis(15)).await;
                                let (c_io, s_io) = tokio::io::duplex(256 * 1024);
                                let st = XhttpServerState::new();
                                tokio::spawn(async move {
                                    handle_xhttp_server_conn(
                                        Box::new(s_io),
                                        srv_lc,
                                        st,
                                        |mut ts| {
                                            tokio::spawn(async move {
                                                let mut b = [0u8; 4];
                                                if ts.read_exact(&mut b).await.is_ok() {
                                                    let _ = ts.write_all(&b).await;
                                                    let _ = ts.shutdown().await;
                                                }
                                            });
                                        },
                                    )
                                    .await;
                                });
                                Ok(Box::new(c_io) as BoxStream)
                            }
                        },
                    ),
                )
                .await
                .expect("acquire timeout")
                .expect("acquire ok");

                let parts = build_client_req_parts(
                    "https",
                    "cdn.example.com",
                    "/vlk/",
                    &lc,
                    None,
                    None,
                    None,
                    false,
                    Some("application/grpc"),
                );
                let req =
                    build_h2_request_from_parts("POST", "https", "cdn.example.com", &parts)
                        .unwrap();
                let (rf, mut sb) = sender.send_request(req, false).unwrap();
                sb.send_data(Bytes::from_static(b"ping"), true).unwrap();
                let resp = tokio::time::timeout(Duration::from_secs(5), rf)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(resp.status().as_u16(), 200);
                // Keep stream guard alive briefly so all 12 streams overlap concurrently
                tokio::time::sleep(Duration::from_millis(25)).await;
                drop(guard);
            }));
        }
        for t in tasks {
            tokio::time::timeout(Duration::from_secs(5), t)
                .await
                .unwrap()
                .unwrap();
        }
        let total_dialed = dialed.load(Ordering::SeqCst);
        assert!(
            (1..=3).contains(&total_dialed),
            "H2XmuxPool default max_connections=3 must never dial > 3 connections under 12-stream cold burst, dialed={}",
            total_dialed
        );

        // 3. Dual ALPN contract: REALITY and TLS (including http_version="2") advertise ["h2", "http/1.1"]
        let mut x_reality = XHTTP {
            path: "/vlk/".to_string(),
            mode: "stream-one".to_string(),
            http_version: "2".to_string(),
            ..Default::default()
        };
        assert_eq!(xhttp_alpn_protocols(&x_reality, true), &["h2", "http/1.1"]);
        assert_eq!(xhttp_alpn_protocols(&x_reality, false), &["h2", "http/1.1"]);
        x_reality.http_version.clear();
        assert_eq!(xhttp_alpn_protocols(&x_reality, true), &["h2", "http/1.1"]);
        let x_tls_h1 = XHTTP {
            path: "/vlk/".to_string(),
            mode: "packet-up".to_string(),
            http_version: "1.1".to_string(),
            tls: true,
            ..Default::default()
        };
        assert_eq!(xhttp_alpn_protocols(&x_tls_h1, false), &["http/1.1"]);
        assert_eq!(xhttp_alpn_protocols(&x_tls_h1, true), &["h2", "http/1.1"]);

        let x_tls_auto = XHTTP {
            path: "/vlk/".to_string(),
            mode: "packet-up".to_string(),
            tls: true,
            ..Default::default()
        };
        assert_eq!(xhttp_alpn_protocols(&x_tls_auto, false), &["h2", "http/1.1"]);

        // Verify ALPN-selected HTTP/1.1 fallback when xhttp.tls == true and server negotiates "http/1.1"
        let tls_auto_local = LocalTLS {
            xhttp: x_tls_auto,
            ..Default::default()
        };
        let ln_h1 = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::TcpListener::bind("127.0.0.1:0"),
        )
        .await
        .unwrap()
        .unwrap();
        let addr_h1 = ln_h1.local_addr().unwrap();
        let srv_lc_h1 = tls_auto_local.clone();
        let st_h1 = XhttpServerState::new();
        let h1_srv_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = ln_h1.accept().await {
                let lc = srv_lc_h1.clone();
                let st = st_h1.clone();
                tokio::spawn(async move {
                    handle_xhttp_server_conn(Box::new(tcp), lc, st, |mut ts| {
                        tokio::spawn(async move {
                            let mut b = [0u8; 5];
                            if ts.read_exact(&mut b).await.is_ok() {
                                let _ = ts.write_all(&b).await;
                            }
                        });
                    })
                    .await;
                });
            }
        });
        let mut fb_stream = tokio::time::timeout(
            Duration::from_secs(5),
            xhttp_client_connect_with_alpn(
                addr_h1,
                &tls_auto_local,
                None,
                &Binding {
                    id: "b-alpn-h1".to_string(),
                    domain: "localhost".to_string(),
                    ..Default::default()
                },
                "localhost",
                |sa, _, _| async move {
                    let s = tokio::net::TcpStream::connect(sa)
                        .await
                        .map_err(|e| e.to_string())?;
                    Ok((Box::new(s) as BoxStream, Some(b"http/1.1".to_vec())))
                },
            ),
        )
        .await
        .unwrap()
        .unwrap();
        tokio::time::timeout(Duration::from_secs(5), fb_stream.write_all(b"hello"))
            .await
            .unwrap()
            .unwrap();
        let mut fb_echo = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(5), fb_stream.read_exact(&mut fb_echo))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&fb_echo, b"hello");
        drop(fb_stream);
        h1_srv_task.abort();
    }

    #[tokio::test]
    async fn packet_up_h2_half_close_delivers_eof_promptly_and_drop_flushes_trailing_posts() {
        let mut local = LocalTLS::default();
        local.xhttp.path = "/vlk/".to_string();
        local.xhttp.mode = "packet-up".to_string();
        local.xhttp.http_version = "2".to_string();
        local.xhttp.max_each_post_bytes = 16384;
        local.xhttp.post_bytes_max = 16384;

        let ln = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::TcpListener::bind("127.0.0.1:0"),
        )
        .await
        .unwrap()
        .unwrap();
        let srv_addr = ln.local_addr().unwrap();
        let (accepted_tx, mut accepted_rx) = mpsc::channel::<BoxStream>(8);
        let srv_local = local.clone();
        let srv_state = XhttpServerState::new();
        let srv_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = ln.accept().await {
                let _ = tcp.set_nodelay(true);
                let lc = srv_local.clone();
                let st = srv_state.clone();
                let tx = accepted_tx.clone();
                tokio::spawn(async move {
                    handle_xhttp_server_conn(Box::new(tcp), lc, st, move |ts| {
                        let _ = tx.try_send(ts);
                    })
                    .await;
                });
            }
        });

        // Subtest A: Uplink poll_shutdown (while visitor keeps downlink open!) must deliver clean EOF to server in < 2s
        let binding_a = Binding {
            id: "b-h2-halfclose-a".to_string(),
            domain: "localhost".to_string(),
            ..Default::default()
        };
        let mut cli_a = tokio::time::timeout(
            Duration::from_secs(5),
            xhttp_client_connect_with_alpn(
                srv_addr,
                &local,
                None,
                &binding_a,
                "localhost",
                |sa, _, _| async move {
                    let s = tokio::net::TcpStream::connect(sa)
                        .await
                        .map_err(|e| e.to_string())?;
                    let _ = s.set_nodelay(true);
                    Ok((Box::new(s) as BoxStream, Some(b"h2".to_vec())))
                },
            ),
        )
        .await
        .unwrap()
        .unwrap();

        let payload_a = vec![0x3cu8; 96 * 1024];
        let t0 = Instant::now();
        tokio::time::timeout(Duration::from_secs(5), cli_a.write_all(&payload_a))
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), cli_a.shutdown())
            .await
            .unwrap()
            .unwrap();

        let mut srv_stream_a = tokio::time::timeout(Duration::from_secs(5), accepted_rx.recv())
            .await
            .expect("accept stream A timeout")
            .expect("stream A present");
        // Note: srv_stream_a does NOT shut down its write half (`dn_done == false` on server!),
        // and cli_a is NOT dropped yet (simulating half-closed TCP relay waiting for both directions).
        let mut got_a = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), srv_stream_a.read_to_end(&mut got_a))
            .await
            .expect("visitor read_to_end must receive clean EOF within < 2s after client poll_shutdown")
            .expect("read_to_end ok");
        assert_eq!(got_a.len(), payload_a.len());
        assert_eq!(got_a, payload_a);
        assert!(t0.elapsed() < Duration::from_secs(2));
        drop(cli_a);
        drop(srv_stream_a);

        // Subtest B: Immediate TaskedDuplex::drop right after write_all must still flush 100% of trailing POSTs
        let binding_b = Binding {
            id: "b-h2-dropflush-b".to_string(),
            domain: "localhost".to_string(),
            ..Default::default()
        };
        let mut cli_b = tokio::time::timeout(
            Duration::from_secs(5),
            xhttp_client_connect_with_alpn(
                srv_addr,
                &local,
                None,
                &binding_b,
                "localhost",
                |sa, _, _| async move {
                    let s = tokio::net::TcpStream::connect(sa)
                        .await
                        .map_err(|e| e.to_string())?;
                    let _ = s.set_nodelay(true);
                    Ok((Box::new(s) as BoxStream, Some(b"h2".to_vec())))
                },
            ),
        )
        .await
        .unwrap()
        .unwrap();

        let payload_b = vec![0x7eu8; 128 * 1024]; // 8 x 16 KiB POSTs
        tokio::time::timeout(Duration::from_secs(5), cli_b.write_all(&payload_b))
            .await
            .unwrap()
            .unwrap();
        // Drop immediately without calling shutdown()!
        drop(cli_b);

        let mut srv_stream_b = tokio::time::timeout(Duration::from_secs(5), accepted_rx.recv())
            .await
            .expect("accept stream B timeout")
            .expect("stream B present");
        let mut got_b = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), srv_stream_b.read_to_end(&mut got_b))
            .await
            .expect("drop flush read_to_end timeout")
            .expect("drop flush read_to_end ok");
        assert_eq!(
            got_b.len(),
            payload_b.len(),
            "dropping TaskedDuplex immediately after write_all must not truncate trailing POSTs"
        );
        assert_eq!(got_b, payload_b);
        srv_task.abort();
    }

    #[tokio::test]
    async fn custom_ua_omits_client_hints_and_xmux_retires_and_split_dn_target_h1_fallback() {
        // 1. Custom non-keyword User-Agent must NOT emit conflicting Windows Chrome Sec-CH-UA* headers
        let mut custom_ua_local = LocalTLS::default();
        custom_ua_local.xhttp.headers =
            XHTTPHeaders::parse_raw(br#"{"User-Agent":"CustomBot/3.1","X-Custom-Tag":"edge1"}"#)
                .unwrap();
        let hdrs = collect_xhttp_header_pairs(&custom_ua_local);
        let map: HashMap<String, String> = hdrs
            .into_iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v))
            .collect();
        assert_eq!(map.get("user-agent").map(String::as_str), Some("CustomBot/3.1"));
        assert_eq!(map.get("x-custom-tag").map(String::as_str), Some("edge1"));
        assert!(
            !map.contains_key("sec-ch-ua")
                && !map.contains_key("sec-ch-ua-mobile")
                && !map.contains_key("sec-ch-ua-platform"),
            "custom non-keyword User-Agent must not emit conflicting Windows Chrome Sec-CH-UA*: {:?}",
            map
        );

        // 2. H2XmuxPool: max_connections=1 + max_concurrency=1 reuses non-retired conn instead of dialing >1,
        // and retires idle connection once requests >= h_max_request_times=2.
        let pool = H2XmuxPool::new();
        let dialed = Arc::new(AtomicUsize::new(0));
        let mut p_local = LocalTLS::default();
        p_local.xhttp.path = "/vlk/".to_string();
        p_local.xhttp.mode = "stream-one".to_string();
        p_local.xhttp.http_version = "2".to_string();
        p_local.xhttp.xmux.max_connections = 1;
        p_local.xhttp.xmux.max_concurrency = 1;
        p_local.xhttp.xmux.h_max_request_times = 2;
        let bind_p = Binding {
            id: "b-retire".to_string(),
            domain: "cdn.example.com".to_string(),
            ..Default::default()
        };
        let addr_p: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let d_ref = dialed.clone();
        let dial_fn = move |_: SocketAddr, srv_lc: LocalTLS, _: Binding| {
            let d_in = d_ref.clone();
            async move {
                d_in.fetch_add(1, Ordering::SeqCst);
                let (c_io, s_io) = tokio::io::duplex(256 * 1024);
                let st = XhttpServerState::new();
                tokio::spawn(async move {
                    handle_xhttp_server_conn(Box::new(s_io), srv_lc, st, |_| {}).await;
                });
                Ok(Box::new(c_io) as BoxStream)
            }
        };

        let (_s1, g1) = tokio::time::timeout(
            Duration::from_secs(5),
            pool.acquire(addr_p, &p_local, &bind_p, Duration::from_secs(4), &dial_fn),
        )
        .await
        .unwrap()
        .unwrap();
        // While g1 is active (active_streams == 1 == max_concurrency), max_connections == 1 MUST cap dialing at 1!
        let (_s2, g2) = tokio::time::timeout(
            Duration::from_secs(5),
            pool.acquire(addr_p, &p_local, &bind_p, Duration::from_secs(4), &dial_fn),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            dialed.load(Ordering::SeqCst),
            1,
            "max_connections=1 must reuse least-loaded non-retired conn instead of dialing unbounded conns"
        );
        drop(g1);
        drop(g2);
        // Now requests == 2 >= h_max_request_times (2) and active_streams == 0 -> retired & pruned, so 3rd acquire dials conn #2!
        let (_s3, g3) = tokio::time::timeout(
            Duration::from_secs(5),
            pool.acquire(addr_p, &p_local, &bind_p, Duration::from_secs(4), &dial_fn),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            dialed.load(Ordering::SeqCst),
            2,
            "idle connection retired by h_max_request_times must be pruned and replaced"
        );
        drop(g3);

        // 3. Split dn_target (dn_addr != up_addr) with transport_security == "tls" (xhttp.tls == false) + ALPN "http/1.1" fallback
        // must send GET to dn_addr (consuming preconn) and POST to up_addr (never swapping dn_addr socket onto up_conn!).
        let mut split_local = LocalTLS {
            transport_security: "tls".to_string(),
            ..Default::default()
        };
        split_local.xhttp.path = "/vlk/".to_string();
        split_local.xhttp.mode = "packet-up".to_string();

        let dn_ln = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::TcpListener::bind("127.0.0.1:0"),
        )
        .await
        .unwrap()
        .unwrap();
        let up_ln = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::TcpListener::bind("127.0.0.1:0"),
        )
        .await
        .unwrap()
        .unwrap();
        let dn_addr = dn_ln.local_addr().unwrap();
        let up_addr = up_ln.local_addr().unwrap();
        let shared_state = XhttpServerState::new();
        let dn_got_post = Arc::new(AtomicBool::new(false));
        let dn_got_post_c = dn_got_post.clone();

        let lc_dn = split_local.clone();
        let st_dn = shared_state.clone();
        let dn_srv = tokio::spawn(async move {
            while let Ok((tcp, _)) = dn_ln.accept().await {
                let mut peek = [0u8; 5];
                let n = tcp.peek(&mut peek).await.unwrap_or(0);
                if peek[..n].starts_with(b"POST") {
                    dn_got_post_c.store(true, Ordering::SeqCst);
                }
                let lc = lc_dn.clone();
                let st = st_dn.clone();
                tokio::spawn(async move {
                    handle_xhttp_server_conn(Box::new(tcp), lc, st, |mut ts| {
                        tokio::spawn(async move {
                            let mut b = [0u8; 5];
                            if ts.read_exact(&mut b).await.is_ok() {
                                let _ = ts.write_all(&b).await;
                            }
                        });
                    })
                    .await;
                });
            }
        });
        let lc_up = split_local.clone();
        let st_up = shared_state.clone();
        let up_srv = tokio::spawn(async move {
            while let Ok((tcp, _)) = up_ln.accept().await {
                let lc = lc_up.clone();
                let st = st_up.clone();
                tokio::spawn(async move {
                    handle_xhttp_server_conn(Box::new(tcp), lc, st, |_| {}).await;
                });
            }
        });

        let mut split_cli = tokio::time::timeout(
            Duration::from_secs(5),
            xhttp_client_connect_with_alpn(
                up_addr,
                &split_local,
                Some((dn_addr, split_local.clone())),
                &Binding {
                    id: "b-split-alpn".to_string(),
                    domain: "localhost".to_string(),
                    ..Default::default()
                },
                "localhost",
                |sa, _, _| async move {
                    let s = tokio::net::TcpStream::connect(sa)
                        .await
                        .map_err(|e| e.to_string())?;
                    Ok((Box::new(s) as BoxStream, Some(b"http/1.1".to_vec())))
                },
            ),
        )
        .await
        .unwrap()
        .unwrap();

        tokio::time::timeout(Duration::from_secs(5), split_cli.write_all(b"split"))
            .await
            .unwrap()
            .unwrap();
        let mut split_echo = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(5), split_cli.read_exact(&mut split_echo))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&split_echo, b"split");
        assert!(
            !dn_got_post.load(Ordering::SeqCst),
            "dn_addr must ONLY receive GET, never POST from a misrouted preconn socket!"
        );
        drop(split_cli);
        dn_srv.abort();
        up_srv.abort();
    }

    #[tokio::test]
    async fn xhttp_tls_h2_advertises_dual_alpn_serves_h1_decoy_and_client_enforces_h2_alpn() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let x_h2 = XHTTP {
                path: "/vlk-h2/".to_string(),
                mode: "stream-one".to_string(),
                http_version: "2".to_string(),
                tls: true,
                ..Default::default()
            };
            assert_eq!(
                xhttp_alpn_protocols(&x_h2, false),
                &["h2", "http/1.1"],
                "XHTTP + TLS with http_version=2 must advertise browser-authentic dual ALPN"
            );

            let cert = rcgen::generate_simple_self_signed(vec![
                "localhost".to_string(),
                "127.0.0.1".to_string(),
            ])
            .unwrap();
            let cert_pem = cert.cert.pem();
            let key_pem = cert.key_pair.serialize_pem();

            // 1. XHTTP + TLS server with http_version="2" must accept an "http/1.1"-only TLS prober and serve HTTP/1.1 404 Not Found
            let srv_local = LocalTLS {
                protocol: "vless".to_string(),
                transport_security: "tls".to_string(),
                cert_pem: cert_pem.clone(),
                key_pem: key_pem.clone(),
                ca_pem: cert_pem.clone(),
                xhttp: x_h2.clone(),
                ..Default::default()
            };
            let tls_srv_cfg = crate::tunnel::build_tls_server_config(&srv_local).unwrap();
            assert_eq!(
                tls_srv_cfg.alpn_protocols,
                vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                "build_tls_server_config for XHTTP + TLS http_version=2 must offer [h2, http/1.1]"
            );

            let srv_ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let srv_addr = srv_ln.local_addr().unwrap();
            let srv_lc = srv_local.clone();
            let srv_state = XhttpServerState::new();
            let srv_task = tokio::spawn(async move {
                while let Ok((tcp, _)) = srv_ln.accept().await {
                    let cfg = tls_srv_cfg.clone();
                    let lc = srv_lc.clone();
                    let st = srv_state.clone();
                    tokio::spawn(async move {
                        if let Ok(tls_stream) =
                            crate::tunnel::vision::RustlsSpliceStream::accept(tcp, cfg).await
                        {
                            handle_xhttp_server_conn(Box::new(tls_stream), lc, st, |_| {}).await;
                        }
                    });
                }
            });

            // Connect as an "http/1.1"-only TLS active prober
            let mut roots = rustls::RootCertStore::empty();
            roots.add(rustls::pki_types::CertificateDer::from(
                cert.cert.der().to_vec(),
            ))
            .unwrap();
            let mut prober_cfg =
                rustls::ClientConfig::builder_with_provider(crate::tunnel::fast_crypto_provider())
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .unwrap()
                    .with_root_certificates(Arc::new(roots.clone()))
                    .with_no_client_auth();
            prober_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            let connector = tokio_rustls::TlsConnector::from(Arc::new(prober_cfg));
            let prober_tcp = tokio::net::TcpStream::connect(srv_addr).await.unwrap();
            let mut prober_tls = connector
                .connect(
                    rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                    prober_tcp,
                )
                .await
                .expect("XHTTP+TLS server with http_version=2 must accept http/1.1 ALPN active prober");
            assert_eq!(
                prober_tls.get_ref().1.alpn_protocol(),
                Some(&b"http/1.1"[..])
            );
            prober_tls
                .write_all(b"GET /probe-decoy HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            prober_tls.flush().await.unwrap();
            let mut resp_bytes = Vec::new();
            prober_tls.read_to_end(&mut resp_bytes).await.unwrap();
            let resp_text = String::from_utf8_lossy(&resp_bytes);
            assert!(
                resp_text.starts_with("HTTP/1.1 404 Not Found\r\n"),
                "expected HTTP/1.1 404 Not Found decoy response, got {:?}",
                resp_text
            );
            srv_task.abort();

            // 2. XHTTP + TLS client with http_version="2" must reject a TLS server that only negotiates "http/1.1"
            let (certs, priv_key) =
                crate::tunnel::hysteria2::load_cert_and_key(&cert_pem, &key_pem).unwrap();
            let mut h1_only_srv_cfg =
                rustls::ServerConfig::builder_with_provider(crate::tunnel::fast_crypto_provider())
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(certs, priv_key)
                    .unwrap();
            h1_only_srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            let h1_only_acc = tokio_rustls::TlsAcceptor::from(Arc::new(h1_only_srv_cfg));
            let h1_only_ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let h1_only_addr = h1_only_ln.local_addr().unwrap();
            let h1_only_task = tokio::spawn(async move {
                while let Ok((tcp, _)) = h1_only_ln.accept().await {
                    let acc = h1_only_acc.clone();
                    tokio::spawn(async move {
                        if let Ok(mut tls) = acc.accept(tcp).await {
                            let mut sink = [0u8; 64];
                            let _ = tls.read(&mut sink).await;
                        }
                    });
                }
            });

            let cli_local = LocalTLS {
                protocol: "vless".to_string(),
                transport_security: "tls".to_string(),
                ca_pem: cert_pem,
                xhttp: x_h2,
                ..Default::default()
            };
            let binding = Binding {
                id: "b-tls-h2-enforce".to_string(),
                domain: "localhost".to_string(),
                ..Default::default()
            };
            let res = xhttp_client_connect_with_alpn(
                h1_only_addr,
                &cli_local,
                None,
                &binding,
                "localhost",
                |sa, lcfg, b| async move {
                    crate::tunnel::connect_outer_stream(sa, lcfg, b, "localhost".to_string()).await
                },
            )
            .await;
            let err = match res {
                Ok(_) => panic!("XHTTP+TLS client with http_version=2 must reject http/1.1-only TLS server"),
                Err(e) => e,
            };
            assert!(
                err.contains("xhttp http_version=2 requires h2 ALPN from TLS server"),
                "expected explicit ALPN rejection error, got {:?}",
                err
            );
            h1_only_task.abort();
        })
        .await
        .expect("xhttp_tls_h2_advertises_dual_alpn_serves_h1_decoy_and_client_enforces_h2_alpn timed out");
    }

    #[tokio::test]
    async fn send_h3_empty_status_includes_date_and_zero_content_length() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let _ = rustls::crypto::ring::default_provider().install_default();
            let cert = rcgen::generate_simple_self_signed(vec![
                "localhost".to_string(),
                "127.0.0.1".to_string(),
            ])
            .unwrap();
            let cert_pem = cert.cert.pem();
            let key_pem = cert.key_pair.serialize_pem();
            let srv_local = LocalTLS {
                protocol: "vless".to_string(),
                transport_security: "tls".to_string(),
                cert_pem: cert_pem.clone(),
                key_pem,
                ca_pem: cert_pem.clone(),
                xhttp: XHTTP {
                    path: "/vlk-h3/".to_string(),
                    mode: "stream-one".to_string(),
                    http_version: "3".to_string(),
                    tls: true,
                    ..Default::default()
                },
                ..Default::default()
            };
            let quic_srv_cfg =
                crate::tunnel::hysteria2::build_quic_server_config(&srv_local).unwrap();
            let std_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let srv_addr = std_udp.local_addr().unwrap();
            let srv_ep = quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                Some(quic_srv_cfg),
                std_udp,
                Arc::new(quinn::TokioRuntime),
            )
            .unwrap();
            let srv_ep_task = srv_ep.clone();
            let srv_lc = srv_local.clone();
            let srv_state = XhttpServerState::new();
            let srv_task = tokio::spawn(async move {
                if let Some(inc) = srv_ep_task.accept().await {
                    let conn = inc.await.unwrap();
                    let _uni = crate::tunnel::hysteria2::init_h3_connection(&conn)
                        .await
                        .unwrap();
                    if let Ok((send, recv)) = conn.accept_bi().await {
                        handle_xhttp_h3_stream(send, recv, conn.clone(), srv_lc, srv_state, |_| {})
                            .await;
                    }
                }
            });

            let cli_local = LocalTLS {
                ca_pem: cert_pem,
                ..Default::default()
            };
            let (mut send, mut recv, conn, _guard) =
                crate::tunnel::hysteria2::xhttp_h3_open_bi(srv_addr, &cli_local, "localhost")
                    .await
                    .unwrap();
            crate::tunnel::hysteria2::write_h3_headers_frame(
                &mut send,
                &[
                    (":method", "GET"),
                    (":scheme", "https"),
                    (":authority", "localhost"),
                    (":path", "/not-vlk-path"),
                ],
            )
            .await
            .unwrap();
            let _ = send.finish();

            let resp_hdrs = crate::tunnel::hysteria2::read_h3_headers_decoded(&mut recv)
                .await
                .unwrap();
            let hdr_map: HashMap<String, String> = resp_hdrs.into_iter().collect();
            assert_eq!(hdr_map.get(":status").map(|s| s.as_str()), Some("404"));
            assert_eq!(
                hdr_map.get("content-length").map(|s| s.as_str()),
                Some("0"),
                "send_h3_empty_status must include content-length: 0"
            );
            let date_val = hdr_map
                .get("date")
                .expect("send_h3_empty_status must include date header");
            assert!(
                date_val.ends_with(" GMT"),
                "date header must be HTTP GMT format, got {:?}",
                date_val
            );

            conn.close(0u32.into(), b"");
            srv_ep.close(0u32.into(), b"");
            srv_task.abort();
        })
        .await
        .expect("send_h3_empty_status_includes_date_and_zero_content_length timed out");
    }

    fn decode_hpack_int_for_test(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> usize {
        let mask = ((1u16 << prefix_bits) - 1) as u8;
        let first = buf[*pos] & mask;
        *pos += 1;
        if first < mask {
            return first as usize;
        }
        let mut val = first as usize;
        let mut shift = 0usize;
        loop {
            let b = buf[*pos];
            *pos += 1;
            val += ((b & 0x7f) as usize) << shift;
            if (b & 0x80) == 0 {
                break;
            }
            shift += 7;
        }
        val
    }

    fn skip_hpack_str_for_test(buf: &[u8], pos: &mut usize) {
        let slen = decode_hpack_int_for_test(buf, pos, 7);
        *pos += slen;
    }

    fn hpack_static_name_for_test(idx: usize) -> &'static str {
        match idx {
            1 => ":authority",
            2 | 3 => ":method",
            4 | 5 => ":path",
            6 | 7 => ":scheme",
            8..=14 => ":status",
            _ => "regular-static",
        }
    }

    /// Walks an RFC 7541 HPACK header block in exact wire order and returns all
    /// header names (mapping non-pseudo literal names to `"regular-literal"`).
    fn extract_hpack_wire_header_names_for_test(hpack_block: &[u8]) -> Vec<String> {
        let mut pos = 0usize;
        let mut dyn_names: VecDeque<String> = VecDeque::new();
        let mut names = Vec::new();
        let lookup = |idx: usize, dyn_names: &VecDeque<String>| -> String {
            if idx <= 61 {
                hpack_static_name_for_test(idx).to_string()
            } else {
                dyn_names
                    .get(idx - 62)
                    .cloned()
                    .unwrap_or_else(|| "regular-dyn".to_string())
            }
        };
        while pos < hpack_block.len() {
            let b = hpack_block[pos];
            if (b & 0x80) != 0 {
                let idx = decode_hpack_int_for_test(hpack_block, &mut pos, 7);
                names.push(lookup(idx, &dyn_names));
            } else if (b & 0xc0) == 0x40 {
                let idx = decode_hpack_int_for_test(hpack_block, &mut pos, 6);
                let name = if idx > 0 {
                    lookup(idx, &dyn_names)
                } else {
                    skip_hpack_str_for_test(hpack_block, &mut pos);
                    "regular-literal".to_string()
                };
                skip_hpack_str_for_test(hpack_block, &mut pos);
                dyn_names.push_front(name.clone());
                names.push(name);
            } else if (b & 0xe0) == 0x20 {
                let _new_max = decode_hpack_int_for_test(hpack_block, &mut pos, 5);
            } else {
                let idx = decode_hpack_int_for_test(hpack_block, &mut pos, 4);
                let name = if idx > 0 {
                    lookup(idx, &dyn_names)
                } else {
                    skip_hpack_str_for_test(hpack_block, &mut pos);
                    "regular-literal".to_string()
                };
                skip_hpack_str_for_test(hpack_block, &mut pos);
                names.push(name);
            }
        }
        names
    }

    #[tokio::test]
    async fn chromium_h2_headers_frame_uses_masp_pseudo_order_and_exclusive_priority_219() {
        tokio::time::timeout(Duration::from_secs(10), async {
            // Part 1: Raw HTTP/2 wire capture of connection preface + SETTINGS + WINDOW_UPDATE + first HEADERS frame
            let (cli_io, srv_io) = tokio::io::duplex(256 * 1024);
            let (mut srv_rd, srv_wr) = tokio::io::split(srv_io);

            let srv_capture = tokio::spawn(async move {
                let mut replay = Vec::with_capacity(512);
                let mut magic = [0u8; 24];
                tokio::time::timeout(Duration::from_secs(10), srv_rd.read_exact(&mut magic))
                    .await
                    .expect("magic timeout")
                    .expect("magic read");
                assert_eq!(&magic, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
                replay.extend_from_slice(&magic);

                let (fflags, fsid, fbody) = loop {
                    let mut fh = [0u8; 9];
                    tokio::time::timeout(Duration::from_secs(10), srv_rd.read_exact(&mut fh))
                        .await
                        .expect("frame header timeout")
                        .expect("frame header read");
                    let flen =
                        ((fh[0] as usize) << 16) | ((fh[1] as usize) << 8) | (fh[2] as usize);
                    let ftype = fh[3];
                    let fflags = fh[4];
                    let fsid = u32::from_be_bytes([fh[5] & 0x7f, fh[6], fh[7], fh[8]]);
                    let mut fbody = vec![0u8; flen];
                    tokio::time::timeout(Duration::from_secs(10), srv_rd.read_exact(&mut fbody))
                        .await
                        .expect("frame payload timeout")
                        .expect("frame payload read");
                    replay.extend_from_slice(&fh);
                    replay.extend_from_slice(&fbody);
                    if ftype == 0x01 {
                        break (fflags, fsid, fbody);
                    }
                };

                let reunited = srv_rd.unsplit(srv_wr);
                let prefixed = PrefixedStream {
                    prefix: replay,
                    pos: 0,
                    inner: Box::new(reunited),
                };
                let mut h2_srv = tokio::time::timeout(
                    Duration::from_secs(10),
                    h2::server::Builder::new().handshake::<_, Bytes>(prefixed),
                )
                .await
                .expect("h2 server handshake timeout")
                .expect("h2 server handshake ok");

                if let Some(Ok((req, mut respond))) =
                    tokio::time::timeout(Duration::from_secs(10), h2_srv.accept())
                        .await
                        .expect("h2 server accept timeout")
                {
                    assert_eq!(req.method(), http::Method::POST);
                    assert_eq!(req.uri().authority().map(|a| a.as_str()), Some("cdn.example.com"));
                    assert_eq!(req.uri().scheme_str(), Some("https"));
                    assert_eq!(req.uri().path(), "/vlk/sid-test/0");
                    let resp = http::Response::builder().status(200).body(()).unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();
                    send.send_data(Bytes::from_static(b"masp-ok"), true).unwrap();
                }
                let _ = tokio::time::timeout(
                    Duration::from_secs(10),
                    std::future::poll_fn(|cx| h2_srv.poll_closed(cx)),
                )
                .await;

                (fflags, fsid, fbody)
            });

            let (sender, _dead) = tokio::time::timeout(
                Duration::from_secs(10),
                dial_h2_client(Box::new(cli_io), Duration::from_secs(4), None),
            )
            .await
            .expect("dial_h2_client timeout")
            .expect("dial_h2_client ok");

            let mut ready_sender = tokio::time::timeout(Duration::from_secs(10), sender.ready())
                .await
                .expect("ready timeout")
                .expect("ready ok");
            let mut local_hdrs = LocalTLS::default();
            local_hdrs.xhttp.path = "/vlk/".to_string();
            let parts = build_client_req_parts(
                "https",
                "cdn.example.com",
                "/vlk/",
                &local_hdrs,
                Some("sid-test"),
                Some(0),
                None,
                true,
                None,
            );
            let req = build_h2_request_from_parts("POST", "https", "cdn.example.com", &parts)
                .expect("build_h2_request_from_parts ok");
            let (resp_fut, _) = ready_sender.send_request(req, true).unwrap();
            let resp = tokio::time::timeout(Duration::from_secs(10), resp_fut)
                .await
                .expect("resp timeout")
                .expect("resp ok");
            assert_eq!(resp.status().as_u16(), 200);
            let mut body = resp.into_body();
            let chunk = tokio::time::timeout(Duration::from_secs(10), body.data())
                .await
                .expect("body timeout")
                .unwrap()
                .unwrap();
            assert_eq!(&chunk[..], b"masp-ok");
            drop(body);
            drop(ready_sender);

            let (fflags, fsid, fbody) = tokio::time::timeout(Duration::from_secs(10), srv_capture)
                .await
                .expect("srv_capture timeout")
                .expect("srv_capture join");

            assert_eq!(fsid, 1, "first HEADERS stream_id must be 1");
            assert_eq!(
                fflags & 0x20,
                0x20,
                "Chromium H2 HEADERS frame must set PRIORITY flag (0x20), got flags=0x{fflags:02x}"
            );
            assert!(
                fbody.len() > 5,
                "HEADERS frame with PRIORITY must contain 5-byte priority prefix + HPACK block"
            );
            assert_eq!(
                &fbody[0..5],
                &[0x80, 0x00, 0x00, 0x00, 219],
                "Chromium H2 HEADERS priority payload must be exclusive=true, stream_dep=0, weight=219"
            );

            let wire_names = extract_hpack_wire_header_names_for_test(&fbody[5..]);
            assert!(
                wire_names.len() >= 4,
                "expected at least 4 pseudo-headers in HPACK block, got {wire_names:?}"
            );
            assert_eq!(
                &wire_names[..4],
                &[":method", ":authority", ":scheme", ":path"],
                "Chromium H2 pseudo-headers must appear in exact m,a,s,p wire order"
            );
            assert!(
                wire_names[4..].iter().all(|n| !n.starts_with(':')),
                "no pseudo-headers may appear after regular headers: {wire_names:?}"
            );

            // Part 1b: Oversized HEADERS (> 16,384B with 5B priority) splits cleanly into HEADERS (<= 16,384B) + CONTINUATION
            {
                let (cli_io2, srv_io2) = tokio::io::duplex(256 * 1024);
                let (mut srv_rd2, srv_wr2) = tokio::io::split(srv_io2);
                let srv_cont = tokio::spawn(async move {
                    let mut replay2 = Vec::with_capacity(24 * 1024);
                    let mut magic2 = [0u8; 24];
                    tokio::time::timeout(Duration::from_secs(10), srv_rd2.read_exact(&mut magic2))
                        .await
                        .unwrap()
                        .unwrap();
                    replay2.extend_from_slice(&magic2);

                    let mut saw_headers = false;
                    loop {
                        let mut fh = [0u8; 9];
                        tokio::time::timeout(Duration::from_secs(10), srv_rd2.read_exact(&mut fh))
                            .await
                            .unwrap()
                            .unwrap();
                        let flen = ((fh[0] as usize) << 16)
                            | ((fh[1] as usize) << 8)
                            | (fh[2] as usize);
                        let ftype = fh[3];
                        let fflags = fh[4];
                        let mut fbody = vec![0u8; flen];
                        tokio::time::timeout(
                            Duration::from_secs(10),
                            srv_rd2.read_exact(&mut fbody),
                        )
                        .await
                        .unwrap()
                        .unwrap();
                        replay2.extend_from_slice(&fh);
                        replay2.extend_from_slice(&fbody);

                        if ftype == 0x01 {
                            assert_eq!(
                                flen, 16_384,
                                "split HEADERS frame with 5B PRIORITY must fill exact 16,384 max_frame_size without overflow"
                            );
                            assert_eq!(fflags & 0x20, 0x20, "PRIORITY flag must remain set");
                            assert_eq!(
                                fflags & 0x04,
                                0x00,
                                "END_HEADERS must be cleared when split across CONTINUATION"
                            );
                            assert_eq!(&fbody[0..5], &[0x80, 0x00, 0x00, 0x00, 219]);
                            saw_headers = true;
                        } else if ftype == 0x09 {
                            assert!(saw_headers, "CONTINUATION must follow HEADERS");
                            assert!(flen <= 16_384);
                            assert_eq!(fflags & 0x20, 0x00, "CONTINUATION must not set PRIORITY");
                            if (fflags & 0x04) == 0x04 {
                                break;
                            }
                        }
                    }

                    let reunited2 = srv_rd2.unsplit(srv_wr2);
                    let prefixed2 = PrefixedStream {
                        prefix: replay2,
                        pos: 0,
                        inner: Box::new(reunited2),
                    };
                    let mut h2_srv2 = tokio::time::timeout(
                        Duration::from_secs(10),
                        h2::server::Builder::new()
                            .max_header_list_size(64 * 1024)
                            .handshake::<_, Bytes>(prefixed2),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                    if let Some(Ok((_req2, mut respond2))) =
                        tokio::time::timeout(Duration::from_secs(10), h2_srv2.accept())
                            .await
                            .unwrap()
                    {
                        let resp = http::Response::builder().status(200).body(()).unwrap();
                        respond2.send_response(resp, true).unwrap();
                    }
                    let _ = tokio::time::timeout(
                        Duration::from_secs(10),
                        std::future::poll_fn(|cx| h2_srv2.poll_closed(cx)),
                    )
                    .await;
                });

                let (sender2, _dead2) = tokio::time::timeout(
                    Duration::from_secs(10),
                    dial_h2_client(Box::new(cli_io2), Duration::from_secs(4), None),
                )
                .await
                .unwrap()
                .unwrap();
                let mut ready2 = tokio::time::timeout(Duration::from_secs(10), sender2.ready())
                    .await
                    .unwrap()
                    .unwrap();
                let mut builder2 = http::Request::builder()
                    .method("GET")
                    .uri("https://cdn.example.com/vlk/large");
                // Add incompressible pseudo-random hex headers totaling > 16,384 HPACK bytes even after Huffman
                for idx in 0..130u32 {
                    let val: String = (0..220u32)
                        .map(|j| {
                            let v = ((idx.wrapping_mul(131).wrapping_add(j * 17)) & 0x0f) as u8;
                            (if v < 10 { b'0' + v } else { b'a' + (v - 10) }) as char
                        })
                        .collect();
                    builder2 = builder2.header(format!("x-pad-{idx:02}"), val);
                }
                let (rf2, _) = ready2.send_request(builder2.body(()).unwrap(), true).unwrap();
                let resp2 = tokio::time::timeout(Duration::from_secs(10), rf2)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(resp2.status().as_u16(), 200);
                drop(resp2);
                drop(ready2);
                tokio::time::timeout(Duration::from_secs(10), srv_cont)
                    .await
                    .unwrap()
                    .unwrap();
            }

            // Part 2: End-to-end XHTTP H2 stream-one & packet-up roundtrip tests
            for mode in ["stream-one", "packet-up"] {
                let mut local = LocalTLS::default();
                local.xhttp.path = "/vlk/".to_string();
                local.xhttp.mode = mode.to_string();
                local.xhttp.http_version = "2".to_string();

                let ln = tokio::time::timeout(
                    Duration::from_secs(10),
                    tokio::net::TcpListener::bind("127.0.0.1:0"),
                )
                .await
                .unwrap()
                .unwrap();
                let srv_addr = ln.local_addr().unwrap();
                let srv_local = local.clone();
                let srv_state = XhttpServerState::new();
                let srv_task = tokio::spawn(async move {
                    while let Ok((tcp, _)) = ln.accept().await {
                        let _ = tcp.set_nodelay(true);
                        let lc = srv_local.clone();
                        let st = srv_state.clone();
                        tokio::spawn(async move {
                            handle_xhttp_server_conn(Box::new(tcp), lc, st, |mut ts| {
                                tokio::spawn(async move {
                                    let mut msg = [0u8; 15];
                                    if tokio::time::timeout(
                                        Duration::from_secs(10),
                                        ts.read_exact(&mut msg),
                                    )
                                    .await
                                    .is_ok_and(|r| r.is_ok())
                                    {
                                        assert_eq!(&msg, b"xhttp-masp-ping");
                                        let _ = tokio::time::timeout(
                                            Duration::from_secs(10),
                                            ts.write_all(b"xhttp-masp-pong"),
                                        )
                                        .await;
                                        let _ = tokio::time::timeout(
                                            Duration::from_secs(10),
                                            ts.shutdown(),
                                        )
                                        .await;
                                    }
                                });
                            })
                            .await;
                        });
                    }
                });

                let binding = Binding {
                    id: format!("b-masp-{mode}"),
                    domain: "localhost".to_string(),
                    ..Default::default()
                };
                let mut cli = tokio::time::timeout(
                    Duration::from_secs(10),
                    xhttp_client_connect_with_alpn(
                        srv_addr,
                        &local,
                        None,
                        &binding,
                        "localhost",
                        |sa, _, _| async move {
                            let s = tokio::net::TcpStream::connect(sa)
                                .await
                                .map_err(|e| e.to_string())?;
                            let _ = s.set_nodelay(true);
                            Ok((Box::new(s) as BoxStream, Some(b"h2".to_vec())))
                        },
                    ),
                )
                .await
                .unwrap()
                .unwrap_or_else(|e| panic!("xhttp H2 ({mode}) connect failed: {e}"));

                tokio::time::timeout(Duration::from_secs(10), cli.write_all(b"xhttp-masp-ping"))
                    .await
                    .unwrap()
                    .unwrap();
                tokio::time::timeout(Duration::from_secs(10), cli.flush())
                    .await
                    .unwrap()
                    .unwrap();
                let mut reply = [0u8; 15];
                tokio::time::timeout(Duration::from_secs(10), cli.read_exact(&mut reply))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&reply, b"xhttp-masp-pong");
                tokio::time::timeout(Duration::from_secs(10), cli.shutdown())
                    .await
                    .unwrap()
                    .unwrap();
                srv_task.abort();
            }
        })
        .await
        .expect("chromium_h2_headers_frame_uses_masp_pseudo_order_and_exclusive_priority_219 timed out");
    }

    #[test]
    fn h3_headers_from_parts_uses_chromium_masp_pseudo_header_order() {
        let parts = BuiltClientReqParts {
            uri_path_and_query: "/vlk/sess-1?seq=0".to_string(),
            headers: vec![
                ("User-Agent".to_string(), "Mozilla/5.0".to_string()),
                ("Accept".to_string(), "*/*".to_string()),
            ],
            body: Bytes::from_static(b"abc"),
            has_fixed_body: true,
        };
        let hdrs = build_h3_headers_from_parts("POST", "cdn.veilink.test", &parts);
        let names: Vec<&str> = hdrs.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            &names[..4],
            &[":method", ":authority", ":scheme", ":path"],
            "XHTTP-h3 QPACK pseudo-headers must use Chromium m,a,s,p order matching XHTTP-h2"
        );
        assert_eq!(
            &names[4..],
            &["content-length", "user-agent", "accept"],
            "regular lowercase headers must follow m,a,s,p pseudo-headers"
        );
    }
}
