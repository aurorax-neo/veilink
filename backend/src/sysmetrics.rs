use std::collections::HashMap;
#[cfg(any(unix, test))]
use std::collections::HashSet;
#[cfg(unix)]
use std::ffi::{CStr, CString};
#[cfg(any(target_os = "linux", test))]
use std::io::BufRead;
#[cfg(any(unix, test))]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(any(unix, test))]
use std::path::Path;
use std::time::Instant;

use serde::{Deserialize, Serialize};

const MAX_FACT_TEXT_BYTES: usize = 128;

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn round2_f64(v: f32) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    let clamped = f64::from(v.clamp(0.0, 100_000.0));
    (clamped * 100.0).round() / 100.0
}

fn serialize_round2<S: serde::Serializer>(v: &f32, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_f64(round2_f64(*v))
}

fn serialize_round2_array<S: serde::Serializer>(arr: &[f32; 3], s: S) -> Result<S::Ok, S::Error> {
    let rounded = [
        round2_f64(arr[0]),
        round2_f64(arr[1]),
        round2_f64(arr[2]),
    ];
    rounded.serialize(s)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostFacts {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hostname: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub os: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kernel: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub arch: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub virt: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cpu_name: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub cpu_cores: u32,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub mem_total: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub swap_total: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub disk_total: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ipv4: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ipv6: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct HostMetrics {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub boot_id: String,
    #[serde(default)]
    pub uptime: u64,
    #[serde(default, serialize_with = "serialize_round2")]
    pub cpu: f32,
    #[serde(default, serialize_with = "serialize_round2_array")]
    pub load: [f32; 3],
    #[serde(default)]
    pub mem_used: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub swap_used: u64,
    #[serde(default)]
    pub disk_used: u64,
    #[serde(default)]
    pub net_rx: u64,
    #[serde(default)]
    pub net_tx: u64,
    #[serde(default)]
    pub net_rx_total: u64,
    #[serde(default)]
    pub net_tx_total: u64,
    #[serde(default)]
    pub tcp: u32,
    #[serde(default)]
    pub udp: u32,
    #[serde(default)]
    pub procs: u32,
}

#[derive(Debug)]
pub struct HostCollector {
    prev_cpu: Option<(u64, u64)>,
    prev_net: HashMap<String, (u64, u64)>,
    prev_net_at: Option<Instant>,
}

impl Default for HostCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl HostCollector {
    pub fn new() -> Self {
        Self {
            prev_cpu: None,
            prev_net: HashMap::new(),
            prev_net_at: None,
        }
    }

    pub fn collect_facts(&self) -> HostFacts {
        #[cfg(target_os = "linux")]
        {
            linux_collect_facts()
        }
        #[cfg(target_os = "macos")]
        {
            macos_collect_facts()
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            HostFacts {
                os: sanitize_text(std::env::consts::OS, false),
                arch: sanitize_text(std::env::consts::ARCH, false),
                cpu_cores: fallback_cpu_cores(),
                ..Default::default()
            }
        }
    }

    pub fn collect_metrics(&mut self) -> HostMetrics {
        #[cfg(target_os = "linux")]
        {
            linux_collect_metrics(&mut self.prev_cpu, &mut self.prev_net, &mut self.prev_net_at)
        }
        #[cfg(target_os = "macos")]
        {
            macos_collect_metrics(&mut self.prev_cpu, &mut self.prev_net, &mut self.prev_net_at)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (&mut self.prev_cpu, &mut self.prev_net, &mut self.prev_net_at);
            HostMetrics::default()
        }
    }
}

#[cfg(any(unix, test))]
pub(crate) const SKIP_IFACES: &[&str] = &[
    "lo", "docker", "veth", "br-", "virbr", "tap", "tun", "wg", "tailscale", "cni", "flannel",
    "podman", "fwbr", "fwpr", "fwln", "ifb", "gretap", "erspan", "kube", "cali", "nerdctl", "lxc",
    "cilium", "zt", "utun", "awdl", "llw", "gif", "stf", "anpi", "bridge",
];

#[cfg(any(target_os = "linux", test))]
pub(crate) const SKIP_FSTYPES: &[&str] = &[
    "tmpfs",
    "devtmpfs",
    "proc",
    "sysfs",
    "cgroup",
    "cgroup2",
    "devpts",
    "mqueue",
    "hugetlbfs",
    "debugfs",
    "tracefs",
    "securityfs",
    "pstore",
    "bpf",
    "configfs",
    "fusectl",
    "binfmt_misc",
    "autofs",
    "squashfs",
    "ramfs",
    "efivarfs",
    "nsfs",
    "overlay",
    "ecryptfs",
    "fuse",
    "rpc_pipefs",
    "nfs",
    "nfs4",
    "cifs",
    "smb3",
    "ceph",
    "glusterfs",
    "9p",
    "devfs",
    "nullfs",
];

#[cfg(any(unix, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedMount {
    pub device: String,
    pub mount_point: String,
    pub fstype: String,
}

#[cfg(any(unix, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MountStat {
    pub dev_id: u64,
    pub fsid: u64,
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub frsize: u64,
    pub bsize: u64,
}

#[cfg(any(unix, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NetSampleResult {
    pub boot_id: String,
    pub net_rx: u64,
    pub net_tx: u64,
    pub net_rx_total: u64,
    pub net_tx_total: u64,
}

fn fallback_cpu_cores() -> u32 {
    std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1)
}

pub(crate) fn sanitize_text(raw: &str, collapse_spaces: bool) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_FACT_TEXT_BYTES));
    if collapse_spaces {
        let mut prev_space = true;
        for ch in raw.chars() {
            if ch.is_whitespace() {
                if !prev_space {
                    out.push(' ');
                    prev_space = true;
                }
            } else if !ch.is_control() {
                out.push(ch);
                prev_space = false;
            }
        }
    } else {
        for ch in raw.trim().chars() {
            if !ch.is_control() {
                out.push(ch);
            }
        }
    }

    let trimmed = out.trim();
    if trimmed.len() != out.len() {
        out = trimmed.to_string();
    }

    if out.len() > MAX_FACT_TEXT_BYTES {
        let mut end = MAX_FACT_TEXT_BYTES;
        while end > 0 && !out.is_char_boundary(end) {
            end -= 1;
        }
        out.truncate(end);
        let retrimmed = out.trim_end().len();
        out.truncate(retrimmed);
    }
    out
}

#[cfg(any(unix, test))]
pub(crate) fn busy_percent(prev: (u64, u64), cur: (u64, u64)) -> f32 {
    if cur.0 < prev.0 || cur.1 <= prev.1 {
        return 0.0;
    }
    let delta_busy = cur.0 - prev.0;
    let delta_total = cur.1 - prev.1;
    if delta_total == 0 {
        return 0.0;
    }
    ((delta_busy as f32 / delta_total as f32) * 100.0).clamp(0.0, 100.0)
}

#[cfg(any(unix, test))]
pub(crate) fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[cfg(any(unix, test))]
pub(crate) fn should_skip_iface_with_sysfs(name: &str, sys_net_root: Option<&Path>) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.contains(':') || trimmed.contains('@') {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if SKIP_IFACES.iter().any(|prefix| lower.starts_with(prefix)) {
        return true;
    }

    if let Some(root) = sys_net_root {
        let iface_dir = root.join(trimmed);
        if iface_dir.join("master").symlink_metadata().is_ok() {
            return true;
        }
        if iface_dir.join("tun_flags").symlink_metadata().is_ok() {
            return true;
        }
        if let Ok(type_str) = std::fs::read_to_string(iface_dir.join("type")) {
            if let Ok(arphrd) = type_str.trim().parse::<u32>() {
                if arphrd == 772 || (768..=779).contains(&arphrd) {
                    return true;
                }
            }
        }
    }

    false
}

#[cfg(any(unix, test))]
pub(crate) fn compute_net_sample(
    raw_boot_id: &str,
    raw_counters: &[(String, u64, u64)],
    sys_net_root: Option<&Path>,
    prev_net: &mut HashMap<String, (u64, u64)>,
    prev_net_at: &mut Option<Instant>,
    now: Instant,
) -> NetSampleResult {
    let mut current: HashMap<String, (u64, u64)> = HashMap::new();
    for (name, rx, tx) in raw_counters {
        if should_skip_iface_with_sysfs(name, sys_net_root) {
            continue;
        }
        current.entry(name.trim().to_string()).or_insert((*rx, *tx));
    }

    let mut sorted_names: Vec<&str> = current.keys().map(String::as_str).collect();
    sorted_names.sort_unstable();
    let joined = sorted_names.join("\n");
    let iface_hash = fnv1a64(joined.as_bytes());
    let clean_boot = sanitize_text(raw_boot_id, false);
    let boot_prefix = if clean_boot.is_empty() {
        "host"
    } else {
        clean_boot.as_str()
    };
    let boot_id = format!("{boot_prefix}/{iface_hash:016x}");

    let mut net_rx_total: u64 = 0;
    let mut net_tx_total: u64 = 0;
    for &(rx, tx) in current.values() {
        net_rx_total = net_rx_total.saturating_add(rx);
        net_tx_total = net_tx_total.saturating_add(tx);
    }

    let (net_rx, net_tx) = if let Some(prev_at) = *prev_net_at {
        let elapsed = now.saturating_duration_since(prev_at).as_secs_f64();
        if elapsed >= 0.001 {
            let mut delta_rx: u64 = 0;
            let mut delta_tx: u64 = 0;
            for (iface, &(cur_rx, cur_tx)) in &current {
                if let Some(&(old_rx, old_tx)) = prev_net.get(iface) {
                    if cur_rx >= old_rx {
                        delta_rx = delta_rx.saturating_add(cur_rx - old_rx);
                    }
                    if cur_tx >= old_tx {
                        delta_tx = delta_tx.saturating_add(cur_tx - old_tx);
                    }
                }
            }
            let rx_rate = (delta_rx as f64 / elapsed).round() as u64;
            let tx_rate = (delta_tx as f64 / elapsed).round() as u64;
            (rx_rate, tx_rate)
        } else {
            (0, 0)
        }
    } else {
        (0, 0)
    };

    *prev_net = current;
    *prev_net_at = Some(now);

    NetSampleResult {
        boot_id,
        net_rx,
        net_tx,
        net_rx_total,
        net_tx_total,
    }
}

#[cfg(any(unix, test))]
pub(crate) fn aggregate_mounted_stats<I>(entries: I) -> (u64, u64)
where
    I: IntoIterator<Item = (ParsedMount, MountStat)>,
{
    let mut seen_devs: HashSet<u64> = HashSet::new();
    let mut seen_fsids: HashSet<u64> = HashSet::new();
    let mut seen_block_devs: HashSet<String> = HashSet::new();
    let mut total_bytes: u64 = 0;
    let mut used_bytes: u64 = 0;

    for (mount, stat) in entries {
        let unit = if stat.frsize > 0 {
            stat.frsize
        } else {
            stat.bsize
        };
        if stat.blocks == 0 || unit == 0 {
            continue;
        }
        if stat.dev_id != 0 && !seen_devs.insert(stat.dev_id) {
            continue;
        }
        if stat.fsid != 0 && !seen_fsids.insert(stat.fsid) {
            continue;
        }
        if mount.device.starts_with("/dev/") && !seen_block_devs.insert(mount.device.clone()) {
            continue;
        }

        let _avail = stat.bavail.saturating_mul(unit);
        let fs_total = stat.blocks.saturating_mul(unit);
        let fs_used = stat
            .blocks
            .saturating_sub(stat.bfree)
            .saturating_mul(unit)
            .min(fs_total);
        total_bytes = total_bytes.saturating_add(fs_total);
        used_bytes = used_bytes.saturating_add(fs_used);
    }

    (total_bytes, used_bytes)
}

#[cfg(any(unix, test))]
fn ipv4_rank(ip: Ipv4Addr) -> u8 {
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
    {
        return 0;
    }
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
    let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    let is_doc = (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113);
    if ip.is_private() || is_cgnat || is_benchmark || is_doc {
        1
    } else {
        2
    }
}

#[cfg(any(unix, test))]
fn ipv6_rank(ip: Ipv6Addr) -> u8 {
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.to_ipv4_mapped().is_some()
    {
        return 0;
    }
    let seg0 = ip.segments()[0];
    let seg1 = ip.segments()[1];
    // Skip link-local fe80::/10
    if (seg0 & 0xffc0) == 0xfe80 {
        return 0;
    }
    let is_ula = (seg0 & 0xfe00) == 0xfc00;
    let is_doc = seg0 == 0x2001 && seg1 == 0x0db8;
    if is_ula || is_doc {
        1
    } else {
        2
    }
}

#[cfg(any(unix, test))]
pub(crate) fn select_best_ips(candidates: &[IpAddr]) -> (String, String) {
    let mut best_v4: Option<(u8, Ipv4Addr)> = None;
    let mut best_v6: Option<(u8, Ipv6Addr)> = None;

    for &addr in candidates {
        match addr {
            IpAddr::V4(v4) => {
                let rank = ipv4_rank(v4);
                if rank > 0 && best_v4.is_none_or(|(r, _)| rank > r) {
                    best_v4 = Some((rank, v4));
                }
            }
            IpAddr::V6(v6) => {
                let rank = ipv6_rank(v6);
                if rank > 0 && best_v6.is_none_or(|(r, _)| rank > r) {
                    best_v6 = Some((rank, v6));
                }
            }
        }
    }

    let v4_str = best_v4
        .map(|(_, ip)| sanitize_text(&ip.to_string(), false))
        .unwrap_or_default();
    let v6_str = best_v6
        .map(|(_, ip)| sanitize_text(&ip.to_string(), false))
        .unwrap_or_default();
    (v4_str, v6_str)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_meminfo(text: &str) -> (u64, u64, u64, u64) {
    let mut mem_total: u64 = 0;
    let mut mem_free: u64 = 0;
    let mut mem_available: u64 = 0;
    let mut has_mem_available = false;
    let mut buffers: u64 = 0;
    let mut cached: u64 = 0;
    let mut swap_total: u64 = 0;
    let mut swap_free: u64 = 0;

    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let Some(val_str) = parts.next() else {
            continue;
        };
        let Ok(raw_val) = val_str.parse::<u64>() else {
            continue;
        };
        let bytes = match parts.next() {
            Some("B") | Some("b") => raw_val,
            Some("mB") | Some("MB") => raw_val.saturating_mul(1024 * 1024),
            _ => raw_val.saturating_mul(1024),
        };
        match key.trim() {
            "MemTotal" => mem_total = bytes,
            "MemFree" => mem_free = bytes,
            "MemAvailable" => {
                mem_available = bytes;
                has_mem_available = true;
            }
            "Buffers" => buffers = bytes,
            "Cached" => cached = bytes,
            "SwapTotal" => swap_total = bytes,
            "SwapFree" => swap_free = bytes,
            _ => {}
        }
    }

    let mem_used = if has_mem_available && mem_available <= mem_total {
        mem_total - mem_available
    } else {
        mem_total.saturating_sub(mem_free.saturating_add(buffers).saturating_add(cached))
    };
    let swap_used = swap_total.saturating_sub(swap_free);
    (mem_total, mem_used, swap_total, swap_used)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_stat_cpu(text: &str) -> Option<(u64, u64)> {
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("cpu") else {
            continue;
        };
        if !rest.starts_with(char::is_whitespace) {
            continue;
        }
        let fields: Vec<u64> = rest
            .split_whitespace()
            .take(8)
            .filter_map(|tok| tok.parse::<u64>().ok())
            .collect();
        if fields.len() < 4 {
            return None;
        }
        let idle = fields[3].saturating_add(fields.get(4).copied().unwrap_or(0));
        let total = fields
            .iter()
            .take(8)
            .fold(0u64, |acc, &v| acc.saturating_add(v));
        let busy = total.saturating_sub(idle);
        return Some((busy, total));
    }
    None
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_net_dev(text: &str) -> Vec<(String, u64, u64)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some((name_part, stats_part)) = line.split_once(':') else {
            continue;
        };
        let name = name_part.trim();
        if name.is_empty() {
            continue;
        }
        let cols: Vec<&str> = stats_part.split_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        let (Ok(rx), Ok(tx)) = (cols[0].parse::<u64>(), cols[8].parse::<u64>()) else {
            continue;
        };
        out.push((name.to_string(), rx, tx));
    }
    out
}

#[cfg(any(target_os = "linux", test))]
fn unescape_mount_field(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && (b'0'..=b'3').contains(&bytes[i + 1])
            && (b'0'..=b'7').contains(&bytes[i + 2])
            && (b'0'..=b'7').contains(&bytes[i + 3])
        {
            let val = ((bytes[i + 1] - b'0') << 6)
                | ((bytes[i + 2] - b'0') << 3)
                | (bytes[i + 3] - b'0');
            out.push(val);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(any(target_os = "linux", test))]
fn should_skip_fstype(fstype: &str) -> bool {
    let lower = fstype.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.starts_with("fuse.") {
        return true;
    }
    SKIP_FSTYPES.contains(&lower.as_str())
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_filtered_mounts(mounts_text: &str) -> Vec<ParsedMount> {
    let mut out = Vec::new();
    for line in mounts_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split_whitespace();
        let (Some(raw_dev), Some(raw_mp), Some(raw_fs)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let fstype = unescape_mount_field(raw_fs);
        if should_skip_fstype(&fstype) {
            continue;
        }
        let device = unescape_mount_field(raw_dev);
        let is_local_block = device.starts_with('/') && !device.starts_with("//");
        let is_zfs = fstype.eq_ignore_ascii_case("zfs");
        if !is_local_block && !is_zfs {
            continue;
        }
        let mount_point = unescape_mount_field(raw_mp);
        if mount_point.is_empty() {
            continue;
        }
        out.push(ParsedMount {
            device,
            mount_point,
            fstype,
        });
    }
    out
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn collect_disk_from_mounts_with<F>(mounts_text: &str, mut stat_fn: F) -> (u64, u64)
where
    F: FnMut(&ParsedMount) -> Option<MountStat>,
{
    let mounts = parse_filtered_mounts(mounts_text);
    let entries = mounts
        .into_iter()
        .filter_map(|m| stat_fn(&m).map(|st| (m, st)));
    aggregate_mounted_stats(entries)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_os_release(text: &str) -> Option<String> {
    let mut pretty = None;
    let mut name = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let unquoted = v
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .replace("\\\"", "\"");
        let cleaned = sanitize_text(&unquoted, true);
        if cleaned.is_empty() {
            continue;
        }
        match k.trim() {
            "PRETTY_NAME" => pretty = Some(cleaned),
            "NAME" => name = Some(cleaned),
            _ => {}
        }
    }
    pretty.or(name)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_cpuinfo(text: &str) -> (String, u32) {
    let mut model_name = String::new();
    let mut fallback_name = String::new();
    let mut cores: u32 = 0;

    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key == "processor" && val.chars().all(|c| c.is_ascii_digit()) && !val.is_empty() {
            cores = cores.saturating_add(1);
        } else if model_name.is_empty() && (key.eq_ignore_ascii_case("model name") || key == "cpu model") {
            model_name = sanitize_text(val, true);
        } else if fallback_name.is_empty()
            && (key.eq_ignore_ascii_case("Hardware")
                || key.eq_ignore_ascii_case("Processor")
                || key.eq_ignore_ascii_case("uarch"))
        {
            fallback_name = sanitize_text(val, true);
        }
    }

    let chosen = if !model_name.is_empty() {
        model_name
    } else {
        fallback_name
    };
    (chosen, cores)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn classify_virt_hint(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("docker") {
        Some("Docker")
    } else if lower.contains("podman") {
        Some("Podman")
    } else if lower.contains("lxc") {
        Some("LXC")
    } else if lower.contains("kvm") {
        Some("KVM")
    } else if lower.contains("amazon ec2") || lower.contains("amazon") {
        Some("Amazon EC2")
    } else if lower.contains("google") {
        Some("Google")
    } else if lower.contains("vmware") {
        Some("VMware")
    } else if lower.contains("hyper-v")
        || lower.contains("microsoft corporation")
        || lower.contains("virtual machine")
    {
        Some("Hyper-V")
    } else if lower.contains("xen") {
        Some("Xen")
    } else if lower.contains("virtualbox") || lower.contains("innotek") || lower.contains("oracle") {
        Some("Oracle")
    } else if lower.contains("bochs") {
        Some("Bochs")
    } else if lower.contains("qemu") {
        Some("QEMU")
    } else {
        None
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_uptime(text: &str) -> u64 {
    text.split_whitespace()
        .next()
        .and_then(|tok| tok.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| v as u64)
        .unwrap_or(0)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_loadavg(text: &str) -> [f32; 3] {
    let mut out = [0.0_f32; 3];
    for (idx, tok) in text.split_whitespace().take(3).enumerate() {
        if let Ok(v) = tok.parse::<f32>() {
            if v.is_finite() && v >= 0.0 {
                out[idx] = v;
            }
        }
    }
    out
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn count_proc_net_sockets<R: BufRead>(mut reader: R) -> u32 {
    let mut line = String::new();
    // Skip header line
    if reader.read_line(&mut line).ok().unwrap_or(0) == 0 {
        return 0;
    }
    let mut count: u32 = 0;
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                if !line.trim().is_empty() {
                    count = count.saturating_add(1);
                }
            }
        }
    }
    count
}

#[cfg(unix)]
struct IfAddrsGuard(*mut libc::ifaddrs);

#[cfg(unix)]
impl Drop for IfAddrsGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: self.0 was allocated by a successful `libc::getifaddrs` call and is freed once.
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
}

#[cfg(unix)]
fn c_char_slice_to_string(buf: &[libc::c_char]) -> String {
    // SAFETY: `c_char` and `u8` are both 1-byte types with alignment 1 on all Unix targets.
    let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), buf.len()) };
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

#[cfg(unix)]
fn uname_info() -> Option<(String, String)> {
    // SAFETY: `utsname` is a plain C buffer struct safe to zero-initialize before `libc::uname`.
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: Passing a valid mutable pointer to `uts`.
    let rc = unsafe { libc::uname(&mut uts) };
    if rc != 0 {
        return None;
    }
    let nodename = c_char_slice_to_string(&uts.nodename);
    let release = c_char_slice_to_string(&uts.release);
    Some((nodename, release))
}

#[cfg(unix)]
fn unix_getloadavg() -> [f32; 3] {
    let mut raw = [0.0_f64; 3];
    // SAFETY: `raw` has space for 3 `c_double` values matching `nelem = 3`.
    let n = unsafe { libc::getloadavg(raw.as_mut_ptr(), 3) };
    if n <= 0 {
        return [0.0; 3];
    }
    let mut out = [0.0_f32; 3];
    for i in 0..(n as usize).min(3) {
        let v = raw[i] as f32;
        if v.is_finite() && v >= 0.0 {
            out[i] = v;
        }
    }
    out
}

#[cfg(unix)]
fn statvfs_path(path: &str) -> Option<MountStat> {
    let c_path = CString::new(path).ok()?;
    // SAFETY: `libc::statvfs` is a plain C struct safe to zero-initialize.
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a valid NUL-terminated string and `&mut vfs` is valid writable storage.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut vfs) };
    if rc != 0 {
        return None;
    }
    let dev_id = std::fs::metadata(path)
        .map(|m| std::os::unix::fs::MetadataExt::dev(&m))
        .unwrap_or(0);
    Some(MountStat {
        dev_id,
        fsid: vfs.f_fsid as u64,
        blocks: vfs.f_blocks as u64,
        bfree: vfs.f_bfree as u64,
        bavail: vfs.f_bavail as u64,
        frsize: vfs.f_frsize as u64,
        bsize: vfs.f_bsize as u64,
    })
}

#[cfg(unix)]
fn collect_best_ips(sys_net_root: Option<&Path>) -> (String, String) {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `head` is a valid out-pointer for `getifaddrs`.
    let rc = unsafe { libc::getifaddrs(&mut head) };
    if rc != 0 || head.is_null() {
        return (String::new(), String::new());
    }
    let _guard = IfAddrsGuard(head);

    let mut candidates = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a non-null node from the `getifaddrs` linked list alive until `_guard` drops.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;

        if ifa.ifa_name.is_null() || ifa.ifa_addr.is_null() {
            continue;
        }
        let flags = ifa.ifa_flags as libc::c_int;
        if (flags & libc::IFF_UP) == 0 || (flags & libc::IFF_LOOPBACK) != 0 {
            continue;
        }
        // SAFETY: `ifa_name` is checked non-null and points to a NUL-terminated interface name.
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
        if should_skip_iface_with_sysfs(&name, sys_net_root) {
            continue;
        }

        // SAFETY: `ifa_addr` is checked non-null above.
        let family = unsafe { (*ifa.ifa_addr).sa_family } as libc::c_int;
        if family == libc::AF_INET {
            // SAFETY: `family == AF_INET` guarantees a `sockaddr_in`; `read_unaligned` avoids alignment assumptions.
            let sin: libc::sockaddr_in =
                unsafe { std::ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            candidates.push(IpAddr::V4(ip));
        } else if family == libc::AF_INET6 {
            // SAFETY: `family == AF_INET6` guarantees a `sockaddr_in6`; `read_unaligned` avoids alignment assumptions.
            let sin6: libc::sockaddr_in6 =
                unsafe { std::ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in6>()) };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            candidates.push(IpAddr::V6(ip));
        }
    }

    select_best_ips(&candidates)
}

#[cfg(target_os = "linux")]
fn read_trimmed(path: &str) -> String {
    std::fs::read_to_string(path)
        .map(|s| sanitize_text(&s, false))
        .unwrap_or_default()
}

#[cfg(target_os = "linux")]
fn detect_linux_virt(cpuinfo: &str) -> String {
    if Path::new("/.dockerenv").exists() {
        return "Docker".to_string();
    }
    if Path::new("/run/.containerenv").exists() {
        return "Podman".to_string();
    }
    for container_hint_path in [
        "/run/systemd/container",
        "/proc/1/cgroup",
        "/proc/1/environ",
    ] {
        if let Ok(bytes) = std::fs::read(container_hint_path) {
            let text = String::from_utf8_lossy(&bytes);
            if let Some(kind) = classify_virt_hint(&text) {
                return kind.to_string();
            }
        }
    }

    let mut saw_dmi = false;
    for dmi_path in [
        "/sys/class/dmi/id/product_name",
        "/sys/class/dmi/id/sys_vendor",
        "/sys/class/dmi/id/board_vendor",
        "/sys/class/dmi/id/bios_vendor",
        "/sys/hypervisor/type",
        "/proc/device-tree/hypervisor/compatible",
    ] {
        if let Ok(raw) = std::fs::read_to_string(dmi_path) {
            if !raw.trim().is_empty() {
                saw_dmi = true;
                if let Some(kind) = classify_virt_hint(&raw) {
                    return kind.to_string();
                }
            }
        }
    }

    let has_hypervisor_flag = cpuinfo.lines().any(|line| {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            if key == "flags" || key == "Features" {
                return v.split_whitespace().any(|f| f == "hypervisor");
            }
        }
        false
    });
    if has_hypervisor_flag {
        return "KVM".to_string();
    }
    if saw_dmi {
        return "Dedicated".to_string();
    }
    String::new()
}

#[cfg(target_os = "linux")]
fn read_linux_disk() -> (u64, u64) {
    if let Ok(mounts_text) = std::fs::read_to_string("/proc/self/mounts") {
        let (total, used) =
            collect_disk_from_mounts_with(&mounts_text, |m| statvfs_path(&m.mount_point));
        if total > 0 {
            return (total, used);
        }
    }
    if let Some(root_stat) = statvfs_path("/") {
        let root_mount = ParsedMount {
            device: "/dev/root".to_string(),
            mount_point: "/".to_string(),
            fstype: "rootfs".to_string(),
        };
        return aggregate_mounted_stats(std::iter::once((root_mount, root_stat)));
    }
    (0, 0)
}

#[cfg(target_os = "linux")]
fn count_linux_socket_file(path: &str) -> u32 {
    let Ok(file) = std::fs::File::open(path) else {
        return 0;
    };
    count_proc_net_sockets(std::io::BufReader::with_capacity(16 * 1024, file))
}

#[cfg(target_os = "linux")]
fn count_linux_procs() -> u32 {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return 0;
    };
    let mut count: u32 = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let bytes = name.as_encoded_bytes();
        if !bytes.is_empty() && bytes.iter().all(u8::is_ascii_digit) {
            count = count.saturating_add(1);
        }
    }
    count
}

#[cfg(target_os = "linux")]
fn linux_collect_facts() -> HostFacts {
    let uname_pair = uname_info();
    let mut hostname = read_trimmed("/proc/sys/kernel/hostname");
    if hostname.is_empty() {
        if let Some((ref nodename, _)) = uname_pair {
            hostname = sanitize_text(nodename, false);
        }
    }

    let os = std::fs::read_to_string("/etc/os-release")
        .or_else(|_| std::fs::read_to_string("/usr/lib/os-release"))
        .ok()
        .and_then(|s| parse_os_release(&s))
        .unwrap_or_else(|| "Linux".to_string());

    let mut kernel = read_trimmed("/proc/sys/kernel/osrelease");
    if kernel.is_empty() {
        if let Some((_, ref rel)) = uname_pair {
            kernel = sanitize_text(rel, false);
        }
    }

    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let (parsed_cpu_name, parsed_cores) = parse_proc_cpuinfo(&cpuinfo);
    let cpu_cores = if parsed_cores > 0 {
        parsed_cores
    } else {
        fallback_cpu_cores()
    };
    let cpu_name = if !parsed_cpu_name.is_empty() {
        parsed_cpu_name
    } else {
        sanitize_text(std::env::consts::ARCH, false)
    };
    let virt = sanitize_text(&detect_linux_virt(&cpuinfo), false);

    let (mem_total, _, swap_total, _) = std::fs::read_to_string("/proc/meminfo")
        .map(|s| parse_proc_meminfo(&s))
        .unwrap_or((0, 0, 0, 0));
    let (disk_total, _) = read_linux_disk();
    let (ipv4, ipv6) = collect_best_ips(Some(Path::new("/sys/class/net")));

    HostFacts {
        hostname,
        os,
        kernel,
        arch: sanitize_text(std::env::consts::ARCH, false),
        virt,
        cpu_name,
        cpu_cores,
        mem_total,
        swap_total,
        disk_total,
        ipv4,
        ipv6,
    }
}

#[cfg(target_os = "linux")]
fn linux_collect_metrics(
    prev_cpu: &mut Option<(u64, u64)>,
    prev_net: &mut HashMap<String, (u64, u64)>,
    prev_net_at: &mut Option<Instant>,
) -> HostMetrics {
    let raw_boot_id = read_trimmed("/proc/sys/kernel/random/boot_id");
    let uptime = std::fs::read_to_string("/proc/uptime")
        .map(|s| parse_proc_uptime(&s))
        .unwrap_or(0);

    let cpu = std::fs::read_to_string("/proc/stat")
        .ok()
        .and_then(|s| parse_proc_stat_cpu(&s))
        .map(|cur| {
            let pct = prev_cpu.map_or(0.0, |prev| busy_percent(prev, cur));
            *prev_cpu = Some(cur);
            pct
        })
        .unwrap_or(0.0);

    let load = std::fs::read_to_string("/proc/loadavg")
        .map(|s| parse_proc_loadavg(&s))
        .unwrap_or_else(|_| unix_getloadavg());

    let (_, mem_used, _, swap_used) = std::fs::read_to_string("/proc/meminfo")
        .map(|s| parse_proc_meminfo(&s))
        .unwrap_or((0, 0, 0, 0));
    let (_, disk_used) = read_linux_disk();

    let net_counters = std::fs::read_to_string("/proc/net/dev")
        .map(|s| parse_proc_net_dev(&s))
        .unwrap_or_default();
    let net = compute_net_sample(
        if raw_boot_id.is_empty() {
            "linux"
        } else {
            &raw_boot_id
        },
        &net_counters,
        Some(Path::new("/sys/class/net")),
        prev_net,
        prev_net_at,
        Instant::now(),
    );

    let tcp = count_linux_socket_file("/proc/net/tcp")
        .saturating_add(count_linux_socket_file("/proc/net/tcp6"));
    let udp = count_linux_socket_file("/proc/net/udp")
        .saturating_add(count_linux_socket_file("/proc/net/udp6"));
    let procs = count_linux_procs();

    HostMetrics {
        boot_id: net.boot_id,
        uptime,
        cpu,
        load,
        mem_used,
        swap_used,
        disk_used,
        net_rx: net.net_rx,
        net_tx: net.net_tx,
        net_rx_total: net.net_rx_total,
        net_tx_total: net.net_tx_total,
        tcp,
        udp,
        procs,
    }
}

#[cfg(target_os = "macos")]
fn sysctl_bytes(name: &CStr) -> Option<Vec<u8>> {
    let mut len: libc::size_t = 0;
    // SAFETY: Probing buffer length with null output buffer and valid `name` / `&mut len`.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len == 0 || len > 64 * 1024 {
        return None;
    }
    let mut buf = vec![0u8; len];
    // SAFETY: `buf` has capacity `len` bytes and `name` is a valid C string.
    let rc2 = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc2 != 0 {
        return None;
    }
    buf.truncate(len);
    Some(buf)
}

#[cfg(target_os = "macos")]
fn sysctl_string(name: &CStr) -> Option<String> {
    let bytes = sysctl_bytes(name)?;
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let text = String::from_utf8_lossy(&bytes[..end]);
    let cleaned = sanitize_text(&text, true);
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

#[cfg(target_os = "macos")]
fn sysctl_struct<T: Copy>(name: &CStr) -> Option<T> {
    // SAFETY: Only POD C value structs/integers (`u32`, `u64`, `timeval`, `xsw_usage`) are queried here.
    let mut val: T = unsafe { std::mem::zeroed() };
    let mut len: libc::size_t = std::mem::size_of::<T>();
    // SAFETY: `&mut val` points to `size_of::<T>()` writable bytes matching `len`.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&mut val as *mut T).cast::<libc::c_void>(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len != std::mem::size_of::<T>() {
        return None;
    }
    Some(val)
}

#[cfg(target_os = "macos")]
fn sysctl_u64(name: &CStr) -> Option<u64> {
    sysctl_struct::<u64>(name).or_else(|| sysctl_struct::<u32>(name).map(u64::from))
}

#[cfg(target_os = "macos")]
fn sysctl_u32(name: &CStr) -> Option<u32> {
    if let Some(v) = sysctl_struct::<u32>(name) {
        return Some(v);
    }
    sysctl_struct::<i32>(name).and_then(|v| u32::try_from(v).ok())
}

#[cfg(target_os = "macos")]
fn macos_host_self() -> libc::mach_port_t {
    static HOST_PORT: std::sync::OnceLock<libc::mach_port_t> = std::sync::OnceLock::new();
    *HOST_PORT.get_or_init(|| {
        // SAFETY: `mach_host_self` takes no arguments; caching once prevents leaking Mach port send rights.
        #[allow(deprecated)]
        unsafe {
            libc::mach_host_self()
        }
    })
}

#[cfg(target_os = "macos")]
fn macos_swap_usage() -> (u64, u64) {
    sysctl_struct::<libc::xsw_usage>(c"vm.swapusage")
        .map(|sw| (sw.xsu_total, sw.xsu_used.min(sw.xsu_total)))
        .unwrap_or((0, 0))
}

#[cfg(target_os = "macos")]
fn macos_disk_usage() -> (u64, u64) {
    if let Some(root_stat) = statvfs_path("/") {
        let root_mount = ParsedMount {
            device: "/dev/diskroot".to_string(),
            mount_point: "/".to_string(),
            fstype: "apfs".to_string(),
        };
        return aggregate_mounted_stats(std::iter::once((root_mount, root_stat)));
    }
    (0, 0)
}

#[cfg(target_os = "macos")]
fn macos_mem_used(mem_total: u64) -> u64 {
    let page_size = sysctl_u64(c"hw.pagesize").unwrap_or_else(|| {
        // SAFETY: `sysconf(_SC_PAGESIZE)` is thread-safe and takes no pointers.
        let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if ps > 0 {
            ps as u64
        } else {
            4096
        }
    });

    // SAFETY: `vm_statistics64` is a plain integer struct safe to zero-initialize.
    let mut vm: libc::vm_statistics64 = unsafe { std::mem::zeroed() };
    let mut count: libc::mach_msg_type_number_t = libc::HOST_VM_INFO64_COUNT;
    // SAFETY: `vm` has exact size matching `HOST_VM_INFO64_COUNT` `integer_t` words.
    let kr = unsafe {
        libc::host_statistics64(
            macos_host_self(),
            libc::HOST_VM_INFO64,
            (&mut vm as *mut libc::vm_statistics64).cast::<libc::integer_t>(),
            &mut count,
        )
    };
    if kr != libc::KERN_SUCCESS {
        return 0;
    }

    let app_pages = if vm.internal_page_count > 0 {
        u64::from(vm.internal_page_count).saturating_sub(u64::from(vm.purgeable_count))
    } else {
        u64::from(vm.active_count)
    };
    let used_pages = app_pages
        .saturating_add(u64::from(vm.wire_count))
        .saturating_add(u64::from(vm.compressor_page_count));
    let used_bytes = used_pages.saturating_mul(page_size);
    if mem_total > 0 {
        used_bytes.min(mem_total)
    } else {
        used_bytes
    }
}

#[cfg(target_os = "macos")]
fn macos_cpu_ticks() -> Option<(u64, u64)> {
    // SAFETY: `host_cpu_load_info` is a 4-element integer struct safe to zero-initialize.
    let mut info: libc::host_cpu_load_info = unsafe { std::mem::zeroed() };
    let mut count: libc::mach_msg_type_number_t = libc::HOST_CPU_LOAD_INFO_COUNT;
    // SAFETY: `info` has capacity for `HOST_CPU_LOAD_INFO_COUNT` `integer_t` words.
    let kr = unsafe {
        libc::host_statistics(
            macos_host_self(),
            libc::HOST_CPU_LOAD_INFO,
            (&mut info as *mut libc::host_cpu_load_info).cast::<libc::integer_t>(),
            &mut count,
        )
    };
    if kr != libc::KERN_SUCCESS {
        return None;
    }
    let user = u64::from(info.cpu_ticks[libc::CPU_STATE_USER as usize]);
    let sys = u64::from(info.cpu_ticks[libc::CPU_STATE_SYSTEM as usize]);
    let idle = u64::from(info.cpu_ticks[libc::CPU_STATE_IDLE as usize]);
    let nice = u64::from(info.cpu_ticks[libc::CPU_STATE_NICE as usize]);
    let total = user
        .saturating_add(sys)
        .saturating_add(idle)
        .saturating_add(nice);
    Some((total.saturating_sub(idle), total))
}

#[cfg(target_os = "macos")]
fn macos_ifmib_bytes(if_index: libc::c_int) -> Option<(u64, u64)> {
    let mut mib_name = [
        libc::CTL_NET,
        libc::PF_LINK,
        libc::NETLINK_GENERIC,
        libc::IFMIB_IFDATA,
        if_index,
        libc::IFDATA_GENERAL,
    ];
    // SAFETY: `ifmibdata` is a plain C struct safe to zero-initialize.
    let mut mib: libc::ifmibdata = unsafe { std::mem::zeroed() };
    let mut len: libc::size_t = std::mem::size_of::<libc::ifmibdata>();
    // SAFETY: `mib_name` has 6 valid MIB ints and `&mut mib` matches `len`.
    let rc = unsafe {
        libc::sysctl(
            mib_name.as_mut_ptr(),
            mib_name.len() as libc::c_uint,
            (&mut mib as *mut libc::ifmibdata).cast::<libc::c_void>(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len < std::mem::size_of::<libc::ifmibdata>() {
        return None;
    }
    // SAFETY: `if_data64` is `#[repr(packed(4))]`, so read 64-bit counters via `read_unaligned`.
    let rx = unsafe { std::ptr::addr_of!(mib.ifmd_data.ifi_ibytes).read_unaligned() };
    let tx = unsafe { std::ptr::addr_of!(mib.ifmd_data.ifi_obytes).read_unaligned() };
    Some((rx, tx))
}

#[cfg(target_os = "macos")]
fn macos_net_counters() -> Vec<(String, u64, u64)> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `head` is a valid out-pointer for `getifaddrs`.
    let rc = unsafe { libc::getifaddrs(&mut head) };
    if rc != 0 || head.is_null() {
        return Vec::new();
    }
    let _guard = IfAddrsGuard(head);

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a valid node from the `getifaddrs` linked list alive until `_guard` drops.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;

        if ifa.ifa_name.is_null() || ifa.ifa_addr.is_null() {
            continue;
        }
        let flags = ifa.ifa_flags as libc::c_int;
        if (flags & libc::IFF_UP) == 0 || (flags & libc::IFF_LOOPBACK) != 0 {
            continue;
        }
        // SAFETY: `ifa_addr` is checked non-null above.
        let family = unsafe { (*ifa.ifa_addr).sa_family } as libc::c_int;
        if family != libc::AF_LINK {
            continue;
        }
        // SAFETY: `ifa_name` is checked non-null and NUL-terminated.
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .trim()
            .to_string();
        if should_skip_iface_with_sysfs(&name, None) || !seen.insert(name.clone()) {
            continue;
        }

        // SAFETY: `family == AF_LINK` guarantees `ifa_addr` points to a `sockaddr_dl`.
        let sdl: libc::sockaddr_dl =
            unsafe { std::ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_dl>()) };
        let counters = if sdl.sdl_index > 0 {
            macos_ifmib_bytes(libc::c_int::from(sdl.sdl_index))
        } else {
            None
        }
        .or_else(|| {
            if ifa.ifa_data.is_null() {
                None
            } else {
                // SAFETY: On macOS `AF_LINK`, non-null `ifa_data` points to `libc::if_data`; read unaligned.
                let data: libc::if_data =
                    unsafe { std::ptr::read_unaligned(ifa.ifa_data.cast::<libc::if_data>()) };
                Some((u64::from(data.ifi_ibytes), u64::from(data.ifi_obytes)))
            }
        });

        if let Some((rx, tx)) = counters {
            out.push((name, rx, tx));
        }
    }

    out
}

#[cfg(target_os = "macos")]
fn macos_uptime_and_boot_fallback() -> (u64, String) {
    if let Some(bt) = sysctl_struct::<libc::timeval>(c"kern.boottime") {
        if bt.tv_sec > 0 {
            let boot_sec = bt.tv_sec as u64;
            let now_sec = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(boot_sec);
            return (now_sec.saturating_sub(boot_sec), format!("boot-{boot_sec}"));
        }
    }
    (0, "macos".to_string())
}

#[cfg(target_os = "macos")]
fn macos_procs() -> u32 {
    // SAFETY: Passing a null buffer with `buffersize = 0` queries the active PID count from libproc.
    let n = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    if n > 0 {
        n as u32
    } else {
        0
    }
}

#[cfg(target_os = "macos")]
fn macos_collect_facts() -> HostFacts {
    let (uname_host, uname_rel) = uname_info().unwrap_or_default();
    let hostname = sysctl_string(c"kern.hostname")
        .map(|s| sanitize_text(&s, false))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| sanitize_text(&uname_host, false));

    let os = match sysctl_string(c"kern.osproductversion") {
        Some(ver) if !ver.is_empty() => sanitize_text(&format!("macOS {ver}"), true),
        _ => "macOS".to_string(),
    };
    let kernel = sanitize_text(&uname_rel, false);
    let arch = sanitize_text(std::env::consts::ARCH, false);
    let virt = match sysctl_u32(c"kern.hv_vmm_present") {
        Some(1) => "VM".to_string(),
        Some(0) => "Dedicated".to_string(),
        _ => String::new(),
    };
    let cpu_name = sysctl_string(c"machdep.cpu.brand_string")
        .unwrap_or_else(|| sanitize_text(&format!("Apple {}", std::env::consts::ARCH), true));
    let cpu_cores = sysctl_u32(c"hw.logicalcpu")
        .or_else(|| sysctl_u32(c"hw.ncpu"))
        .filter(|&n| n > 0)
        .unwrap_or_else(fallback_cpu_cores);

    let mem_total = sysctl_u64(c"hw.memsize").unwrap_or(0);
    let (swap_total, _) = macos_swap_usage();
    let (disk_total, _) = macos_disk_usage();
    let (ipv4, ipv6) = collect_best_ips(None);

    HostFacts {
        hostname,
        os,
        kernel,
        arch,
        virt,
        cpu_name,
        cpu_cores,
        mem_total,
        swap_total,
        disk_total,
        ipv4,
        ipv6,
    }
}

#[cfg(target_os = "macos")]
fn macos_collect_metrics(
    prev_cpu: &mut Option<(u64, u64)>,
    prev_net: &mut HashMap<String, (u64, u64)>,
    prev_net_at: &mut Option<Instant>,
) -> HostMetrics {
    let (uptime, boot_fallback) = macos_uptime_and_boot_fallback();
    let raw_boot_id = sysctl_string(c"kern.bootsessionuuid")
        .map(|s| sanitize_text(&s, false))
        .filter(|s| !s.is_empty())
        .unwrap_or(boot_fallback);

    let cpu = macos_cpu_ticks()
        .map(|cur| {
            let pct = prev_cpu.map_or(0.0, |prev| busy_percent(prev, cur));
            *prev_cpu = Some(cur);
            pct
        })
        .unwrap_or(0.0);

    let load = unix_getloadavg();
    let mem_total = sysctl_u64(c"hw.memsize").unwrap_or(0);
    let mem_used = macos_mem_used(mem_total);
    let (_, swap_used) = macos_swap_usage();
    let (_, disk_used) = macos_disk_usage();

    let net_counters = macos_net_counters();
    let net = compute_net_sample(
        &raw_boot_id,
        &net_counters,
        None,
        prev_net,
        prev_net_at,
        Instant::now(),
    );

    let tcp = sysctl_u32(c"net.inet.tcp.pcbcount").unwrap_or(0);
    let udp = sysctl_u32(c"net.inet.udp.pcbcount").unwrap_or(0);
    let procs = macos_procs();

    HostMetrics {
        boot_id: net.boot_id,
        uptime,
        cpu,
        load,
        mem_used,
        swap_used,
        disk_used,
        net_rx: net.net_rx,
        net_tx: net.net_tx,
        net_rx_total: net.net_rx_total,
        net_tx_total: net.net_tx_total,
        tcp,
        udp,
        procs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Cursor;
    use std::time::Duration;
    use tempfile::TempDir;

    #[test]
    fn parse_proc_meminfo_uses_mem_available_and_handles_swap() {
        let modern = "\
MemTotal:       16384000 kB
MemFree:         1024000 kB
MemAvailable:   10240000 kB
Buffers:          512000 kB
Cached:          4096000 kB
SwapCached:            0 kB
SwapTotal:       4194304 kB
SwapFree:        3145728 kB
";
        let (mem_total, mem_used, swap_total, swap_used) = parse_proc_meminfo(modern);
        assert_eq!(mem_total, 16_384_000 * 1024);
        assert_eq!(mem_used, (16_384_000 - 10_240_000) * 1024);
        assert_eq!(swap_total, 4_194_304 * 1024);
        assert_eq!(swap_used, (4_194_304 - 3_145_728) * 1024);

        // Fallback when MemAvailable is absent (older kernels) and zero swap.
        let legacy = "\
MemTotal:        8000000 kB
MemFree:         1000000 kB
Buffers:          500000 kB
Cached:          2500000 kB
SwapTotal:             0 kB
SwapFree:              0 kB
";
        let (l_total, l_used, l_swap_total, l_swap_used) = parse_proc_meminfo(legacy);
        assert_eq!(l_total, 8_000_000 * 1024);
        assert_eq!(l_used, (8_000_000 - 4_000_000) * 1024);
        assert_eq!(l_swap_total, 0);
        assert_eq!(l_swap_used, 0);

        // Container edge case: bogus MemAvailable > MemTotal & SwapFree > SwapTotal must not underflow.
        let bogus = "\
MemTotal:        2000000 kB
MemFree:          400000 kB
MemAvailable:    9000000 kB
Buffers:          100000 kB
Cached:           500000 kB
SwapTotal:        100000 kB
SwapFree:         200000 kB
";
        let (b_total, b_used, b_swap_total, b_swap_used) = parse_proc_meminfo(bogus);
        assert_eq!(b_total, 2_000_000 * 1024);
        assert_eq!(b_used, 1_000_000 * 1024);
        assert_eq!(b_swap_total, 100_000 * 1024);
        assert_eq!(b_swap_used, 0);
    }

    #[test]
    fn net_rate_skips_tunnel_and_container_ifaces_and_late_joined_nic_never_spikes() {
        let dir = TempDir::new().unwrap();
        let sys_net = dir.path();

        // Populate synthetic /sys/class/net tree:
        for (iface, arphrd_type) in [
            ("eth0", "1\n"),
            ("ens18", "1\n"),
            ("eth2", "1\n"),
            ("customvpn0", "1\n"),
            ("sit_custom", "776\n"),
        ] {
            let p = sys_net.join(iface);
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("type"), arphrd_type).unwrap();
        }
        // eth2 is enslaved to a bridge/bond master -> must be skipped to avoid double-counting.
        #[cfg(unix)]
        std::os::unix::fs::symlink("../vmbr0", sys_net.join("eth2/master")).unwrap();
        // customvpn0 has tun_flags -> TUN/TAP under custom name -> must be skipped.
        fs::write(sys_net.join("customvpn0/tun_flags"), "0x1\n").unwrap();

        assert!(!should_skip_iface_with_sysfs("eth0", Some(sys_net)));
        assert!(!should_skip_iface_with_sysfs("ens18", Some(sys_net)));
        assert!(should_skip_iface_with_sysfs("eth2", Some(sys_net)));
        assert!(should_skip_iface_with_sysfs("customvpn0", Some(sys_net)));
        assert!(should_skip_iface_with_sysfs("sit_custom", Some(sys_net)));
        assert!(should_skip_iface_with_sysfs("eth0:0", Some(sys_net)));
        assert!(should_skip_iface_with_sysfs("vlan10@eth0", Some(sys_net)));
        for noisy in [
            "lo",
            "lo0",
            "docker0",
            "veth8a1b2c",
            "br-9f8e7d",
            "wg0",
            "tailscale0",
            "utun3",
            "awdl0",
            "cali1234",
            "cilium_host",
            "zt7abc",
        ] {
            assert!(
                should_skip_iface_with_sysfs(noisy, Some(sys_net)),
                "expected {noisy} to be skipped"
            );
        }

        let dev_t0 = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 99999999     100    0    0    0     0          0         0 99999999     100    0    0    0     0       0          0
docker0: 88888888    100    0    0    0     0          0         0 77777777     100    0    0    0     0       0          0
   wg0: 55555555     100    0    0    0     0          0         0 44444444     100    0    0    0     0       0          0
  eth2: 33333333     100    0    0    0     0          0         0 22222222     100    0    0    0     0       0          0
customvpn0: 11111111 100    0    0    0     0          0         0 11111111     100    0    0    0     0       0          0
sit_custom: 12345678 100    0    0    0     0          0         0 12345678     100    0    0    0     0       0          0
  eth0:    10000      50    0    0    0     0          0         0    20000      60    0    0    0     0       0          0
";
        let mut prev_net = HashMap::new();
        let mut prev_at = None;
        let t0 = Instant::now();

        let s1 = compute_net_sample(
            "boot-abc",
            &parse_proc_net_dev(dev_t0),
            Some(sys_net),
            &mut prev_net,
            &mut prev_at,
            t0,
        );
        assert_eq!(s1.net_rx, 0);
        assert_eq!(s1.net_tx, 0);
        assert_eq!(s1.net_rx_total, 10_000);
        assert_eq!(s1.net_tx_total, 20_000);
        assert_eq!(s1.boot_id, format!("boot-abc/{:016x}", fnv1a64(b"eth0")));
        assert_ne!(fnv1a64(b"eth0"), 0);

        // Tick 2 (+2s): eth0 adds +4000 RX / +2000 TX, while ens18 joins late with 50 GiB RX / 20 GiB TX
        // (and tight colon formatting without space after ':').
        let dev_t1 = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
  eth0:    14000      70    0    0    0     0          0         0    22000      80    0    0    0     0       0          0
 ens18:53687091200  9999    0    0    0     0          0         0 21474836480 8888    0    0    0     0       0          0
   wg0: 99999999     200    0    0    0     0          0         0 88888888     200    0    0    0     0       0          0
";
        let s2 = compute_net_sample(
            "boot-abc",
            &parse_proc_net_dev(dev_t1),
            Some(sys_net),
            &mut prev_net,
            &mut prev_at,
            t0 + Duration::from_secs(2),
        );
        assert_eq!(s2.net_rx, 2_000, "late-joined ens18 must never spike rx rate");
        assert_eq!(s2.net_tx, 1_000, "late-joined ens18 must never spike tx rate");
        assert_eq!(s2.net_rx_total, 14_000 + 53_687_091_200);
        assert_eq!(s2.net_tx_total, 22_000 + 21_474_836_480);
        assert_eq!(
            s2.boot_id,
            format!("boot-abc/{:016x}", fnv1a64(b"ens18\neth0"))
        );

        // Tick 3 (+4s): both eth0 (+2000/+1000) and ens18 (+10000/+6000) contribute cleanly.
        let dev_t2 = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
  eth0:    16000      80    0    0    0     0          0         0    23000      90    0    0    0     0       0          0
 ens18:53687101200 10010    0    0    0     0          0         0 21474842480 8900    0    0    0     0       0          0
";
        let s3 = compute_net_sample(
            "boot-abc",
            &parse_proc_net_dev(dev_t2),
            Some(sys_net),
            &mut prev_net,
            &mut prev_at,
            t0 + Duration::from_secs(4),
        );
        assert_eq!(s3.net_rx, 6_000);
        assert_eq!(s3.net_tx, 3_500);

        // Tick 4 (+6s): ens18 resets counters (< prev), eth0 grows (+2000/+1000).
        let dev_t3 = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
  eth0:    18000      90    0    0    0     0          0         0    24000     100    0    0    0     0       0          0
 ens18:      500       5    0    0    0     0          0         0      200       2    0    0    0     0       0          0
";
        let s4 = compute_net_sample(
            "boot-abc",
            &parse_proc_net_dev(dev_t3),
            Some(sys_net),
            &mut prev_net,
            &mut prev_at,
            t0 + Duration::from_secs(6),
        );
        assert_eq!(s4.net_rx, 1_000);
        assert_eq!(s4.net_tx, 500);
    }

    #[test]
    fn mount_filter_deduplicates_devices_and_skips_overlay_tmpfs_nfs() {
        let mounts_text = "\
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
tmpfs /run tmpfs rw,nosuid,nodev,mode=755 0 0
/dev/nvme0n1p1 / ext4 rw,relatime 0 0
/dev/nvme0n1p1 /var/lib/docker/containers ext4 rw,relatime 0 0
overlay /var/lib/docker/overlay2/123/merged overlay rw,relatime 0 0
/dev/nvme0n1p2 /data btrfs rw,relatime,subvol=/@data 0 0
/dev/nvme0n1p2 /home btrfs rw,relatime,subvol=/@home 0 0
/dev/sdb1 /mnt/My\\040Backup xfs rw,relatime 0 0
tank/app /srv/app zfs rw,xattr,noacl 0 0
10.0.0.10:/export/media /mnt/nas nfs4 rw,relatime 0 0
/dev/fuse /mnt/cloud fuse.rclone rw,nosuid,nodev 0 0
/dev/loop0 /snap/core22/100 squashfs ro,nodev,relatime 0 0
//192.168.1.5/share /mnt/smb customfs rw 0 0
";

        let parsed = parse_filtered_mounts(mounts_text);
        let mount_points: Vec<&str> = parsed.iter().map(|m| m.mount_point.as_str()).collect();
        assert_eq!(
            mount_points,
            vec![
                "/",
                "/var/lib/docker/containers",
                "/data",
                "/home",
                "/mnt/My Backup",
                "/srv/app",
            ]
        );

        let (disk_total, disk_used) = collect_disk_from_mounts_with(mounts_text, |m| {
            match m.mount_point.as_str() {
                "/" | "/var/lib/docker/containers" => Some(MountStat {
                    dev_id: 2049,
                    fsid: 0x1111,
                    blocks: 100_000,
                    bfree: 60_000,
                    bavail: 55_000,
                    frsize: 4096,
                    bsize: 4096,
                }),
                "/data" => Some(MountStat {
                    dev_id: 40,
                    fsid: 0x2222,
                    blocks: 200_000,
                    bfree: 150_000,
                    bavail: 145_000,
                    frsize: 4096,
                    bsize: 4096,
                }),
                // Btrfs subvolume on the same /dev/nvme0n1p2 with distinct anon dev_id & fsid:
                "/home" => Some(MountStat {
                    dev_id: 41,
                    fsid: 0x2223,
                    blocks: 200_000,
                    bfree: 150_000,
                    bavail: 145_000,
                    frsize: 4096,
                    bsize: 4096,
                }),
                "/mnt/My Backup" => Some(MountStat {
                    dev_id: 2065,
                    fsid: 0x3333,
                    blocks: 50_000,
                    bfree: 10_000,
                    bavail: 10_000,
                    frsize: 4096,
                    bsize: 4096,
                }),
                "/srv/app" => Some(MountStat {
                    dev_id: 9001,
                    fsid: 0x4444,
                    blocks: 80_000,
                    bfree: 70_000,
                    bavail: 70_000,
                    frsize: 1024,
                    bsize: 1024,
                }),
                _ => None,
            }
        });

        let expected_total = (100_000 + 200_000 + 50_000) * 4096 + 80_000 * 1024;
        let expected_used = ((100_000 - 60_000) + (200_000 - 150_000) + (50_000 - 10_000)) * 4096
            + (80_000 - 70_000) * 1024;
        assert_eq!(disk_total, expected_total);
        assert_eq!(disk_used, expected_used);
    }

    #[test]
    fn host_collector_returns_populated_facts_and_bounded_metrics_on_current_os() {
        let mut collector = HostCollector::default();
        let facts = collector.collect_facts();

        assert!(!facts.hostname.is_empty(), "hostname empty: {facts:?}");
        assert!(!facts.os.is_empty(), "os empty: {facts:?}");
        assert!(!facts.kernel.is_empty(), "kernel empty: {facts:?}");
        assert!(!facts.arch.is_empty(), "arch empty: {facts:?}");
        assert!(!facts.cpu_name.is_empty(), "cpu_name empty: {facts:?}");
        assert!(facts.cpu_cores >= 1, "cpu_cores < 1: {facts:?}");
        assert!(facts.mem_total > 0, "mem_total == 0: {facts:?}");
        assert!(facts.disk_total > 0, "disk_total == 0: {facts:?}");

        for field in [
            &facts.hostname,
            &facts.os,
            &facts.kernel,
            &facts.arch,
            &facts.virt,
            &facts.cpu_name,
            &facts.ipv4,
            &facts.ipv6,
        ] {
            assert!(field.len() <= 128, "field exceeds 128 bytes: {field}");
            assert!(
                !field.chars().any(|c| c.is_control()),
                "field contains control chars: {field:?}"
            );
        }

        let m1 = collector.collect_metrics();
        assert!(
            m1.boot_id.contains('/'),
            "boot_id must include fnv1a suffix: {}",
            m1.boot_id
        );
        assert!(m1.uptime > 0, "uptime == 0: {m1:?}");
        assert_eq!(m1.cpu, 0.0, "initial cpu sample must be 0.0");
        assert!(m1.load.iter().all(|v| v.is_finite() && *v >= 0.0));
        assert!(
            m1.mem_used > 0 && m1.mem_used <= facts.mem_total,
            "mem_used {} out of bounds (total {})",
            m1.mem_used,
            facts.mem_total
        );
        assert!(
            m1.disk_used > 0 && m1.disk_used <= facts.disk_total,
            "disk_used {} out of bounds (total {})",
            m1.disk_used,
            facts.disk_total
        );
        assert_eq!(m1.net_rx, 0);
        assert_eq!(m1.net_tx, 0);
        assert!(m1.procs > 0, "procs == 0: {m1:?}");

        std::thread::sleep(Duration::from_millis(25));
        let m2 = collector.collect_metrics();
        assert!(
            (0.0..=100.0).contains(&m2.cpu),
            "cpu out of [0, 100]: {}",
            m2.cpu
        );
        assert!(m2.uptime >= m1.uptime);
        assert!(m2.mem_used > 0 && m2.mem_used <= facts.mem_total);

        let facts_json = serde_json::to_string(&facts).unwrap();
        let facts_back: HostFacts = serde_json::from_str(&facts_json).unwrap();
        assert_eq!(facts_back, facts);

        let metrics_json = serde_json::to_string(&m2).unwrap();
        let metrics_back: HostMetrics = serde_json::from_str(&metrics_json).unwrap();
        assert!(!metrics_back.boot_id.is_empty());
    }

    #[test]
    fn float_rounding_and_zero_omission_and_text_sanitization() {
        assert_eq!(serde_json::to_string(&HostFacts::default()).unwrap(), "{}");

        let metrics = HostMetrics {
            boot_id: String::new(),
            uptime: 120,
            cpu: 37.4567_f32,
            load: [0.15_f32, f32::NAN, f32::INFINITY],
            mem_used: 1024,
            swap_used: 0,
            disk_used: 2048,
            net_rx: 10,
            net_tx: 20,
            net_rx_total: 100,
            net_tx_total: 200,
            tcp: 5,
            udp: 2,
            procs: 42,
        };
        let json = serde_json::to_string(&metrics).unwrap();
        assert!(
            json.contains("\"cpu\":37.46"),
            "expected 2-decimal rounded cpu in {json}"
        );
        assert!(
            !json.contains("0.1500000"),
            "unexpected unrounded float in {json}"
        );
        assert!(
            json.contains("\"load\":[0.15,0.0,0.0]"),
            "expected sanitized load array in {json}"
        );
        assert!(
            !json.contains("swap_used"),
            "zero swap_used must be skipped: {json}"
        );
        assert!(
            !json.contains("boot_id"),
            "empty boot_id must be skipped: {json}"
        );

        assert_eq!(
            sanitize_text("  Intel(R)\t  Xeon(R) \x00  CPU   E5-2680 v4 \n", true),
            "Intel(R) Xeon(R) CPU E5-2680 v4"
        );
        // 50 CJK characters = 150 UTF-8 bytes; must truncate cleanly on a 3-byte char boundary <= 128.
        let cjk = "测".repeat(50);
        let truncated = sanitize_text(&cjk, false);
        assert!(truncated.len() <= 128);
        assert_eq!(truncated.len(), 126); // 42 * 3 bytes
    }

    #[test]
    fn ip_selection_prefers_global_unicast_over_private_and_skips_loopback_and_link_local() {
        let mixed: Vec<IpAddr> = vec![
            "127.0.0.1".parse().unwrap(),
            "169.254.12.34".parse().unwrap(),
            "10.0.0.8".parse().unwrap(),
            "100.64.5.9".parse().unwrap(),
            "203.0.114.42".parse().unwrap(),
            "::1".parse().unwrap(),
            "fe80::1234:5678".parse().unwrap(),
            "fd12:3456:789a::1".parse().unwrap(),
            "2606:4700:4700::1111".parse().unwrap(),
        ];
        let (v4, v6) = select_best_ips(&mixed);
        assert_eq!(v4, "203.0.114.42");
        assert_eq!(v6, "2606:4700:4700::1111");

        let private_only: Vec<IpAddr> = vec![
            "127.0.0.1".parse().unwrap(),
            "169.254.1.2".parse().unwrap(),
            "192.168.50.10".parse().unwrap(),
            "::1".parse().unwrap(),
            "fe80::abcd".parse().unwrap(),
            "fd00::99".parse().unwrap(),
        ];
        let (pv4, pv6) = select_best_ips(&private_only);
        assert_eq!(pv4, "192.168.50.10");
        assert_eq!(pv6, "fd00::99");
    }

    #[test]
    fn linux_proc_parsers_cover_cpu_stat_cpuinfo_os_release_virt_and_sockets() {
        let stat1 = "cpu  1000 100 300 8000 600 0 0 0 50 10\ncpu0 500 50 150 4000 300 0 0 0 0 0\n";
        let stat2 = "cpu  1300 100 500 8500 600 0 0 0 90 10\ncpu0 650 50 250 4250 300 0 0 0 0 0\n";
        let c1 = parse_proc_stat_cpu(stat1).expect("stat1");
        let c2 = parse_proc_stat_cpu(stat2).expect("stat2");
        // stat1: total=10000, idle=8600, busy=1400
        // stat2: total=11000, idle=9100, busy=1900 -> delta_busy=500, delta_total=1000 => 50.0%
        assert_eq!(c1, (1_400, 10_000));
        assert_eq!(c2, (1_900, 11_000));
        assert!((busy_percent(c1, c2) - 50.0).abs() < 0.01);
        assert_eq!(busy_percent(c2, c2), 0.0);

        let os_rel = "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.2 LTS\"\nID=ubuntu\n";
        assert_eq!(
            parse_os_release(os_rel).as_deref(),
            Some("Ubuntu 24.04.2 LTS")
        );

        let cpuinfo = "\
processor\t: 0
model name\t: AMD EPYC 9654   96-Core Processor
processor\t: 1
model name\t: AMD EPYC 9654   96-Core Processor
";
        let (cpu_name, cores) = parse_proc_cpuinfo(cpuinfo);
        assert_eq!(cpu_name, "AMD EPYC 9654 96-Core Processor");
        assert_eq!(cores, 2);

        assert_eq!(classify_virt_hint("QEMU Standard PC (Q35 + ICH9)"), Some("QEMU"));
        assert_eq!(classify_virt_hint("KVM"), Some("KVM"));
        assert_eq!(classify_virt_hint("VMware Virtual Platform"), Some("VMware"));
        assert_eq!(
            classify_virt_hint("Microsoft Corporation Virtual Machine"),
            Some("Hyper-V")
        );
        assert_eq!(
            classify_virt_hint("Amazon EC2 c7g.large"),
            Some("Amazon EC2")
        );

        assert_eq!(parse_proc_uptime("123456.78 234567.89\n"), 123_456);
        assert_eq!(
            parse_proc_loadavg("0.42 1.05 2.50 2/415 9876\n"),
            [0.42, 1.05, 2.50]
        );

        let proc_tcp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0 100 0
   1: 0A000005:01BB 01020304:C350 01 00000000:00000000 00:00000000 00000000     0        0 12346 1 0 100 0
";
        assert_eq!(count_proc_net_sockets(Cursor::new(proc_tcp)), 2);
    }
}
