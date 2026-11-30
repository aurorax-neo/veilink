use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use chrono::{DateTime, FixedOffset, Utc};
use parking_lot::Mutex;
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use crate::model::{Binding, ConnectEndpoint, LocalTLS, Mapping, Node, Snapshot};
use crate::{auth, config, dbbackup, tunnel};

pub const SCHEMA_VERSION: i64 = 6;
const MAX_TRAFFIC_ENTRIES: usize = 128;
const MAX_TRAFFIC_BYTE: u64 = (1u64 << 53) - 1;
const HEARTBEAT_PERSIST_INTERVAL: i64 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    Auth,
    Invalid(String),
    RegistrationClosed,
    Other(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Auth => write!(f, "unauthorized"),
            Self::Invalid(msg) => {
                if msg.is_empty() {
                    write!(f, "invalid request or conflicting resource")
                } else {
                    write!(f, "{msg}")
                }
            }
            Self::RegistrationClosed => write!(f, "registration is closed"),
            Self::Other(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Other(e.to_string())
    }
}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        Self::Other(e.to_string())
    }
}

impl From<anyhow::Error> for StoreError {
    fn from(e: anyhow::Error) -> Self {
        Self::Other(e.to_string())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SoftwareReport {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub software_version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub software_commit: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReportedNode {
    #[serde(flatten)]
    pub node: Node,
    #[serde(flatten)]
    pub software: SoftwareReport,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficBytes {
    pub up_bytes: u64,
    pub down_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficRow {
    pub mapping_id: String,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub reported_at: Option<DateTime<FixedOffset>>,
    pub has_transfer: bool,
}

#[derive(Debug, Clone, Default)]
struct TrafficNode {
    epoch: String,
    seq: u64,
    seen: HashSet<String>,
    totals: HashMap<String, TrafficBytes>,
    at: DateTime<FixedOffset>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MappingEndpointStatus {
    pub acknowledged: bool,
    pub reason: String,
    pub linked: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MappingStatus {
    pub server: MappingEndpointStatus,
    pub client: MappingEndpointStatus,
}

#[derive(Debug, Clone, Default)]
struct MappingAck {
    policy: String,
    failed: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Audit {
    pub at: i64,
    pub action: String,
    pub object: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    #[serde(rename = "Revision", alias = "revision", default)]
    revision: i64,
    #[serde(rename = "Nodes", alias = "nodes", default)]
    nodes: BTreeMap<String, Node>,
    #[serde(rename = "Bindings", alias = "bindings", default)]
    bindings: BTreeMap<String, Binding>,
    #[serde(rename = "Mappings", alias = "mappings", default)]
    mappings: BTreeMap<String, Mapping>,
    #[serde(
        rename = "Secrets",
        alias = "secrets",
        default,
        serialize_with = "serialize_secrets",
        deserialize_with = "deserialize_secrets"
    )]
    secrets: BTreeMap<String, Vec<u8>>,
    #[serde(
        rename = "ExportedFingerprints",
        alias = "exported_fingerprints",
        default,
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    exported_fingerprints: BTreeMap<String, String>,
}

fn serialize_secrets<S>(
    secrets: &BTreeMap<String, Vec<u8>>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let mut encoded = BTreeMap::new();
    for (k, v) in secrets {
        encoded.insert(
            k.clone(),
            base64::engine::general_purpose::STANDARD.encode(v),
        );
    }
    encoded.serialize(serializer)
}

fn deserialize_secrets<'de, D>(deserializer: D) -> Result<BTreeMap<String, Vec<u8>>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw: Option<BTreeMap<String, serde_json::Value>> = Option::deserialize(deserializer)?;
    let Some(map) = raw else {
        return Err(serde::de::Error::custom("incomplete persisted configuration"));
    };
    let mut out = BTreeMap::new();
    for (k, v) in map {
        match v {
            serde_json::Value::String(s) => {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(s.as_bytes())
                    .map_err(serde::de::Error::custom)?;
                out.insert(k, bytes);
            }
            serde_json::Value::Array(arr) => {
                let mut bytes = Vec::with_capacity(arr.len());
                for item in arr {
                    let b = item
                        .as_u64()
                        .and_then(|n| u8::try_from(n).ok())
                        .ok_or_else(|| serde::de::Error::custom("invalid byte array in secrets"))?;
                    bytes.push(b);
                }
                out.insert(k, bytes);
            }
            _ => return Err(serde::de::Error::custom("invalid secret value")),
        }
    }
    Ok(out)
}

struct StoreInner {
    db: Arc<Mutex<Connection>>,
    key: Vec<u8>,
    software: HashMap<String, SoftwareReport>,
    listeners: HashMap<u64, (String, mpsc::Sender<i64>)>,
    next_listener_id: u64,
    pending_refresh: HashSet<String>,
    refresh_waiting: HashSet<String>,
    heartbeat_tx: tokio::sync::broadcast::Sender<String>,
    traffic: HashMap<String, TrafficNode>,
    mapping_acks: HashMap<String, HashMap<String, MappingAck>>,
    links: HashMap<String, HashSet<String>>,
}

#[derive(Clone)]
pub struct Store {
    inner: Arc<Mutex<StoreInner>>,
    db: Arc<Mutex<Connection>>,
}

pub struct Subscription {
    store: Store,
    id: u64,
    pub rx: mpsc::Receiver<i64>,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let mut g = self.store.inner.lock();
        g.listeners.remove(&self.id);
    }
}

impl Store {
    pub fn open(path: &str, key_path: &str) -> Result<Self, StoreError> {
        if let Some(dir) = Path::new(path).parent() {
            if !dir.as_os_str().is_empty() {
                fs::create_dir_all(dir)?;
                set_dir_perm_0700(dir);
            }
        }
        if let Some(dir) = Path::new(key_path).parent() {
            if !dir.as_os_str().is_empty() {
                fs::create_dir_all(dir)?;
                set_dir_perm_0700(dir);
            }
        }
        let key = match fs::read(key_path) {
            Ok(k) => k,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Ok(meta) = fs::metadata(path) {
                    if meta.len() > 0 {
                        return Err(StoreError::Other(
                            "deployment key missing for an existing database; restore the original key before startup"
                                .to_string(),
                        ));
                    }
                }
                let mut new_key = vec![0u8; 32];
                rand::rng().fill_bytes(&mut new_key);
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(key_path)?;
                use std::io::Write;
                f.write_all(&new_key)?;
                f.sync_all()?;
                new_key
            }
            Err(e) => return Err(e.into()),
        };
        if key.len() != 32 {
            return Err(StoreError::Other(
                "deployment key must be 32 bytes".to_string(),
            ));
        }
        set_file_perm_0600(Path::new(key_path))?;
        {
            let _f = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .open(path)?;
        }
        set_file_perm_0600(Path::new(path))?;

        let mut conn = Connection::open(path)?;
        initialize_schema(&mut conn)?;
        migrate_previous_release(&mut conn, path, &key)?;
        conn.execute("UPDATE credentials SET expires=0 WHERE expires>0", [])?;

        let db = Arc::new(Mutex::new(conn));
        let (heartbeat_tx, _) = tokio::sync::broadcast::channel(128);
        Ok(Self {
            db: db.clone(),
            inner: Arc::new(Mutex::new(StoreInner {
                db,
                key,
                software: HashMap::new(),
                listeners: HashMap::new(),
                next_listener_id: 1,
                pending_refresh: HashSet::new(),
                refresh_waiting: HashSet::new(),
                heartbeat_tx,
                traffic: HashMap::new(),
                mapping_acks: HashMap::new(),
                links: HashMap::new(),
            })),
        })
    }

    pub fn open_existing(path: &str, key_path: &str) -> Result<Self, StoreError> {
        let meta = fs::metadata(path)?;
        if !meta.is_file() || meta.len() == 0 {
            return Err(StoreError::Invalid(String::new()));
        }
        let key = fs::read(key_path)?;
        if key.len() != 32 {
            return Err(StoreError::Invalid(String::new()));
        }
        let conn = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let version: i64 = conn
            .query_row("SELECT version FROM schema_version", [], |r| r.get(0))
            .map_err(|_| StoreError::Other("unsupported or missing database schema".to_string()))?;
        if version != SCHEMA_VERSION {
            return Err(StoreError::Other(
                "unsupported or missing database schema".to_string(),
            ));
        }
        conn.execute_batch("PRAGMA busy_timeout=5000;")?;
        let db = Arc::new(Mutex::new(conn));
        let (heartbeat_tx, _) = tokio::sync::broadcast::channel(128);
        Ok(Self {
            db: db.clone(),
            inner: Arc::new(Mutex::new(StoreInner {
                db,
                key,
                software: HashMap::new(),
                listeners: HashMap::new(),
                next_listener_id: 1,
                pending_refresh: HashSet::new(),
                refresh_waiting: HashSet::new(),
                heartbeat_tx,
                traffic: HashMap::new(),
                mapping_acks: HashMap::new(),
                links: HashMap::new(),
            })),
        })
    }

    pub fn db(&self) -> Arc<Mutex<Connection>> {
        self.db.clone()
    }

    pub fn subscribe(&self, node_id: &str) -> Subscription {
        let mut g = self.inner.lock();
        let id = g.next_listener_id;
        g.next_listener_id += 1;
        let (tx, rx) = mpsc::channel(1);
        g.listeners.insert(id, (node_id.to_string(), tx));
        Subscription {
            store: self.clone(),
            id,
            rx,
        }
    }

    pub fn take_pending_refresh(&self, node_id: &str) -> bool {
        let mut g = self.inner.lock();
        g.pending_refresh.remove(node_id)
    }

    pub fn subscribe_heartbeat(&self) -> tokio::sync::broadcast::Receiver<String> {
        let g = self.inner.lock();
        g.heartbeat_tx.subscribe()
    }

    pub fn has_active_listener(&self, id: &str) -> bool {
        let g = self.inner.lock();
        if let Ok(st) = load_from_conn(&g.db.lock()) {
            if st.nodes.get(id).is_some_and(|n| n.is_offline() || n.revoked) {
                return false;
            }
        }
        g.listeners.values().any(|(nid, _)| nid == id)
    }

    pub fn request_refresh(&self, id: &str) -> Result<bool, StoreError> {
        let mut g = self.inner.lock();
        let st = load_from_conn(&g.db.lock())?;
        let Some(n) = st.nodes.get(id) else {
            return Err(StoreError::Invalid(String::new()));
        };
        if n.revoked || n.is_offline() {
            return Err(StoreError::Invalid(String::new()));
        }
        let now = Utc::now().timestamp();
        let has_listener = g.listeners.values().any(|(nid, _)| nid == id);
        let recent_seen = n.last_seen > 0 && now + 10 >= n.last_seen && (now - n.last_seen) < 30;
        let connected = has_listener || recent_seen;
        g.pending_refresh.insert(id.to_string());
        g.refresh_waiting.insert(id.to_string());
        let mut affected = HashSet::new();
        affected.insert(id.to_string());
        notify_locked(&g.listeners, n.desired_revision, &affected);
        Ok(connected)
    }

    pub fn control_connected(&self, id: &str) -> bool {
        let g = self.inner.lock();
        let Ok(st) = load_from_conn(&g.db.lock()) else {
            return false;
        };
        let Some(n) = st.nodes.get(id) else {
            return false;
        };
        if n.revoked || n.is_offline() {
            return false;
        }
        if g.listeners.values().any(|(nid, _)| nid == id) {
            return true;
        }
        let now = Utc::now().timestamp();
        n.last_seen > 0 && now + 10 >= n.last_seen && (now - n.last_seen) < 30
    }

    pub fn find_node_by_name(&self, name: &str) -> Result<Option<Node>, StoreError> {
        let g = self.inner.lock();
        let st = load_from_conn(&g.db.lock())?;
        Ok(st.nodes.values().find(|n| n.name == name).cloned())
    }

    pub fn nodes(&self) -> Result<Vec<Node>, StoreError> {
        let g = self.inner.lock();
        let st = load_from_conn(&g.db.lock())?;
        let mut out: Vec<Node> = st.nodes.into_values().collect();
        out.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    pub fn reported_nodes(&self) -> Result<Vec<ReportedNode>, StoreError> {
        let g = self.inner.lock();
        let st = load_from_conn(&g.db.lock())?;
        let mut out: Vec<ReportedNode> = st
            .nodes
            .into_values()
            .map(|n| {
                let sw = g.software.get(&n.id).cloned().unwrap_or_default();
                ReportedNode {
                    node: n,
                    software: sw,
                }
            })
            .collect();
        out.sort_by(|a, b| {
            a.node
                .name
                .cmp(&b.node.name)
                .then_with(|| a.node.id.cmp(&b.node.id))
        });
        Ok(out)
    }

    pub fn save_node(&self, n: Node) -> Result<Node, StoreError> {
        self.save_node_internal(n, false)
    }

    pub fn ensure_embedded_node(&self, mut seed: Node) -> Result<Node, StoreError> {
        if seed.role != "server" {
            return Err(StoreError::Invalid(String::new()));
        }
        {
            let g = self.inner.lock();
            let st = load_from_conn(&g.db.lock())?;
            let mut existing: Option<Node> = None;
            for candidate in st.nodes.values() {
                if candidate.embedded {
                    if existing.is_some() {
                        return Err(StoreError::Invalid(String::new()));
                    }
                    existing = Some(candidate.clone());
                }
            }
            if let Some(ex) = existing {
                if ex.role != "server" || ex.revoked {
                    return Err(StoreError::Invalid(String::new()));
                }
                return Ok(ex);
            }
        }
        seed.id.clear();
        self.save_node_internal(seed, true)
    }

    fn save_node_internal(&self, mut n: Node, embedded: bool) -> Result<Node, StoreError> {
        if n.id.is_empty() {
            n.id = auth::token();
        }
        let action_id = n.id.clone();
        let mut saved_node = n.clone();
        let mut purge_control_auth = false;
        let purge_node_id = n.id.clone();
        self.mutate_with(
            "node.save",
            &action_id,
            |st, _key| {
                if embedded {
                    let mut existing: Option<Node> = None;
                    for candidate in st.nodes.values() {
                        if candidate.embedded {
                            if existing.is_some() {
                                return Err(StoreError::Invalid(String::new()));
                            }
                            existing = Some(candidate.clone());
                        }
                    }
                    if let Some(ex) = existing {
                        if ex.role != "server" || ex.revoked {
                            return Err(StoreError::Invalid(String::new()));
                        }
                        n = ex;
                    }
                }
                let was_embedded = st.nodes.get(&n.id).map(|o| o.embedded).unwrap_or(false);
                if !embedded && n.embedded && !was_embedded {
                    return Err(StoreError::Invalid(String::new()));
                }
                let normalized_mode = match n.mode.trim() {
                    "" | "online" => String::new(),
                    "offline" => "offline".to_string(),
                    _ => return Err(StoreError::Invalid(String::new())),
                };
                if (embedded || was_embedded) && normalized_mode == "offline" {
                    return Err(StoreError::Invalid(String::new()));
                }
                n.mode = normalized_mode;
                n.embedded = embedded;
                n.address = config::normalize_ip_host(&n.address);
                if !n.tunnel.listen_host.trim().is_empty() {
                    n.tunnel.listen_host = config::normalize_ip_host(&n.tunnel.listen_host);
                } else {
                    n.tunnel.listen_host.clear();
                }
                for ep in &mut n.connect_endpoints {
                    ep.host = config::normalize_ip_host(&ep.host);
                }
                if n.role == "client"
                    && (n.tunnel != LocalTLS::default() || n.client_tunnel.is_some())
                {
                    return Err(StoreError::Invalid(String::new()));
                }
                validate_tunnel(&n.role, &n.tunnel)?;
                if n.name.is_empty()
                    || n.name.len() > 128
                    || (n.role != "server" && n.role != "client")
                {
                    return Err(StoreError::Invalid(String::new()));
                }
                if n.role == "server" {
                    if !host_ok(&n.address)
                        || !(1..=65535).contains(&n.port)
                        || validate_connect_endpoints(&n).is_err()
                    {
                        return Err(StoreError::Invalid(String::new()));
                    }
                    n.connect_endpoints = connect_endpoints(&n);
                }
                if let Some(old) = st.nodes.get(&n.id).cloned() {
                    if old.role != n.role || old.revoked {
                        return Err(StoreError::Invalid(String::new()));
                    }
                    n.embedded = old.embedded || embedded;
                    n.disabled = old.disabled;
                    match (old.is_offline(), n.is_offline()) {
                        (true, true) => {
                            n.applied_revision = 0;
                            n.last_seen = 0;
                            n.error.clear();
                            n.exported_revision = old.exported_revision;
                        }
                        (false, true) => {
                            n.applied_revision = 0;
                            n.last_seen = 0;
                            n.error.clear();
                            n.exported_revision = 0;
                            st.exported_fingerprints.remove(&n.id);
                            purge_control_auth = true;
                        }
                        (true, false) => {
                            n.applied_revision = 0;
                            n.last_seen = 0;
                            n.error.clear();
                            n.exported_revision = 0;
                            st.exported_fingerprints.remove(&n.id);
                        }
                        (false, false) => {
                            n.applied_revision = old.applied_revision;
                            n.last_seen = old.last_seen;
                            n.error = old.error.clone();
                            n.exported_revision = 0;
                            st.exported_fingerprints.remove(&n.id);
                        }
                    }
                } else {
                    n.applied_revision = 0;
                    n.last_seen = 0;
                    n.error.clear();
                    n.exported_revision = 0;
                    st.exported_fingerprints.remove(&n.id);
                    if n.is_offline() {
                        purge_control_auth = true;
                    }
                }
                if purge_control_auth {
                    st.secrets.remove(&enrollment_credential_key(&n.id));
                    st.secrets.remove(&enrollment_token_key(&n.id));
                }
                if n.role == "server" {
                    if !n.tunnel.reality.private_key.is_empty() {
                        let public =
                            crate::model::derive_x25519_public(&n.tunnel.reality.private_key);
                        if !n.tunnel.reality.public_key.is_empty()
                            && n.tunnel.reality.public_key != public
                        {
                            return Err(StoreError::Invalid(String::new()));
                        }
                        n.tunnel.reality.public_key = public;
                    }
                    let paired = client_template(&n)?;
                    n.client_tunnel = paired;
                }
                n.revoked = false;
                st.nodes.insert(n.id.clone(), n.clone());
                validate_state(st)?;
                saved_node = st.nodes.get(&n.id).cloned().unwrap_or(n.clone());
                Ok(())
            },
            Some(Box::new(move |tx: &Transaction| {
                let raw: Vec<u8> =
                    tx.query_row("SELECT data FROM config WHERE id=1", [], |r| r.get(0))?;
                if let Ok(cur_st) = serde_json::from_slice::<State>(&raw) {
                    if cur_st
                        .nodes
                        .get(&purge_node_id)
                        .is_some_and(|cur| cur.is_offline())
                    {
                        tx.execute(
                            "DELETE FROM credentials WHERE node=?1",
                            params![&purge_node_id],
                        )?;
                        tx.execute(
                            "DELETE FROM enroll WHERE node=?1",
                            params![&purge_node_id],
                        )?;
                    }
                }
                Ok(())
            })),
        )?;
        let mut g = self.inner.lock();
        let st = load_from_conn(&g.db.lock())?;
        let final_node = st.nodes.get(&saved_node.id).cloned().unwrap_or(saved_node);
        if final_node.is_offline() {
            let nid = final_node.id.clone();
            g.software.remove(&nid);
            g.links.remove(&nid);
            g.traffic.remove(&nid);
            g.pending_refresh.remove(&nid);
            g.refresh_waiting.remove(&nid);
            g.listeners.retain(|_, (lid, _)| lid != &nid);
            for endpoints in g.mapping_acks.values_mut() {
                endpoints.remove(&nid);
            }
        }
        Ok(final_node)
    }

    pub fn set_node_disabled(&self, id: &str, disabled: bool) -> Result<(), StoreError> {
        {
            let g = self.inner.lock();
            let st = load_from_conn(&g.db.lock())?;
            let Some(n) = st.nodes.get(id) else {
                return Err(StoreError::Invalid(String::new()));
            };
            if n.revoked {
                return Err(StoreError::Invalid(String::new()));
            }
            if n.disabled == disabled {
                return Ok(());
            }
        }
        self.mutate("node.disable", id, |st, _key| {
            let Some(mut n) = st.nodes.get(id).cloned() else {
                return Err(StoreError::Invalid(String::new()));
            };
            if n.revoked {
                return Err(StoreError::Invalid(String::new()));
            }
            n.disabled = disabled;
            st.nodes.insert(id.to_string(), n);
            Ok(())
        })
    }

    pub fn remove_node(&self, id: &str, remove: bool) -> Result<(), StoreError> {
        let res = self.mutate_with(
            "node.revoke",
            id,
            |st, _key| {
                let Some(mut n) = st.nodes.get(id).cloned() else {
                    return Err(StoreError::Invalid(String::new()));
                };
                if n.embedded {
                    return Err(StoreError::Invalid(String::new()));
                }
                n.revoked = true;
                st.nodes.insert(id.to_string(), n);
                if remove {
                    st.nodes.remove(id);
                    let bids: Vec<String> = st
                        .bindings
                        .iter()
                        .filter(|(_, b)| b.server_id == id || b.client_id == id)
                        .map(|(bid, _)| bid.clone())
                        .collect();
                    for bid in bids {
                        remove_binding(st, &bid);
                    }
                }
                st.secrets.remove(&enrollment_credential_key(id));
                st.secrets.remove(&enrollment_token_key(id));
                st.exported_fingerprints.remove(id);
                Ok(())
            },
            Some(Box::new(|tx: &Transaction| {
                tx.execute("DELETE FROM credentials WHERE node=?1", params![id])?;
                tx.execute("DELETE FROM enroll WHERE node=?1", params![id])?;
                Ok(())
            })),
        );
        if res.is_ok() {
            let mut g = self.inner.lock();
            g.software.remove(id);
            if remove {
                g.links.remove(id);
                g.traffic.remove(id);
                g.pending_refresh.remove(id);
                g.refresh_waiting.remove(id);
            }
        }
        res
    }

    pub fn revoke_enroll_token(&self, id: &str) -> Result<(), StoreError> {
        let g = self.inner.lock();
        let mut conn = g.db.lock();
        let tx = conn.transaction()?;
        let raw: Vec<u8> = tx.query_row("SELECT data FROM config WHERE id=1", [], |r| r.get(0))?;
        let mut st: State =
            serde_json::from_slice(&raw).map_err(|e| StoreError::Other(e.to_string()))?;
        let is_embedded = st.nodes.get(id).is_some_and(|n| n.embedded);
        let removed_secret = st.secrets.remove(&enrollment_token_key(id)).is_some();
        if removed_secret {
            let body = serde_json::to_vec(&st).map_err(|e| StoreError::Other(e.to_string()))?;
            tx.execute("UPDATE config SET data=?1 WHERE id=1", params![&body])?;
        }
        let deleted_rows = tx.execute("DELETE FROM enroll WHERE node=?1", params![id])?;
        if !is_embedded && (removed_secret || deleted_rows > 0) {
            insert_audit(&tx, Utc::now().timestamp(), "node.enroll.revoke", id)?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn ensure_embedded_credential(&self, id: &str) -> Result<String, StoreError> {
        let g = self.inner.lock();
        let mut conn = g.db.lock();
        let tx = conn.transaction()?;
        let raw: Vec<u8> = tx.query_row("SELECT data FROM config WHERE id=1", [], |r| r.get(0))?;
        let mut st: State =
            serde_json::from_slice(&raw).map_err(|e| StoreError::Other(e.to_string()))?;
        let Some(n) = st.nodes.get(id) else {
            return Err(StoreError::Invalid(String::new()));
        };
        if !n.embedded || n.revoked || n.is_offline() || n.role != "server" {
            return Err(StoreError::Invalid(String::new()));
        }
        let existing_cred: Option<(String, i64)> = tx
            .query_row(
                "SELECT hash,expires FROM credentials WHERE node=?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let mut reused = None;
        if let Some((cred_hash, _)) = existing_cred {
            if let Some(sealed) = st.secrets.get(&enrollment_credential_key(id)) {
                if let Ok(opened) = auth::open(&g.key, sealed) {
                    if auth::hash(&opened) == cred_hash {
                        reused = Some(opened);
                    }
                }
            }
        }
        // Clean up any leftover enrollment token from older versions silently without audit noise
        let had_stale_token = st.secrets.remove(&enrollment_token_key(id)).is_some();
        let _ = tx.execute("DELETE FROM enroll WHERE node=?1", params![id])?;
        if let Some(cred) = reused {
            if had_stale_token {
                let body = serde_json::to_vec(&st).map_err(|e| StoreError::Other(e.to_string()))?;
                tx.execute("UPDATE config SET data=?1 WHERE id=1", params![&body])?;
            }
            tx.commit()?;
            Ok(cred)
        } else {
            let cred = auth::token();
            let sealed = auth::seal(&g.key, &cred)?;
            st.secrets.insert(enrollment_credential_key(id), sealed);
            tx.execute(
                "INSERT OR REPLACE INTO credentials(node,hash,expires) VALUES(?1,?2,0)",
                params![id, auth::hash(&cred)],
            )?;
            let body = serde_json::to_vec(&st).map_err(|e| StoreError::Other(e.to_string()))?;
            tx.execute("UPDATE config SET data=?1 WHERE id=1", params![&body])?;
            tx.commit()?;
            Ok(cred)
        }
    }

    pub fn enroll_token(&self, id: &str, ttl: Duration) -> Result<String, StoreError> {
        let g = self.inner.lock();
        let mut conn = g.db.lock();
        let tx = conn.transaction()?;
        let raw: Vec<u8> = tx.query_row("SELECT data FROM config WHERE id=1", [], |r| r.get(0))?;
        let mut st: State =
            serde_json::from_slice(&raw).map_err(|e| StoreError::Other(e.to_string()))?;
        let Some(n) = st.nodes.get(id) else {
            return Err(StoreError::Invalid(String::new()));
        };
        if n.revoked || n.is_offline() || ttl.is_zero() || ttl > Duration::from_secs(7 * 86400) {
            return Err(StoreError::Invalid(String::new()));
        }
        let now = Utc::now().timestamp();
        let expires = i64::MAX;
        let existing_hash: Option<String> = tx
            .query_row(
                "SELECT hash FROM enroll WHERE node=?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        let mut reused = None;
        if let Some(sealed) = st.secrets.get(&enrollment_token_key(id)) {
            if let Ok(opened) = auth::open(&g.key, sealed) {
                if existing_hash.as_deref() == Some(&auth::hash(&opened)) {
                    reused = Some(opened);
                }
            }
        }
        let tok = if let Some(tok) = reused {
            tx.execute(
                "UPDATE enroll SET expires=?2 WHERE node=?1",
                params![id, expires],
            )?;
            tok
        } else {
            let tok = auth::token();
            let sealed = auth::seal(&g.key, &tok)?;
            st.secrets.insert(enrollment_token_key(id), sealed);
            let body = serde_json::to_vec(&st).map_err(|e| StoreError::Other(e.to_string()))?;
            tx.execute("UPDATE config SET data=?1 WHERE id=1", params![&body])?;
            tx.execute(
                "INSERT OR REPLACE INTO enroll VALUES(?1,?2,?3)",
                params![id, auth::hash(&tok), expires],
            )?;
            tok
        };
        insert_audit(&tx, now, "node.enroll.token", id)?;
        tx.commit()?;
        Ok(tok)
    }

    pub fn reset_credential(&self, id: &str) -> Result<(), StoreError> {
        self.rotate_credential(id, None).map(|_| ())
    }

    pub fn reset_credential_and_enroll(
        &self,
        id: &str,
        ttl: Duration,
    ) -> Result<String, StoreError> {
        if ttl.is_zero() || ttl > Duration::from_secs(7 * 86400) {
            return Err(StoreError::Invalid(String::new()));
        }
        self.rotate_credential(id, Some(ttl))
    }

    fn rotate_credential(&self, id: &str, ttl: Option<Duration>) -> Result<String, StoreError> {
        let g = self.inner.lock();
        let mut conn = g.db.lock();
        let mut st = load_from_conn(&conn)?;
        let Some(n) = st.nodes.get(id) else {
            return Err(StoreError::Invalid(String::new()));
        };
        if n.embedded || n.revoked || n.is_offline() {
            return Err(StoreError::Invalid(String::new()));
        }
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM credentials WHERE node=?1", params![id])?;
        tx.execute("DELETE FROM enroll WHERE node=?1", params![id])?;
        st.secrets.remove(&enrollment_credential_key(id));
        st.secrets.remove(&enrollment_token_key(id));
        let mut tok = String::new();
        let now = Utc::now().timestamp();
        if ttl.is_some() {
            tok = auth::token();
            let sealed = auth::seal(&g.key, &tok)?;
            st.secrets.insert(enrollment_token_key(id), sealed);
            tx.execute(
                "INSERT OR REPLACE INTO enroll VALUES(?1,?2,?3)",
                params![id, auth::hash(&tok), i64::MAX],
            )?;
        }
        let body = serde_json::to_vec(&st).map_err(|e| StoreError::Other(e.to_string()))?;
        tx.execute("UPDATE config SET data=?1 WHERE id=1", params![&body])?;
        insert_audit(&tx, now, "node.credential.reset", id)?;
        tx.commit()?;
        Ok(tok)
    }

    pub fn enroll(&self, id: &str, token: &str) -> Result<String, StoreError> {
        let g = self.inner.lock();
        let mut conn = g.db.lock();
        let tx = conn.transaction()?;
        let token_hash = auth::hash(token);
        let enroll_count = tx.execute(
            "UPDATE enroll SET hash=hash WHERE node=?1 AND hash=?2",
            params![id, &token_hash],
        )?;
        let cred_count = if enroll_count != 1 {
            tx.execute(
                "UPDATE credentials SET hash=hash WHERE node=?1 AND hash=?2",
                params![id, &token_hash],
            )?
        } else {
            0
        };
        if enroll_count != 1 && cred_count != 1 {
            return Err(StoreError::Auth);
        }
        let raw: Vec<u8> = tx.query_row("SELECT data FROM config WHERE id=1", [], |r| r.get(0))?;
        let mut st: State =
            serde_json::from_slice(&raw).map_err(|e| StoreError::Other(e.to_string()))?;
        let Some(n) = st.nodes.get(id) else {
            return Err(StoreError::Auth);
        };
        if n.revoked || n.is_offline() {
            return Err(StoreError::Auth);
        }
        let existing_cred: Option<(String, i64)> = tx
            .query_row(
                "SELECT hash,expires FROM credentials WHERE node=?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((cred_hash, _)) = existing_cred {
            let Some(sealed) = st.secrets.get(&enrollment_credential_key(id)) else {
                return Err(StoreError::Other(
                    "existing credential is hash-only; reusable enrollment cannot replace an active credential"
                        .to_string(),
                ));
            };
            let credential = auth::open(&g.key, sealed).map_err(|_| StoreError::Auth)?;
            if auth::hash(&credential) != cred_hash {
                return Err(StoreError::Auth);
            }
            tx.commit()?;
            return Ok(credential);
        }
        let credential = auth::token();
        let sealed = auth::seal(&g.key, &credential)?;
        st.secrets.insert(enrollment_credential_key(id), sealed);
        tx.execute(
            "INSERT OR REPLACE INTO credentials(node,hash,expires) VALUES(?1,?2,0)",
            params![id, auth::hash(&credential)],
        )?;
        let body = serde_json::to_vec(&st).map_err(|e| StoreError::Other(e.to_string()))?;
        tx.execute("UPDATE config SET data=?1 WHERE id=1", params![&body])?;
        tx.commit()?;
        Ok(credential)
    }

    pub fn ensure_credential_and_snapshot(
        &self,
        id: &str,
    ) -> Result<(String, Snapshot), StoreError> {
        let credential = {
            let g = self.inner.lock();
            let mut conn = g.db.lock();
            let tx = conn.transaction()?;
            let raw: Vec<u8> =
                tx.query_row("SELECT data FROM config WHERE id=1", [], |r| r.get(0))?;
            let mut st: State =
                serde_json::from_slice(&raw).map_err(|e| StoreError::Other(e.to_string()))?;
            let Some(n) = st.nodes.get(id) else {
                return Err(StoreError::Invalid(String::new()));
            };
            if n.revoked || n.embedded || n.is_offline() || (n.role != "server" && n.role != "client") {
                return Err(StoreError::Invalid(String::new()));
            }
            let existing_cred: Option<(String, i64)> = tx
                .query_row(
                    "SELECT hash,expires FROM credentials WHERE node=?1",
                    params![id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let mut reused = None;
            if let Some((cred_hash, _)) = existing_cred {
                if let Some(sealed) = st.secrets.get(&enrollment_credential_key(id)) {
                    if let Ok(opened) = auth::open(&g.key, sealed) {
                        if auth::hash(&opened) == cred_hash {
                            reused = Some(opened);
                        }
                    }
                }
            }
            if let Some(cred) = reused {
                tx.commit()?;
                cred
            } else {
                let cred = auth::token();
                let sealed = auth::seal(&g.key, &cred)?;
                st.secrets.insert(enrollment_credential_key(id), sealed);
                tx.execute(
                    "INSERT OR REPLACE INTO credentials(node,hash,expires) VALUES(?1,?2,0)",
                    params![id, auth::hash(&cred)],
                )?;
                let body =
                    serde_json::to_vec(&st).map_err(|e| StoreError::Other(e.to_string()))?;
                tx.execute("UPDATE config SET data=?1 WHERE id=1", params![&body])?;
                tx.commit()?;
                cred
            }
        };
        let snap = self.snapshot(id, &credential)?;
        Ok((credential, snap))
    }

    pub fn snapshot(&self, id: &str, credential: &str) -> Result<Snapshot, StoreError> {
        let g = self.inner.lock();
        let conn = g.db.lock();
        let st = load_from_conn(&conn)?;
        if !authorized(&conn, &st, id, credential) {
            return Err(StoreError::Auth);
        }
        build_snapshot_from_state(&st, &g.key, id)
    }

    pub fn export_offline_snapshot(&self, id: &str) -> Result<(Snapshot, bool), StoreError> {
        let g = self.inner.lock();
        let mut conn = g.db.lock();
        let mut st = load_from_conn(&conn)?;
        let Some(mut n) = st.nodes.get(id).cloned() else {
            return Err(StoreError::Invalid(String::new()));
        };
        if n.revoked || n.embedded || !n.is_offline() || (n.role != "server" && n.role != "client") {
            return Err(StoreError::Invalid(String::new()));
        }
        if n.desired_revision <= 0 {
            st.revision = st.revision.max(0) + 1;
            n.desired_revision = st.revision;
        }
        let rev_changed = n.exported_revision != n.desired_revision;
        let fp = offline_snapshot_fingerprint(&st, &g.key, id);
        let fp_changed = fp
            .as_ref()
            .is_some_and(|h| st.exported_fingerprints.get(id) != Some(h));
        if rev_changed || fp_changed {
            n.exported_revision = n.desired_revision;
            st.nodes.insert(id.to_string(), n);
            if let Some(h) = fp {
                st.exported_fingerprints.insert(id.to_string(), h);
            }
            let body = serde_json::to_vec(&st).map_err(|e| StoreError::Other(e.to_string()))?;
            let tx = conn.transaction()?;
            tx.execute("UPDATE config SET data=?1 WHERE id=1", params![&body])?;
            if rev_changed {
                insert_audit(&tx, Utc::now().timestamp(), "node.offline.export", id)?;
            }
            tx.commit()?;
        }
        let snap = build_snapshot_from_state(&st, &g.key, id)?;
        Ok((snap, rev_changed))
    }

    pub fn heartbeat(
        &self,
        id: &str,
        credential: &str,
        applied: i64,
        failed: bool,
    ) -> Result<i64, StoreError> {
        self.heartbeat_software(id, credential, applied, failed, SoftwareReport::default())
    }

    pub fn heartbeat_software(
        &self,
        id: &str,
        credential: &str,
        applied: i64,
        failed: bool,
        software: SoftwareReport,
    ) -> Result<i64, StoreError> {
        self.heartbeat_software_with_change(id, credential, applied, failed, software)
            .map(|(desired, _)| desired)
    }

    pub fn heartbeat_software_with_change(
        &self,
        id: &str,
        credential: &str,
        applied: i64,
        failed: bool,
        software: SoftwareReport,
    ) -> Result<(i64, bool), StoreError> {
        let mut g = self.inner.lock();
        let mut st = {
            let conn = g.db.lock();
            let st = load_from_conn(&conn)?;
            if !authorized(&conn, &st, id, credential) {
                return Err(StoreError::Auth);
            }
            st
        };
        if !valid_software_label(&software.software_version)
            || !valid_software_label(&software.software_commit)
        {
            return Err(StoreError::Invalid(String::new()));
        }
        let mut n = st
            .nodes
            .get(id)
            .cloned()
            .ok_or_else(|| StoreError::Auth)?;
        if applied < 0 || applied > n.desired_revision {
            return Err(StoreError::Invalid(String::new()));
        }
        let refreshed = g.refresh_waiting.remove(id);
        let now = Utc::now().timestamp();
        let error = if failed {
            "runtime configuration application failed".to_string()
        } else {
            String::new()
        };
        let came_online = n.last_seen <= 0 || now - n.last_seen >= 90;
        let software_changed = g.software.get(id) != Some(&software);
        let state_changed = refreshed
            || came_online
            || n.applied_revision != applied
            || n.error != error
            || software_changed;
        // Skip rewriting the whole state when nothing but a fresh last_seen changed;
        // the debounce stays well inside the 30s/90s online windows.
        let unchanged = !refreshed
            && n.applied_revision == applied
            && n.error == error
            && n.last_seen > 0
            && now >= n.last_seen
            && now - n.last_seen < HEARTBEAT_PERSIST_INTERVAL;
        n.applied_revision = applied;
        n.last_seen = now;
        n.error = error;
        let desired = n.desired_revision;
        st.nodes.insert(id.to_string(), n);
        if !unchanged {
            let body = serde_json::to_vec(&st).map_err(|e| StoreError::Other(e.to_string()))?;
            let conn = g.db.lock();
            conn.execute("UPDATE config SET data=?1 WHERE id=1", params![&body])?;
        }
        g.software.insert(id.to_string(), software);
        for (mid, m) in &st.mappings {
            if !m.enabled || (id != m.server_id && id != m.client_id) {
                continue;
            }
            let policy = mapping_policy(&st, m);
            let entry = g.mapping_acks.entry(mid.clone()).or_default();
            let old = entry.get(id).cloned().unwrap_or_default();
            if !failed && applied == desired {
                entry.insert(
                    id.to_string(),
                    MappingAck {
                        policy,
                        failed: false,
                    },
                );
            } else if failed && old.policy != policy {
                entry.insert(
                    id.to_string(),
                    MappingAck {
                        policy,
                        failed: true,
                    },
                );
            }
        }
        let _ = g.heartbeat_tx.send(id.to_string());
        Ok((desired, state_changed))
    }

    pub fn report_links(
        &self,
        id: &str,
        credential: &str,
        bindings: &[String],
    ) -> Result<(), StoreError> {
        self.report_links_with_change(id, credential, bindings)
            .map(|_| ())
    }

    pub fn report_links_with_change(
        &self,
        id: &str,
        credential: &str,
        bindings: &[String],
    ) -> Result<bool, StoreError> {
        let slice = if bindings.len() > 64 {
            &bindings[..64]
        } else {
            bindings
        };
        let mut g = self.inner.lock();
        let st = {
            let conn = g.db.lock();
            let st = load_from_conn(&conn)?;
            if !authorized(&conn, &st, id, credential) {
                return Err(StoreError::Auth);
            }
            st
        };
        let allowed: HashSet<String> = st
            .bindings
            .values()
            .filter(|b| b.server_id == id || b.client_id == id)
            .map(|b| b.id.clone())
            .collect();
        let mut next = HashSet::new();
        for bid in slice {
            if !bid.is_empty() && bid.len() <= 80 && allowed.contains(bid) {
                next.insert(bid.clone());
            }
        }
        let prev = g.links.insert(id.to_string(), next.clone());
        Ok(prev.as_ref() != Some(&next))
    }

    pub fn report_traffic(
        &self,
        id: &str,
        credential: &str,
        epoch: &str,
        seq: u64,
        totals: HashMap<String, TrafficBytes>,
    ) -> Result<(), StoreError> {
        self.report_traffic_with_change(id, credential, epoch, seq, totals)
            .map(|_| ())
    }

    pub fn report_traffic_with_change(
        &self,
        id: &str,
        credential: &str,
        epoch: &str,
        seq: u64,
        totals: HashMap<String, TrafficBytes>,
    ) -> Result<bool, StoreError> {
        let mut g = self.inner.lock();
        let st = {
            let conn = g.db.lock();
            let st = load_from_conn(&conn)?;
            if !authorized(&conn, &st, id, credential) {
                return Err(StoreError::Auth);
            }
            st
        };
        let Some(node) = st.nodes.get(id) else {
            return Err(StoreError::Invalid(String::new()));
        };
        if node.role != "server"
            || epoch.len() != 32
            || seq == 0
            || totals.len() > MAX_TRAFFIC_ENTRIES
            || !epoch
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return Err(StoreError::Invalid(String::new()));
        }
        for (mid, v) in &totals {
            let Some(m) = st.mappings.get(mid) else {
                return Err(StoreError::Invalid(String::new()));
            };
            if !m.enabled
                || m.server_id != id
                || v.up_bytes > MAX_TRAFFIC_BYTE
                || v.down_bytes > MAX_TRAFFIC_BYTE
                || v.up_bytes.saturating_add(v.down_bytes) == 0
            {
                return Err(StoreError::Invalid(String::new()));
            }
        }
        let mut prev = g.traffic.get(id).cloned().unwrap_or_default();
        if prev.seen.contains(epoch) && prev.epoch != epoch {
            return Err(StoreError::Invalid(String::new()));
        }
        if prev.epoch == epoch {
            if seq <= prev.seq {
                return Err(StoreError::Invalid(String::new()));
            }
            for (mid, v) in &totals {
                let old = prev.totals.get(mid).copied().unwrap_or_default();
                if v.up_bytes < old.up_bytes || v.down_bytes < old.down_bytes {
                    return Err(StoreError::Invalid(String::new()));
                }
            }
            for mid in prev.totals.keys() {
                if !totals.contains_key(mid) {
                    if let Some(m) = st.mappings.get(mid) {
                        if m.enabled && m.server_id == id {
                            return Err(StoreError::Invalid(String::new()));
                        }
                    }
                }
            }
        }
        if prev.seen.len() >= 32 {
            let keep = prev.epoch.clone();
            prev.seen.clear();
            if !keep.is_empty() {
                prev.seen.insert(keep);
            }
        }
        let changed = prev.totals != totals;
        prev.seen.insert(epoch.to_string());
        prev.epoch = epoch.to_string();
        prev.seq = seq;
        prev.totals = totals;
        prev.at = Utc::now().with_timezone(&crate::auth::shanghai_tz());
        g.traffic.insert(id.to_string(), prev);
        Ok(changed)
    }

    pub fn traffic_rows(&self) -> Result<Vec<TrafficRow>, StoreError> {
        let g = self.inner.lock();
        let st = load_from_conn(&g.db.lock())?;
        let mut rows = Vec::with_capacity(st.mappings.len());
        for m in st.mappings.values() {
            if !m.enabled {
                continue;
            }
            let mut row = TrafficRow {
                mapping_id: m.id.clone(),
                ..Default::default()
            };
            let revoked = st
                .nodes
                .get(&m.server_id)
                .map(|n| n.revoked)
                .unwrap_or(true);
            if !revoked {
                if let Some(report) = g.traffic.get(&m.server_id) {
                    if let Some(v) = report.totals.get(&m.id) {
                        row.up_bytes = v.up_bytes;
                        row.down_bytes = v.down_bytes;
                        row.reported_at = Some(report.at);
                        row.has_transfer = v.up_bytes > 0 || v.down_bytes > 0;
                    }
                }
            }
            rows.push(row);
        }
        rows.sort_by(|a, b| a.mapping_id.cmp(&b.mapping_id));
        Ok(rows)
    }

    pub fn mappings(&self) -> Result<Vec<Mapping>, StoreError> {
        let g = self.inner.lock();
        let st = load_from_conn(&g.db.lock())?;
        let mut out: Vec<Mapping> = st.mappings.into_values().collect();
        out.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    pub fn mapping_statuses(&self) -> Result<BTreeMap<String, MappingStatus>, StoreError> {
        let g = self.inner.lock();
        let st = load_from_conn(&g.db.lock())?;
        let mut out = BTreeMap::new();
        let now = Utc::now().timestamp();
        for (id, m) in &st.mappings {
            let policy = mapping_policy(&st, m);
            let online_binding_linked = |node_id: &str| -> bool {
                let Some(n) = st.nodes.get(node_id) else {
                    return false;
                };
                if n.revoked || n.disabled || n.is_offline() || n.last_seen <= 0 || now - n.last_seen >= 90 {
                    return false;
                }
                g.links
                    .get(node_id)
                    .is_some_and(|links| links.contains(&m.binding_id))
            };
            let endpoint = |node_id: &str, peer_id: &str| -> MappingEndpointStatus {
                let mut status = MappingEndpointStatus {
                    acknowledged: false,
                    reason: "unknown".to_string(),
                    linked: false,
                };
                let Some(n) = st.nodes.get(node_id) else {
                    status.reason = "node_unavailable".to_string();
                    return status;
                };
                if n.revoked {
                    status.reason = "node_unavailable".to_string();
                    return status;
                }
                if n.is_offline() {
                    if !n.disabled && m.enabled {
                        status.linked = online_binding_linked(peer_id);
                    }
                    if !m.enabled || n.disabled {
                        status.reason = "disabled".to_string();
                        return status;
                    }
                    if n.desired_revision > 0 && n.exported_revision >= n.desired_revision {
                        status.acknowledged = true;
                        status.reason = "offline_exported".to_string();
                    } else {
                        status.acknowledged = false;
                        status.reason = "offline_export_pending".to_string();
                    }
                    return status;
                }
                if online_binding_linked(node_id) {
                    status.linked = true;
                }
                if !m.enabled || n.disabled {
                    status.reason = "disabled".to_string();
                    return status;
                }
                let Some(ack) = g.mapping_acks.get(id).and_then(|acks| acks.get(node_id)) else {
                    return status;
                };
                if ack.policy != policy {
                    return status;
                };
                if ack.failed {
                    status.reason = "apply_failed".to_string();
                    return status;
                }
                status.acknowledged = true;
                status.reason = "acknowledged".to_string();
                status
            };
            out.insert(
                id.clone(),
                MappingStatus {
                    server: endpoint(&m.server_id, &m.client_id),
                    client: endpoint(&m.client_id, &m.server_id),
                },
            );
        }
        Ok(out)
    }

    pub fn save_mapping(&self, mut m: Mapping) -> Result<Mapping, StoreError> {
        m.listen_host = config::normalize_ip_host(&m.listen_host);
        m.target_host = config::normalize_ip_host(&m.target_host);
        m.bandwidth_limit = m.bandwidth_limit.trim().to_string();
        if let Ok(0) = crate::model::bandwidth_bytes(&m.bandwidth_limit) {
            m.bandwidth_limit.clear();
        }
        let network = m.network.trim().to_ascii_lowercase();
        if !network.is_empty() && network != "tcp" && network != "udp" {
            return Err(StoreError::Invalid(String::new()));
        }
        m.network = mapping_net(&network).to_string();
        let mux_type = m
            .effective_mux_type()
            .map_err(|_| StoreError::Invalid(String::new()))?;
        m.mux_type = mux_type;
        if !m.binding_id.is_empty()
            || m.server_id.is_empty()
            || m.client_id.is_empty()
            || !(1..=32).contains(&m.pool)
        {
            return Err(StoreError::Invalid(String::new()));
        }
        if m.id.is_empty() {
            m.id = auth::token();
        }
        let action_id = m.id.clone();
        let mut saved = m.clone();
        self.mutate("mapping.save", &action_id, |st, key| {
            let old = st.mappings.get(&m.id).cloned();
            if !valid_pair(st, &m.server_id, &m.client_id) {
                return Err(StoreError::Invalid(String::new()));
            }
            let srv = st.nodes.get(&m.server_id).unwrap();
            if !valid_endpoint_selection(srv, &m.connect_endpoint_id) {
                return Err(StoreError::Invalid(String::new()));
            }
            for b in st.bindings.values() {
                if mapping_matches_binding(&m, b) {
                    m.binding_id = b.id.clone();
                    break;
                }
            }
            if m.binding_id.is_empty() {
                let b = create_binding(
                    st,
                    key,
                    &m.server_id,
                    &m.client_id,
                    &m.connect_endpoint_id,
                )?;
                m.binding_id = b.id;
            }
            st.mappings.insert(m.id.clone(), m.clone());
            validate_state(st)?;
            if let Some(old_m) = old {
                if !old_m.binding_id.is_empty() && old_m.binding_id != m.binding_id {
                    cleanup_binding(st, &old_m.binding_id);
                }
            }
            saved = m.clone();
            Ok(())
        })?;
        Ok(saved)
    }

    pub fn delete_mapping(&self, id: &str) -> Result<(), StoreError> {
        self.mutate("mapping.delete", id, |st, _key| {
            let Some(m) = st.mappings.remove(id) else {
                return Err(StoreError::Invalid(String::new()));
            };
            cleanup_binding(st, &m.binding_id);
            Ok(())
        })
    }

    pub fn audit(&self) -> Result<Vec<Audit>, StoreError> {
        let g = self.inner.lock();
        let conn = g.db.lock();
        let mut stmt =
            conn.prepare("SELECT at,action,object FROM audit ORDER BY rowid DESC LIMIT 500")?;
        let rows = stmt.query_map([], |row| {
            let mut a = Audit {
                at: row.get(0)?,
                action: row.get(1)?,
                object: row.get(2)?,
            };
            if a.action == "admin.rename" {
                a.object.clear();
            }
            Ok(a)
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    fn mutate<F>(&self, action: &str, id: &str, f: F) -> Result<(), StoreError>
    where
        F: FnOnce(&mut State, &[u8]) -> Result<(), StoreError>,
    {
        self.mutate_with(action, id, f, None)
    }

    fn mutate_with<F>(
        &self,
        action: &str,
        id: &str,
        f: F,
        extra: Option<Box<dyn FnOnce(&Transaction) -> Result<(), StoreError> + '_>>,
    ) -> Result<(), StoreError>
    where
        F: FnOnce(&mut State, &[u8]) -> Result<(), StoreError>,
    {
        let mut g = self.inner.lock();
        let key = g.key.clone();
        let before = load_from_conn(&g.db.lock())?;
        let mut st = before.clone();
        // Lazily backfill exported snapshot fingerprints for already-exported offline nodes
        // upgraded from older state blobs so no-op roundtrips (e.g. disable -> enable) stay exported.
        for (node_id, old_n) in &before.nodes {
            if old_n.is_offline()
                && !old_n.revoked
                && old_n.desired_revision > 0
                && old_n.exported_revision >= old_n.desired_revision
                && !st.exported_fingerprints.contains_key(node_id)
            {
                if let Some(fp) = offline_snapshot_fingerprint(&before, &key, node_id) {
                    st.exported_fingerprints.insert(node_id.clone(), fp);
                }
            }
        }
        f(&mut st, &key)?;
        let affected = affected_nodes(&before, &st);
        st.revision += 1;
        let rev = st.revision;
        for (node_id, n) in st.nodes.iter_mut() {
            n.desired_revision = before
                .nodes
                .get(node_id)
                .map(|o| o.desired_revision)
                .unwrap_or(0);
            if affected.contains(node_id) {
                n.desired_revision = rev;
            }
        }
        reconcile_offline_export_states(&mut st, &key);
        let body = serde_json::to_vec(&st).map_err(|e| StoreError::Other(e.to_string()))?;
        {
            let mut conn = g.db.lock();
            let tx = conn.transaction()?;
            if let Some(ex) = extra {
                ex(&tx)?;
            }
            tx.execute("UPDATE config SET data=?1 WHERE id=1", params![&body])?;
            insert_audit(&tx, Utc::now().timestamp(), action, id)?;
            tx.commit()?;
        }
        notify_locked(&g.listeners, rev, &affected);
        let mids: Vec<String> = g.mapping_acks.keys().cloned().collect();
        for mid in mids {
            let Some(m) = st.mappings.get(&mid) else {
                g.mapping_acks.remove(&mid);
                continue;
            };
            let policy = mapping_policy(&st, m);
            if let Some(endpoints) = g.mapping_acks.get_mut(&mid) {
                endpoints.retain(|node_id, ack| {
                    ack.policy == policy && (node_id == &m.server_id || node_id == &m.client_id)
                });
            }
        }
        for (mid, old_m) in &before.mappings {
            let drop_traffic = match st.mappings.get(mid) {
                Some(new_m) => !new_m.enabled || old_m.server_id != new_m.server_id,
                None => true,
            };
            if drop_traffic {
                for report in g.traffic.values_mut() {
                    report.totals.remove(mid);
                }
            }
        }
        Ok(())
    }
}

fn set_dir_perm_0700(_path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(_path, fs::Permissions::from_mode(0o700));
    }
}

fn set_file_perm_0600(_path: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(_path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

const MAX_AUDIT_ROWS: i64 = 2000;

fn insert_audit(
    tx: &Transaction<'_>,
    at: i64,
    action: &str,
    object: &str,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO audit VALUES(?1,?2,?3)",
        params![at, action, object],
    )?;
    tx.execute(
        "DELETE FROM audit WHERE rowid <= (SELECT COALESCE(MAX(rowid), 0) - ?1 FROM audit)",
        params![MAX_AUDIT_ROWS],
    )?;
    Ok(())
}

fn initialize_schema(conn: &mut Connection) -> Result<(), StoreError> {
    let tables: i64 = conn.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
        [],
        |r| r.get(0),
    )?;
    if tables != 0 {
        let res: Result<(i64, i64), _> = conn.query_row(
            "SELECT count(*), COALESCE(max(version),0) FROM schema_version",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        );
        match res {
            Ok((1, v)) if v == SCHEMA_VERSION || v == 5 => {}
            _ => {
                return Err(StoreError::Other(format!(
                    "unsupported database schema: expected version 5 or {SCHEMA_VERSION}; back up before any explicit reset; unknown schemas cannot be automatically migrated"
                )));
            }
        }
    }
    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;")?;
    if tables != 0 {
        return Ok(());
    }
    let tx = conn.transaction()?;
    tx.execute_batch(
        "CREATE TABLE schema_version(version INTEGER PRIMARY KEY);
         CREATE TABLE config(id INTEGER PRIMARY KEY CHECK(id=1),data BLOB NOT NULL CHECK(json_valid(data)));
         CREATE TABLE admin(username TEXT PRIMARY KEY,password TEXT NOT NULL);
         CREATE TABLE credentials(node TEXT PRIMARY KEY,hash TEXT NOT NULL,expires INTEGER NOT NULL);
         CREATE TABLE enroll(node TEXT PRIMARY KEY,hash TEXT NOT NULL,expires INTEGER NOT NULL);
         CREATE TABLE audit(at INTEGER NOT NULL,action TEXT NOT NULL,object TEXT NOT NULL);",
    )?;
    tx.execute("INSERT INTO schema_version VALUES(?1)", params![SCHEMA_VERSION])?;
    let st = State::default();
    let body = serde_json::to_vec(&st).map_err(|e| StoreError::Other(e.to_string()))?;
    tx.execute("INSERT INTO config VALUES(1,?1)", params![&body])?;
    tx.commit()?;
    Ok(())
}

fn migrate_previous_release(
    conn: &mut Connection,
    path: &str,
    key: &[u8],
) -> Result<(), StoreError> {
    let version: i64 = conn.query_row("SELECT version FROM schema_version", [], |r| r.get(0))?;
    if version == SCHEMA_VERSION {
        return Ok(());
    }
    if version != 5 {
        return Err(StoreError::Other(
            "unsupported database migration".to_string(),
        ));
    }
    let previous: Vec<u8> = conn.query_row("SELECT data FROM config WHERE id=1", [], |r| r.get(0))?;
    let raw_val: serde_json::Value = serde_json::from_slice(&previous)
        .map_err(|e| StoreError::Other(format!("invalid persisted configuration: {e}")))?;
    if let Some(obj) = raw_val.as_object() {
        for req_key in ["Nodes", "Bindings", "Mappings", "Secrets"] {
            if obj.get(req_key).is_none_or(|v| v.is_null()) {
                return Err(StoreError::Other(
                    "incomplete persisted configuration".to_string(),
                ));
            }
        }
    }
    let mut st: State = serde_json::from_slice(&previous)
        .map_err(|e| StoreError::Other(format!("invalid persisted configuration: {e}")))?;
    if st.revision < 0 {
        return Err(StoreError::Other(
            "incomplete persisted configuration".to_string(),
        ));
    }
    let before = st.clone();
    let ids: Vec<String> = st.nodes.keys().cloned().collect();
    for id in ids {
        let mut node = st.nodes.get(&id).unwrap().clone();
        if node.id != id {
            return Err(StoreError::Invalid(String::new()));
        }
        if node.role == "server" {
            let mut candidate = node.clone();
            candidate.client_tunnel = None;
            let paired = client_template(&candidate)
                .map_err(|e| StoreError::Other(format!("cannot migrate server {:?}: {e}", id)))?;
            if let (Some(cur_ct), Some(paired_ct)) = (&node.client_tunnel, &paired) {
                if cur_ct != paired_ct {
                    let mut legacy = paired_ct.clone();
                    legacy.reality.mldsa65_verify.clear();
                    if node.tunnel.reality.mldsa65_seed.is_empty()
                        || !node.tunnel.reality.mldsa65_verify.is_empty()
                        || cur_ct != &legacy
                    {
                        return Err(StoreError::Other(format!(
                            "cannot migrate custom client_tunnel for server {:?}: invalid request",
                            id
                        )));
                    }
                }
            }
            if node.client_tunnel.is_some() && paired.is_none() {
                return Err(StoreError::Invalid(String::new()));
            }
            node.client_tunnel = paired;
        } else if node.role != "client"
            || node.client_tunnel.is_some()
            || node.tunnel != LocalTLS::default()
        {
            return Err(StoreError::Invalid(String::new()));
        }
        st.nodes.insert(id, node);
    }
    for (id, sealed) in &st.secrets {
        if let Err(e) = auth::open(key, sealed) {
            return Err(StoreError::Other(format!(
                "cannot decrypt existing secret {:?}; restore the original deployment key: {e}",
                id
            )));
        }
    }
    for (id, binding) in &st.bindings {
        let srv_ok = st
            .nodes
            .get(&binding.server_id)
            .map(|n| n.role == "server")
            .unwrap_or(false);
        let cli_ok = st
            .nodes
            .get(&binding.client_id)
            .map(|n| n.role == "client")
            .unwrap_or(false);
        if binding.id != *id || !binding.uuid.is_empty() || !srv_ok || !cli_ok {
            return Err(StoreError::Invalid(String::new()));
        }
        let Some(secret) = st.secrets.get(id) else {
            return Err(StoreError::Other(format!(
                "missing or corrupt binding secret {:?}",
                id
            )));
        };
        auth::open(key, secret).map_err(|e| {
            StoreError::Other(format!("missing or corrupt binding secret {:?}: {e}", id))
        })?;
    }
    for (id, mapping) in &st.mappings {
        if mapping.id != *id {
            return Err(StoreError::Invalid(String::new()));
        }
    }
    validate_state(&st)
        .map_err(|e| StoreError::Other(format!("cannot migrate persisted mappings: {e}")))?;
    let affected = affected_nodes(&before, &st);
    if !affected.is_empty() {
        st.revision += 1;
        let rev = st.revision;
        for id in affected {
            if let Some(n) = st.nodes.get_mut(&id) {
                n.desired_revision = rev;
            }
        }
    }
    let body = serde_json::to_vec(&st).map_err(|e| StoreError::Other(e.to_string()))?;
    let has_master: i64 = conn.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='master_config'",
        [],
        |r| r.get(0),
    )?;
    let mut master_previous: Option<Vec<u8>> = None;
    let mut master_body: Option<Vec<u8>> = None;
    if has_master != 0 {
        master_previous = conn
            .query_row("SELECT data FROM master_config WHERE id=1", [], |r| r.get(0))
            .optional()?;
        if let Some(ref mp) = master_previous {
            let (upgraded, _) = config::upgrade_master_document(mp)
                .map_err(|e| StoreError::Other(format!("cannot migrate master configuration: {e}")))?;
            master_body = Some(upgraded);
        }
    }
    let _backup = dbbackup::create(conn, path, key)
        .map_err(|e| StoreError::Other(format!("pre-upgrade backup: {e}")))?;
    let tx = conn.transaction()?;
    let n1 = tx.execute(
        "UPDATE schema_version SET version=?1 WHERE version=5",
        params![SCHEMA_VERSION],
    )?;
    let n2 = tx.execute(
        "UPDATE config SET data=?1 WHERE id=1 AND data=?2",
        params![&body, &previous],
    )?;
    if n1 != 1 || n2 != 1 {
        return Err(StoreError::Other(
            "database changed during migration; retry startup".to_string(),
        ));
    }
    if let (Some(mb), Some(mp)) = (&master_body, &master_previous) {
        let n3 = tx.execute(
            "UPDATE master_config SET data=?1 WHERE id=1 AND data=?2",
            params![mb, mp],
        )?;
        if n3 != 1 {
            return Err(StoreError::Other(
                "database changed during migration; retry startup".to_string(),
            ));
        }
    }
    tx.commit()?;
    Ok(())
}

fn load_from_conn(conn: &Connection) -> Result<State, StoreError> {
    let b: Vec<u8> = conn.query_row("SELECT data FROM config WHERE id=1", [], |r| r.get(0))?;
    let st: State = serde_json::from_slice(&b).map_err(|e| {
        StoreError::Other(format!(
            "unsupported persisted configuration: {e}; back up before explicitly resetting obsolete data"
        ))
    })?;
    for node in st.nodes.values() {
        if node.role == "server" {
            public_tunnel(node).map_err(|e| {
                StoreError::Other(format!(
                    "unsupported persisted configuration: server {:?} has invalid or custom client_tunnel: {e}; back up before explicitly resetting obsolete data",
                    node.id
                ))
            })?;
        }
    }
    Ok(st)
}

fn authorized(conn: &Connection, st: &State, id: &str, credential: &str) -> bool {
    let Some(n) = st.nodes.get(id) else {
        return false;
    };
    if n.revoked || n.is_offline() || credential.is_empty() {
        return false;
    }
    let stored: Option<String> = conn
        .query_row(
            "SELECT hash FROM credentials WHERE node=?1",
            params![id],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();
    stored.as_deref() == Some(&auth::hash(credential))
}

fn build_snapshot_from_state(st: &State, key: &[u8], id: &str) -> Result<Snapshot, StoreError> {
    let mut current_node = st.nodes.get(id).cloned().ok_or(StoreError::Auth)?;
    current_node.client_tunnel = None;
    if current_node.role == "client" {
        current_node.tunnel = LocalTLS::default();
    }
    let mut out = Snapshot {
        revision: current_node.desired_revision,
        node: current_node.clone(),
        nodes: Vec::new(),
        bindings: Vec::new(),
        mappings: Vec::new(),
    };
    if current_node.disabled {
        return Ok(out);
    }
    let mut peers = BTreeMap::new();
    for (bid, b) in &st.bindings {
        let Some(a) = st.nodes.get(&b.server_id) else {
            continue;
        };
        let Some(c) = st.nodes.get(&b.client_id) else {
            continue;
        };
        if a.revoked
            || c.revoked
            || a.disabled
            || c.disabled
            || (b.server_id != id && b.client_id != id)
        {
            continue;
        }
        if !valid_endpoint_selection(a, &b.connect_endpoint_id) {
            return Err(StoreError::Invalid(String::new()));
        }
        let secret = st
            .secrets
            .get(bid)
            .ok_or_else(|| StoreError::Invalid(String::new()))?;
        let mut b_copy = b.clone();
        b_copy.uuid = auth::open(key, secret)?;
        out.bindings.push(b_copy.clone());
        peers.insert(b.server_id.clone(), true);
        for m in st.mappings.values() {
            if m.binding_id == *bid {
                if !mapping_matches_binding(m, &b_copy) {
                    return Err(StoreError::Invalid(String::new()));
                }
                out.mappings.push(m.clone());
            }
        }
    }
    for peer_id in peers.keys() {
        let mut peer_node = st
            .nodes
            .get(peer_id)
            .cloned()
            .ok_or_else(|| StoreError::Invalid(String::new()))?;
        if id != peer_id {
            peer_node.tunnel = public_tunnel(&peer_node)?;
            peer_node.tunnel.listen_host.clear();
            peer_node.tunnel.listen_port = 0;
        }
        peer_node.client_tunnel = None;
        out.nodes.push(peer_node);
    }
    Ok(out)
}

fn notify_locked(
    listeners: &HashMap<u64, (String, mpsc::Sender<i64>)>,
    revision: i64,
    affected: &HashSet<String>,
) {
    for (node_id, tx) in listeners.values() {
        if affected.contains(node_id) {
            let _ = tx.try_send(revision);
        }
    }
}

fn enrollment_credential_key(id: &str) -> String {
    format!("credential:{id}")
}

fn enrollment_token_key(id: &str) -> String {
    format!("enroll:{id}")
}

fn valid_software_label(s: &str) -> bool {
    s.len() <= 128
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_' | b'+'))
}

fn node_runtime_config(mut n: Node) -> Node {
    n.name.clear();
    n.mode.clear();
    n.desired_revision = 0;
    n.applied_revision = 0;
    n.exported_revision = 0;
    n.last_seen = 0;
    n.error.clear();
    for ep in &mut n.connect_endpoints {
        ep.name.clear();
    }
    n
}

fn node_config_equal(a: &Node, b: &Node) -> bool {
    node_runtime_config(a.clone()) == node_runtime_config(b.clone())
}

fn offline_snapshot_fingerprint(st: &State, key: &[u8], id: &str) -> Option<String> {
    let mut snap = build_snapshot_from_state(st, key, id).ok()?;
    snap.revision = 0;
    snap.node = node_runtime_config(snap.node);
    // Disabled mappings do not run on the node; ignore them and cosmetic names so
    // creating/toggling/reverting inactive entries never forces a redundant re-export.
    snap.mappings.retain(|m| m.enabled);
    for m in &mut snap.mappings {
        m.name.clear();
    }
    snap.mappings.sort_by(|a, b| a.id.cmp(&b.id));
    let active_bids: HashSet<String> = snap.mappings.iter().map(|m| m.binding_id.clone()).collect();
    snap.bindings.retain(|b| active_bids.contains(&b.id));
    snap.bindings.sort_by(|a, b| a.id.cmp(&b.id));
    let active_peers: HashSet<String> = snap.bindings.iter().map(|b| b.server_id.clone()).collect();
    snap.nodes.retain(|p| active_peers.contains(&p.id));
    for p in &mut snap.nodes {
        *p = node_runtime_config(p.clone());
    }
    snap.nodes.sort_by(|a, b| a.id.cmp(&b.id));
    let data = serde_json::to_vec(&snap).ok()?;
    let mut hasher = Sha256::new();
    hasher.update(&data);
    Some(hex::encode(hasher.finalize()))
}

fn reconcile_offline_export_states(st: &mut State, key: &[u8]) {
    let valid_offline: HashSet<String> = st
        .nodes
        .iter()
        .filter(|(_, n)| n.is_offline() && !n.revoked)
        .map(|(id, _)| id.clone())
        .collect();
    st.exported_fingerprints
        .retain(|id, _| valid_offline.contains(id));

    let updates: Vec<(String, i64)> = st
        .nodes
        .iter()
        .filter_map(|(id, n)| {
            if !n.is_offline() || n.revoked || n.desired_revision <= 0 {
                return None;
            }
            let exported_fp = st.exported_fingerprints.get(id)?;
            let current_fp = offline_snapshot_fingerprint(st, key, id)?;
            if &current_fp == exported_fp && n.exported_revision < n.desired_revision {
                Some((id.clone(), n.desired_revision))
            } else {
                None
            }
        })
        .collect();
    for (id, rev) in updates {
        if let Some(n) = st.nodes.get_mut(&id) {
            n.exported_revision = rev;
        }
    }
}

fn server_client_config_equal(a: &Node, b: &Node) -> bool {
    let a = node_runtime_config(a.clone());
    let b = node_runtime_config(b.clone());
    a.address == b.address
        && a.port == b.port
        && a.connect_endpoints == b.connect_endpoints
        && a.client_tunnel == b.client_tunnel
}

fn binding_peers(st: &State, node_id: &str) -> HashSet<String> {
    let mut peers = HashSet::new();
    for b in st.bindings.values() {
        if b.server_id == node_id {
            peers.insert(b.client_id.clone());
        }
        if b.client_id == node_id {
            peers.insert(b.server_id.clone());
        }
    }
    peers
}

fn mapping_config_equal(a: &Mapping, b: &Mapping) -> bool {
    let mut a = a.clone();
    let mut b = b.clone();
    a.name.clear();
    b.name.clear();
    a == b
}

fn affected_nodes(before: &State, after: &State) -> HashSet<String> {
    let mut affected = HashSet::new();
    for (id, n) in &before.nodes {
        if after.nodes.get(id).is_none_or(|next| !node_config_equal(n, next)) {
            affected.insert(id.clone());
        }
    }
    for (id, n) in &after.nodes {
        if before.nodes.get(id).is_none_or(|old| !node_config_equal(old, n)) {
            affected.insert(id.clone());
        }
    }
    for (id, b) in &before.bindings {
        let changed = after.bindings.get(id).is_none_or(|next| next != b);
        if changed {
            affected.insert(b.server_id.clone());
            affected.insert(b.client_id.clone());
            if let Some(next) = after.bindings.get(id) {
                affected.insert(next.server_id.clone());
                affected.insert(next.client_id.clone());
            }
        }
    }
    for (id, b) in &after.bindings {
        if before.bindings.get(id).is_none_or(|old| old != b) {
            affected.insert(b.server_id.clone());
            affected.insert(b.client_id.clone());
        }
    }
    for (id, m) in &before.mappings {
        let changed = after
            .mappings
            .get(id)
            .is_none_or(|next| !mapping_config_equal(m, next));
        if changed {
            if let Some(b) = before.bindings.get(&m.binding_id) {
                affected.insert(b.server_id.clone());
                affected.insert(b.client_id.clone());
            }
            if let Some(next) = after.mappings.get(id) {
                if let Some(b) = after.bindings.get(&next.binding_id) {
                    affected.insert(b.server_id.clone());
                    affected.insert(b.client_id.clone());
                }
            }
        }
    }
    for (id, m) in &after.mappings {
        if before
            .mappings
            .get(id)
            .is_none_or(|old| !mapping_config_equal(old, m))
        {
            if let Some(b) = after.bindings.get(&m.binding_id) {
                affected.insert(b.server_id.clone());
                affected.insert(b.client_id.clone());
            }
        }
    }
    for (id, old) in &before.nodes {
        if let Some(next) = after.nodes.get(id) {
            if node_config_equal(old, next) {
                continue;
            }
            if old.revoked != next.revoked
                || old.disabled != next.disabled
                || (old.role == "server" && !server_client_config_equal(old, next))
            {
                for peer in binding_peers(before, id) {
                    affected.insert(peer);
                }
                for peer in binding_peers(after, id) {
                    affected.insert(peer);
                }
            }
        } else {
            for peer in binding_peers(before, id) {
                affected.insert(peer);
            }
            for peer in binding_peers(after, id) {
                affected.insert(peer);
            }
        }
    }
    affected
}

fn mapping_policy(st: &State, m: &Mapping) -> String {
    let mut b = st.bindings.get(&m.binding_id).cloned().unwrap_or_default();
    b.uuid.clear();
    let mut m_clean = m.clone();
    m_clean.name.clear();
    let srv = st
        .nodes
        .get(&m.server_id)
        .cloned()
        .map(node_runtime_config)
        .unwrap_or_default();
    let cli = st
        .nodes
        .get(&m.client_id)
        .cloned()
        .map(node_runtime_config)
        .unwrap_or_default();
    #[derive(Serialize)]
    struct PolicyDoc {
        mapping: Mapping,
        binding: Binding,
        server: Node,
        client: Node,
    }
    let data = serde_json::to_vec(&PolicyDoc {
        mapping: m_clean,
        binding: b,
        server: srv,
        client: cli,
    })
    .unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(&data);
    hex::encode(hasher.finalize())
}

fn connect_endpoints(n: &Node) -> Vec<ConnectEndpoint> {
    if !n.connect_endpoints.is_empty() {
        return n.connect_endpoints.clone();
    }
    if n.address.is_empty() || n.port == 0 {
        return Vec::new();
    }
    vec![ConnectEndpoint {
        id: "primary".to_string(),
        name: "首选".to_string(),
        host: n.address.clone(),
        port: n.port,
        enabled: true,
    }]
}

fn valid_endpoint_selection(n: &Node, id: &str) -> bool {
    if id.is_empty() {
        return true;
    }
    let mut matches = 0usize;
    let mut valid = false;
    for ep in connect_endpoints(n) {
        if ep.id == id {
            matches += 1;
            valid = ep.enabled && host_ok(&ep.host) && (1..=65535).contains(&ep.port);
        }
    }
    matches == 1 && valid
}

fn validate_connect_endpoints(n: &Node) -> Result<(), StoreError> {
    let mut seen = HashSet::new();
    let mut enabled = 0usize;
    for ep in connect_endpoints(n) {
        if ep.id.is_empty()
            || ep.id.len() > 128
            || !seen.insert(ep.id.clone())
            || ep.name.is_empty()
            || ep.name.len() > 128
            || !host_ok(&ep.host)
            || !(1..=65535).contains(&ep.port)
        {
            return Err(StoreError::Invalid(String::new()));
        }
        if ep.enabled {
            enabled += 1;
        }
    }
    if enabled == 0 {
        return Err(StoreError::Invalid(String::new()));
    }
    Ok(())
}

pub fn host_ok(h: &str) -> bool {
    if config::parse_ip_host(h).is_some() {
        return true;
    }
    if h.is_empty() || h.len() > 253 || h.to_ascii_lowercase() != h {
        return false;
    }
    for label in h.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        {
            return false;
        }
    }
    true
}

fn listen_host_for_store(h: &str) -> &str {
    tunnel::listen_host(h)
}

fn listen_overlap(a: &str, b: &str) -> bool {
    let Some(a_ip) = config::parse_ip_host(listen_host_for_store(a)) else {
        return false;
    };
    let Some(b_ip) = config::parse_ip_host(listen_host_for_store(b)) else {
        return false;
    };
    tunnel::listen_overlap_ips(a_ip, b_ip)
}

fn mapping_net(s: &str) -> &str {
    if s.trim().eq_ignore_ascii_case("udp") {
        "udp"
    } else {
        "tcp"
    }
}

fn mapping_matches_binding(m: &Mapping, b: &Binding) -> bool {
    m.server_id == b.server_id
        && m.client_id == b.client_id
        && m.connect_endpoint_id == b.connect_endpoint_id
}

fn valid_pair(st: &State, server_id: &str, client_id: &str) -> bool {
    let Some(srv) = st.nodes.get(server_id) else {
        return false;
    };
    let Some(cli) = st.nodes.get(client_id) else {
        return false;
    };
    srv.role == "server" && cli.role == "client" && !srv.revoked && !cli.revoked
}

fn create_binding(
    st: &mut State,
    key: &[u8],
    server_id: &str,
    client_id: &str,
    endpoint_id: &str,
) -> Result<Binding, StoreError> {
    let id = auth::token();
    let domain = format!("b-{}.veilink.internal", &auth::hash(&id).to_ascii_lowercase()[..24]);
    let mut u = [0u8; 16];
    rand::rng().fill_bytes(&mut u);
    u[6] = (u[6] & 15) | 64;
    u[8] = (u[8] & 63) | 128;
    let uuid = format!(
        "{}-{}-{}-{}-{}",
        hex::encode(&u[0..4]),
        hex::encode(&u[4..6]),
        hex::encode(&u[6..8]),
        hex::encode(&u[8..10]),
        hex::encode(&u[10..16])
    );
    let secret = auth::seal(key, &uuid)?;
    let b = Binding {
        id: id.clone(),
        server_id: server_id.to_string(),
        client_id: client_id.to_string(),
        connect_endpoint_id: endpoint_id.to_string(),
        uuid: String::new(),
        domain,
    };
    st.bindings.insert(id.clone(), b.clone());
    st.secrets.insert(id, secret);
    Ok(b)
}

fn cleanup_binding(st: &mut State, id: &str) {
    if st.mappings.values().any(|m| m.binding_id == id) {
        return;
    }
    st.bindings.remove(id);
    st.secrets.remove(id);
}

fn remove_binding(st: &mut State, id: &str) {
    st.bindings.remove(id);
    st.secrets.remove(id);
    st.mappings.retain(|_, m| m.binding_id != id);
}

fn validate_state(st: &State) -> Result<(), StoreError> {
    let mut pairs = HashSet::new();
    for b in st.bindings.values() {
        let pair = (
            b.server_id.clone(),
            b.client_id.clone(),
            b.connect_endpoint_id.clone(),
        );
        let Some(srv) = st.nodes.get(&b.server_id) else {
            return Err(StoreError::Invalid(String::new()));
        };
        if !pairs.insert(pair) || !valid_endpoint_selection(srv, &b.connect_endpoint_id) {
            return Err(StoreError::Invalid(String::new()));
        }
    }
    for (id, m) in &st.mappings {
        if crate::model::bandwidth_bytes(&m.bandwidth_limit).is_err()
            || m.effective_mux_type().is_err()
        {
            return Err(StoreError::Invalid(String::new()));
        }
        let Some(b) = st.bindings.get(&m.binding_id) else {
            return Err(StoreError::Invalid(String::new()));
        };
        if m.name.is_empty()
            || m.name.len() > 128
            || (!m.network.is_empty() && m.network != "tcp" && m.network != "udp")
            || !(1..=65535).contains(&m.listen_port)
            || !(1..=65535).contains(&m.target_port)
            || !host_ok(&m.target_host)
            || config::parse_ip_host(&m.listen_host).is_none()
        {
            return Err(StoreError::Invalid(String::new()));
        }
        let srv_role = st
            .nodes
            .get(&b.server_id)
            .map(|n| n.role.as_str())
            .unwrap_or("");
        let cli_role = st
            .nodes
            .get(&b.client_id)
            .map(|n| n.role.as_str())
            .unwrap_or("");
        if !mapping_matches_binding(m, b)
            || !(1..=32).contains(&m.pool)
            || srv_role != "server"
            || cli_role != "client"
        {
            return Err(StoreError::Invalid(String::new()));
        }
        let n = st.nodes.get(&b.server_id).unwrap();
        if n.tunnel == LocalTLS::default() || validate_tunnel("server", &n.tunnel).is_err() {
            return Err(StoreError::Invalid(String::new()));
        }
        if n.tunnel.listen_port == 0 {
            return Err(StoreError::Invalid(String::new()));
        }
        let transport_net = if n.tunnel.hysteria2.enabled() {
            "udp"
        } else {
            "tcp"
        };
        let transport_host = listen_host_for_store(&n.tunnel.listen_host);
        if m.enabled
            && mapping_net(&m.network) == transport_net
            && m.listen_port == n.tunnel.listen_port
            && listen_overlap(&m.listen_host, transport_host)
        {
            return Err(StoreError::Invalid(String::new()));
        }
        for (oid, o) in &st.mappings {
            if oid != id && m.enabled && o.enabled {
                let o_srv = st
                    .bindings
                    .get(&o.binding_id)
                    .map(|ob| ob.server_id.as_str())
                    .unwrap_or("");
                if o_srv == b.server_id
                    && o.listen_port == m.listen_port
                    && mapping_net(&o.network) == mapping_net(&m.network)
                    && listen_overlap(&o.listen_host, &m.listen_host)
                {
                    return Err(StoreError::Invalid(String::new()));
                }
            }
        }
    }
    Ok(())
}

pub fn validate_tunnel(role: &str, local: &LocalTLS) -> Result<(), StoreError> {
    if role != "server" && role != "client" {
        return Err(StoreError::Invalid(String::new()));
    }
    let mut unconfigured = local.clone();
    unconfigured.listen_host.clear();
    unconfigured.listen_port = 0;
    if unconfigured == LocalTLS::default() {
        return Ok(());
    }
    match local.flow.trim() {
        "" | "none" | "xtls-rprx-vision" | "xtls-rprx-vision-udp443" => {}
        _ => return Err(StoreError::Invalid(String::new())),
    }
    if local.cert_pem.len() > (64 << 10)
        || local.key_pem.len() > (64 << 10)
        || local.ca_pem.len() > (64 << 10)
    {
        return Err(StoreError::Invalid(String::new()));
    }
    if !local.cert_pem.is_empty() || !local.key_pem.is_empty() {
        config::validate_tls_keypair_pem(&local.cert_pem, &local.key_pem)
            .map_err(|_| StoreError::Invalid(String::new()))?;
    }
    if !local.ca_pem.is_empty() {
        validate_strict_ca_pem(&local.ca_pem)?;
    }
    if role == "client"
        && (!local.decryption.is_empty()
            || !local.key_pem.is_empty()
            || !local.cert_pem.is_empty()
            || !local.listen_host.is_empty()
            || local.listen_port != 0
            || !local.reality.private_key.is_empty()
            || !local.reality.dest.is_empty()
            || !local.reality.short_ids.is_empty())
    {
        return Err(StoreError::Invalid(String::new()));
    }
    if role == "server" && !local.encryption.is_empty() && local.encryption != "none" {
        return Err(StoreError::Invalid(String::new()));
    }
    if !local.listen_host.is_empty() && config::parse_ip_host(&local.listen_host).is_none() {
        return Err(StoreError::Invalid(String::new()));
    }
    if !(0..=65535).contains(&local.listen_port) {
        return Err(StoreError::Invalid(String::new()));
    }
    if role == "server" {
        tunnel::check_bootstrap(role, local).map_err(|_| StoreError::Invalid(String::new()))?;
        tunnel::derive_client_tunnel(&LocalTLS::default(), local, &Node::default())
            .map_err(|_| StoreError::Invalid(String::new()))?;
    } else {
        tunnel::validate_client_template(local).map_err(|_| StoreError::Invalid(String::new()))?;
    }
    if !local.reality.private_key.is_empty()
        && crate::model::derive_x25519_public(&local.reality.private_key).is_empty()
    {
        return Err(StoreError::Invalid(String::new()));
    }
    let flow = local.flow.trim();
    if local.hysteria2.enabled()
        && (local.reality.enabled() || (!flow.is_empty() && flow != "none"))
    {
        return Err(StoreError::Invalid(String::new()));
    }
    if role == "server"
        && !flow.is_empty()
        && flow != "none"
        && !local.reality.enabled()
        && (local.cert_pem.is_empty() || local.key_pem.is_empty())
    {
        return Err(StoreError::Invalid(String::new()));
    }
    Ok(())
}

pub fn validate_strict_ca_pem(ca_pem: &str) -> Result<(), StoreError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut remaining = ca_pem.trim();
    if remaining.is_empty() {
        return Err(StoreError::Invalid(String::new()));
    }
    while !remaining.is_empty() {
        if !remaining.starts_with(BEGIN) {
            return Err(StoreError::Invalid(String::new()));
        }
        let Some(end_idx) = remaining.find(END) else {
            return Err(StoreError::Invalid(String::new()));
        };
        let end_at = end_idx + END.len();
        let first = &remaining[..end_at];
        if first[BEGIN.len()..].contains("-----BEGIN") {
            return Err(StoreError::Invalid(String::new()));
        }
        let body = first[BEGIN.len()..end_idx].trim();
        // Reject PEM headers (like `Proc-Type: ...`)
        if body.lines().any(|line| line.contains(':')) {
            return Err(StoreError::Invalid(String::new()));
        }
        let mut reader = std::io::Cursor::new(first.as_bytes());
        let items: Vec<_> = rustls_pemfile::read_all(&mut reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| StoreError::Invalid(String::new()))?;
        if items.len() != 1 {
            return Err(StoreError::Invalid(String::new()));
        }
        match &items[0] {
            rustls_pemfile::Item::X509Certificate(der) => {
                if der.is_empty() {
                    return Err(StoreError::Invalid(String::new()));
                }
                let mut root_store = rustls::RootCertStore::empty();
                root_store
                    .add(der.clone())
                    .map_err(|_| StoreError::Invalid(String::new()))?;
            }
            _ => return Err(StoreError::Invalid(String::new())),
        }
        remaining = remaining[end_at..].trim();
    }
    Ok(())
}

fn client_template(server: &Node) -> Result<Option<LocalTLS>, StoreError> {
    let mut unconfigured = server.tunnel.clone();
    unconfigured.listen_host.clear();
    unconfigured.listen_port = 0;
    if unconfigured == LocalTLS::default() {
        if server.client_tunnel.is_some() {
            return Err(StoreError::Invalid(String::new()));
        }
        return Ok(None);
    }
    if !server.tunnel.xhttp.download_endpoint_id.is_empty() {
        let mode = server.tunnel.xhttp.mode.as_str();
        if !mode.is_empty() && mode != "packet-up" && mode != "auto" && mode != "stream-up" {
            return Err(StoreError::Invalid(String::new()));
        }
        if !valid_endpoint_selection(server, &server.tunnel.xhttp.download_endpoint_id) {
            return Err(StoreError::Invalid(String::new()));
        }
    }
    validate_tunnel("server", &server.tunnel)?;
    let derived = tunnel::derive_client_tunnel(&LocalTLS::default(), &server.tunnel, server)
        .map_err(|_| StoreError::Invalid(String::new()))?;
    if !server.tunnel.reality.private_key.is_empty()
        && derived.reality.public_key
            != crate::model::derive_x25519_public(&server.tunnel.reality.private_key)
    {
        return Err(StoreError::Invalid(String::new()));
    }
    if let Some(ref ct) = server.client_tunnel {
        if ct != &derived {
            return Err(StoreError::Invalid(
                "client_tunnel is read-only and must equal the derived configuration".to_string(),
            ));
        }
    }
    validate_tunnel("client", &derived)?;
    if derived.reality.enabled() {
        let mut effective = server.tunnel.clone();
        if effective.reality.server_names.trim().is_empty() {
            effective.reality.server_names = server.address.clone();
        }
        tunnel::check_bootstrap("server", &effective)
            .map_err(|_| StoreError::Invalid(String::new()))?;
        let mut ids = server.tunnel.reality.short_ids.clone();
        if !server.tunnel.reality.short_id.is_empty() {
            ids.push(',');
            ids.push_str(&server.tunnel.reality.short_id);
        }
        if !listed(&derived.reality.short_id, &ids) {
            return Err(StoreError::Invalid(String::new()));
        }
        let names = if server.tunnel.reality.server_names.trim().is_empty() {
            &server.address
        } else {
            &server.tunnel.reality.server_names
        };
        for name in derived.reality.server_names.split(',') {
            if !listed(name, names) {
                return Err(StoreError::Invalid(String::new()));
            }
        }
    }
    Ok(Some(derived))
}

fn listed(value: &str, list: &str) -> bool {
    list.split(',')
        .any(|item| value.trim().eq_ignore_ascii_case(item.trim()))
}

fn public_tunnel(server: &Node) -> Result<LocalTLS, StoreError> {
    let validated = client_template(server)?;
    match (validated, &server.client_tunnel) {
        (None, None) => Ok(LocalTLS::default()),
        (Some(v), Some(ct)) if &v == ct => Ok(ct.clone()),
        _ => Err(StoreError::Invalid(String::new())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ensure_embedded_node_and_revoke_enroll_token_skip_noop_audit_entries() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("veilink.db");
        let key_path = dir.path().join("master.key");
        let store = Store::open(db_path.to_str().unwrap(), key_path.to_str().unwrap()).unwrap();

        let seed = Node {
            name: "公网网关".to_string(),
            role: "server".to_string(),
            address: "127.0.0.1".to_string(),
            port: 18443,
            embedded: true,
            ..Default::default()
        };

        // First boot creates the embedded node and records its real ID once.
        let embedded = store.ensure_embedded_node(seed.clone()).unwrap();
        assert!(!embedded.id.is_empty());
        assert!(embedded.embedded);
        let audits_initial = store.audit().unwrap();
        assert_eq!(audits_initial.len(), 1);
        assert_eq!(audits_initial[0].action, "node.save");
        assert_eq!(audits_initial[0].object, embedded.id);

        // Subsequent restarts return the existing embedded node without phantom node.save entries.
        let embedded_again = store.ensure_embedded_node(seed).unwrap();
        assert_eq!(embedded_again.id, embedded.id);
        assert_eq!(embedded_again.desired_revision, embedded.desired_revision);
        assert_eq!(store.audit().unwrap().len(), 1);

        // Revoking when no enrollment token exists is a clean no-op with zero audit noise.
        store.revoke_enroll_token(&embedded.id).unwrap();
        assert_eq!(store.audit().unwrap().len(), 1);

        // Direct in-process credential provisioning for embedded server produces zero audit noise
        // and remains idempotent across simulated container recreations.
        let cred1 = store.ensure_embedded_credential(&embedded.id).unwrap();
        let cred2 = store.ensure_embedded_credential(&embedded.id).unwrap();
        assert_eq!(cred1, cred2);
        assert_eq!(store.audit().unwrap().len(), 1);

        // Even if a legacy enrollment token existed on embedded, revoking it never pollutes audit.
        let _legacy_tok = store
            .enroll_token(&embedded.id, Duration::from_secs(60))
            .unwrap();
        let audit_after_legacy = store.audit().unwrap().len();
        store.revoke_enroll_token(&embedded.id).unwrap();
        assert_eq!(store.audit().unwrap().len(), audit_after_legacy);

        // On a regular non-embedded node, issuing and revoking an enrollment token records exactly
        // one revoke entry, and a duplicate revoke afterwards is a clean no-op.
        let regular = store
            .save_node(Node {
                name: "edge-1".to_string(),
                role: "client".to_string(),
                ..Default::default()
            })
            .unwrap();
        let count_before = store.audit().unwrap().len();
        let _tok = store
            .enroll_token(&regular.id, Duration::from_secs(60))
            .unwrap();
        assert_eq!(store.audit().unwrap().len(), count_before + 1);
        store.revoke_enroll_token(&regular.id).unwrap();
        let audits_after = store.audit().unwrap();
        assert_eq!(audits_after.len(), count_before + 2);
        assert_eq!(audits_after[0].action, "node.enroll.revoke");
        assert_eq!(audits_after[0].object, regular.id);

        store.revoke_enroll_token(&regular.id).unwrap();
        assert_eq!(store.audit().unwrap().len(), count_before + 2);
    }

    #[test]
    fn offline_node_mode_purges_control_credentials_and_tracks_exported_revision() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("veilink.db");
        let key_path = dir.path().join("master.key");
        let store = Store::open(db_path.to_str().unwrap(), key_path.to_str().unwrap()).unwrap();

        // Embedded node must reject offline mode
        let bad_embedded = store.ensure_embedded_node(Node {
            name: "Embedded".to_string(),
            role: "server".to_string(),
            mode: "offline".to_string(),
            address: "127.0.0.1".to_string(),
            port: 18443,
            embedded: true,
            ..Default::default()
        });
        assert!(bad_embedded.is_err());

        let (priv_k, _) = tunnel::generate_x25519().unwrap();
        let srv = store
            .save_node(Node {
                name: "Gateway".to_string(),
                role: "server".to_string(),
                address: "127.0.0.1".to_string(),
                port: 24443,
                tunnel: LocalTLS {
                    protocol: "vless".to_string(),
                    listen_host: "127.0.0.1".to_string(),
                    listen_port: 24443,
                    reality: crate::model::Reality {
                        dest: "www.microsoft.com:443".to_string(),
                        private_key: priv_k,
                        short_ids: "01020304".to_string(),
                        server_names: "www.microsoft.com".to_string(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();
        let srv_tok = store.enroll_token(&srv.id, Duration::from_secs(600)).unwrap();
        let srv_cred = store.enroll(&srv.id, &srv_tok).unwrap();

        let cli = store
            .save_node(Node {
                name: "Airgap-NAS".to_string(),
                role: "client".to_string(),
                ..Default::default()
            })
            .unwrap();
        let cli_tok = store.enroll_token(&cli.id, Duration::from_secs(600)).unwrap();
        let cli_cred = store.enroll(&cli.id, &cli_tok).unwrap();
        store
            .heartbeat(&cli.id, &cli_cred, cli.desired_revision, false)
            .unwrap();
        assert!(store.control_connected(&cli.id));

        let mapping = store
            .save_mapping(Mapping {
                name: "SSH".to_string(),
                server_id: srv.id.clone(),
                client_id: cli.id.clone(),
                listen_host: "127.0.0.1".to_string(),
                listen_port: 22222,
                target_host: "127.0.0.1".to_string(),
                target_port: 22,
                network: "tcp".to_string(),
                pool: 1,
                enabled: true,
                ..Default::default()
            })
            .unwrap();

        // Switch client to offline mode: control credentials, last_seen, and applied_revision are purged
        let cli_offline = store
            .save_node(Node {
                id: cli.id.clone(),
                name: "Airgap-NAS".to_string(),
                role: "client".to_string(),
                mode: "offline".to_string(),
                ..Default::default()
            })
            .unwrap();
        assert!(cli_offline.is_offline());
        assert_eq!(cli_offline.applied_revision, 0);
        assert_eq!(cli_offline.last_seen, 0);
        assert_eq!(cli_offline.exported_revision, 0);
        assert!(!store.control_connected(&cli.id));
        assert!(store.request_refresh(&cli.id).is_err());
        assert!(store.enroll_token(&cli.id, Duration::from_secs(600)).is_err());
        assert!(store.enroll(&cli.id, &cli_tok).is_err());
        assert!(store.heartbeat(&cli.id, &cli_cred, 1, false).is_err());

        // Before export, mapping status reports offline_export_pending
        let st_before = store.mapping_statuses().unwrap();
        assert_eq!(st_before[&mapping.id].client.reason, "offline_export_pending");
        assert!(!st_before[&mapping.id].client.acknowledged);

        // Export offline snapshot: exported_revision matches desired_revision, idempotent on repeat
        let (snap, changed1) = store.export_offline_snapshot(&cli.id).unwrap();
        assert!(changed1);
        assert_eq!(snap.revision, cli_offline.desired_revision);
        assert_eq!(snap.mappings.len(), 1);
        assert_eq!(snap.nodes.len(), 1);
        let audit_count = store.audit().unwrap().len();
        let (_snap2, changed2) = store.export_offline_snapshot(&cli.id).unwrap();
        assert!(!changed2, "repeated export at same revision must not duplicate audit rows");
        assert_eq!(store.audit().unwrap().len(), audit_count);

        // Online server reporting live binding link marks hybrid offline client endpoint as linked too
        let srv_snap = store.snapshot(&srv.id, &srv_cred).unwrap();
        let bid = srv_snap.bindings[0].id.clone();
        store
            .heartbeat(&srv.id, &srv_cred, srv_snap.revision, false)
            .unwrap();
        store.report_links(&srv.id, &srv_cred, &[bid]).unwrap();
        let st_after = store.mapping_statuses().unwrap();
        assert_eq!(st_after[&mapping.id].client.reason, "offline_exported");
        assert!(st_after[&mapping.id].client.acknowledged);
        assert!(st_after[&mapping.id].server.linked);
        assert!(st_after[&mapping.id].client.linked);
    }

    #[test]
    fn offline_node_noop_roundtrips_keep_exported_status_without_reexport_prompt() {
        let dir = std::env::temp_dir().join(format!(
            "veilink-offline-noop-test-{}",
            crate::auth::token()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("veilink.db");
        let key_path = dir.join("veilink.key");
        let store = Store::open(db.to_str().unwrap(), key_path.to_str().unwrap()).unwrap();

        let (priv_k, _) = crate::tunnel::generate_x25519().unwrap();
        let srv = store
            .save_node(Node {
                name: "Offline-GW".to_string(),
                role: "server".to_string(),
                mode: "offline".to_string(),
                address: "127.0.0.1".to_string(),
                port: 24443,
                tunnel: LocalTLS {
                    protocol: "vless".to_string(),
                    listen_host: "127.0.0.1".to_string(),
                    listen_port: 24443,
                    reality: crate::model::Reality {
                        dest: "www.microsoft.com:443".to_string(),
                        private_key: priv_k,
                        short_ids: "01020304".to_string(),
                        server_names: "www.microsoft.com".to_string(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();
        let cli = store
            .save_node(Node {
                name: "Offline-NAS".to_string(),
                role: "client".to_string(),
                mode: "offline".to_string(),
                ..Default::default()
            })
            .unwrap();
        let mapping = store
            .save_mapping(Mapping {
                name: "ssh".to_string(),
                server_id: srv.id.clone(),
                client_id: cli.id.clone(),
                listen_host: "127.0.0.1".to_string(),
                listen_port: 22222,
                target_host: "127.0.0.1".to_string(),
                target_port: 22,
                network: "tcp".to_string(),
                pool: 1,
                bandwidth_limit: "10Mbps".to_string(),
                enabled: true,
                ..Default::default()
            })
            .unwrap();

        // Export both offline nodes
        store.export_offline_snapshot(&srv.id).unwrap();
        store.export_offline_snapshot(&cli.id).unwrap();

        let is_synced = |id: &str| {
            let n = store.nodes().unwrap().into_iter().find(|x| x.id == id).unwrap();
            n.desired_revision > 0 && n.exported_revision >= n.desired_revision
        };
        assert!(is_synced(&srv.id));
        assert!(is_synced(&cli.id));

        // 1) Disable offline server and re-enable it -> neither server nor peer client needs re-export
        store.set_node_disabled(&srv.id, true).unwrap();
        assert!(!is_synced(&cli.id), "peer should reflect change while server stays disabled");
        store.set_node_disabled(&srv.id, false).unwrap();
        assert!(is_synced(&srv.id), "re-enabled offline server with identical config must stay exported");
        assert!(is_synced(&cli.id), "peer offline client must return to exported once server re-enabled");
        let st1 = store.mapping_statuses().unwrap();
        assert_eq!(st1[&mapping.id].server.reason, "offline_exported");
        assert_eq!(st1[&mapping.id].client.reason, "offline_exported");

        // 2) Disable mapping then re-enable it -> both return to exported
        let mut m_off = mapping.clone();
        m_off.binding_id.clear();
        m_off.enabled = false;
        store.save_mapping(m_off).unwrap();
        assert!(!is_synced(&srv.id));
        assert!(!is_synced(&cli.id));
        let mut m_on = mapping.clone();
        m_on.binding_id.clear();
        m_on.enabled = true;
        store.save_mapping(m_on).unwrap();
        assert!(is_synced(&srv.id));
        assert!(is_synced(&cli.id));

        // 3) Creating a disabled mapping does not force re-export
        let m_disabled = store
            .save_mapping(Mapping {
                name: "staging".to_string(),
                server_id: srv.id.clone(),
                client_id: cli.id.clone(),
                listen_host: "127.0.0.1".to_string(),
                listen_port: 22223,
                target_host: "127.0.0.1".to_string(),
                target_port: 80,
                network: "tcp".to_string(),
                pool: 1,
                enabled: false,
                ..Default::default()
            })
            .unwrap();
        assert!(is_synced(&srv.id));
        assert!(is_synced(&cli.id));
        store.delete_mapping(&m_disabled.id).unwrap();
        assert!(is_synced(&srv.id));
        assert!(is_synced(&cli.id));

        // 4) Real config edit DOES require re-export, and reverting restores exported state
        let mut m_edit = mapping.clone();
        m_edit.binding_id.clear();
        m_edit.bandwidth_limit = "25Mbps".to_string();
        store.save_mapping(m_edit).unwrap();
        assert!(!is_synced(&srv.id), "real bandwidth edit must require re-export");
        assert!(!is_synced(&cli.id), "real bandwidth edit must require re-export");
        let mut m_revert = mapping.clone();
        m_revert.binding_id.clear();
        m_revert.bandwidth_limit = "10Mbps".to_string();
        store.save_mapping(m_revert).unwrap();
        assert!(is_synced(&srv.id), "reverting edit to exported config must clear re-export prompt");
        assert!(is_synced(&cli.id));

        // 5) Legacy DB without persisted exported_fingerprints still self-heals on disable -> enable
        {
            let g = store.inner.lock();
            let conn = g.db.lock();
            let mut raw_st = load_from_conn(&conn).unwrap();
            raw_st.exported_fingerprints.clear();
            let body = serde_json::to_vec(&raw_st).unwrap();
            conn.execute("UPDATE config SET data=?1 WHERE id=1", params![&body]).unwrap();
        }
        store.set_node_disabled(&cli.id, true).unwrap();
        store.set_node_disabled(&cli.id, false).unwrap();
        assert!(is_synced(&cli.id), "legacy exported offline node must backfill fingerprint before disable");
        assert!(is_synced(&srv.id));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ipv4_ipv6_and_dual_stack_host_validation_and_overlap() {
        let dir = std::env::temp_dir().join(format!("veilink-ipv6-store-{}", crate::auth::token()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("veilink.db");
        let key_path = dir.join("veilink.key");
        let store = Store::open(db.to_str().unwrap(), key_path.to_str().unwrap()).unwrap();

        let (priv_k, _) = crate::tunnel::generate_x25519().unwrap();
        // Bracketed IPv6 inputs normalize to canonical bare IPv6 on save
        let srv = store
            .save_node(Node {
                name: "DualStack-GW".to_string(),
                role: "server".to_string(),
                address: "[fd00:17::6]".to_string(),
                port: 8444,
                tunnel: LocalTLS {
                    protocol: "vless".to_string(),
                    listen_host: "[::]".to_string(),
                    listen_port: 8444,
                    reality: crate::model::Reality {
                        dest: "[2606:4700::1]:443".to_string(),
                        private_key: priv_k,
                        short_ids: "01020304".to_string(),
                        server_names: "www.microsoft.com".to_string(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();
        assert_eq!(srv.address, "fd00:17::6");
        assert_eq!(srv.tunnel.listen_host, "::");
        assert_eq!(srv.connect_endpoints[0].host, "fd00:17::6");

        let cli = store
            .save_node(Node {
                name: "V6-Client".to_string(),
                role: "client".to_string(),
                ..Default::default()
            })
            .unwrap();

        // Mapping on dual-stack `[::]` conflicts with `0.0.0.0` or `::1` on same port (8444)
        let clash_v4 = store.save_mapping(Mapping {
            name: "clash-v4".to_string(),
            server_id: srv.id.clone(),
            client_id: cli.id.clone(),
            listen_host: "0.0.0.0".to_string(),
            listen_port: 8444,
            target_host: "::1".to_string(),
            target_port: 8080,
            network: "tcp".to_string(),
            pool: 1,
            enabled: true,
            ..Default::default()
        });
        assert!(clash_v4.is_err(), "0.0.0.0:8444 must collide with dual-stack [::]:8444");

        // Mapping on a separate port with bracketed IPv6 listen_host & target_host succeeds and normalizes
        let m_v6 = store
            .save_mapping(Mapping {
                name: "v6-web".to_string(),
                server_id: srv.id.clone(),
                client_id: cli.id.clone(),
                listen_host: "[fd00:17::6]".to_string(),
                listen_port: 9443,
                target_host: "[::1]".to_string(),
                target_port: 8080,
                network: "tcp".to_string(),
                pool: 1,
                enabled: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(m_v6.listen_host, "fd00:17::6");
        assert_eq!(m_v6.target_host, "::1");

        // IPv4 wildcard `0.0.0.0` on port 9443 coexists with unicast IPv6 `fd00:17::6` on port 9443
        let m_v4 = store
            .save_mapping(Mapping {
                name: "v4-web".to_string(),
                server_id: srv.id.clone(),
                client_id: cli.id.clone(),
                listen_host: "0.0.0.0".to_string(),
                listen_port: 9443,
                target_host: "127.0.0.1".to_string(),
                target_port: 8080,
                network: "tcp".to_string(),
                pool: 1,
                enabled: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(m_v4.listen_host, "0.0.0.0");

        // Dual-stack `::` on port 9443 MUST conflict with existing 0.0.0.0 / fd00:17::6
        let clash_dual = store.save_mapping(Mapping {
            name: "clash-dual".to_string(),
            server_id: srv.id.clone(),
            client_id: cli.id.clone(),
            listen_host: "::".to_string(),
            listen_port: 9443,
            target_host: "127.0.0.1".to_string(),
            target_port: 8080,
            network: "tcp".to_string(),
            pool: 1,
            enabled: true,
            ..Default::default()
        });
        assert!(clash_dual.is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
