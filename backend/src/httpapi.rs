use std::collections::HashMap;
use std::convert::Infallible;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::ConnectInfo;
use axum::http::{header, Method, Request, Response, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{TimeZone, Utc};
use futures_util::StreamExt;
use parking_lot::Mutex;
use rand::RngCore;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    Ia5String, IsCa, KeyPair, KeyUsagePurpose, SanType, SerialNumber, PKCS_ECDSA_P256_SHA256,
};
use rust_embed::RustEmbed;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;
use url::Url;

use crate::auth::{AuthError, AuthStore, KeyRole, KeyStore, ROLE_ADMIN, ROLE_READONLY};
use crate::buildinfo;
use crate::config::{self, MasterConfigUpdate};
use crate::control::{
    EnrollRequest, EnrollResponse, EventsRequest, EventsResponse, PullRequest, PATH_ENROLL,
    PATH_EVENTS, PATH_PULL,
};
use crate::logring::{Entry as LogEntry, NodeRing, Ring};
use crate::model::{LocalTLS, Mapping, Node};
use crate::store::{ReportedNode, SoftwareReport, Store, StoreError, TrafficBytes};
use crate::tunnel;

#[derive(RustEmbed)]
#[folder = "internal/webui/dist"]
struct EmbeddedWebAssets;

#[derive(Debug, Clone, Default)]
pub struct WebPersistConfig {
    pub db_path: String,
    pub html_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebStatus {
    pub mode: String,
    pub active_version: String,
    pub serving: bool,
    pub prebundled: bool,
}

#[derive(Clone)]
pub struct WebManager {
    dir: String,
    serving: bool,
}

impl WebManager {
    pub fn new(html_dir: String) -> Self {
        let mut wm = Self {
            dir: html_dir,
            serving: false,
        };
        if wm.ensure().is_ok() {
            wm.serving = true;
        }
        wm
    }

    pub fn ensure(&self) -> Result<String, String> {
        if !self.dir.is_empty() {
            let index_path = Path::new(&self.dir).join("index.html");
            let meta = fs::metadata(&index_path)
                .map_err(|e| format!("bundled web unavailable: {}", e))?;
            if !meta.is_file() || meta.len() == 0 {
                return Err("bundled web index.html must be a nonempty regular file".to_string());
            }
            return Ok(self.dir.clone());
        }
        match EmbeddedWebAssets::get("index.html") {
            Some(file) if !file.data.is_empty() => Ok("embedded".to_string()),
            _ => Err("embedded web index.html must be a nonempty regular file".to_string()),
        }
    }

    pub fn status(&self) -> WebStatus {
        WebStatus {
            mode: "builtin".to_string(),
            active_version: self.version(),
            serving: self.serving,
            prebundled: true,
        }
    }

    pub fn version(&self) -> String {
        buildinfo::version().to_string()
    }

    pub fn read_file(&self, rel_path: &str) -> Option<Vec<u8>> {
        if !self.serving {
            return None;
        }
        let clean = clean_relative_path(rel_path)?;
        if !self.dir.is_empty() {
            let base = fs::canonicalize(&self.dir).ok()?;
            let full = base.join(&clean);
            let canon = fs::canonicalize(&full).ok()?;
            if !canon.starts_with(&base) {
                return None;
            }
            if let Ok(meta) = fs::metadata(&canon) {
                if meta.is_file() {
                    return fs::read(&canon).ok();
                }
            }
            return None;
        }
        EmbeddedWebAssets::get(&clean).map(|f| f.data.into_owned())
    }
}

fn clean_relative_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim_start_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return None;
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
            continue;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn content_type_for_path(path: &str) -> &'static str {
    let ext = Path::new(path)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "webp" => "image/webp",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

#[derive(Clone, Debug)]
pub struct StreamEvent {
    pub event_type: String,
    pub data_json: String,
}

const MAX_STREAM_SUBS: usize = 64;

pub struct StreamHub {
    tx: broadcast::Sender<StreamEvent>,
    active_subs: Mutex<usize>,
    on_first_sub: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl StreamHub {
    pub fn new() -> Arc<Self> {
        Self::with_first_sub_hook(None)
    }

    pub fn with_first_sub_hook(
        on_first_sub: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Arc<Self> {
        let (tx, _) = broadcast::channel(256);
        Arc::new(Self {
            tx,
            active_subs: Mutex::new(0),
            on_first_sub,
        })
    }

    pub fn has_subscribers(&self) -> bool {
        *self.active_subs.lock() > 0
    }

    pub fn publish<T: Serialize>(&self, event_type: &str, data: &T) {
        if let Ok(data_json) = serde_json::to_string(data) {
            let _ = self.tx.send(StreamEvent {
                event_type: event_type.to_string(),
                data_json,
            });
        }
    }
}

struct SubGuard {
    hub: Arc<StreamHub>,
}

impl Drop for SubGuard {
    fn drop(&mut self) {
        let mut count = self.hub.active_subs.lock();
        *count = count.saturating_sub(1);
    }
}

const MAX_STREAM_TOKENS: usize = 128;

pub struct StreamTokenStore {
    tokens: Mutex<HashMap<String, i64>>,
}

impl StreamTokenStore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            tokens: Mutex::new(HashMap::new()),
        })
    }

    pub fn issue(&self) -> Option<String> {
        let now = Utc::now().timestamp();
        let mut map = self.tokens.lock();
        map.retain(|_, exp| now <= *exp);
        if map.len() >= MAX_STREAM_TOKENS {
            return None;
        }
        let mut raw = [0u8; 16];
        rand::rng().fill_bytes(&mut raw);
        let tok = format!("st_{}", hex::encode(raw));
        map.insert(tok.clone(), now + 60);
        Some(tok)
    }

    pub fn consume(&self, tok: &str) -> bool {
        if tok.is_empty() {
            return false;
        }
        let now = Utc::now().timestamp();
        let mut map = self.tokens.lock();
        match map.remove(tok) {
            Some(exp) => now <= exp,
            None => false,
        }
    }
}

const MAX_FAIL_WINDOW_IPS: usize = 8192;

struct FailWindow {
    limit: usize,
    window: Duration,
    hits: Mutex<HashMap<String, Vec<Instant>>>,
}

impl FailWindow {
    fn new(limit: usize, window: Duration) -> Self {
        Self {
            limit,
            window,
            hits: Mutex::new(HashMap::new()),
        }
    }

    fn is_limited(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut hits = self.hits.lock();
        if let Some(entry) = hits.get_mut(key) {
            entry.retain(|at| now.duration_since(*at) < self.window);
            let limited = entry.len() >= self.limit;
            if entry.is_empty() {
                hits.remove(key);
            }
            return limited;
        }
        false
    }

    fn allow(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut hits = self.hits.lock();
        if hits.len() > 512 {
            hits.retain(|_, times| {
                times.retain(|at| now.duration_since(*at) < self.window);
                !times.is_empty()
            });
        }
        if hits.len() >= MAX_FAIL_WINDOW_IPS && !hits.contains_key(key) {
            if let Some(oldest_key) = hits
                .iter()
                .min_by_key(|(_, times)| times.last().copied().unwrap_or(now))
                .map(|(k, _)| k.clone())
            {
                hits.remove(&oldest_key);
            }
        }
        let entry = hits.entry(key.to_string()).or_default();
        entry.retain(|at| now.duration_since(*at) < self.window);
        if entry.len() >= self.limit {
            return false;
        }
        entry.push(now);
        true
    }
}

#[derive(Clone)]
pub struct Api {
    store: Arc<Store>,
    #[allow(dead_code)]
    insecure: bool,
    ring: Option<Arc<Ring>>,
    node_ring: Option<NodeRing>,
    key_store: KeyStore,
    auth_store: AuthStore,
    web_manager: WebManager,
    stream_hub: Arc<StreamHub>,
    token_store: Arc<StreamTokenStore>,
    web_persist: WebPersistConfig,
    auth_fails: Arc<FailWindow>,
    auth_sem: Arc<tokio::sync::Semaphore>,
}

impl Api {
    pub fn new(
        store: Arc<Store>,
        insecure_loopback: bool,
        ring: Option<Arc<Ring>>,
        web_persist: WebPersistConfig,
    ) -> Self {
        let key_store = KeyStore::new(store.db());
        if let Err(err) = key_store.migrate() {
            let msg = format!("初始化 api_keys 表失败: {err}");
            eprintln!("veilink master: {msg}");
            if let Some(ref r) = ring {
                r.push_entry("master", "", "ERROR", &msg);
            }
        }
        let auth_store = AuthStore::new(store.db());
        if let Err(err) = auth_store.migrate() {
            let msg = format!("初始化 admin_accounts 表失败: {err}");
            eprintln!("veilink master: {msg}");
            if let Some(ref r) = ring {
                r.push_entry("master", "", "ERROR", &msg);
            }
        } else {
            match auth_store.ensure_install_secret(&web_persist.db_path) {
                Ok(Some((secret, secret_path))) => {
                    let path_text = secret_path
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "<in-memory>".to_string());
                    eprintln!(
                        "\n======================================================================\n\
                         Veilink 首次安装引导（Install Lock 已启用，防访客抢注）\n\
                         初始化安全令牌 (Install Secret): {secret}\n\
                         令牌文件路径: {path_text}\n\
                         请在 Web 控制台首次安装引导中输入此一次性令牌，注册唯一管理员邮箱与密码。\n\
                         完成注册后安全令牌将自动销毁，公开注册入口永久锁定。\n\
                         ======================================================================\n"
                    );
                    if let Some(ref r) = ring {
                        r.push_entry(
                            "master",
                            "",
                            "INFO",
                            format!(
                                "first-time setup required; install secret written to {path_text}"
                            ),
                        );
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    let msg = format!("生成初始化安全令牌失败: {err}");
                    eprintln!("veilink master: {msg}");
                    if let Some(ref r) = ring {
                        r.push_entry("master", "", "ERROR", &msg);
                    }
                }
            }
        }
        let web_manager = WebManager::new(web_persist.html_dir.clone());
        if !web_manager.serving {
            if let Some(ref r) = ring {
                r.push_entry(
                    "master",
                    "",
                    "ERROR",
                    "内置前端资源不可用，Web 请求将返回 503",
                );
            }
        }
        let node_ring = ring.as_ref().map(|r| NodeRing::new((**r).clone()));
        let weak_store = Arc::downgrade(&store);
        let stream_hub = StreamHub::with_first_sub_hook(Some(Arc::new(move || {
            if let Some(st) = weak_store.upgrade() {
                st.wake_all_control_waiters();
            }
        })));
        Self {
            store,
            insecure: insecure_loopback,
            ring,
            node_ring,
            key_store,
            auth_store,
            web_manager,
            stream_hub,
            token_store: StreamTokenStore::new(),
            web_persist,
            auth_fails: Arc::new(FailWindow::new(30, Duration::from_secs(60))),
            auth_sem: Arc::new(tokio::sync::Semaphore::new(8)),
        }
    }

    #[allow(clippy::result_large_err)]
    async fn run_pbkdf2_job<T, F>(&self, job: F) -> Result<T, Response<Body>>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let permit = match tokio::time::timeout(
            Duration::from_secs(2),
            self.auth_sem.clone().acquire_owned(),
        )
        .await
        {
            Ok(Ok(p)) => p,
            _ => return Err(failure_response(StatusCode::TOO_MANY_REQUESTS, true)),
        };
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            job()
        })
        .await
        .map_err(|_| failure_response(StatusCode::INTERNAL_SERVER_ERROR, true))
    }

    pub fn into_router(self) -> axum::Router {
        let api = Arc::new(self);
        axum::Router::new().fallback(move |req: Request<Body>| {
            let api = Arc::clone(&api);
            async move { api.handle(req).await }
        })
    }

    pub async fn handle(&self, req: Request<Body>) -> Response<Body> {
        let method = req.method().clone();
        let path = req.uri().path().to_string();
        let raw_query = req.uri().query().unwrap_or("").to_string();

        // 1. Health check (unauthenticated)
        if path == "/healthz" || path == "/api/health" {
            return json_response(
                StatusCode::OK,
                &serde_json::json!({ "status": "ok" }),
                path.starts_with("/api/"),
            );
        }

        // 2. Version contract (unauthenticated)
        if (path == "/api/version" || path == "/api/v1/version")
            && (method == Method::GET || method == Method::HEAD)
        {
            return json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "api_version": "v1",
                    "backend_version": buildinfo::version(),
                    "web_version": self.web_manager.version(),
                    "web_mode": "builtin",
                }),
                true,
            );
        }

        // 3. Pure HTTP Control Plane (Node <-> Master, Nginx reverse-proxy friendly)
        if path == PATH_ENROLL
            || path == "/api/v1/control/enroll"
            || path == PATH_PULL
            || path == "/api/v1/control/pull"
            || path == PATH_EVENTS
            || path == "/api/v1/control/events"
        {
            return self.serve_control(req, &method, &path, &raw_query).await;
        }

        // 4. Legacy /api/* -> /api/v1/* redirect (301 for GET/HEAD, 308 for methods with body)
        if path.starts_with("/api/") && !path.starts_with("/api/v1/") {
            let target = format!("/api/v1{}", &path["/api".len()..]);
            let status = if method == Method::GET || method == Method::HEAD {
                StatusCode::MOVED_PERMANENTLY
            } else {
                StatusCode::PERMANENT_REDIRECT
            };
            let mut resp = Response::builder()
                .status(status)
                .header(header::LOCATION, target)
                .body(Body::empty())
                .unwrap();
            set_security_headers(resp.headers_mut(), false);
            return resp;
        }

        let is_api = path.starts_with("/api/");

        // 4.5 Public Auth & First-Time Setup endpoints (unauthenticated, rate-limited)
        if path == "/api/v1/auth/status"
            || path == "/api/v1/auth/setup"
            || path == "/api/v1/auth/login"
        {
            return self.serve_public_auth(req, &method, &path).await;
        }

        // 5. Session / API Key authentication (except GET /api/v1/stream which uses one-time token)
        let is_sse = path == "/api/v1/stream" && method == Method::GET;
        let mut role: KeyRole = String::new();
        if !is_sse {
            if let Some(r) = self.authenticate(&req) {
                role = r;
            } else if is_api {
                let ip = client_ip(&req);
                if !self.auth_fails.allow(&ip) {
                    return failure_response(StatusCode::TOO_MANY_REQUESTS, true);
                }
                return failure_response(StatusCode::UNAUTHORIZED, true);
            }
        }

        // 5.5 Authenticated Account & Session endpoints (/api/v1/auth/*)
        if path.starts_with("/api/v1/auth/") {
            return self.serve_authed_auth(req, &method, &path, &role).await;
        }

        // 6. SSE stream & token endpoints
        if path == "/api/v1/stream" && method == Method::GET {
            let params = parse_query(&raw_query);
            let tok = params.get("token").map(|s| s.as_str()).unwrap_or("");
            let authed = self.token_store.consume(tok) || self.authenticate(&req).is_some();
            if !authed {
                return failure_response(StatusCode::UNAUTHORIZED, true);
            }
            return self.serve_sse(&raw_query, req.version());
        }
        if path == "/api/v1/stream/token" && method == Method::POST {
            match self.token_store.issue() {
                Some(token) => {
                    return json_response(
                        StatusCode::OK,
                        &serde_json::json!({
                            "token": token,
                            "expires_in": 60,
                        }),
                        true,
                    );
                }
                None => return failure_response(StatusCode::TOO_MANY_REQUESTS, true),
            }
        }

        // 7. Key management (/api/v1/keys*)
        if path == "/api/v1/keys" || path.starts_with("/api/v1/keys/") {
            return self.serve_keys(req, &method, &path, &role).await;
        }

        // 8. Builtin Web status (/api/v1/web/config)
        if path == "/api/v1/web/config" {
            if role != ROLE_ADMIN {
                return failure_response(StatusCode::FORBIDDEN, true);
            }
            if method == Method::GET {
                return json_response(StatusCode::OK, &self.web_manager.status(), true);
            }
            return failure_response(StatusCode::NOT_FOUND, true);
        }

        // 9. Master general config (/api/v1/master/config)
        if path == "/api/v1/master/config" {
            if role != ROLE_ADMIN {
                return failure_response(StatusCode::FORBIDDEN, true);
            }
            if method == Method::GET {
                match config::get_master_config_view(&self.web_persist.db_path) {
                    Ok(view) => return json_response(StatusCode::OK, &view, true),
                    Err(_) => return failure_response(StatusCode::INTERNAL_SERVER_ERROR, true),
                }
            }
            if method == Method::POST {
                let upd: MasterConfigUpdate = match decode_json_body(req, 64 << 10).await {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
                match config::update_master_config(&self.web_persist.db_path, upd) {
                    Ok(need_restart) => {
                        return json_response(
                            StatusCode::OK,
                            &serde_json::json!({
                                "ok": true,
                                "need_restart": need_restart,
                            }),
                            true,
                        );
                    }
                    Err(e) => {
                        return json_response(
                            StatusCode::BAD_REQUEST,
                            &serde_json::json!({ "error": e }),
                            true,
                        );
                    }
                }
            }
            return failure_response(StatusCode::METHOD_NOT_ALLOWED, true);
        }

        // 10. Business API (/api/v1/*)
        if path.starts_with("/api/v1/") {
            return self
                .serve_api(req, &method, &path, &raw_query, &role)
                .await;
        }

        // 11. Static frontend assets
        if method != Method::GET && method != Method::HEAD {
            return failure_response(StatusCode::METHOD_NOT_ALLOWED, false);
        }
        if self.web_manager.serving {
            if let Some(bytes) = self.web_manager.read_file(&path) {
                let ctype = content_type_for_path(&path);
                let cache_control = if path == "/" || path == "/index.html" {
                    "no-cache, no-store, must-revalidate"
                } else if path.starts_with("/assets/") {
                    "public, max-age=31536000, immutable"
                } else {
                    "no-cache"
                };
                let mut resp = Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, ctype)
                    .header(header::CACHE_CONTROL, cache_control)
                    .body(Body::from(bytes))
                    .unwrap();
                set_security_headers(resp.headers_mut(), false);
                return resp;
            }
            let has_ext = Path::new(&path).extension().is_some();
            if path.starts_with("/assets/") || has_ext {
                let mut resp = Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .header(header::CACHE_CONTROL, "no-cache")
                    .body(Body::from("404 page not found\n"))
                    .unwrap();
                set_security_headers(resp.headers_mut(), false);
                return resp;
            }
            if let Some(index_bytes) = self.web_manager.read_file("index.html") {
                let mut resp = Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                    .header(header::CACHE_CONTROL, "no-cache, no-store, must-revalidate")
                    .body(Body::from(index_bytes))
                    .unwrap();
                set_security_headers(resp.headers_mut(), false);
                return resp;
            }
        }

        json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &serde_json::json!({
                "error": "内置 Web 资源不可用，请检查可执行文件是否完整。"
            }),
            false,
        )
    }

    fn extract_session_token(&self, req: &Request<Body>) -> Option<String> {
        if let Some(bearer) = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
        {
            let trimmed = bearer.trim();
            if trimmed.starts_with("vls_") {
                return Some(trimmed.to_string());
            }
        }
        if !Self::cookie_csrf_allowed(req) {
            return None;
        }
        if let Some(cookie_hdr) = req.headers().get(header::COOKIE).and_then(|v| v.to_str().ok()) {
            for part in cookie_hdr.split(';') {
                if let Some((k, v)) = part.trim().split_once('=') {
                    if k.trim() == "veilink_session" {
                        let val = v.trim();
                        if val.starts_with("vls_") {
                            return Some(val.to_string());
                        }
                    }
                }
            }
        }
        None
    }

    /// Block cross-site and same-site subdomain CSRF when authenticating solely
    /// via the `veilink_session` cookie on state-mutating HTTP methods.
    fn cookie_csrf_allowed(req: &Request<Body>) -> bool {
        if matches!(
            *req.method(),
            Method::GET | Method::HEAD | Method::OPTIONS
        ) {
            return true;
        }
        if let Some(sfs) = req
            .headers()
            .get("Sec-Fetch-Site")
            .and_then(|v| v.to_str().ok())
        {
            let sfs = sfs.trim();
            if !sfs.eq_ignore_ascii_case("same-origin") && !sfs.eq_ignore_ascii_case("none") {
                return false;
            }
        }
        if let Some(origin_raw) = req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
            let origin_raw = origin_raw.trim();
            if origin_raw.eq_ignore_ascii_case("null") {
                return false;
            }
            let Ok(origin_url) = Url::parse(origin_raw) else {
                return false;
            };
            let Some(host_hdr) = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()) else {
                return false;
            };
            let Some(origin_host) = origin_url.host_str() else {
                return false;
            };
            let origin_authority = match origin_url.port() {
                Some(p) => {
                    if origin_host.contains(':') && !origin_host.starts_with('[') {
                        format!("[{origin_host}]:{p}")
                    } else {
                        format!("{origin_host}:{p}")
                    }
                }
                None => {
                    if origin_host.contains(':') && !origin_host.starts_with('[') {
                        format!("[{origin_host}]")
                    } else {
                        origin_host.to_string()
                    }
                }
            };
            let host_trimmed = host_hdr.trim();
            let default_port_authority = match origin_url.scheme() {
                "https" => format!("{origin_authority}:443"),
                "http" => format!("{origin_authority}:80"),
                _ => String::new(),
            };
            if !host_trimmed.eq_ignore_ascii_case(&origin_authority)
                && (default_port_authority.is_empty()
                    || !host_trimmed.eq_ignore_ascii_case(&default_port_authority))
            {
                return false;
            }
        }
        true
    }

    fn is_secure_request(&self, req: &Request<Body>) -> bool {
        if !self.insecure {
            return true;
        }
        let peer = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0.ip().to_string())
            .unwrap_or_else(|| "127.0.0.1".to_string());
        if !is_trusted_proxy_ip(&peer) {
            return false;
        }
        req.headers()
            .get("X-Forwarded-Proto")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("https"))
    }

    fn session_cookie_header(token: &str, max_age_secs: i64, secure: bool) -> String {
        let sec = if secure { "; Secure" } else { "" };
        format!(
            "veilink_session={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age_secs}{sec}"
        )
    }

    fn authenticate(&self, req: &Request<Body>) -> Option<KeyRole> {
        if let Some(sess_tok) = self.extract_session_token(req) {
            if let Some(ident) = self.auth_store.validate_session(&sess_tok) {
                return Some(ident.role);
            }
        }
        let mut key = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .unwrap_or("");
        if key.is_empty() {
            key = req
                .headers()
                .get("X-API-Key")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
        }
        if key.is_empty() {
            return None;
        }
        self.key_store.validate(key)
    }

    async fn serve_public_auth(
        &self,
        req: Request<Body>,
        method: &Method,
        path: &str,
    ) -> Response<Body> {
        let secure = self.is_secure_request(&req);
        let ip = client_ip(&req);

        if path == "/api/v1/auth/status" {
            if *method != Method::GET {
                return failure_response(StatusCode::METHOD_NOT_ALLOWED, true);
            }
            let installed = self.auth_store.is_installed();
            let authed_session = self
                .extract_session_token(&req)
                .and_then(|t| self.auth_store.validate_session(&t));
            let user_json = if let Some(ref _sess) = authed_session {
                self.auth_store
                    .account_info()
                    .ok()
                    .flatten()
                    .map(|(acc, active_sessions)| {
                        serde_json::json!({
                            "email": acc.email,
                            "created_at": acc.created_at,
                            "updated_at": acc.updated_at,
                            "last_login": acc.last_login,
                            "active_sessions": active_sessions,
                        })
                    })
            } else {
                None
            };
            let secret_hint_path = crate::auth::install_secret_path(&self.web_persist.db_path)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "/data/.install_secret".to_string());
            return json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "installed": installed,
                    "locked": installed,
                    "single_admin_only": true,
                    "secret_file_hint": if installed { "" } else { secret_hint_path.as_str() },
                    "authenticated": authed_session.is_some(),
                    "user": user_json,
                }),
                true,
            );
        }

        if path == "/api/v1/auth/setup" {
            if *method != Method::POST {
                return failure_response(StatusCode::METHOD_NOT_ALLOWED, true);
            }
            if self.auth_fails.is_limited(&ip) {
                return failure_response(StatusCode::TOO_MANY_REQUESTS, true);
            }
            if self.auth_store.is_installed() {
                return json_response(
                    StatusCode::FORBIDDEN,
                    &serde_json::json!({ "error": AuthError::AlreadyInstalled.to_string() }),
                    true,
                );
            }
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct SetupReq {
                install_secret: String,
                email: String,
                password: String,
            }
            let body: SetupReq = match decode_json_body(req, 16 << 10).await {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let auth_store = self.auth_store.clone();
            let db_path = self.web_persist.db_path.clone();
            let setup_res = match self
                .run_pbkdf2_job(move || {
                    auth_store.setup_admin(
                        &db_path,
                        &body.install_secret,
                        &body.email,
                        &body.password,
                    )
                })
                .await
            {
                Ok(r) => r,
                Err(resp) => return resp,
            };
            match setup_res {
                Ok((acc, token)) => {
                    if let Some(ref r) = self.ring {
                        r.push_entry(
                            "master",
                            "",
                            "INFO",
                            format!("initial admin registered and setup locked email={}", acc.email),
                        );
                    }
                    let mut resp = json_response(
                        StatusCode::CREATED,
                        &serde_json::json!({
                            "ok": true,
                            "token": token,
                            "user": {
                                "email": acc.email,
                                "created_at": acc.created_at,
                                "updated_at": acc.updated_at,
                                "last_login": acc.last_login,
                                "active_sessions": 1,
                            },
                        }),
                        true,
                    );
                    if let Ok(hv) = header::HeaderValue::from_str(&Self::session_cookie_header(
                        &token,
                        7 * 24 * 3600,
                        secure,
                    )) {
                        resp.headers_mut().insert(header::SET_COOKIE, hv);
                    }
                    return resp;
                }
                Err(err @ AuthError::AlreadyInstalled) => {
                    return json_response(
                        StatusCode::FORBIDDEN,
                        &serde_json::json!({ "error": err.to_string() }),
                        true,
                    );
                }
                Err(err @ AuthError::InvalidInstallSecret) => {
                    if !self.auth_fails.allow(&ip) {
                        return failure_response(StatusCode::TOO_MANY_REQUESTS, true);
                    }
                    return json_response(
                        StatusCode::UNAUTHORIZED,
                        &serde_json::json!({ "error": err.to_string() }),
                        true,
                    );
                }
                Err(err @ AuthError::InvalidEmail(_)) | Err(err @ AuthError::InvalidPassword(_)) => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({ "error": err.to_string() }),
                        true,
                    );
                }
                Err(err) => {
                    return json_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &serde_json::json!({ "error": err.to_string() }),
                        true,
                    );
                }
            }
        }

        if path == "/api/v1/auth/login" {
            if *method != Method::POST {
                return failure_response(StatusCode::METHOD_NOT_ALLOWED, true);
            }
            if self.auth_fails.is_limited(&ip) {
                return failure_response(StatusCode::TOO_MANY_REQUESTS, true);
            }
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct LoginReq {
                email: String,
                password: String,
            }
            let body: LoginReq = match decode_json_body(req, 16 << 10).await {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let auth_store = self.auth_store.clone();
            let login_res = match self
                .run_pbkdf2_job(move || auth_store.login(&body.email, &body.password))
                .await
            {
                Ok(r) => r,
                Err(resp) => return resp,
            };
            match login_res {
                Ok((acc, token)) => {
                    let active_sessions = self
                        .auth_store
                        .account_info()
                        .ok()
                        .flatten()
                        .map(|(_, c)| c)
                        .unwrap_or(1);
                    let mut resp = json_response(
                        StatusCode::OK,
                        &serde_json::json!({
                            "ok": true,
                            "token": token,
                            "user": {
                                "email": acc.email,
                                "created_at": acc.created_at,
                                "updated_at": acc.updated_at,
                                "last_login": acc.last_login,
                                "active_sessions": active_sessions,
                            },
                        }),
                        true,
                    );
                    if let Ok(hv) = header::HeaderValue::from_str(&Self::session_cookie_header(
                        &token,
                        7 * 24 * 3600,
                        secure,
                    )) {
                        resp.headers_mut().insert(header::SET_COOKIE, hv);
                    }
                    return resp;
                }
                Err(err @ AuthError::NotInstalled) => {
                    return json_response(
                        StatusCode::CONFLICT,
                        &serde_json::json!({ "error": err.to_string() }),
                        true,
                    );
                }
                Err(err @ AuthError::InvalidCredentials) => {
                    if !self.auth_fails.allow(&ip) {
                        return failure_response(StatusCode::TOO_MANY_REQUESTS, true);
                    }
                    return json_response(
                        StatusCode::UNAUTHORIZED,
                        &serde_json::json!({ "error": err.to_string() }),
                        true,
                    );
                }
                Err(err) => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({ "error": err.to_string() }),
                        true,
                    );
                }
            }
        }

        failure_response(StatusCode::NOT_FOUND, true)
    }

    async fn serve_authed_auth(
        &self,
        req: Request<Body>,
        method: &Method,
        path: &str,
        role: &str,
    ) -> Response<Body> {
        let secure = self.is_secure_request(&req);
        let sess_tok = self.extract_session_token(&req);

        if path == "/api/v1/auth/me" && *method == Method::GET {
            return match self.auth_store.account_info() {
                Ok(Some((acc, active_sessions))) => json_response(
                    StatusCode::OK,
                    &serde_json::json!({
                        "email": acc.email,
                        "role": role,
                        "created_at": acc.created_at,
                        "updated_at": acc.updated_at,
                        "last_login": acc.last_login,
                        "active_sessions": active_sessions,
                    }),
                    true,
                ),
                Ok(None) => failure_response(StatusCode::NOT_FOUND, true),
                Err(_) => failure_response(StatusCode::INTERNAL_SERVER_ERROR, true),
            };
        }

        if path == "/api/v1/auth/logout" && *method == Method::POST {
            if let Some(ref tok) = sess_tok {
                self.auth_store.logout_session(tok);
            }
            let mut resp = json_response(StatusCode::OK, &serde_json::json!({ "ok": true }), true);
            if let Ok(hv) =
                header::HeaderValue::from_str(&Self::session_cookie_header("", 0, secure))
            {
                resp.headers_mut().insert(header::SET_COOKIE, hv);
            }
            return resp;
        }

        if role != ROLE_ADMIN {
            return failure_response(StatusCode::FORBIDDEN, true);
        }

        if path == "/api/v1/auth/password" && *method == Method::POST {
            let ip = client_ip(&req);
            if self.auth_fails.is_limited(&ip) {
                return failure_response(StatusCode::TOO_MANY_REQUESTS, true);
            }
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct ChangePasswordReq {
                current_password: String,
                new_password: String,
                #[serde(default)]
                revoke_other_sessions: bool,
            }
            let body: ChangePasswordReq = match decode_json_body(req, 16 << 10).await {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let auth_store = self.auth_store.clone();
            let keep_tok = sess_tok.clone();
            let pw_res = match self
                .run_pbkdf2_job(move || {
                    auth_store.change_password(
                        &body.current_password,
                        &body.new_password,
                        keep_tok.as_deref(),
                        body.revoke_other_sessions,
                    )
                })
                .await
            {
                Ok(r) => r,
                Err(resp) => return resp,
            };
            return match pw_res {
                Ok(revoked) => json_response(
                    StatusCode::OK,
                    &serde_json::json!({ "ok": true, "revoked_sessions": revoked }),
                    true,
                ),
                Err(AuthError::InvalidCredentials) => {
                    if !self.auth_fails.allow(&ip) {
                        return failure_response(StatusCode::TOO_MANY_REQUESTS, true);
                    }
                    json_response(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({ "error": "当前密码不正确" }),
                        true,
                    )
                }
                Err(err) => json_response(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "error": err.to_string() }),
                    true,
                ),
            };
        }

        if path == "/api/v1/auth/email" && *method == Method::POST {
            let ip = client_ip(&req);
            if self.auth_fails.is_limited(&ip) {
                return failure_response(StatusCode::TOO_MANY_REQUESTS, true);
            }
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct ChangeEmailReq {
                current_password: String,
                new_email: String,
            }
            let body: ChangeEmailReq = match decode_json_body(req, 16 << 10).await {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let auth_store = self.auth_store.clone();
            let email_res = match self
                .run_pbkdf2_job(move || {
                    auth_store.change_email(&body.current_password, &body.new_email)
                })
                .await
            {
                Ok(r) => r,
                Err(resp) => return resp,
            };
            return match email_res {
                Ok(acc) => json_response(
                    StatusCode::OK,
                    &serde_json::json!({
                        "ok": true,
                        "email": acc.email,
                        "updated_at": acc.updated_at,
                    }),
                    true,
                ),
                Err(AuthError::InvalidCredentials) => {
                    if !self.auth_fails.allow(&ip) {
                        return failure_response(StatusCode::TOO_MANY_REQUESTS, true);
                    }
                    json_response(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({ "error": "当前密码不正确" }),
                        true,
                    )
                }
                Err(err) => json_response(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "error": err.to_string() }),
                    true,
                ),
            };
        }

        if path == "/api/v1/auth/sessions/revoke-others" && *method == Method::POST {
            let revoked = sess_tok
                .as_deref()
                .map(|t| self.auth_store.revoke_other_sessions(t))
                .unwrap_or(0);
            return json_response(
                StatusCode::OK,
                &serde_json::json!({ "ok": true, "revoked_sessions": revoked }),
                true,
            );
        }

        failure_response(StatusCode::NOT_FOUND, true)
    }

    async fn serve_control(
        &self,
        req: Request<Body>,
        method: &Method,
        path: &str,
        raw_query: &str,
    ) -> Response<Body> {
        if *method != Method::POST {
            return failure_response(StatusCode::METHOD_NOT_ALLOWED, true);
        }
        let ip = client_ip(&req);
        if self.auth_fails.is_limited(&ip) {
            return failure_response(StatusCode::TOO_MANY_REQUESTS, true);
        }
        let auth_rejected = |fails: &FailWindow, peer_ip: &str| -> Response<Body> {
            if !fails.allow(peer_ip) {
                return failure_response(StatusCode::TOO_MANY_REQUESTS, true);
            }
            let mut resp = failure_response(StatusCode::UNAUTHORIZED, true);
            resp.headers_mut().insert(
                "X-Veilink-Auth-Rejected",
                header::HeaderValue::from_static("1"),
            );
            resp
        };
        match path {
            PATH_ENROLL | "/api/v1/control/enroll" => {
                let body: EnrollRequest = match decode_json_body(req, 64 << 10).await {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
                match self.store.enroll(&body.node_id, &body.token) {
                    Ok(credential) => {
                        self.stream_hub.publish(
                            "node",
                            &serde_json::json!({ "id": body.node_id }),
                        );
                        json_response(
                            StatusCode::OK,
                            &EnrollResponse { credential },
                            true,
                        )
                    }
                    Err(StoreError::Auth) => auth_rejected(&self.auth_fails, &ip),
                    Err(StoreError::Invalid(_)) => failure_response(StatusCode::BAD_REQUEST, true),
                    Err(_) => failure_response(StatusCode::INTERNAL_SERVER_ERROR, true),
                }
            }
            PATH_PULL | "/api/v1/control/pull" => {
                let peer_capable = request_is_peer_capable(&req, raw_query);
                let body: PullRequest = match decode_json_body(req, 64 << 10).await {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
                match self
                    .store
                    .pull_snapshot(&body.node_id, &body.credential, peer_capable)
                {
                    Ok((snap, bumped_rev)) => {
                        if let Some(new_rev) = bumped_rev {
                            self.stream_hub.publish(
                                "node",
                                &serde_json::json!({
                                    "id": body.node_id,
                                    "node_id": body.node_id,
                                    "desired_revision": new_rev,
                                }),
                            );
                            self.stream_hub.publish(
                                "tunnel",
                                &serde_json::json!({ "node_id": body.node_id }),
                            );
                            self.stream_hub.publish(
                                "stats",
                                &serde_json::json!({ "node_id": body.node_id }),
                            );
                        }
                        json_response(StatusCode::OK, &snap, true)
                    }
                    Err(StoreError::Auth) => auth_rejected(&self.auth_fails, &ip),
                    Err(StoreError::Invalid(_)) => failure_response(StatusCode::BAD_REQUEST, true),
                    Err(_) => failure_response(StatusCode::INTERNAL_SERVER_ERROR, true),
                }
            }
            PATH_EVENTS | "/api/v1/control/events" => {
                let peer_capable = request_is_peer_capable(&req, raw_query);
                let header_telemetry = req
                    .headers()
                    .get("X-Veilink-Telemetry")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.trim() == "1");
                let body: EventsRequest = match decode_json_body(req, 64 << 10).await {
                    Ok(v) => v,
                    Err(resp) => return resp,
                };
                if body.applied_revision < 0 || body.applied_revision > 9_007_199_254_740_991 {
                    return failure_response(StatusCode::BAD_REQUEST, true);
                }
                let failed_mapping_ids: Vec<String> = body
                    .failed_mappings
                    .iter()
                    .filter(|id| !id.is_empty() && id.len() <= 128)
                    .take(64)
                    .cloned()
                    .collect();
                let (mut rev, node_changed) = match self.store.heartbeat_report(
                    &body.node_id,
                    &body.credential,
                    body.applied_revision,
                    !body.error.is_empty(),
                    &failed_mapping_ids,
                    SoftwareReport {
                        software_version: body.software_version.clone(),
                        software_commit: body.software_commit.clone(),
                    },
                ) {
                    Ok(r) => r,
                    Err(StoreError::Auth) => return auth_rejected(&self.auth_fails, &ip),
                    Err(StoreError::Invalid(_)) => {
                        return failure_response(StatusCode::BAD_REQUEST, true)
                    }
                    Err(_) => return failure_response(StatusCode::INTERNAL_SERVER_ERROR, true),
                };
                let peer_bumped_rev = if peer_capable {
                    self.store.mark_peer_capable(&body.node_id).ok().flatten()
                } else {
                    None
                };
                if let Some(new_rev) = peer_bumped_rev {
                    rev = new_rev;
                }

                let empty_links: &[String] = &[];
                let link_slice: &[String] = body.links.as_ref().map_or(empty_links, |v| {
                    if v.len() > 64 {
                        &v[..64]
                    } else {
                        &v[..]
                    }
                });
                let links_changed = match self
                    .store
                    .report_links_with_change(&body.node_id, &body.credential, link_slice)
                {
                    Ok(changed) => changed,
                    Err(e) => {
                        return match e {
                            StoreError::Auth => auth_rejected(&self.auth_fails, &ip),
                            StoreError::Invalid(_) => failure_response(StatusCode::BAD_REQUEST, true),
                            _ => failure_response(StatusCode::INTERNAL_SERVER_ERROR, true),
                        };
                    }
                };

                let mut traffic_changed = false;
                if let Some(ref traffic_map) = body.traffic {
                    if body.traffic_epoch.is_empty()
                        || body.traffic_seq < 1
                        || body.traffic_seq > 9_007_199_254_740_991
                        || traffic_map.len() > 128
                    {
                        return failure_response(StatusCode::BAD_REQUEST, true);
                    }
                    let mut totals = HashMap::with_capacity(traffic_map.len());
                    for (mapping_id, pair) in traffic_map {
                        if pair.up > 9_007_199_254_740_991 || pair.down > 9_007_199_254_740_991 {
                            return failure_response(StatusCode::BAD_REQUEST, true);
                        }
                        totals.insert(
                            mapping_id.clone(),
                            TrafficBytes {
                                up_bytes: pair.up,
                                down_bytes: pair.down,
                            },
                        );
                    }
                    match self.store.report_traffic_with_change(
                        &body.node_id,
                        &body.credential,
                        &body.traffic_epoch,
                        body.traffic_seq,
                        totals,
                    ) {
                        Ok(changed) => traffic_changed = changed,
                        Err(e) => match e {
                            StoreError::Invalid(_) => {}
                            StoreError::Auth => {
                                return auth_rejected(&self.auth_fails, &ip)
                            }
                            _ => return failure_response(StatusCode::INTERNAL_SERVER_ERROR, true),
                        },
                    }
                }

                if !body.logs.is_empty() {
                    if let Some(ref nr) = self.node_ring {
                        nr.ingest(&body.node_id, &body.logs);
                    }
                    self.stream_hub.publish(
                        "log",
                        &serde_json::json!({ "source": "node", "node_id": body.node_id }),
                    );
                }
                if node_changed || peer_bumped_rev.is_some() {
                    self.stream_hub.publish(
                        "node",
                        &serde_json::json!({
                            "id": body.node_id,
                            "node_id": body.node_id,
                            "applied_revision": body.applied_revision,
                        }),
                    );
                }
                if links_changed || peer_bumped_rev.is_some() {
                    self.stream_hub.publish(
                        "tunnel",
                        &serde_json::json!({ "node_id": body.node_id }),
                    );
                }
                if links_changed || traffic_changed || peer_bumped_rev.is_some() {
                    self.stream_hub.publish(
                        "stats",
                        &serde_json::json!({ "node_id": body.node_id }),
                    );
                }
                let payload_telemetry =
                    body.host_facts.is_some() || body.host_metrics.is_some();
                if payload_telemetry {
                    let peer_ip = ip.parse::<IpAddr>().ok();
                    if let Some(view) = self.store.report_node_telemetry(
                        &body.node_id,
                        body.host_facts,
                        body.host_metrics,
                        peer_ip,
                        false,
                    ) {
                        self.stream_hub.publish(
                            "telemetry",
                            &serde_json::json!({
                                "node_id": body.node_id,
                                "telemetry": view,
                            }),
                        );
                    }
                }

                let params = parse_query(raw_query);
                let query_telemetry = params.get("telemetry").is_some_and(|v| v == "1");
                let node_supports_telemetry =
                    header_telemetry || query_telemetry || payload_telemetry;

                let mut wake_rx = self.store.subscribe_control_wake();
                let live_viewers = self.stream_hub.has_subscribers();
                let target_interval_ms: u64 = if live_viewers { 3_000 } else { 15_000 };

                let wait_ms = params
                    .get("wait_ms")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0)
                    .min(25_000);
                let effective_wait_ms = if node_supports_telemetry {
                    wait_ms.min(target_interval_ms)
                } else {
                    wait_ms
                };

                let mut refresh = self.store.take_pending_refresh(&body.node_id);
                if peer_bumped_rev.is_some() {
                    refresh = refresh || rev != body.applied_revision;
                }
                if !refresh && effective_wait_ms > 0 && rev == body.applied_revision {
                    let mut sub = self.store.subscribe(&body.node_id);
                    if self.store.take_pending_refresh(&body.node_id) {
                        refresh = true;
                    } else {
                        match self.store.snapshot_for_pull(
                            &body.node_id,
                            &body.credential,
                            peer_capable,
                        ) {
                            Ok(snap) => {
                                if snap.revision != rev {
                                    rev = snap.revision;
                                    refresh = true;
                                }
                            }
                            Err(StoreError::Auth) => {
                                return auth_rejected(&self.auth_fails, &ip)
                            }
                            Err(StoreError::Invalid(_)) => {
                                return failure_response(StatusCode::BAD_REQUEST, true)
                            }
                            Err(_) => {
                                return failure_response(StatusCode::INTERNAL_SERVER_ERROR, true)
                            }
                        }
                    }
                    let should_short_circuit = node_supports_telemetry
                        && effective_wait_ms > 3_000
                        && self.stream_hub.has_subscribers();
                    if !refresh && !should_short_circuit {
                        let sleep_fut =
                            tokio::time::sleep(Duration::from_millis(effective_wait_ms));
                        tokio::pin!(sleep_fut);
                        tokio::select! {
                            _ = &mut sleep_fut => {}
                            msg = sub.rx.recv() => {
                                if msg.is_some() {
                                    let _ = self.store.take_pending_refresh(&body.node_id);
                                    match self.store.snapshot_for_pull(
                                        &body.node_id,
                                        &body.credential,
                                        peer_capable,
                                    ) {
                                        Ok(snap) => {
                                            rev = snap.revision;
                                            refresh = true;
                                        }
                                        Err(StoreError::Auth) => {
                                            return auth_rejected(&self.auth_fails, &ip)
                                        }
                                        Err(StoreError::Invalid(_)) => {
                                            return failure_response(StatusCode::BAD_REQUEST, true)
                                        }
                                        Err(_) => {
                                            return failure_response(
                                                StatusCode::INTERNAL_SERVER_ERROR,
                                                true,
                                            )
                                        }
                                    }
                                }
                            }
                            _ = wake_rx.changed(), if node_supports_telemetry && effective_wait_ms > 3_000 => {}
                        }
                    }
                }

                let report_interval_ms = if node_supports_telemetry {
                    if self.stream_hub.has_subscribers() {
                        3_000
                    } else {
                        15_000
                    }
                } else {
                    0
                };
                json_response(
                    StatusCode::OK,
                    &EventsResponse {
                        revision: rev,
                        refresh,
                        report_interval_ms,
                    },
                    true,
                )
            }
            _ => failure_response(StatusCode::NOT_FOUND, true),
        }
    }

    fn serve_sse(&self, raw_query: &str, version: axum::http::Version) -> Response<Body> {
        let became_first = {
            let mut active = self.stream_hub.active_subs.lock();
            if *active >= MAX_STREAM_SUBS {
                return Response::builder()
                    .status(StatusCode::TOO_MANY_REQUESTS)
                    .body(Body::from("too many streams\n"))
                    .unwrap();
            }
            *active += 1;
            *active == 1
        };
        let guard = SubGuard {
            hub: Arc::clone(&self.stream_hub),
        };
        if became_first {
            if let Some(ref hook) = self.stream_hub.on_first_sub {
                hook();
            }
        }
        let params = parse_query(raw_query);
        let filter_types: Option< Vec<String> > = params.get("types").and_then(|s| {
            let v: Vec<String> = s
                .split(',')
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect();
            if v.is_empty() {
                None
            } else {
                Some(v)
            }
        });

        let rx = self.stream_hub.tx.subscribe();
        let initial = format!("event: hello\ndata: {{\"time\":{}}}\n\n", Utc::now().timestamp());
        let s = async_stream(guard, rx, filter_types, initial);
        let mut builder = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .header(header::CACHE_CONTROL, "no-cache, no-transform")
            .header("X-Accel-Buffering", "no");
        // RFC 9113 §8.2.2 forbids hop-by-hop `Connection` headers in HTTP/2 responses.
        if version < axum::http::Version::HTTP_2 {
            builder = builder.header(header::CONNECTION, "keep-alive");
        }
        let mut resp = builder.body(Body::from_stream(s)).unwrap();
        set_security_headers(resp.headers_mut(), false);
        resp
    }

    async fn serve_keys(
        &self,
        req: Request<Body>,
        method: &Method,
        path: &str,
        role: &str,
    ) -> Response<Body> {
        if role != ROLE_ADMIN {
            return failure_response(StatusCode::FORBIDDEN, true);
        }
        if path == "/api/v1/keys" && *method == Method::GET {
            return match self.key_store.list() {
                Ok(keys) => json_response(StatusCode::OK, &keys, true),
                Err(_) => failure_response(StatusCode::INTERNAL_SERVER_ERROR, true),
            };
        }
        if path == "/api/v1/keys" && *method == Method::POST {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct CreateKeyReq {
                #[serde(default)]
                name: String,
                #[serde(default)]
                role: String,
            }
            let body: CreateKeyReq = match decode_json_body(req, 64 << 10).await {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let target_role = if body.role.is_empty() || body.role == ROLE_ADMIN {
                ROLE_ADMIN
            } else if body.role == ROLE_READONLY {
                ROLE_READONLY
            } else {
                return failure_response(StatusCode::BAD_REQUEST, true);
            };
            return match self.key_store.create_named(&body.name, target_role) {
                Ok((plaintext, final_name)) => json_response(
                    StatusCode::CREATED,
                    &serde_json::json!({
                        "key": plaintext,
                        "name": final_name,
                        "role": target_role,
                    }),
                    true,
                ),
                Err(_) => failure_response(StatusCode::BAD_REQUEST, true),
            };
        }
        if let Some(id_str) = path.strip_prefix("/api/v1/keys/") {
            if *method == Method::DELETE {
                let id: i64 = match id_str.parse() {
                    Ok(v) => v,
                    Err(_) => return failure_response(StatusCode::BAD_REQUEST, true),
                };
                return match self.key_store.revoke(id) {
                    Ok(()) => json_response(StatusCode::OK, &serde_json::json!({ "ok": true }), true),
                    Err(_) => failure_response(StatusCode::BAD_REQUEST, true),
                };
            }
        }
        failure_response(StatusCode::NOT_FOUND, true)
    }

    async fn serve_api(
        &self,
        req: Request<Body>,
        method: &Method,
        path: &str,
        raw_query: &str,
        role: &str,
    ) -> Response<Body> {
        if *method != Method::GET && role != ROLE_ADMIN {
            return failure_response(StatusCode::FORBIDDEN, true);
        }
        let trimmed = path.strip_prefix("/api/v1/").unwrap_or("");
        let p: Vec<&str> = trimmed.split('/').collect();
        let decoded_id = if p.len() > 1 {
            percent_decode_segment(p[1])
        } else {
            String::new()
        };
        let id = decoded_id.as_str();

        match p[0] {
            "logs" => {
                if *method == Method::GET && p.len() == 1 {
                    let q = parse_query(raw_query);
                    let source = q.get("source").map(|s| s.as_str()).unwrap_or("");
                    let node_id = q.get("node_id").map(|s| s.as_str()).unwrap_or("");
                    let level = q.get("level").map(|s| s.as_str()).unwrap_or("");
                    let mut limit = 200usize;
                    if let Some(ls) = q.get("limit") {
                        if let Ok(n) = ls.parse::<usize>() {
                            if n > 0 {
                                limit = n;
                            }
                        }
                    }
                    if limit > 2000 {
                        limit = 2000;
                    }
                    let entries: Vec<LogEntry> = match self.ring {
                        Some(ref r) => r.query(source, node_id, level, limit),
                        None => Vec::new(),
                    };
                    json_response(StatusCode::OK, &entries, true)
                } else {
                    failure_response(StatusCode::NOT_FOUND, true)
                }
            }
            "traffic" => {
                if *method == Method::GET && p.len() == 1 {
                    match self.store.traffic_rows() {
                        Ok(rows) => json_response(StatusCode::OK, &rows, true),
                        Err(_) => failure_response(StatusCode::BAD_REQUEST, true),
                    }
                } else {
                    failure_response(StatusCode::NOT_FOUND, true)
                }
            }
            "stats" => {
                if *method == Method::GET && p.len() == 1 {
                    match self.compute_stats() {
                        Ok(v) => json_response(StatusCode::OK, &v, true),
                        Err(_) => failure_response(StatusCode::BAD_REQUEST, true),
                    }
                } else {
                    failure_response(StatusCode::NOT_FOUND, true)
                }
            }
            "nodes" => {
                if p.len() == 3 && (p[2] == "join" || p[2] == "enroll") {
                    let nodes = match self.store.nodes() {
                        Ok(v) => v,
                        Err(_) => return failure_response(StatusCode::BAD_REQUEST, true),
                    };
                    for n in &nodes {
                        if n.id == id && n.embedded {
                            return failure_response(StatusCode::BAD_REQUEST, true);
                        }
                    }
                }
                if p.len() == 2 && id == "generate" {
                    if *method != Method::POST {
                        return failure_response(StatusCode::NOT_FOUND, true);
                    }
                    return serve_generate(req).await;
                }
                if *method == Method::GET && p.len() == 1 {
                    return match self.store.reported_nodes() {
                        Ok(mut nodes) => {
                            if role != ROLE_ADMIN {
                                for n in &mut nodes {
                                    *n = redact_reported(n.clone());
                                }
                            }
                            json_response(StatusCode::OK, &nodes, true)
                        }
                        Err(_) => failure_response(StatusCode::BAD_REQUEST, true),
                    };
                }
                if *method == Method::GET && p.len() == 2 {
                    return match self.store.reported_nodes() {
                        Ok(nodes) => match nodes.into_iter().find(|n| n.node.id == id) {
                            Some(mut node) => {
                                if role != ROLE_ADMIN {
                                    node = redact_reported(node);
                                }
                                json_response(StatusCode::OK, &node, true)
                            }
                            None => failure_response(StatusCode::NOT_FOUND, true),
                        },
                        Err(_) => failure_response(StatusCode::BAD_REQUEST, true),
                    };
                }
                if (*method == Method::POST && p.len() == 1)
                    || (*method == Method::PUT && p.len() == 2)
                {
                    let val: serde_json::Value = match decode_json_body(req, 1 << 20).await {
                        Ok(v) => v,
                        Err(resp) => return resp,
                    };
                    if let Some(obj) = val.as_object() {
                        if obj.contains_key("client_tunnel") && !obj["client_tunnel"].is_null() {
                            return failure_response(StatusCode::BAD_REQUEST, true);
                        }
                        if let Some(arr) = obj.get("tunnels").and_then(|v| v.as_array()) {
                            for item in arr {
                                if let Some(t_obj) = item.as_object() {
                                    if t_obj.contains_key("client_tunnel")
                                        && !t_obj["client_tunnel"].is_null()
                                    {
                                        return failure_response(StatusCode::BAD_REQUEST, true);
                                    }
                                }
                            }
                        }
                    }
                    let mut node: Node = match serde_json::from_value(val) {
                        Ok(n) => n,
                        Err(_) => return failure_response(StatusCode::BAD_REQUEST, true),
                    };
                    node.id = id.to_string();
                    let mut hb_rx = self.store.subscribe_heartbeat();
                    let had_listener = self.store.has_active_listener(id);
                    return match self.store.save_node(node) {
                        Ok(saved) => {
                            if had_listener {
                                self.wait_node_heartbeat(&mut hb_rx, id, Duration::from_millis(120))
                                    .await;
                            }
                            let latest = self
                                .store
                                .reported_nodes()
                                .ok()
                                .and_then(|list| list.into_iter().find(|n| n.node.id == saved.id))
                                .unwrap_or_else(|| ReportedNode {
                                    node: saved,
                                    ..Default::default()
                                });
                            self.log_mgmt("nodes", method.as_str(), &latest.node.id);
                            json_response(StatusCode::OK, &latest, true)
                        }
                        Err(StoreError::Invalid(msg)) if !msg.is_empty() => json_response(
                            StatusCode::BAD_REQUEST,
                            &serde_json::json!({ "error": msg }),
                            true,
                        ),
                        Err(_) => failure_response(StatusCode::BAD_REQUEST, true),
                    };
                }
                if *method == Method::DELETE && p.len() == 2 {
                    return match self.store.remove_node(id, true) {
                        Ok(()) => {
                            self.log_mgmt("nodes", method.as_str(), id);
                            json_response(StatusCode::OK, &serde_json::json!({ "ok": true }), true)
                        }
                        Err(_) => failure_response(StatusCode::BAD_REQUEST, true),
                    };
                }
                if *method == Method::POST && p.len() == 3 && p[2] == "refresh" {
                    #[derive(Deserialize)]
                    #[serde(deny_unknown_fields)]
                    struct EmptyObj {}
                    if let Err(resp) = decode_json_body::<EmptyObj>(req, 64 << 10).await {
                        return resp;
                    }
                    let mut hb_rx = self.store.subscribe_heartbeat();
                    return match self.store.request_refresh(id) {
                        Ok(connected) => {
                            let reported = if connected {
                                self.wait_node_heartbeat(&mut hb_rx, id, Duration::from_millis(600))
                                    .await
                            } else {
                                false
                            };
                            // Refresh poke is a read-sync trigger, not a config mutation — avoid flooding Master logs.
                            if reported {
                                self.stream_hub
                                    .publish("node", &serde_json::json!({ "id": id }));
                            }
                            json_response(
                                StatusCode::OK,
                                &serde_json::json!({ "connected": connected, "reported": reported }),
                                true,
                            )
                        }
                        Err(_) => failure_response(StatusCode::BAD_REQUEST, true),
                    };
                }
                if *method == Method::POST && p.len() == 3 && p[2] == "revoke" {
                    return match self.store.remove_node(id, false) {
                        Ok(()) => {
                            self.log_mgmt("nodes", method.as_str(), id);
                            json_response(StatusCode::OK, &serde_json::json!({ "ok": true }), true)
                        }
                        Err(_) => failure_response(StatusCode::BAD_REQUEST, true),
                    };
                }
                if *method == Method::POST && p.len() == 3 && p[2] == "reset-credential" {
                    return match self.store.reset_credential(id) {
                        Ok(()) => {
                            self.log_mgmt("nodes", method.as_str(), id);
                            json_response(StatusCode::OK, &serde_json::json!({ "ok": true }), true)
                        }
                        Err(_) => failure_response(StatusCode::BAD_REQUEST, true),
                    };
                }
                if *method == Method::POST && p.len() == 3 && p[2] == "disabled" {
                    #[derive(Deserialize)]
                    #[serde(deny_unknown_fields)]
                    struct DisabledInput {
                        #[serde(default)]
                        disabled: bool,
                    }
                    let input: DisabledInput = match decode_json_body(req, 64 << 10).await {
                        Ok(v) => v,
                        Err(resp) => return resp,
                    };
                    let mut hb_rx = self.store.subscribe_heartbeat();
                    let had_listener = self.store.has_active_listener(id);
                    return match self.store.set_node_disabled(id, input.disabled) {
                        Ok(()) => {
                            if had_listener {
                                self.wait_node_heartbeat(&mut hb_rx, id, Duration::from_millis(120))
                                    .await;
                            }
                            self.log_mgmt("nodes", method.as_str(), id);
                            json_response(
                                StatusCode::OK,
                                &serde_json::json!({
                                    "connected": self.store.control_connected(id),
                                }),
                                true,
                            )
                        }
                        Err(_) => failure_response(StatusCode::BAD_REQUEST, true),
                    };
                }
                if *method == Method::POST && p.len() == 3 && p[2] == "join" {
                    return self.serve_join(req, id).await;
                }
                if *method == Method::POST && p.len() == 3 && p[2] == "offline" {
                    return self.serve_offline_export(req, raw_query, id).await;
                }
                if *method == Method::DELETE && p.len() == 3 && p[2] == "enroll" {
                    return match self.store.revoke_enroll_token(id) {
                        Ok(()) => {
                            json_response(StatusCode::OK, &serde_json::json!({ "ok": true }), true)
                        }
                        Err(_) => failure_response(StatusCode::BAD_REQUEST, true),
                    };
                }
                if *method == Method::POST && p.len() == 3 && p[2] == "enroll" {
                    #[derive(Deserialize)]
                    #[serde(deny_unknown_fields)]
                    struct EnrollInput {
                        #[serde(default)]
                        ttl_seconds: i64,
                    }
                    let mut input: EnrollInput = match decode_json_body(req, 64 << 10).await {
                        Ok(v) => v,
                        Err(resp) => return resp,
                    };
                    if input.ttl_seconds == 0 {
                        input.ttl_seconds = 3600;
                    }
                    if input.ttl_seconds < 1 || input.ttl_seconds > 86400 {
                        return failure_response(StatusCode::BAD_REQUEST, true);
                    }
                    return match self
                        .store
                        .enroll_token(id, Duration::from_secs(input.ttl_seconds as u64))
                    {
                        Ok(token) => json_response(
                            StatusCode::OK,
                            &serde_json::json!({ "token": token }),
                            true,
                        ),
                        Err(_) => failure_response(StatusCode::BAD_REQUEST, true),
                    };
                }
                failure_response(StatusCode::NOT_FOUND, true)
            }
            "mappings" => {
                if p.len() == 2 && id == "status" && (*method != Method::GET || !raw_query.is_empty())
                {
                    return failure_response(StatusCode::NOT_FOUND, true);
                }
                if *method == Method::GET && p.len() == 1 {
                    return match self.store.mappings() {
                        Ok(mut list) => {
                            for m in &mut list {
                                m.binding_id.clear();
                            }
                            json_response(StatusCode::OK, &list, true)
                        }
                        Err(_) => failure_response(StatusCode::BAD_REQUEST, true),
                    };
                }
                if *method == Method::GET && p.len() == 2 && id == "status" {
                    return match self.store.mapping_statuses() {
                        Ok(statuses) => json_response(StatusCode::OK, &statuses, true),
                        Err(_) => failure_response(StatusCode::BAD_REQUEST, true),
                    };
                }
                if (*method == Method::POST && p.len() == 1)
                    || (*method == Method::PUT && p.len() == 2)
                {
                    let mut m: Mapping = match decode_json_body(req, 64 << 10).await {
                        Ok(v) => v,
                        Err(resp) => return resp,
                    };
                    m.id = id.to_string();
                    let mut hb_rx = self.store.subscribe_heartbeat();
                    let mut pending_wait: std::collections::HashSet<String> = m
                        .involved_node_ids()
                        .into_iter()
                        .filter(|nid| self.store.has_active_listener(nid))
                        .collect();
                    return match self.store.save_mapping(m) {
                        Ok(mut saved) => {
                            for nid in saved.involved_node_ids() {
                                if self.store.has_active_listener(&nid) {
                                    pending_wait.insert(nid);
                                }
                            }
                            if !pending_wait.is_empty() {
                                let _ = tokio::time::timeout(Duration::from_millis(120), async {
                                    while !pending_wait.is_empty() {
                                        match hb_rx.recv().await {
                                            Ok(nid) => {
                                                pending_wait.remove(&nid);
                                            }
                                            Err(_) => break,
                                        }
                                    }
                                })
                                .await;
                            }
                            saved.binding_id.clear();
                            self.log_mgmt("mappings", method.as_str(), &saved.id);
                            json_response(StatusCode::OK, &saved, true)
                        }
                        Err(StoreError::Invalid(msg)) if !msg.is_empty() => json_response(
                            StatusCode::BAD_REQUEST,
                            &serde_json::json!({ "error": msg }),
                            true,
                        ),
                        Err(_) => failure_response(StatusCode::BAD_REQUEST, true),
                    };
                }
                if *method == Method::DELETE && p.len() == 2 {
                    return match self.store.delete_mapping(id) {
                        Ok(()) => {
                            self.log_mgmt("mappings", method.as_str(), id);
                            json_response(StatusCode::OK, &serde_json::json!({ "ok": true }), true)
                        }
                        Err(_) => failure_response(StatusCode::BAD_REQUEST, true),
                    };
                }
                failure_response(StatusCode::NOT_FOUND, true)
            }
            "audit" => {
                if *method == Method::GET && p.len() == 1 {
                    match self.store.audit() {
                        Ok(items) => json_response(StatusCode::OK, &items, true),
                        Err(_) => failure_response(StatusCode::BAD_REQUEST, true),
                    }
                } else {
                    failure_response(StatusCode::NOT_FOUND, true)
                }
            }
            _ => failure_response(StatusCode::NOT_FOUND, true),
        }
    }

    fn compute_stats(&self) -> Result<serde_json::Value, StoreError> {
        let nodes = self.store.nodes()?;
        let mappings = self.store.mappings()?;
        let now = Utc::now().timestamp();
        let online = nodes
            .iter()
            .filter(|n| {
                !n.revoked
                    && !n.is_offline()
                    && n.last_seen > 0
                    && ((now + 10 >= n.last_seen && (now - n.last_seen) < 90)
                        || self.store.has_active_listener(&n.id))
            })
            .count();
        let offline_mode = nodes
            .iter()
            .filter(|n| !n.revoked && n.is_offline())
            .count();
        let active_nodes = nodes.iter().filter(|n| !n.revoked).count();
        let enabled_mappings = mappings.iter().filter(|m| m.enabled).count();
        Ok(serde_json::json!({
            "total_nodes": active_nodes,
            "online_nodes": online,
            "offline_nodes": offline_mode,
            "total_mappings": mappings.len(),
            "enabled_mappings": enabled_mappings,
        }))
    }

    async fn wait_node_heartbeat(
        &self,
        hb_rx: &mut broadcast::Receiver<String>,
        id: &str,
        timeout: Duration,
    ) -> bool {
        tokio::time::timeout(timeout, async {
            while let Ok(nid) = hb_rx.recv().await {
                if nid == id {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or(false)
    }

    fn log_mgmt(&self, resource: &str, method: &str, id: &str) {
        if let Some(ref r) = self.ring {
            r.push_entry(
                "master",
                "",
                "INFO",
                format!(
                    "management operation completed resource={} method={} id={}",
                    resource, method, id
                ),
            );
        }
        self.stream_hub.publish(
            "log",
            &serde_json::json!({ "source": "master", "resource": resource, "id": id }),
        );
        self.stream_hub.publish(
            "stats",
            &serde_json::json!({ "resource": resource, "id": id }),
        );
        if resource == "nodes" {
            self.stream_hub
                .publish("node", &serde_json::json!({ "id": id }));
        } else if resource == "mappings" {
            self.stream_hub
                .publish("tunnel", &serde_json::json!({ "id": id }));
        }
    }

    async fn serve_join(&self, req: Request<Body>, id: &str) -> Response<Body> {
        const DEFAULT_JOIN_TTL: i64 = 86_400;
        const MAX_JOIN_TTL: i64 = 604_800;

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct JoinInput {
            #[serde(default)]
            master_url: String,
            #[serde(default)]
            ttl_seconds: i64,
            #[serde(default)]
            reset_credential: bool,
        }

        let mut input: JoinInput = match decode_json_body(req, 64 << 10).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        if input.ttl_seconds == 0 {
            input.ttl_seconds = DEFAULT_JOIN_TTL;
        }
        let (address, server_name) = match join_address(&input.master_url) {
            Ok(v) => v,
            Err(_) => return failure_response(StatusCode::BAD_REQUEST, true),
        };
        if input.ttl_seconds < 1 || input.ttl_seconds > MAX_JOIN_TTL {
            return failure_response(StatusCode::BAD_REQUEST, true);
        }
        let nodes = match self.store.nodes() {
            Ok(v) => v,
            Err(_) => return failure_response(StatusCode::INTERNAL_SERVER_ERROR, true),
        };
        let mut node_role = String::new();
        for n in &nodes {
            if n.id == id && !n.revoked && !n.embedded && !n.is_offline() {
                node_role = n.role.clone();
                break;
            }
        }
        if !Node::is_valid_role(&node_role) {
            return failure_response(StatusCode::BAD_REQUEST, true);
        }
        let cli_subcmd = if node_role == crate::model::ROLE_PEER {
            "node"
        } else {
            node_role.as_str()
        };
        let ttl_dur = Duration::from_secs(input.ttl_seconds as u64);
        let token = if input.reset_credential {
            match self.store.reset_credential_and_enroll(id, ttl_dur) {
                Ok(t) => t,
                Err(_) => return failure_response(StatusCode::BAD_REQUEST, true),
            }
        } else {
            match self.store.enroll_token(id, ttl_dur) {
                Ok(t) => t,
                Err(_) => return failure_response(StatusCode::BAD_REQUEST, true),
            }
        };
        let (credential, snapshot) = match self.store.ensure_credential_and_snapshot(id) {
            Ok(v) => v,
            Err(_) => return failure_response(StatusCode::BAD_REQUEST, true),
        };
        let disk_state = crate::node::DiskState {
            node_id: id.to_string(),
            master: address.clone(),
            credential,
            snapshot: Some(snapshot),
        };
        let state_bytes = match serde_json::to_vec(&disk_state) {
            Ok(b) => b,
            Err(_) => return failure_response(StatusCode::INTERNAL_SERVER_ERROR, true),
        };
        let state_json = serde_json::to_string_pretty(&disk_state).unwrap_or_default();
        let bootstrap_state =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&state_bytes);

        let mut hasher = Sha256::new();
        hasher.update(id.as_bytes());
        let digest = hasher.finalize();
        let app = format!("veilink-{}-{}", cli_subcmd, hex::encode(&digest[..16]));
        let root = format!("/opt/docker/{}", app);
        let cfg_dir = format!("{}/config", root);
        let data_dir = format!("{}/data", root);
        let prepare = format!(
            "mkdir -p {} {} && chown -R 65532:65532 {} {} && chmod 700 {} {}",
            shell_quote(&cfg_dir),
            shell_quote(&data_dir),
            shell_quote(&cfg_dir),
            shell_quote(&data_dir),
            shell_quote(&cfg_dir),
            shell_quote(&data_dir)
        );
        let mut command = format!(
            "docker run -itd --restart unless-stopped --name {}",
            shell_quote(&app)
        );
        if node_role == "server" || node_role == crate::model::ROLE_PEER {
            command.push_str(" --net host");
        }
        command.push_str(&format!(
            " -v {} -v {} -e TZ=Asia/Shanghai ghcr.io/aurorax-neo/veilink:latest {}",
            shell_quote(&format!("{}:/config:ro", cfg_dir)),
            shell_quote(&format!("{}:/data", data_dir)),
            cli_subcmd
        ));
        for (flag, value) in [
            ("-master-addr", address.as_str()),
            ("-node-id", id),
            ("-enroll-token", token.as_str()),
            ("-state-dir", "/data/state"),
        ] {
            command.push_str(&format!(" {} {}", flag, shell_quote(value)));
        }
        if !server_name.is_empty() {
            command.push_str(&format!(" -control-server-name {}", shell_quote(&server_name)));
        }
        let offline_command = format!("{} -bootstrap-state {}", command, shell_quote(&bootstrap_state));
        let mut binary_command = format!(
            "veilink {} -master-addr {} -node-id {} -enroll-token {} -state-dir '/var/lib/veilink'",
            cli_subcmd,
            shell_quote(&address),
            shell_quote(id),
            shell_quote(&token),
        );
        if !server_name.is_empty() {
            binary_command
                .push_str(&format!(" -control-server-name {}", shell_quote(&server_name)));
        }
        let mut offline_binary_command = format!(
            "veilink {} -master-addr {} -node-id {} -enroll-token {} -state-dir '/data/state'",
            cli_subcmd,
            shell_quote(&address),
            shell_quote(id),
            shell_quote(&token),
        );
        if !server_name.is_empty() {
            offline_binary_command
                .push_str(&format!(" -control-server-name {}", shell_quote(&server_name)));
        }
        offline_binary_command.push_str(&format!(
            " -bootstrap-state {}",
            shell_quote(&bootstrap_state)
        ));
        let mut warning = "命令包含持久有效的节点接入令牌，可能出现在 shell 历史和 Docker inspect 的容器参数中；请勿分享或记录日志。".to_string();
        if server_name.is_empty() {
            warning.push_str("HTTP/h2c 管理连接不加密，仅用于可信网络；必须填写节点实际可达的 Master 地址，不能用另一台主机的 127.0.0.1。");
        } else {
            warning.push_str(&format!(
                "私有 Master CA 时，请将证书放入 {}/ca.pem，并在角色子命令后添加 -control-ca /config/ca.pem；不要关闭 TLS 验证。",
                cfg_dir
            ));
        }
        // Enrollment tokens are persistently valid until revoked or credential-reset (0 = no auto-expiry).
        let expires_at = 0_i64;
        json_response(
            StatusCode::OK,
            &serde_json::json!({
                "prepare": prepare,
                "command": command,
                "binary_command": binary_command,
                "offline_command": offline_command,
                "offline_binary_command": offline_binary_command,
                "bootstrap_state": bootstrap_state,
                "state_json": state_json,
                "token": token,
                "expires_at": expires_at,
                "warning": warning,
            }),
            true,
        )
    }

    async fn serve_offline_export(
        &self,
        req: Request<Body>,
        raw_query: &str,
        id: &str,
    ) -> Response<Body> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct EmptyObj {}

        let force_peer = request_is_peer_capable(&req, raw_query);
        let bytes = match axum::body::to_bytes(req.into_body(), 64 << 10).await {
            Ok(b) => b,
            Err(_) => return failure_response(StatusCode::BAD_REQUEST, true),
        };
        if !bytes.iter().all(|b| b.is_ascii_whitespace()) {
            let mut de = serde_json::Deserializer::from_slice(&bytes);
            if EmptyObj::deserialize(&mut de).is_err() || de.end().is_err() {
                return failure_response(StatusCode::BAD_REQUEST, true);
            }
        }

        let (snapshot, changed) = match self.store.export_offline_snapshot_with_cap(id, force_peer)
        {
            Ok(v) => v,
            Err(_) => return failure_response(StatusCode::BAD_REQUEST, true),
        };
        let node_role = snapshot.node.role.clone();
        let cli_subcmd = if node_role == crate::model::ROLE_PEER {
            "node"
        } else {
            node_role.as_str()
        };
        let disk_state = crate::node::DiskState {
            node_id: id.to_string(),
            master: "offline".to_string(),
            credential: String::new(),
            snapshot: Some(snapshot.clone()),
        };
        let state_bytes = match serde_json::to_vec(&disk_state) {
            Ok(b) => b,
            Err(_) => return failure_response(StatusCode::INTERNAL_SERVER_ERROR, true),
        };
        let state_json = serde_json::to_string_pretty(&disk_state).unwrap_or_default();
        let offline_state = URL_SAFE_NO_PAD.encode(&state_bytes);

        let mut hasher = Sha256::new();
        hasher.update(id.as_bytes());
        let digest = hasher.finalize();
        let short_hex = hex::encode(&digest[..16]);
        let app = format!("veilink-{}-{}", cli_subcmd, short_hex);
        let root = format!("/opt/docker/{}", app);
        let cfg_dir = format!("{}/config", root);
        let data_dir = format!("{}/data", root);
        let cfg_file = format!("{}/offline-state.json", cfg_dir);
        let prepare = format!(
            "mkdir -p {} {} && chown -R 65532:65532 {} {} && chmod 700 {} {}",
            shell_quote(&cfg_dir),
            shell_quote(&data_dir),
            shell_quote(&cfg_dir),
            shell_quote(&data_dir),
            shell_quote(&cfg_dir),
            shell_quote(&data_dir)
        );
        let mut docker_base = format!(
            "docker run -itd --restart unless-stopped --name {}",
            shell_quote(&app)
        );
        if node_role == "server" || node_role == crate::model::ROLE_PEER {
            docker_base.push_str(" --net host");
        }
        docker_base.push_str(&format!(
            " -v {} -v {} -e TZ=Asia/Shanghai ghcr.io/aurorax-neo/veilink:latest {} -master-addr 'offline' -node-id {} -state-dir '/data/state'",
            shell_quote(&format!("{}:/config:ro", cfg_dir)),
            shell_quote(&format!("{}:/data", data_dir)),
            cli_subcmd,
            shell_quote(id),
        ));
        let command = format!("{} -offline-state {}", docker_base, shell_quote(&offline_state));
        let file_command = format!("{} -offline-state '/config/offline-state.json'", docker_base);
        let binary_command = format!(
            "veilink {} -master-addr 'offline' -node-id {} -state-dir '/var/lib/veilink' -offline-state '/etc/veilink/offline-state.json'",
            cli_subcmd,
            shell_quote(id),
        );
        let inline_binary_command = format!(
            "veilink {} -master-addr 'offline' -node-id {} -state-dir '/var/lib/veilink' -offline-state {}",
            cli_subcmd,
            shell_quote(id),
            shell_quote(&offline_state),
        );
        let filename = format!(
            "veilink-{}-{}-r{}.json",
            cli_subcmd,
            &short_hex[..8],
            snapshot.revision
        );
        if changed {
            self.log_mgmt("nodes", "POST", id);
        }
        json_response(
            StatusCode::OK,
            &serde_json::json!({
                "mode": "offline",
                "node_id": id,
                "role": node_role,
                "revision": snapshot.revision,
                "exported_revision": snapshot.revision,
                "filename": filename,
                "config_path": cfg_file,
                "prepare": prepare,
                "command": command,
                "file_command": file_command,
                "binary_command": binary_command,
                "inline_binary_command": inline_binary_command,
                "offline_state": offline_state,
                "state_json": state_json,
            }),
            true,
        )
    }
}

fn async_stream(
    guard: SubGuard,
    rx: broadcast::Receiver<StreamEvent>,
    filter_types: Option<Vec<String>>,
    initial: String,
) -> impl futures_util::Stream<Item = Result<Bytes, Infallible>> {
    let init_stream = futures_util::stream::once(async move { Ok(Bytes::from(initial)) });
    let bcast = BroadcastStream::new(rx).filter_map(move |item| {
        let filter_types = filter_types.clone();
        async move {
            match item {
                Ok(ev) => {
                    if let Some(ref allowed) = filter_types {
                        if !allowed.iter().any(|t| t == &ev.event_type) {
                            return None;
                        }
                    }
                    Some(Ok(Bytes::from(format!(
                        "event: {}\ndata: {}\n\n",
                        ev.event_type, ev.data_json
                    ))))
                }
                Err(_) => None,
            }
        }
    });
    let ping_stream = futures_util::stream::unfold(
        tokio::time::interval(Duration::from_secs(20)),
        |mut interval| async move {
            interval.tick().await;
            Some((Ok(Bytes::from_static(b": ping\n\n")), interval))
        },
    )
    .skip(1);

    let merged = futures_util::stream::select(bcast, ping_stream);
    init_stream.chain(merged). inspect(move |_| {
        let _keep = &guard;
    })
}

async fn serve_generate(req: Request<Body>) -> Response<Body> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct GenerationRequest {
        #[serde(default)]
        role: String,
        #[serde(default)]
        kind: String,
        #[serde(default)]
        host: String,
        #[serde(default)]
        mode: String,
        #[serde(default)]
        authentication: String,
        #[serde(default)]
        ttl_days: Option<i32>,
    }

    let mut input: GenerationRequest = match decode_json_body(req, 4 << 10).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if (input.role != "server" && input.role != crate::model::ROLE_PEER)
        || (input.kind != "vless" && (!input.mode.is_empty() || !input.authentication.is_empty()))
        || (input.kind != "certificate" && (!input.host.is_empty() || input.ttl_days.is_some()))
    {
        return failure_response(StatusCode::BAD_REQUEST, true);
    }
    match input.kind.as_str() {
        "reality" => match tunnel::generate_x25519() {
            Ok((private_key, public_key)) => {
                let short_id = generate_short_id();
                json_response(
                    StatusCode::OK,
                    &serde_json::json!({
                        "private_key": private_key,
                        "public_key": public_key,
                        "short_id": short_id,
                    }),
                    true,
                )
            }
            Err(_) => failure_response(StatusCode::INTERNAL_SERVER_ERROR, true),
        },
        "short_id" => json_response(
            StatusCode::OK,
            &serde_json::json!({
                "short_id": generate_short_id(),
            }),
            true,
        ),
        "mldsa65" => match tunnel::generate_mldsa65() {
            Ok((private_key, public_key)) => json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "private_key": private_key,
                    "public_key": public_key,
                }),
                true,
            ),
            Err(_) => failure_response(StatusCode::INTERNAL_SERVER_ERROR, true),
        },
        "vless" => {
            if input.mode.is_empty() {
                input.mode = "random".to_string();
            }
            if input.authentication.is_empty() {
                input.authentication = "x25519".to_string();
            }
            if !matches!(input.mode.as_str(), "xorpub" | "random")
                || !matches!(input.authentication.as_str(), "x25519" | "mlkem768")
            {
                return failure_response(StatusCode::BAD_REQUEST, true);
            }
            match tunnel::generate_vless_enc() {
                Ok((mut dec, mut enc, pq_dec, pq_enc)) => {
                    if input.authentication == "mlkem768" {
                        dec = pq_dec;
                        enc = pq_enc;
                    }
                    let dec = match generation_vless_mode(&dec, &input.mode) {
                        Ok(v) => v,
                        Err(_) => return failure_response(StatusCode::INTERNAL_SERVER_ERROR, true),
                    };
                    let enc = match generation_vless_mode(&enc, &input.mode) {
                        Ok(v) => v,
                        Err(_) => return failure_response(StatusCode::INTERNAL_SERVER_ERROR, true),
                    };
                    json_response(
                        StatusCode::OK,
                        &serde_json::json!({
                            "decryption": dec,
                            "encryption": enc,
                        }),
                        true,
                    )
                }
                Err(_) => failure_response(StatusCode::INTERNAL_SERVER_ERROR, true),
            }
        }
        "hysteria2" | "tsubasa" => {
            let mut password = [0u8; 32];
            rand::rng().fill_bytes(&mut password);
            json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "password": URL_SAFE_NO_PAD.encode(password),
                }),
                true,
            )
        }
        "certificate" => {
            let days = input.ttl_days.unwrap_or(30);
            if !(1..=365).contains(&days) || !valid_generation_host(&input.host) {
                return failure_response(StatusCode::BAD_REQUEST, true);
            }
            match generate_certificate(&input.host, days) {
                Ok(map) => json_response(StatusCode::OK, &map, true),
                Err(_) => failure_response(StatusCode::INTERNAL_SERVER_ERROR, true),
            }
        }
        _ => failure_response(StatusCode::BAD_REQUEST, true),
    }
}

fn generate_short_id() -> String {
    let mut id = [0u8; 8];
    rand::rng().fill_bytes(&mut id);
    hex::encode(id)
}

fn generation_vless_mode(value: &str, mode: &str) -> Result<String, &'static str> {
    let mut parts: Vec<&str> = value.split('.').collect();
    if parts.len() != 4
        || parts[0] != "mlkem768x25519plus"
        || !matches!(parts[1], "xorpub" | "random")
        || !matches!(mode, "xorpub" | "random")
    {
        return Err("unexpected VLESS generation grammar");
    }
    parts[1] = mode;
    Ok(parts.join("."))
}

fn valid_generation_host(name: &str) -> bool {
    let clean = config::normalize_ip_host(name);
    if config::parse_ip_host(&clean).is_some() {
        return true;
    }
    if clean.is_empty() || clean.len() > 253 {
        return false;
    }
    for label in clean.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        {
            return false;
        }
    }
    true
}

fn generate_certificate(name: &str, days: i32) -> Result<HashMap<String, String>, String> {
    let clean_name = config::normalize_ip_host(name);
    let name = clean_name.as_str();
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;

    let now_ts = Utc::now().timestamp();
    let not_before_ts = now_ts - 300;
    let expires_ts = now_ts + i64::from(days) * 86_400;

    let mut ca_params = CertificateParams::default();
    let mut ca_dn = DistinguishedName::new();
    let ca_cn = if name.parse::<IpAddr>().is_ok() || name.is_empty() {
        "Global TLS Root Authority".to_string()
    } else {
        format!("{} Root Authority", name)
    };
    ca_dn.push(DnType::CommonName, ca_cn);
    ca_params.distinguished_name = ca_dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.not_before = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(not_before_ts as u64);
    ca_params.not_after = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(expires_ts as u64);
    let mut ca_serial = [0u8; 16];
    rand::rng().fill_bytes(&mut ca_serial);
    ca_serial[0] &= 0x7f;
    ca_serial[0] |= 0x01;
    ca_params.serial_number = Some(SerialNumber::from_slice(&ca_serial));

    let ca_cert = ca_params.self_signed(&ca_key).map_err(|e| e.to_string())?;

    let mut leaf_params = CertificateParams::default();
    let mut leaf_dn = DistinguishedName::new();
    leaf_dn.push(DnType::CommonName, name);
    leaf_params.distinguished_name = leaf_dn;
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf_params.not_before =
        rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(not_before_ts as u64);
    leaf_params.not_after =
        rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(expires_ts as u64);
    let mut leaf_serial = [0u8; 16];
    rand::rng().fill_bytes(&mut leaf_serial);
    leaf_serial[0] &= 0x7f;
    leaf_serial[0] |= 0x01;
    leaf_params.serial_number = Some(SerialNumber::from_slice(&leaf_serial));

    if let Ok(ip) = name.parse::<IpAddr>() {
        leaf_params.subject_alt_names = vec![SanType::IpAddress(ip)];
    } else {
        let ia5 = Ia5String::try_from(name.to_string()).map_err(|e| e.to_string())?;
        leaf_params.subject_alt_names = vec![SanType::DnsName(ia5)];
    }

    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_cert, &ca_key)
        .map_err(|e| e.to_string())?;

    let expires_dt = Utc
        .timestamp_opt(expires_ts, 0)
        .single()
        .unwrap()
        .with_timezone(&crate::auth::shanghai_tz());
    let mut out = HashMap::new();
    out.insert("cert_pem".to_string(), leaf_cert.pem());
    out.insert("key_pem".to_string(), leaf_key.serialize_pem());
    out.insert("ca_pem".to_string(), ca_cert.pem());
    out.insert(
        "expires_at".to_string(),
        expires_dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, false),
    );
    Ok(out)
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

fn join_address(raw: &str) -> Result<(String, String), &'static str> {
    if raw.is_empty() || raw.chars().any(|c| matches!(c, '\r' | '\n' | '\t' | ' ')) {
        return Err("master_url must be an HTTP or HTTPS origin");
    }
    let rest = if let Some(r) = raw.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        ("http", r)
    } else {
        return Err("master_url must be an HTTP or HTTPS origin");
    };
    if rest.1.contains('?') || rest.1.contains('#') || rest.1.contains('@') {
        return Err("master_url must be an HTTP or HTTPS origin");
    }
    let u = Url::parse(raw).map_err(|_| "master_url must be an HTTP or HTTPS origin")?;
    if (u.scheme() != "http" && u.scheme() != "https")
        || !u.username().is_empty()
        || u.password().is_some()
        || (u.path() != "/" && !u.path().is_empty())
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return Err("master_url must be an HTTP or HTTPS origin");
    }
    let host_raw = u
        .host_str()
        .ok_or("master_url must be an HTTP or HTTPS origin")?;
    let host = host_raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_raw);
    if host.is_empty() {
        return Err("master_url must be an HTTP or HTTPS origin");
    }
    if host.parse::<IpAddr>().is_err()
        && !host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.')
    {
        return Err("invalid hostname");
    }
    let port = match u.port() {
        Some(0) => return Err("invalid port"),
        Some(p) => p,
        None => {
            if rest.0 == "https" {
                443
            } else {
                80
            }
        }
    };
    let server_name = if rest.0 == "https" {
        host.to_string()
    } else {
        String::new()
    };
    let addr = if host.contains(':') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    };
    Ok((addr, server_name))
}

fn redact_reported(mut n: ReportedNode) -> ReportedNode {
    n.node.tunnel = redact_tunnel(n.node.tunnel);
    if let Some(ct) = n.node.client_tunnel {
        n.node.client_tunnel = Some(redact_tunnel(ct));
    }
    for entry in &mut n.node.tunnels {
        entry.tunnel = redact_tunnel(entry.tunnel.clone());
        if let Some(ct) = entry.client_tunnel.take() {
            entry.client_tunnel = Some(redact_tunnel(ct));
        }
    }
    n
}

fn redact_tunnel(mut t: LocalTLS) -> LocalTLS {
    t.key_pem.clear();
    t.decryption.clear();
    t.reality.private_key.clear();
    t.reality.mldsa65_seed.clear();
    t.hysteria2.password.clear();
    t.hysteria2.obfs.clear();
    t.tsubasa.password.clear();
    t
}

fn canonical_peer_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(|v4| v4.to_string())
            .unwrap_or_else(|| v6.to_string()),
        IpAddr::V4(v4) => v4.to_string(),
    }
}

fn client_ip(req: &Request<Body>) -> String {
    let host = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| canonical_peer_ip(ci.0.ip()))
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let xff = req
        .headers()
        .get("X-Forwarded-For")
        .and_then(|v| v.to_str().ok());
    resolve_client_ip(&host, xff)
}

/// Only trust X-Forwarded-For from a loopback or explicitly configured reverse
/// proxy (`VEILINK_TRUSTED_PROXIES`), and only its last hop: that entry is
/// appended by the proxy itself and cannot be forged by the client.
pub(crate) fn resolve_client_ip(peer: &str, xff: Option<&str>) -> String {
    let norm_peer = peer
        .parse::<IpAddr>()
        .map(canonical_peer_ip)
        .unwrap_or_else(|_| peer.to_string());
    if !is_trusted_proxy_ip(&norm_peer) {
        return norm_peer;
    }
    xff.and_then(|v| v.rsplit(',').next())
        .map(str::trim)
        .and_then(|v| v.parse::<IpAddr>().ok().map(canonical_peer_ip))
        .unwrap_or(norm_peer)
}

fn is_trusted_proxy_ip(peer: &str) -> bool {
    if peer == "127.0.0.1" || peer == "::1" {
        return true;
    }
    if let Ok(ip) = peer.parse::<IpAddr>() {
        let canonical = canonical_peer_ip(ip);
        if canonical == "127.0.0.1" || canonical == "::1" {
            return true;
        }
    }
    if let Ok(raw) = std::env::var("VEILINK_TRUSTED_PROXIES") {
        for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if entry == "*" || entry == peer {
                return true;
            }
        }
    }
    false
}

fn percent_decode_segment(raw: &str) -> String {
    if !raw.contains('%') {
        return raw.to_string();
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| raw.to_string())
}

fn request_is_peer_capable(req: &Request<Body>, raw_query: &str) -> bool {
    if req
        .headers()
        .get("X-Veilink-Peer")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == "1")
    {
        return true;
    }
    parse_query(raw_query)
        .get("peer")
        .is_some_and(|v| v == "1")
}

fn parse_query(raw: &str) -> HashMap<String, String> {
    if raw.is_empty() {
        return HashMap::new();
    }
    url::form_urlencoded::parse(raw.as_bytes())
        .into_owned()
        .collect()
}

#[allow(clippy::result_large_err)]
async fn decode_json_body<T: DeserializeOwned>(
    req: Request<Body>,
    limit: usize,
) -> Result<T, Response<Body>> {
    let ct = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !ct.starts_with("application/json") {
        return Err(failure_response(StatusCode::BAD_REQUEST, true));
    }
    let bytes = match axum::body::to_bytes(req.into_body(), limit).await {
        Ok(b) => b,
        Err(_) => return Err(failure_response(StatusCode::BAD_REQUEST, true)),
    };
    let mut de = serde_json::Deserializer::from_slice(&bytes);
    let value = match T::deserialize(&mut de) {
        Ok(v) => v,
        Err(_) => return Err(failure_response(StatusCode::BAD_REQUEST, true)),
    };
    if de.end().is_err() {
        return Err(failure_response(StatusCode::BAD_REQUEST, true));
    }
    Ok(value)
}

fn set_security_headers(headers: &mut axum::http::HeaderMap, no_store: bool) {
    headers.insert(
        "X-Content-Type-Options",
        header::HeaderValue::from_static("nosniff"),
    );
    headers.insert("X-Frame-Options", header::HeaderValue::from_static("DENY"));
    headers.insert(
        "Referrer-Policy",
        header::HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        "Content-Security-Policy",
        header::HeaderValue::from_static(
            "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        ),
    );
    if no_store {
        headers.insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        );
    }
    if let Ok(val) = header::HeaderValue::from_str(&Utc::now().timestamp_millis().to_string()) {
        headers.insert("X-Server-Time-Ms", val);
    }
}

fn json_response<T: Serialize>(
    status: StatusCode,
    value: &T,
    no_store: bool,
) -> Response<Body> {
    let mut body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    body.push(b'\n');
    let mut resp = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap();
    set_security_headers(resp.headers_mut(), no_store);
    resp
}

fn failure_response(status: StatusCode, no_store: bool) -> Response<Body> {
    let text = match status {
        StatusCode::BAD_REQUEST => "invalid request or conflicting resource",
        StatusCode::UNAUTHORIZED => "authentication required",
        StatusCode::FORBIDDEN => "forbidden",
        StatusCode::NOT_FOUND => "not found",
        StatusCode::TOO_MANY_REQUESTS => "too many requests",
        _ => "request failed",
    };
    json_response(status, &serde_json::json!({ "error": text }), no_store)
}

pub fn validate_embedded_web_dir(path: &Path) -> bool {
    path.join("index.html").is_file()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Node;
    use crate::node::is_master_auth_error;

    #[test]
    fn xff_trusts_only_last_hop_from_loopback() {
        // Client-forged leading entries must not change the rate-limit key.
        assert_eq!(resolve_client_ip("127.0.0.1", Some("1.1.1.1, 203.0.113.9")), "203.0.113.9");
        assert_eq!(resolve_client_ip("::1", Some("203.0.113.9")), "203.0.113.9");
        assert_eq!(resolve_client_ip("127.0.0.1", Some("not-an-ip")), "127.0.0.1");
        assert_eq!(resolve_client_ip("127.0.0.1", None), "127.0.0.1");
        assert_eq!(resolve_client_ip("198.51.100.7", Some("1.1.1.1")), "198.51.100.7");
    }

    #[tokio::test]
    async fn control_plane_rate_limits_bruteforce_and_preserves_repeatable_enroll() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("veilink.db").to_string_lossy().to_string();
        let key_path = tmp.path().join("master.key").to_string_lossy().to_string();
        let store = Arc::new(Store::open(&db_path, &key_path).unwrap());
        let node = store
            .save_node(Node {
                id: "node-1".into(),
                name: "node-1".into(),
                role: "client".into(),
                ..Default::default()
            })
            .unwrap();

        // TTL > 7 days must be rejected
        assert!(store
            .enroll_token(&node.id, Duration::from_secs(8 * 86400))
            .is_err());

        // Valid TTL issues token and writes audit record
        let token = store
            .enroll_token(&node.id, Duration::from_secs(3600))
            .unwrap();
        let token_again = store
            .enroll_token(&node.id, Duration::from_secs(3600))
            .unwrap();
        assert_eq!(token, token_again, "repeated enroll_token calls must return the persistent token");
        let audits = store.audit().unwrap();
        assert!(audits.iter().any(|a| a.action == "node.enroll.token" && a.object == node.id));

        let api = Api::new(
            Arc::clone(&store),
            true,
            None,
            WebPersistConfig {
                db_path,
                html_dir: String::new(),
            },
        );

        // Repeatable enrollment within TTL returns the same permanent credential
        for _ in 0..2 {
            let req = Request::builder()
                .method(Method::POST)
                .uri(PATH_ENROLL)
                .header("Content-Type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&EnrollRequest {
                        node_id: node.id.clone(),
                        token: token.clone(),
                    })
                    .unwrap(),
                ))
                .unwrap();
            let resp = api.handle(req).await;
            assert_eq!(resp.status(), StatusCode::OK);
        }

        // Legacy /api/* GET -> 301, POST -> 308
        let get_legacy = Request::builder()
            .method(Method::GET)
            .uri("/api/nodes")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            api.handle(get_legacy).await.status(),
            StatusCode::MOVED_PERMANENTLY
        );
        let post_legacy = Request::builder()
            .method(Method::POST)
            .uri("/api/nodes")
            .body(Body::from("{}"))
            .unwrap();
        assert_eq!(
            api.handle(post_legacy).await.status(),
            StatusCode::PERMANENT_REDIRECT
        );

        // Control-plane auth failures include X-Veilink-Auth-Rejected header and trigger 429 after 30 tries
        for i in 0..31 {
            let bad_req = Request::builder()
                .method(Method::POST)
                .uri(PATH_ENROLL)
                .header("Content-Type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&EnrollRequest {
                        node_id: node.id.clone(),
                        token: "wrong-token".into(),
                    })
                    .unwrap(),
                ))
                .unwrap();
            let resp = api.handle(bad_req).await;
            if i < 30 {
                assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
                assert_eq!(
                    resp.headers()
                        .get("X-Veilink-Auth-Rejected")
                        .and_then(|v| v.to_str().ok()),
                    Some("1")
                );
                let body_bytes = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
                assert!(is_master_auth_error(&body_bytes));
            } else {
                assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
            }
        }

        // Proxy HTML 401/403 must not be mistaken for Master credential rejection
        assert!(!is_master_auth_error(b"<html>401 Authorization Required</html>"));
        assert!(!is_master_auth_error(b"{\"error\":\"forbidden\"}"));
    }

    #[tokio::test]
    async fn email_password_setup_lock_and_session_flow() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("veilink.db").to_string_lossy().to_string();
        let key_path = tmp.path().join("master.key").to_string_lossy().to_string();
        let store = Arc::new(Store::open(&db_path, &key_path).unwrap());
        let api = Api::new(
            Arc::clone(&store),
            true,
            None,
            WebPersistConfig {
                db_path: db_path.clone(),
                html_dir: String::new(),
            },
        );

        // 1. Fresh install reports installed=false and generated .install_secret on disk
        let st_resp = api
            .handle(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/auth/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(st_resp.status(), StatusCode::OK);
        let st_json: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(st_resp.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(st_json["installed"], false);
        assert_eq!(st_json["locked"], false);

        let secret_path = tmp.path().join(".install_secret");
        assert!(secret_path.is_file());
        let real_secret = std::fs::read_to_string(&secret_path).unwrap().trim().to_string();

        // 2. Visitor with wrong secret is rejected (401)
        let bad_secret = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/auth/setup")
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "install_secret": "VLK-FAKE-0000-0000-0000",
                            "email": "attacker@example.com",
                            "password": "Password123!"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(bad_secret.status(), StatusCode::UNAUTHORIZED);

        // 3. Non-email username is rejected (400)
        let bad_email = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/auth/setup")
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "install_secret": real_secret,
                            "email": "not-an-email",
                            "password": "Password123!"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(bad_email.status(), StatusCode::BAD_REQUEST);

        // 4. Legitimate setup succeeds (201), sets HttpOnly cookie, deletes .install_secret
        let ok_setup = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/auth/setup")
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "install_secret": real_secret,
                            "email": "admin@veilink.io",
                            "password": "Password123!"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(ok_setup.status(), StatusCode::CREATED);
        let cookie_hdr = ok_setup
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(cookie_hdr.contains("veilink_session=vls_"));
        assert!(cookie_hdr.contains("HttpOnly"));
        assert!(!secret_path.exists());
        let setup_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(ok_setup.into_body(), 4096).await.unwrap(),
        )
        .unwrap();
        let token = setup_body["token"].as_str().unwrap().to_string();

        // 5. Repeat registration is permanently locked (403)
        let locked_setup = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/auth/setup")
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "install_secret": real_secret,
                            "email": "second@veilink.io",
                            "password": "Password123!"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(locked_setup.status(), StatusCode::FORBIDDEN);

        // 6. Authenticated /api/v1/auth/me & /api/v1/stats succeed using Bearer session token
        let me_resp = api
            .handle(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/auth/me")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(me_resp.status(), StatusCode::OK);
        let me_json: serde_json::Value =
            serde_json::from_slice(&axum::body::to_bytes(me_resp.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(me_json["email"], "admin@veilink.io");

        // 7. Cookie-only CSRF guard blocks cross-site / same-site subdomain POST, while allowing same-origin
        let csrf_sub = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/auth/logout")
                    .header(header::COOKIE, format!("veilink_session={token}"))
                    .header("Sec-Fetch-Site", "same-site")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(csrf_sub.status(), StatusCode::UNAUTHORIZED);

        let csrf_origin = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/auth/logout")
                    .header(header::COOKIE, format!("veilink_session={token}"))
                    .header(header::HOST, "panel.veilink.io")
                    .header(header::ORIGIN, "https://other.veilink.io")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(csrf_origin.status(), StatusCode::UNAUTHORIZED);

        // 8. Same-origin Cookie logout invalidates session
        let out_resp = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/auth/logout")
                    .header(header::COOKIE, format!("veilink_session={token}"))
                    .header(header::HOST, "panel.veilink.io:8843")
                    .header(header::ORIGIN, "https://panel.veilink.io:8843")
                    .header("Sec-Fetch-Site", "same-origin")
                    .header("X-Forwarded-Proto", "https")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(out_resp.status(), StatusCode::OK);
        assert!(out_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("; Secure"));
        let after_logout = api
            .handle(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/stats")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(after_logout.status(), StatusCode::UNAUTHORIZED);

        // 9. Re-login with email + password succeeds; untrusted peer X-Forwarded-Proto does not force Secure cookie
        let mut untrusted_login_req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/auth/login")
            .header("Content-Type", "application/json")
            .header("X-Forwarded-Proto", "https")
            .body(Body::from(
                serde_json::json!({
                    "email": "admin@veilink.io",
                    "password": "Password123!"
                })
                .to_string(),
            ))
            .unwrap();
        untrusted_login_req.extensions_mut().insert(ConnectInfo(
            "203.0.113.9:40000".parse::<SocketAddr>().unwrap(),
        ));
        let login_resp = api.handle(untrusted_login_req).await;
        assert_eq!(login_resp.status(), StatusCode::OK);
        assert!(!login_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("; Secure"));
    }

    #[tokio::test]
    async fn offline_node_export_api_rejects_online_join_and_tracks_stats() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("veilink.db").to_string_lossy().to_string();
        let key_path = tmp.path().join("master.key").to_string_lossy().to_string();
        let store = Arc::new(Store::open(&db_path, &key_path).unwrap());
        let api = Api::new(
            Arc::clone(&store),
            true,
            None,
            WebPersistConfig {
                db_path: db_path.clone(),
                html_dir: String::new(),
            },
        );
        // Trigger .install_secret creation via /api/v1/auth/status
        let _ = api
            .handle(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/auth/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        let secret = std::fs::read_to_string(tmp.path().join(".install_secret"))
            .unwrap()
            .trim()
            .to_string();
        let setup_resp = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/auth/setup")
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "install_secret": secret,
                            "email": "ops@veilink.io",
                            "password": "Password123!"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        let setup_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(setup_resp.into_body(), 4096).await.unwrap(),
        )
        .unwrap();
        let auth_hdr = format!("Bearer {}", setup_json["token"].as_str().unwrap());

        // Create an offline client via POST /api/v1/nodes
        let create_resp = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/nodes")
                    .header(header::AUTHORIZATION, &auth_hdr)
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "name": "Airgap-Edge",
                            "role": "client",
                            "mode": "offline",
                            "address": "",
                            "port": 0
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(create_resp.status(), StatusCode::OK);
        let created: Node = serde_json::from_slice(
            &axum::body::to_bytes(create_resp.into_body(), 8192).await.unwrap(),
        )
        .unwrap();
        assert_eq!(created.mode, "offline");

        // Online /join must be rejected for offline nodes
        let join_resp = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/nodes/{}/join", created.id))
                    .header(header::AUTHORIZATION, &auth_hdr)
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"{"master_url":"https://hub.veilink.io:8443"}"#))
                    .unwrap(),
            )
            .await;
        assert_eq!(join_resp.status(), StatusCode::BAD_REQUEST);

        // Offline /offline endpoint returns standalone commands without enroll-token and updates exported_revision
        let off_resp = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/nodes/{}/offline", created.id))
                    .header(header::AUTHORIZATION, &auth_hdr)
                    .header("Content-Type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await;
        assert_eq!(off_resp.status(), StatusCode::OK);
        let off_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(off_resp.into_body(), 64 << 10).await.unwrap(),
        )
        .unwrap();
        let cmd = off_json["command"].as_str().unwrap();
        assert!(cmd.contains("-master-addr 'offline'"));
        assert!(cmd.contains("-offline-state "));
        assert!(!cmd.contains("-enroll-token"));
        let state_disk: crate::node::DiskState =
            serde_json::from_str(off_json["state_json"].as_str().unwrap()).unwrap();
        assert_eq!(state_disk.master, "offline");
        assert!(state_disk.credential.is_empty());
        assert!(state_disk.snapshot.is_some());

        let stats_resp = api
            .handle(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/stats")
                    .header(header::AUTHORIZATION, &auth_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        let stats_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(stats_resp.into_body(), 4096).await.unwrap(),
        )
        .unwrap();
        assert_eq!(stats_json["offline_nodes"], 1);
        assert_eq!(stats_json["online_nodes"], 0);
    }

    #[test]
    fn dual_stack_ipv4_mapped_xff_and_ipv6_cert_generation() {
        // Dual-stack `[::]` reports IPv4 loopback clients as `::ffff:127.0.0.1`
        assert_eq!(
            resolve_client_ip("::ffff:127.0.0.1", Some("1.2.3.4, 2001:db8::9")),
            "2001:db8::9"
        );
        assert_eq!(
            resolve_client_ip("::ffff:198.51.100.7", Some("10.0.0.1")),
            "198.51.100.7"
        );
        assert!(valid_generation_host("fd00:17::6"));
        assert!(valid_generation_host("[fd00:17::6]"));
        let cert = generate_certificate("[fd00:17::6]", 30).unwrap();
        assert!(cert.get("cert_pem").unwrap().contains("BEGIN CERTIFICATE"));
        assert!(cert.get("key_pem").unwrap().contains("BEGIN PRIVATE KEY"));
    }

    #[tokio::test]
    async fn sse_deduplicates_unchanged_heartbeats_and_omits_h2_connection_header() {
        let dir = tempfile::TempDir::new().unwrap();
        let db = dir.path().join("sse.db").to_string_lossy().into_owned();
        let key = dir.path().join("sse.key").to_string_lossy().into_owned();
        let store = Arc::new(Store::open(&db, &key).unwrap());
        let api = Api::new(
            Arc::clone(&store),
            true,
            None,
            WebPersistConfig {
                db_path: db.clone(),
                html_dir: String::new(),
            },
        );

        let status_resp = api
            .handle(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/auth/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(status_resp.status(), StatusCode::OK);
        let secret = std::fs::read_to_string(dir.path().join(".install_secret"))
            .unwrap()
            .trim()
            .to_string();
        let setup_resp = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/auth/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "install_secret": secret,
                            "email": "admin@veilink.io",
                            "password": "StrongPassword123!"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        let setup_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(setup_resp.into_body(), 4096).await.unwrap(),
        )
        .unwrap();
        let auth_hdr = format!("Bearer {}", setup_json["token"].as_str().unwrap());

        // HTTP/2 SSE response must NOT carry hop-by-hop `Connection: keep-alive` (RFC 9113 §8.2.2)
        let sse_h2 = api
            .handle(
                Request::builder()
                    .version(axum::http::Version::HTTP_2)
                    .method(Method::GET)
                    .uri("/api/v1/stream")
                    .header(header::AUTHORIZATION, &auth_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(sse_h2.status(), StatusCode::OK);
        assert!(sse_h2.headers().get(header::CONNECTION).is_none());
        drop(sse_h2);

        // HTTP/1.1 SSE response keeps `Connection: keep-alive`
        let sse_h1 = api
            .handle(
                Request::builder()
                    .version(axum::http::Version::HTTP_11)
                    .method(Method::GET)
                    .uri("/api/v1/stream")
                    .header(header::AUTHORIZATION, &auth_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(sse_h1.status(), StatusCode::OK);
        assert_eq!(
            sse_h1.headers().get(header::CONNECTION).unwrap(),
            "keep-alive"
        );
        drop(sse_h1);

        // Create a client node, enroll it, and verify SSE deduplicates unchanged heartbeats
        let created = store
            .save_node(Node {
                name: "cli-1".into(),
                role: "client".into(),
                ..Default::default()
            })
            .unwrap();
        let tok = store
            .enroll_token(&created.id, Duration::from_secs(60))
            .unwrap();
        let cred = store.enroll(&created.id, &tok).unwrap();

        let mut rx = api.stream_hub.tx.subscribe();

        let send_hb = |rev: i64| {
            let id = created.id.clone();
            let cred = cred.clone();
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/control/events")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "node_id": id,
                        "credential": cred,
                        "applied_revision": rev,
                        "software_version": "0.6.3",
                        "software_commit": "abc1234",
                        "links": []
                    })
                    .to_string(),
                ))
                .unwrap()
        };

        // 1st heartbeat (first time coming online + software version reported): emits `node`
        let r1 = api.handle(send_hb(created.desired_revision)).await;
        assert_eq!(r1.status(), StatusCode::OK);
        let ev1 = rx.try_recv().expect("first heartbeat should emit node SSE");
        assert_eq!(ev1.event_type, "node");
        while rx.try_recv().is_ok() {}

        // 2nd identical steady-state heartbeat: emits ZERO SSE events!
        let r2 = api.handle(send_hb(created.desired_revision)).await;
        assert_eq!(r2.status(), StatusCode::OK);
        assert!(
            rx.try_recv().is_err(),
            "unchanged steady-state heartbeat must not spam SSE events"
        );

        // Saving the node preserves `software_version` in the PUT response so optimistic UI updates never flicker
        let put_resp = api
            .handle(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/api/v1/nodes/{}", created.id))
                    .header(header::AUTHORIZATION, &auth_hdr)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "name": "cli-1-renamed",
                            "role": "client"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(put_resp.status(), StatusCode::OK);
        let put_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(put_resp.into_body(), 4096).await.unwrap(),
        )
        .unwrap();
        assert_eq!(put_json["name"], "cli-1-renamed");
        assert_eq!(put_json["software_version"], "0.6.3");

        // Verify /api/v1/nodes/generate for VLESS Encryption (default random + xorpub, rejecting removed native) and de-branded certificate
        for (req_mode, expected_mode) in [("", "random"), ("xorpub", "xorpub"), ("random", "random")] {
            let gen_resp = api
                .handle(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/api/v1/nodes/generate")
                        .header(header::AUTHORIZATION, &auth_hdr)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "role": "server",
                                "kind": "vless",
                                "mode": req_mode,
                                "authentication": "mlkem768"
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await;
            assert_eq!(gen_resp.status(), StatusCode::OK);
            let gen_json: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(gen_resp.into_body(), 8192).await.unwrap(),
            )
            .unwrap();
            let prefix = format!("mlkem768x25519plus.{expected_mode}.");
            assert!(gen_json["decryption"].as_str().unwrap().starts_with(&prefix));
            assert!(gen_json["encryption"].as_str().unwrap().starts_with(&prefix));
        }

        let native_resp = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/nodes/generate")
                    .header(header::AUTHORIZATION, &auth_hdr)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "role": "server",
                            "kind": "vless",
                            "mode": "native",
                            "authentication": "x25519"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(native_resp.status(), StatusCode::BAD_REQUEST);

        let cert_map = generate_certificate("cdn.example.com", 30).unwrap();
        let pem = cert_map.get("cert_pem").unwrap();
        let certs = rustls_pemfile::certs(&mut std::io::BufReader::new(pem.as_bytes()))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(!certs.is_empty());
        assert!(
            !certs[0]
                .as_ref()
                .windows(7)
                .any(|w| w.eq_ignore_ascii_case(b"veilink")),
            "generated TLS certificate DER must not contain Veilink brand strings"
        );
    }

    #[tokio::test]
    async fn spa_fallback_and_index_no_store_cache_headers() {
        let dir = tempfile::TempDir::new().unwrap();
        let db = dir.path().join("static.db").to_string_lossy().into_owned();
        let key = dir.path().join("static.key").to_string_lossy().into_owned();
        let html_dir = dir.path().join("html");
        std::fs::create_dir_all(html_dir.join("assets")).unwrap();
        let index_html = "<!doctype html><html><body><script type=\"module\" src=\"/assets/app-abc123.js\"></script></body></html>";
        std::fs::write(html_dir.join("index.html"), index_html).unwrap();
        std::fs::write(html_dir.join("assets/app-abc123.js"), "console.log('ok');").unwrap();

        let store = Arc::new(Store::open(&db, &key).unwrap());
        let api = Api::new(
            Arc::clone(&store),
            true,
            None,
            WebPersistConfig {
                db_path: db,
                html_dir: html_dir.to_string_lossy().into_owned(),
            },
        );

        let root_resp = api
            .handle(
                Request::builder()
                    .method(Method::GET)
                    .uri("/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(root_resp.status(), StatusCode::OK);
        assert_eq!(
            root_resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-cache, no-store, must-revalidate"
        );

        for spa_route in ["/about", "/servers"] {
            let resp = api
                .handle(
                    Request::builder()
                        .method(Method::GET)
                        .uri(spa_route)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await;
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(
                resp.headers().get(header::CACHE_CONTROL).unwrap(),
                "no-cache, no-store, must-revalidate"
            );
            let body = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
            assert_eq!(std::str::from_utf8(&body).unwrap(), index_html);
        }

        let asset_resp = api
            .handle(
                Request::builder()
                    .method(Method::GET)
                    .uri("/assets/app-abc123.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(asset_resp.status(), StatusCode::OK);
        assert_eq!(
            asset_resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "public, max-age=31536000, immutable"
        );

        let missing_asset = api
            .handle(
                Request::builder()
                    .method(Method::GET)
                    .uri("/assets/missing.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(missing_asset.status(), StatusCode::NOT_FOUND);

        let missing_api = api
            .handle(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/does-not-exist")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert!(
            missing_api.status() == StatusCode::NOT_FOUND
                || missing_api.status() == StatusCode::UNAUTHORIZED,
            "unknown /api/v1/* must never fall back to index.html, got {}",
            missing_api.status()
        );

        let post_spa = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri("/topology")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(post_spa.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn login_rate_limiter_blocks_valid_password_once_ip_is_limited() {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("rl.db").to_string_lossy().to_string();
        let key_path = tmp.path().join("rl.key").to_string_lossy().to_string();
        let store = Arc::new(Store::open(&db_path, &key_path).unwrap());
        let api = Api::new(
            Arc::clone(&store),
            true,
            None,
            WebPersistConfig {
                db_path: db_path.clone(),
                html_dir: String::new(),
            },
        );
        let secret = api.auth_store.current_install_secret().unwrap();
        let setup_resp = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/auth/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "install_secret": secret,
                            "email": "admin@example.com",
                            "password": "CorrectHorseBattery9!"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(setup_resp.status(), StatusCode::CREATED);

        // Exhaust 30 wrong login attempts
        for _ in 0..30 {
            let resp = api
                .handle(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/api/v1/auth/login")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "email": "admin@example.com",
                                "password": "wrong-password-guess"
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }

        // 31st attempt WITH THE REAL PASSWORD must still be rejected with 429 Too Many Requests!
        let bypass_attempt = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/auth/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "email": "admin@example.com",
                            "password": "CorrectHorseBattery9!"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(bypass_attempt.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn generate_and_redact_tsubasa_secret() {
        let dir = tempfile::TempDir::new().unwrap();
        let db = dir.path().join("tsubasa.db").to_string_lossy().into_owned();
        let key = dir.path().join("tsubasa.key").to_string_lossy().into_owned();
        let store = Arc::new(Store::open(&db, &key).unwrap());
        let api = Api::new(
            Arc::clone(&store),
            true,
            None,
            WebPersistConfig {
                db_path: db,
                html_dir: String::new(),
            },
        );
        let secret = api.auth_store.current_install_secret().unwrap();
        let setup_resp = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/auth/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "install_secret": secret,
                            "email": "admin@example.com",
                            "password": "CorrectHorseBattery9!"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(setup_resp.status(), StatusCode::CREATED);
        let setup_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(setup_resp.into_body(), 4096)
                .await
                .unwrap(),
        )
        .unwrap();
        let auth_hdr = format!("Bearer {}", setup_json["token"].as_str().unwrap());

        let gen_resp = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/nodes/generate")
                    .header(header::AUTHORIZATION, &auth_hdr)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "role": "server",
                            "kind": "tsubasa"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(gen_resp.status(), StatusCode::OK);
        let gen_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(gen_resp.into_body(), 4096)
                .await
                .unwrap(),
        )
        .unwrap();
        let password = gen_json["password"].as_str().unwrap();
        assert_eq!(password.len(), 43, "32-byte URL_SAFE_NO_PAD password must be 43 chars");
        assert_eq!(URL_SAFE_NO_PAD.decode(password).unwrap().len(), 32);

        let raw_tunnel = LocalTLS {
            protocol: "tsubasa".to_string(),
            tsubasa: crate::model::Tsubasa {
                password: password.to_string(),
                look: "quic".to_string(),
                look_domain: "cloudflare.com".to_string(),
                port_count: 4,
                ..Default::default()
            },
            ..Default::default()
        };
        let redacted = redact_tunnel(raw_tunnel);
        assert!(redacted.tsubasa.password.is_empty());
        assert_eq!(redacted.tsubasa.look_domain, "cloudflare.com");
        assert_eq!(redacted.tsubasa.port_count, 4);
    }

    #[tokio::test]
    async fn viewer_subscription_wakes_long_poll_within_200ms_and_switches_cadence_to_3s() {
        tokio::time::timeout(Duration::from_secs(10), async {
            use crate::sysmetrics::{HostFacts, HostMetrics};

            let dir = tempfile::TempDir::new().unwrap();
            let db = dir.path().join("viewer.db").to_string_lossy().into_owned();
            let key = dir.path().join("viewer.key").to_string_lossy().into_owned();
            let store = Arc::new(Store::open(&db, &key).unwrap());
            let api = Api::new(
                Arc::clone(&store),
                true,
                None,
                WebPersistConfig {
                    db_path: db,
                    html_dir: String::new(),
                },
            );

            let secret = api.auth_store.current_install_secret().unwrap();
            let setup_resp = api
                .handle(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/api/v1/auth/setup")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "install_secret": secret,
                                "email": "admin@veilink.io",
                                "password": "StrongPassword123!"
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await;
            assert_eq!(setup_resp.status(), StatusCode::CREATED);
            let setup_body = axum::body::to_bytes(setup_resp.into_body(), 4096)
                .await
                .unwrap();
            let setup_json: serde_json::Value = serde_json::from_slice(&setup_body).unwrap();
            let auth_hdr = format!("Bearer {}", setup_json["token"].as_str().unwrap());

            let node = store
                .save_node(Node {
                    name: "viewer-cli".to_string(),
                    role: "client".to_string(),
                    ..Default::default()
                })
                .unwrap();
            let tok = store
                .enroll_token(&node.id, Duration::from_secs(300))
                .unwrap();
            let cred = store.enroll(&node.id, &tok).unwrap();

            assert!(!api.stream_hub.has_subscribers());

            // 1. Initial telemetry report with 0 viewers -> report_interval_ms == 15_000
            let mut req1 = Request::builder()
                .method(Method::POST)
                .uri("/api/v1/control/events")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&EventsRequest {
                        node_id: node.id.clone(),
                        credential: cred.clone(),
                        applied_revision: node.desired_revision,
                        host_facts: Some(HostFacts {
                            hostname: "viewer-cli-host".to_string(),
                            os: "Ubuntu 24.04".to_string(),
                            arch: "x86_64".to_string(),
                            cpu_cores: 2,
                            mem_total: 4 * 1024 * 1024 * 1024,
                            ..Default::default()
                        }),
                        host_metrics: Some(HostMetrics {
                            boot_id: "boot-v/1111222233334444".to_string(),
                            uptime: 120,
                            cpu: 12.5,
                            mem_used: 1024 * 1024 * 1024,
                            ..Default::default()
                        }),
                        ..Default::default()
                    })
                    .unwrap(),
                ))
                .unwrap();
            req1.extensions_mut().insert(ConnectInfo(
                "[::ffff:198.51.100.44]:54321".parse::<SocketAddr>().unwrap(),
            ));
            let resp1 = api.handle(req1).await;
            assert_eq!(resp1.status(), StatusCode::OK);
            let ev1: EventsResponse = serde_json::from_slice(
                &axum::body::to_bytes(resp1.into_body(), 4096).await.unwrap(),
            )
            .unwrap();
            assert_eq!(ev1.report_interval_ms, 15_000);

            // Verify GET /api/v1/nodes and GET /api/v1/nodes/{id} return enriched telemetry
            for uri in ["/api/v1/nodes".to_string(), format!("/api/v1/nodes/{}", node.id)] {
                let get_resp = api
                    .handle(
                        Request::builder()
                            .method(Method::GET)
                            .uri(&uri)
                            .header(header::AUTHORIZATION, &auth_hdr)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await;
                assert_eq!(get_resp.status(), StatusCode::OK, "GET {uri} must succeed");
                let val: serde_json::Value = serde_json::from_slice(
                    &axum::body::to_bytes(get_resp.into_body(), 16384)
                        .await
                        .unwrap(),
                )
                .unwrap();
                let item = if val.is_array() {
                    val.as_array()
                        .unwrap()
                        .iter()
                        .find(|n| n["id"] == node.id)
                        .unwrap()
                        .clone()
                } else {
                    val
                };
                assert_eq!(item["telemetry"]["facts"]["hostname"], "viewer-cli-host");
                assert_eq!(item["telemetry"]["exit_ipv4"], "198.51.100.44");
            }

            // 2. Park node in a 15s idle long-poll (advertising telemetry=1 capability)
            let api_poll = api.clone();
            let node_id_poll = node.id.clone();
            let cred_poll = cred.clone();
            let rev_poll = node.desired_revision;
            let poll_task = tokio::spawn(async move {
                let req = Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/control/events?telemetry=1&wait_ms=15000")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&EventsRequest {
                            node_id: node_id_poll,
                            credential: cred_poll,
                            applied_revision: rev_poll,
                            ..Default::default()
                        })
                        .unwrap(),
                    ))
                    .unwrap();
                let resp = api_poll.handle(req).await;
                assert_eq!(resp.status(), StatusCode::OK);
                serde_json::from_slice::<EventsResponse>(
                    &axum::body::to_bytes(resp.into_body(), 4096).await.unwrap(),
                )
                .unwrap()
            });

            // Wait until the long-poll listener is registered in Store
            for _ in 0..40 {
                if store.has_active_listener(&node.id) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(store.has_active_listener(&node.id));

            // 3. Browser viewer subscribes to GET /api/v1/stream -> must wake long-poll in < 200ms!
            let wake_started = Instant::now();
            let sse_resp = api
                .handle(
                    Request::builder()
                        .method(Method::GET)
                        .uri("/api/v1/stream")
                        .header(header::AUTHORIZATION, &auth_hdr)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await;
            assert_eq!(sse_resp.status(), StatusCode::OK);
            assert!(api.stream_hub.has_subscribers());

            let woken_ev = tokio::time::timeout(Duration::from_millis(500), poll_task)
                .await
                .expect("parked 15s long-poll must wake when SSE viewer subscribes")
                .unwrap();
            let wake_elapsed = wake_started.elapsed();
            assert!(
                wake_elapsed < Duration::from_millis(200),
                "viewer wakeup took {:?}, expected < 200ms",
                wake_elapsed
            );
            assert_eq!(woken_ev.report_interval_ms, 3_000);

            // 4. Delta metrics report (> 450ms after initial report) publishes SSE "telemetry" event with sticky facts
            tokio::time::sleep(Duration::from_millis(460)).await;
            let mut sse_stream = sse_resp.into_body().into_data_stream();
            // Consume initial hello event
            let hello_chunk = sse_stream.next().await.unwrap().unwrap();
            assert!(String::from_utf8_lossy(&hello_chunk).contains("event: hello"));

            let delta_resp = api
                .handle(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/api/v1/control/events")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&EventsRequest {
                                node_id: node.id.clone(),
                                credential: cred.clone(),
                                applied_revision: node.desired_revision,
                                host_facts: None,
                                host_metrics: Some(HostMetrics {
                                    boot_id: "boot-v/1111222233334444".to_string(),
                                    uptime: 125,
                                    cpu: 37.25,
                                    mem_used: 2 * 1024 * 1024 * 1024,
                                    ..Default::default()
                                }),
                                ..Default::default()
                            })
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await;
            assert_eq!(delta_resp.status(), StatusCode::OK);

            let telem_chunk = sse_stream.next().await.unwrap().unwrap();
            let telem_text = String::from_utf8_lossy(&telem_chunk);
            assert!(
                telem_text.starts_with("event: telemetry\ndata: "),
                "expected telemetry SSE event, got: {telem_text}"
            );
            let json_line = telem_text
                .lines()
                .find_map(|l| l.strip_prefix("data: "))
                .unwrap();
            let payload: serde_json::Value = serde_json::from_str(json_line).unwrap();
            assert_eq!(payload["node_id"], node.id);
            assert_eq!(payload["telemetry"]["facts"]["hostname"], "viewer-cli-host");
            assert_eq!(payload["telemetry"]["metrics"]["cpu"], 37.25);

            // 5. Dropping the last SSE stream reverts has_subscribers() to false and cadence back to 15_000ms
            drop(sse_stream);
            assert!(!api.stream_hub.has_subscribers());

            let revert_resp = api
                .handle(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/api/v1/control/events?telemetry=1")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&EventsRequest {
                                node_id: node.id.clone(),
                                credential: cred,
                                applied_revision: node.desired_revision,
                                ..Default::default()
                            })
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await;
            let revert_ev: EventsResponse = serde_json::from_slice(
                &axum::body::to_bytes(revert_resp.into_body(), 4096)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(revert_ev.report_interval_ms, 15_000);
        })
        .await
        .expect("viewer_subscription test timed out");
    }

    #[tokio::test]
    async fn old_node_without_telemetry_capability_receives_strict_legacy_events_response_even_with_active_viewers() {
        tokio::time::timeout(Duration::from_secs(10), async {
            #[derive(Debug, Deserialize, PartialEq, Eq)]
            #[serde(deny_unknown_fields)]
            struct LegacyStrictEventsResponse {
                #[serde(default)]
                revision: i64,
                #[serde(default)]
                refresh: bool,
            }

            let dir = tempfile::TempDir::new().unwrap();
            let db = dir.path().join("legacy_node.db").to_string_lossy().into_owned();
            let key = dir.path().join("legacy_node.key").to_string_lossy().into_owned();
            let store = Arc::new(Store::open(&db, &key).unwrap());
            let api = Api::new(
                Arc::clone(&store),
                true,
                None,
                WebPersistConfig {
                    db_path: db,
                    html_dir: String::new(),
                },
            );

            let secret = api.auth_store.current_install_secret().unwrap();
            let setup_resp = api
                .handle(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/api/v1/auth/setup")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "install_secret": secret,
                                "email": "admin@veilink.io",
                                "password": "StrongPassword123!"
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await;
            assert_eq!(setup_resp.status(), StatusCode::CREATED);
            let setup_json: serde_json::Value = serde_json::from_slice(
                &axum::body::to_bytes(setup_resp.into_body(), 4096)
                    .await
                    .unwrap(),
            )
            .unwrap();
            let auth_hdr = format!("Bearer {}", setup_json["token"].as_str().unwrap());

            let old_node = store
                .save_node(Node {
                    name: "old-cli".to_string(),
                    role: "client".to_string(),
                    ..Default::default()
                })
                .unwrap();
            let tok = store
                .enroll_token(&old_node.id, Duration::from_secs(300))
                .unwrap();
            let cred = store.enroll(&old_node.id, &tok).unwrap();

            // 1. Old Node Beat 1 (no telemetry=1 query, no X-Veilink-Telemetry header, no telemetry fields)
            //    must deserialize cleanly into #[serde(deny_unknown_fields)] LegacyStrictEventsResponse.
            let beat1 = api
                .handle(
                    Request::builder()
                        .method(Method::POST)
                        .uri(PATH_EVENTS)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "node_id": old_node.id,
                                "credential": cred,
                                "applied_revision": old_node.desired_revision,
                                "software_version": "0.8.2",
                                "software_commit": "deadbeef"
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await;
            assert_eq!(beat1.status(), StatusCode::OK);
            let beat1_bytes = axum::body::to_bytes(beat1.into_body(), 4096).await.unwrap();
            let parsed1: LegacyStrictEventsResponse = serde_json::from_slice(&beat1_bytes)
                .expect("Old Node with #[serde(deny_unknown_fields)] EventsResponse must parse Beat 1");
            assert_eq!(parsed1.revision, old_node.desired_revision);
            assert!(!parsed1.refresh);

            // 2. Park Old Node in a 5000ms (> 3000ms) long-poll without telemetry capability
            let api_poll = api.clone();
            let old_id_poll = old_node.id.clone();
            let cred_poll = cred.clone();
            let rev_poll = old_node.desired_revision;
            let old_poll_task = tokio::spawn(async move {
                let req = Request::builder()
                    .method(Method::POST)
                    .uri(format!("{}?wait_ms=5000", PATH_EVENTS))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "node_id": old_id_poll,
                            "credential": cred_poll,
                            "applied_revision": rev_poll
                        })
                        .to_string(),
                    ))
                    .unwrap();
                let resp = api_poll.handle(req).await;
                assert_eq!(resp.status(), StatusCode::OK);
                let bytes = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
                serde_json::from_slice::<LegacyStrictEventsResponse>(&bytes)
                    .expect("Old Node long-poll response must omit report_interval_ms")
            });

            for _ in 0..40 {
                if store.has_active_listener(&old_node.id) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(store.has_active_listener(&old_node.id));

            // 3. Connect an active SSE viewer (0 -> 1 transition): Old Node must NOT wake early on viewer changes,
            //    and direct Old Node requests while viewers are active must still omit report_interval_ms!
            let sse_resp = api
                .handle(
                    Request::builder()
                        .method(Method::GET)
                        .uri("/api/v1/stream")
                        .header(header::AUTHORIZATION, &auth_hdr)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await;
            assert_eq!(sse_resp.status(), StatusCode::OK);
            assert!(api.stream_hub.has_subscribers());

            tokio::time::sleep(Duration::from_millis(220)).await;
            assert!(
                !old_poll_task.is_finished(),
                "Old Node long-poll must not be short-circuited by SSE viewer wakeup"
            );

            let beat_while_subscribed = api
                .handle(
                    Request::builder()
                        .method(Method::POST)
                        .uri(PATH_EVENTS)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "node_id": old_node.id,
                                "credential": cred,
                                "applied_revision": old_node.desired_revision
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await;
            assert_eq!(beat_while_subscribed.status(), StatusCode::OK);
            let sub_bytes = axum::body::to_bytes(beat_while_subscribed.into_body(), 4096)
                .await
                .unwrap();
            let parsed_sub: LegacyStrictEventsResponse = serde_json::from_slice(&sub_bytes)
                .expect("Old Node response must omit report_interval_ms even when StreamHub has subscribers");
            assert_eq!(parsed_sub.revision, old_node.desired_revision);

            // 4. Explicit refresh still wakes Old Node cleanly and omits report_interval_ms
            assert!(store.request_refresh(&old_node.id).unwrap());
            let woken_old = tokio::time::timeout(Duration::from_secs(1), old_poll_task)
                .await
                .expect("request_refresh must wake Old Node")
                .unwrap();
            assert!(woken_old.refresh);

            // 5. Header signal X-Veilink-Telemetry: 1 also advertises capability and receives 3000ms cadence
            let hdr_cap_resp = api
                .handle(
                    Request::builder()
                        .method(Method::POST)
                        .uri(PATH_EVENTS)
                        .header(header::CONTENT_TYPE, "application/json")
                        .header("X-Veilink-Telemetry", "1")
                        .body(Body::from(
                            serde_json::json!({
                                "node_id": old_node.id,
                                "credential": cred,
                                "applied_revision": old_node.desired_revision
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await;
            let hdr_ev: EventsResponse = serde_json::from_slice(
                &axum::body::to_bytes(hdr_cap_resp.into_body(), 4096)
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(hdr_ev.report_interval_ms, 3_000);
            drop(sse_resp);
        })
        .await
        .expect("old_node strict legacy response test timed out");
    }

    #[tokio::test]
    async fn peer_control_pull_events_gating_and_node_cli_commands() {
        use crate::model::{Reality, RouteHopSpec, TunnelEntry, ROLE_PEER};

        let dir = tempfile::TempDir::new().unwrap();
        let db = dir.path().join("peer_http.db").to_string_lossy().into_owned();
        let key = dir.path().join("peer_http.key").to_string_lossy().into_owned();
        let store = Arc::new(Store::open(&db, &key).unwrap());
        let api = Api::new(
            Arc::clone(&store),
            true,
            None,
            WebPersistConfig {
                db_path: db,
                html_dir: String::new(),
            },
        );

        let secret = api.auth_store.current_install_secret().unwrap();
        let setup_resp = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/auth/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "install_secret": secret,
                            "email": "admin@veilink.io",
                            "password": "StrongPassword123!"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(setup_resp.status(), StatusCode::CREATED);
        let setup_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(setup_resp.into_body(), 4096).await.unwrap(),
        )
        .unwrap();
        let auth_hdr = format!("Bearer {}", setup_json["token"].as_str().unwrap());

        // 1) /api/v1/nodes/generate accepts role: "peer"
        let gen_resp = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/nodes/generate")
                    .header(header::AUTHORIZATION, &auth_hdr)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "role": "peer",
                            "kind": "reality"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(gen_resp.status(), StatusCode::OK);
        let gen_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(gen_resp.into_body(), 4096).await.unwrap(),
        )
        .unwrap();
        let priv_k = gen_json["private_key"].as_str().unwrap().to_string();

        // 2) Create online peer node + offline peer node and verify join & offline emit `veilink node`
        let online_peer = store
            .save_node(Node {
                name: "online-peer-relay".to_string(),
                role: ROLE_PEER.to_string(),
                address: "198.51.100.77".to_string(),
                port: 24448,
                tunnels: vec![TunnelEntry {
                    id: "primary".to_string(),
                    name: "REALITY".to_string(),
                    enabled: true,
                    tunnel: LocalTLS {
                        protocol: "vless".to_string(),
                        listen_host: "0.0.0.0".to_string(),
                        listen_port: 24448,
                        reality: Reality {
                            dest: "www.microsoft.com:443".to_string(),
                            private_key: priv_k,
                            short_ids: "01020304".to_string(),
                            server_names: "www.microsoft.com".to_string(),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    ..Default::default()
                }],
                ..Default::default()
            })
            .unwrap();
        let offline_peer = store
            .save_node(Node {
                name: "offline-peer-edge".to_string(),
                role: ROLE_PEER.to_string(),
                mode: "offline".to_string(),
                ..Default::default()
            })
            .unwrap();

        let join_resp = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/nodes/{}/join", online_peer.id))
                    .header(header::AUTHORIZATION, &auth_hdr)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"master_url":"https://hub.veilink.io:8443"}"#))
                    .unwrap(),
            )
            .await;
        assert_eq!(join_resp.status(), StatusCode::OK);
        let join_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(join_resp.into_body(), 64 << 10).await.unwrap(),
        )
        .unwrap();
        assert!(
            join_json["binary_command"]
                .as_str()
                .unwrap()
                .starts_with("veilink node -master-addr "),
            "join binary_command must use `veilink node`, got: {}",
            join_json["binary_command"]
        );
        assert!(
            join_json["command"]
                .as_str()
                .unwrap()
                .contains("ghcr.io/aurorax-neo/veilink:latest node "),
            "join docker command must use `node` subcommand, got: {}",
            join_json["command"]
        );

        let off_resp = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/nodes/{}/offline", offline_peer.id))
                    .header(header::AUTHORIZATION, &auth_hdr)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await;
        assert_eq!(off_resp.status(), StatusCode::OK);
        let off_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(off_resp.into_body(), 64 << 10).await.unwrap(),
        )
        .unwrap();
        assert!(
            off_json["binary_command"]
                .as_str()
                .unwrap()
                .starts_with("veilink node -master-addr 'offline'"),
            "offline binary_command must use `veilink node`, got: {}",
            off_json["binary_command"]
        );

        // 3) Control plane gating on PATH_PULL and PATH_EVENTS
        let legacy_cli = store
            .save_node(Node {
                name: "legacy-cli-http".to_string(),
                role: "client".to_string(),
                ..Default::default()
            })
            .unwrap();
        let cli_tok = store
            .enroll_token(&legacy_cli.id, Duration::from_secs(300))
            .unwrap();
        let cli_cred = store.enroll(&legacy_cli.id, &cli_tok).unwrap();

        let fwd_map = store
            .save_mapping(Mapping {
                name: "http-fwd".to_string(),
                ingress_node_id: legacy_cli.id.clone(),
                hops: vec![RouteHopSpec {
                    next_node_id: online_peer.id.clone(),
                    dial_mode: "auto".to_string(),
                    ..Default::default()
                }],
                listen_host: "127.0.0.1".to_string(),
                listen_port: 29080,
                target_host: "127.0.0.1".to_string(),
                target_port: 80,
                network: "tcp".to_string(),
                pool: 1,
                enabled: true,
                ..Default::default()
            })
            .unwrap();
        assert!(!store.is_node_peer_capable(&legacy_cli.id));

        // Unauthenticated ?peer=1 MUST NOT poison peer_capable_nodes!
        let bad_pull = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{PATH_PULL}?peer=1"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&PullRequest {
                            node_id: legacy_cli.id.clone(),
                            credential: "wrong-cred".to_string(),
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(bad_pull.status(), StatusCode::UNAUTHORIZED);
        assert!(!store.is_node_peer_capable(&legacy_cli.id));

        // Authenticated pull WITHOUT peer flag -> legacy-safe snapshot (0 forward mappings)
        let pull_legacy = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri(PATH_PULL)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&PullRequest {
                            node_id: legacy_cli.id.clone(),
                            credential: cli_cred.clone(),
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(pull_legacy.status(), StatusCode::OK);
        let snap_legacy: crate::model::Snapshot = serde_json::from_slice(
            &axum::body::to_bytes(pull_legacy.into_body(), 64 << 10).await.unwrap(),
        )
        .unwrap();
        assert_eq!(snap_legacy.node.role, "client");
        assert!(snap_legacy.mappings.is_empty());
        assert!(!store.is_node_peer_capable(&legacy_cli.id));

        // Authenticated events WITH X-Veilink-Peer: 1 -> marks peer-capable
        let ev_peer = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri(PATH_EVENTS)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header("X-Veilink-Peer", "1")
                    .body(Body::from(
                        serde_json::to_vec(&EventsRequest {
                            node_id: legacy_cli.id.clone(),
                            credential: cli_cred.clone(),
                            applied_revision: snap_legacy.revision,
                            ..Default::default()
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(ev_peer.status(), StatusCode::OK);
        assert!(store.is_node_peer_capable(&legacy_cli.id));

        // Authenticated pull WITH ?peer=1 -> delivers full peer snapshot including forward mapping
        let pull_peer = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{PATH_PULL}?peer=1"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&PullRequest {
                            node_id: legacy_cli.id.clone(),
                            credential: cli_cred,
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(pull_peer.status(), StatusCode::OK);
        let snap_peer: crate::model::Snapshot = serde_json::from_slice(
            &axum::body::to_bytes(pull_peer.into_body(), 64 << 10).await.unwrap(),
        )
        .unwrap();
        assert_eq!(snap_peer.mappings.len(), 1);
        assert_eq!(snap_peer.mappings[0].id, fwd_map.id);
    }

    #[tokio::test]
    async fn peer_capability_transition_bumps_revision_before_pull_and_publishes_sse() {
        use crate::model::{Reality, RouteHopSpec, TunnelEntry, ROLE_PEER};

        let dir = tempfile::TempDir::new().unwrap();
        let db = dir.path().join("peer_rev_bump.db").to_string_lossy().into_owned();
        let key = dir.path().join("peer_rev_bump.key").to_string_lossy().into_owned();
        let store = Arc::new(Store::open(&db, &key).unwrap());
        let api = Api::new(
            Arc::clone(&store),
            true,
            None,
            WebPersistConfig {
                db_path: db,
                html_dir: String::new(),
            },
        );

        let (priv_k, _) = tunnel::generate_x25519().unwrap();
        let relay = store
            .save_node(Node {
                name: "relay-srv".to_string(),
                role: ROLE_PEER.to_string(),
                address: "198.51.100.88".to_string(),
                port: 24488,
                tunnels: vec![TunnelEntry {
                    id: "primary".to_string(),
                    name: "REALITY".to_string(),
                    enabled: true,
                    tunnel: LocalTLS {
                        protocol: "vless".to_string(),
                        listen_host: "0.0.0.0".to_string(),
                        listen_port: 24488,
                        reality: Reality {
                            dest: "www.microsoft.com:443".to_string(),
                            private_key: priv_k,
                            short_ids: "01020304".to_string(),
                            server_names: "www.microsoft.com".to_string(),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    ..Default::default()
                }],
                ..Default::default()
            })
            .unwrap();

        // Case A: First peer-capable contact happens via PATH_PULL?peer=1 (like veilink node startup `first = true`)
        let cli_pull_first = store
            .save_node(Node {
                name: "legacy-cli-pull-first".to_string(),
                role: "client".to_string(),
                ..Default::default()
            })
            .unwrap();
        let tok_a = store
            .enroll_token(&cli_pull_first.id, Duration::from_secs(300))
            .unwrap();
        let cred_a = store.enroll(&cli_pull_first.id, &tok_a).unwrap();

        let fwd_a = store
            .save_mapping(Mapping {
                name: "fwd-pull-first".to_string(),
                ingress_node_id: cli_pull_first.id.clone(),
                hops: vec![RouteHopSpec {
                    next_node_id: relay.id.clone(),
                    dial_mode: "forward".to_string(),
                    ..Default::default()
                }],
                listen_host: "127.0.0.1".to_string(),
                listen_port: 29181,
                target_host: "127.0.0.1".to_string(),
                target_port: 80,
                network: "tcp".to_string(),
                pool: 1,
                enabled: true,
                ..Default::default()
            })
            .unwrap();

        // Legacy pull at revision R
        let legacy_resp = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri(PATH_PULL)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&PullRequest {
                            node_id: cli_pull_first.id.clone(),
                            credential: cred_a.clone(),
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(legacy_resp.status(), StatusCode::OK);
        let legacy_snap: crate::model::Snapshot = serde_json::from_slice(
            &axum::body::to_bytes(legacy_resp.into_body(), 64 << 10)
                .await
                .unwrap(),
        )
        .unwrap();
        let r_before = legacy_snap.revision;
        assert!(legacy_snap.mappings.is_empty());

        // Unauthenticated ?peer=1 MUST return 401 and MUST NOT bump revision or emit SSE
        let mut sse_rx = api.stream_hub.tx.subscribe();
        let unauth_resp = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{PATH_PULL}?peer=1"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&PullRequest {
                            node_id: cli_pull_first.id.clone(),
                            credential: "bad-cred".to_string(),
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);
        assert!(!store.is_node_peer_capable(&cli_pull_first.id));
        let node_after_unauth = store
            .nodes()
            .unwrap()
            .into_iter()
            .find(|n| n.id == cli_pull_first.id)
            .unwrap();
        assert_eq!(node_after_unauth.desired_revision, r_before);
        assert!(sse_rx.try_recv().is_err());

        // Authenticated first-time PATH_PULL?peer=1 MUST bump desired_revision BEFORE building Snapshot
        // AND publish "node", "tunnel", and "stats" SSE events!
        let peer_pull_resp = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{PATH_PULL}?peer=1"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&PullRequest {
                            node_id: cli_pull_first.id.clone(),
                            credential: cred_a.clone(),
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(peer_pull_resp.status(), StatusCode::OK);
        let peer_snap: crate::model::Snapshot = serde_json::from_slice(
            &axum::body::to_bytes(peer_pull_resp.into_body(), 64 << 10)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(
            peer_snap.revision > r_before,
            "first authenticated PATH_PULL?peer=1 must bump snapshot revision > {r_before}, got {}",
            peer_snap.revision
        );
        assert_eq!(peer_snap.mappings.len(), 1);
        assert_eq!(peer_snap.mappings[0].id, fwd_a.id);

        let mut pull_events = Vec::new();
        while let Ok(ev) = sse_rx.try_recv() {
            pull_events.push(ev.event_type);
        }
        assert!(pull_events.iter().any(|e| e == "node"), "expected SSE 'node', got {pull_events:?}");
        assert!(pull_events.iter().any(|e| e == "tunnel"), "expected SSE 'tunnel', got {pull_events:?}");
        assert!(pull_events.iter().any(|e| e == "stats"), "expected SSE 'stats', got {pull_events:?}");

        // Subsequent PATH_PULL?peer=1 is idempotent (keeps same revision, emits zero SSE)
        let peer_pull_again = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{PATH_PULL}?peer=1"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&PullRequest {
                            node_id: cli_pull_first.id.clone(),
                            credential: cred_a,
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await;
        let peer_snap_again: crate::model::Snapshot = serde_json::from_slice(
            &axum::body::to_bytes(peer_pull_again.into_body(), 64 << 10)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(peer_snap_again.revision, peer_snap.revision);
        assert!(sse_rx.try_recv().is_err());

        // Case B: First peer-capable contact happens via PATH_EVENTS with applied_revision == R
        let cli_ev_first = store
            .save_node(Node {
                name: "legacy-cli-events-first".to_string(),
                role: "client".to_string(),
                ..Default::default()
            })
            .unwrap();
        let tok_b = store
            .enroll_token(&cli_ev_first.id, Duration::from_secs(300))
            .unwrap();
        let cred_b = store.enroll(&cli_ev_first.id, &tok_b).unwrap();
        let _fwd_b = store
            .save_mapping(Mapping {
                name: "fwd-ev-first".to_string(),
                ingress_node_id: cli_ev_first.id.clone(),
                hops: vec![RouteHopSpec {
                    next_node_id: relay.id.clone(),
                    dial_mode: "forward".to_string(),
                    ..Default::default()
                }],
                listen_host: "127.0.0.1".to_string(),
                listen_port: 29182,
                target_host: "127.0.0.1".to_string(),
                target_port: 80,
                network: "tcp".to_string(),
                pool: 1,
                enabled: true,
                ..Default::default()
            })
            .unwrap();
        let r_ev_before = store
            .snapshot_for_pull(&cli_ev_first.id, &cred_b, false)
            .unwrap()
            .revision;
        // Pre-warm legacy heartbeat so `came_online` / `applied_revision` are already settled
        store
            .heartbeat(&cli_ev_first.id, &cred_b, r_ev_before, false)
            .unwrap();
        while sse_rx.try_recv().is_ok() {}

        let ev_resp = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{PATH_EVENTS}?peer=1"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&EventsRequest {
                            node_id: cli_ev_first.id.clone(),
                            credential: cred_b,
                            applied_revision: r_ev_before,
                            ..Default::default()
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(ev_resp.status(), StatusCode::OK);
        let parsed_ev: EventsResponse = serde_json::from_slice(
            &axum::body::to_bytes(ev_resp.into_body(), 4096)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(
            parsed_ev.revision > r_ev_before,
            "PATH_EVENTS?peer=1 must return bumped revision > {r_ev_before}, got {}",
            parsed_ev.revision
        );
        assert!(
            parsed_ev.refresh,
            "PATH_EVENTS?peer=1 must set refresh = true when revision bumped above applied_revision"
        );
        let mut ev_sse = Vec::new();
        while let Ok(ev) = sse_rx.try_recv() {
            ev_sse.push(ev.event_type);
        }
        assert!(ev_sse.iter().any(|e| e == "node"), "expected SSE 'node', got {ev_sse:?}");
        assert!(ev_sse.iter().any(|e| e == "tunnel"), "expected SSE 'tunnel', got {ev_sse:?}");
        assert!(ev_sse.iter().any(|e| e == "stats"), "expected SSE 'stats', got {ev_sse:?}");
    }

    #[tokio::test]
    async fn httpapi_surfaces_specific_mapping_validation_error_and_supports_peer_offline_export() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("http_val_err.db").to_str().unwrap().to_string();
        let key_path = dir.path().join("http_val_err.key").to_str().unwrap().to_string();
        let store = Arc::new(Store::open(&db, &key_path).unwrap());
        let api = Api::new(
            Arc::clone(&store),
            true,
            None,
            WebPersistConfig {
                db_path: db,
                html_dir: String::new(),
            },
        );
        let secret = api.auth_store.current_install_secret().unwrap();
        let setup_resp = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/auth/setup")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "install_secret": secret,
                            "email": "admin@veilink.io",
                            "password": "StrongPassword123!"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        let setup_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(setup_resp.into_body(), 4096).await.unwrap(),
        )
        .unwrap();
        let auth_hdr = format!("Bearer {}", setup_json["token"].as_str().unwrap());

        let peer_no_inbound_a = store
            .save_node(Node {
                name: "dial-only-a".to_string(),
                role: crate::model::ROLE_PEER.to_string(),
                ..Default::default()
            })
            .unwrap();
        let peer_no_inbound_b = store
            .save_node(Node {
                name: "dial-only-b".to_string(),
                role: crate::model::ROLE_PEER.to_string(),
                ..Default::default()
            })
            .unwrap();

        // Both peers have zero inbound listeners -> POST /api/v1/mappings must return 400 with specific hop reason, not generic fallback.
        let bad_map_resp = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/mappings")
                    .header(header::AUTHORIZATION, &auth_hdr)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "name": "unroutable-pair",
                            "ingress_node_id": peer_no_inbound_a.id,
                            "hops": [{ "next_node_id": peer_no_inbound_b.id, "dial_mode": "auto" }],
                            "listen_host": "127.0.0.1",
                            "listen_port": 28801,
                            "target_host": "127.0.0.1",
                            "target_port": 80,
                            "network": "tcp",
                            "pool": 1,
                            "enabled": true
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(bad_map_resp.status(), StatusCode::BAD_REQUEST);
        let bad_map_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(bad_map_resp.into_body(), 4096).await.unwrap(),
        )
        .unwrap();
        let err_msg = bad_map_json["error"].as_str().unwrap_or("");
        assert_ne!(
            err_msg, "invalid request or conflicting resource",
            "expected specific route validation message, got generic fallback"
        );
        assert!(
            err_msg.contains("inbound") || err_msg.contains("listener") || err_msg.contains("hop"),
            "unexpected validation error message: {err_msg}"
        );

        // Legacy offline node with `?peer=1` on `/api/v1/nodes/{id}/offline?peer=1` explicitly upgrades export to `veilink node`
        let legacy_off = store
            .save_node(Node {
                name: "legacy-off-up".to_string(),
                role: "client".to_string(),
                mode: "offline".to_string(),
                ..Default::default()
            })
            .unwrap();
        assert!(!store.is_node_peer_capable(&legacy_off.id));
        let off_up_resp = api
            .handle(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/nodes/{}/offline?peer=1", legacy_off.id))
                    .header(header::AUTHORIZATION, &auth_hdr)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await;
        assert_eq!(off_up_resp.status(), StatusCode::OK);
        let off_up_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(off_up_resp.into_body(), 64 << 10).await.unwrap(),
        )
        .unwrap();
        assert!(
            off_up_json["binary_command"]
                .as_str()
                .unwrap_or("")
                .starts_with("veilink node -master-addr 'offline'"),
            "expected `?peer=1` offline export to emit `veilink node`, got: {}",
            off_up_json["binary_command"]
        );
        assert!(store.is_node_peer_capable(&legacy_off.id));
    }
}
