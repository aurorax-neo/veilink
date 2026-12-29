# Veilink Tsubasa v2 Protocol & PolyForm License Migration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Migrate Veilink's repository license to `PolyForm-Noncommercial-1.0.0` (with upstream Tsubasa attribution) and implement a pure-Rust, single-binary Tsubasa v2 UDP reverse-tunnel protocol stack (`obfs` + Chrome `quic` 1-RTT hybrid PQ disguise, GF(256) FEC, striped 0-RTT bidirectional streams, multi-port/multi-path scheduling, and size-blackhole auto-shaping) across the Rust backend and embedded React 19 Web Console.

**Architecture:** Add `Tsubasa` to `LocalTLS` with `#[serde(default, skip_serializing_if = "Tsubasa::is_default")]` for mixed-version backward compatibility, derive per-binding isolated keys via cached `spawn_blocking` `Argon2id` + `HKDF-SHA256(binding.uuid)`, and implement the modular `backend/src/tunnel/tsubasa/` stack (`crypto`, `obfs`, `mimic_quic`, `fec`, `stream`, `path`, `session`) plugged directly into Veilink's reverse TCP/mux stream dispatcher, 4,096-entry UDP NAT router, and centered-modal Web Console.

**Tech Stack:** Rust 2021 (`tokio`, `argon2 = "0.5"`, `aes`, `aes-gcm`, `ctr`, `hkdf`, `sha2`, `ml-kem = "0.3"`, `x25519-dalek`, `socket2`, `parking_lot`), React 19, TypeScript 5.8, Vite 6, Node `--test` runner.

**Spec:** `docs/superpowers/specs/2026-12-29-tsubasa-protocol-design.md`

## Global Constraints

- Repository license is `PolyForm-Noncommercial-1.0.0`; `NOTICE` and Web Console `/about` (all 7 locales: `zh-CN`, `en`, `de`, `id`, `th`, `vi`, `ar`) must preserve verbatim `Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)`.
- Zero CGO and zero external sidecar binaries; `argon2 = "0.5"` (`MIT OR Apache-2.0`) is the only new Cargo dependency; zero new npm runtime dependencies.
- `LocalTLS::tsubasa` must use `#[serde(default, skip_serializing_if = "Tsubasa::is_default")]` so gateways/snapshots without Tsubasa emit zero `"tsubasa"` JSON keys and remain 100% compatible with `v0.7.x` / `v0.8.x` `#[serde(deny_unknown_fields)]` nodes.
- Argon2id parameters are fixed to `salt = b"tsubasa-psk-v1\0\0"`, `t = 3`, `m = 65536` KiB (`64 MiB`), `p = 4`, `len = 32`, executed only inside `tokio::task::spawn_blocking` (concurrency `<= 2`), cached in a 32-entry LRU keyed by `SHA-256(password)`, and expanded per binding via `HKDF-Expand-SHA256(prk = base_psk, info = b"veilink-tsubasa-binding-v1|" || binding.uuid.as_bytes(), len = 32)`.
- Replay window (`8128` packets per `(phase, path)`) advances strictly **after** AEAD verification; Phase 0 permanently rejects all non-`KEM` (`0x0E`) frames; `look: "quic"` `ProbeRelay` enforces RFC 9000 §8.1 `<= 3x` byte amplification until a `>= 8`-byte site-chosen DCID is echoed (`max 1024` flows, `30s` idle, `0` bytes sent when `fallback_site == "none"`).
- **Frontend UI Hard Rules (`AGENTS.md`)**: Strictly zero side drawers or slide-overs anywhere; all forms/details live in centered `Modal` / `DetailModal`; all modal/form action footers right-aligned (`justify-content: flex-end`); form booleans use `Checkbox` (never `Switch`); 4-tier typography (`24/18/14/12px`, mobile `<= 768px` inputs `>= 16px`), single `--accent`, neutral protocol badges (`tone="neutral"`), logical CSS properties for RTL (`ar`).
- Never push commits to remote GitHub unless explicitly instructed by the user.

## Review Focus

1. **Port-range upper-bound overflow (`listen_port = 65534, port_count = 4` or `ConnectEndpoint.port = 65535, port_count = 2`)**: Must be rejected cleanly in backend `validate_tunnel` / `validate_state` and frontend `buildMultiNodeSavePayload` (`port + eff_count - 1 > 65535`), never wrapping `u16` or panicking at socket bind. (Pinned in Task 2 & Task 7.)
2. **Mixed-version `Snapshot` omission for `v0.8.x` clients (`#[serde(deny_unknown_fields)]`)**: On a multi-protocol gateway running Tab #1 `VLESS+REALITY` (bound to client A) and Tab #2 `Tsubasa` (bound to client B), the serialized `Snapshot` JSON for client A must contain zero occurrences of `"tsubasa"`. (Pinned in Task 2.)
3. **Forged high-counter packet replay poisoning & Phase 0 application-frame injection**: Unauthenticated packets carrying `counter = 1_000_000` must leave the `8128`-packet replay window untouched so authentic `counter = 1` still opens; an authenticated Phase 0 packet carrying `TypeStream` (`0x0F`) or `TypeData` (`0x01`) before `ML-KEM-768` upgrade completes must be rejected without delivering payload. (Pinned in Task 3.)
4. **Bracketed IPv6 `fallback_site` (`"[::1]:8443"`) & non-canonical `look_domain` (`"Cloudflare.COM"`, `"1.1.1.1"`, `"cloudflare.com:443"`)**: `fallback_site` must accept `"none"`, `domain:port`, `ipv4:port`, and `[ipv6]:port`, while `look_domain` rejects IP literals, ports, and uppercase characters (frontend lowercases/trims input; backend strictly rejects invalid hostnames). (Pinned in Task 2, Task 4 & Task 7.)
5. **Protocol tab switching leak in `NodeEditorModal` (`Tsubasa -> VLESS` save & stale PEM error blocking `Tsubasa`)**: Switching a draft tab from `Tsubasa` to `VLESS` or `Hysteria2` must emit zero `tsubasa` fields in `TunnelConfig`, and a stale PEM upload error from an earlier `TLS` mode must not block saving when switched to `Tsubasa`. (Pinned in Task 7.)

---

## File Map

- **License & Packaging Docs**:
  - Modify: `LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES.md`, `README.md`, `backend/Cargo.toml`
- **Backend Model, Store & HTTP API**:
  - Modify: `backend/src/model.rs` (`Tsubasa` struct, `LocalTLS::tsubasa`, `effective_protocol`, `merge`, `derive_client_tunnel`, `public_peer_tunnel`)
  - Modify: `backend/src/store.rs` (`tunnel_transport_net`, `tunnel_port_range`, `check_same_gateway_tunnel_overlaps`, `validate_state`, `validate_tunnel`)
  - Modify: `backend/src/httpapi.rs` (`/nodes/generate` `kind: "tsubasa"`, `redact_tunnel`)
- **Backend Tsubasa v2 Protocol Stack**:
  - Create: `backend/src/tunnel/tsubasa/mod.rs` (public types, config validation helpers, re-exports)
  - Create: `backend/src/tunnel/tsubasa/crypto.rs` (Argon2id cache, binding HKDF, 2-step + pieces & 1-RTT hybrid PQ handshakes, Phase 0/1 AEAD session, `Cap312` short header, `8128` replay window)
  - Create: `backend/src/tunnel/tsubasa/obfs.rs` (`ModePlain` / `ModeTLS` AES-256-CTR outer wrapper, `Cap312` 8B header mask, `PeekSID`)
  - Create: `backend/src/tunnel/tsubasa/mimic_quic.rs` (Chrome QUIC v1 Initial `X25519MLKEM768` + outer ECH handshake, Handshake header protection, short-header `DataShaper`, `CapBack`, `<= 3x` `ProbeRelay`)
  - Create: `backend/src/tunnel/tsubasa/fec.rs` (GF(256) `0x11D` tables, sliding-window `SOURCE`/`REPAIR` encoder & Gaussian-elimination decoder)
  - Create: `backend/src/tunnel/tsubasa/stream.rs` (striped 0-RTT bidirectional stream mux, client odd / server even IDs, `TsubasaBidiStream` + `into_split`, striped FEC + `NACK`/`TALLY`/`MAXDATA`)
  - Create: `backend/src/tunnel/tsubasa/path.rs` (`1..=16` multi-socket/port-range scheduler, `FieldReport` scoring & `2s` `retiredFor` rotation, `PROBEREQ`/`PROBE` drop-window auto-shaper, rate pacer)
  - Create: `backend/src/tunnel/tsubasa/session.rs` (`TsubasaServerEndpoint`, `TsubasaServerSession`, `TsubasaClientSession`, Veilink control stream + reverse TCP/UDP NAT bridge)
  - Modify: `backend/src/tunnel/mod.rs` (`pub mod tsubasa;`, `split_box_stream`, `check_exclusive`, `check_protocol`, `validate_client_template`, server listener & client dialer integration)
- **Frontend Console & Tests**:
  - Modify: `frontend/src/types.ts`, `frontend/src/format.ts`, `frontend/src/lib/nodePayload.ts`, `frontend/src/components/NodeEditorModal.tsx`, `frontend/src/views/TopologyView.tsx`, `frontend/src/views/AboutView.tsx`, `frontend/src/i18n.ts`
  - Modify: `frontend/tests/spec-compliance.mjs`, `frontend/tests/node-payload.mjs`, `frontend/tests/routing-i18n.mjs`, `frontend/tests/topology-page.mjs`

---

### Task 1: Repository License Migration (`PolyForm-Noncommercial-1.0.0`), Upstream Notices & `argon2` Crate

**Files:**
- Modify: `LICENSE`
- Modify: `NOTICE`
- Modify: `THIRD_PARTY_NOTICES.md`
- Modify: `README.md:551-555`
- Modify: `backend/Cargo.toml:1-25`
- Modify: `frontend/tests/spec-compliance.mjs`

**Interfaces:**
- Produces:
  - Root `LICENSE` containing full `PolyForm Noncommercial License 1.0.0` text (`https://polyformproject.org/licenses/noncommercial/1.0.0`)
  - Root `NOTICE` starting with verbatim `Required Notice:` lines for Veilink Authors and `AFK-in-RL`
  - `argon2 = "0.5"` available in `backend` crate and `package.license = "PolyForm-Noncommercial-1.0.0"`

- [ ] **Step 1: Write the failing license & notice compliance test in `frontend/tests/spec-compliance.mjs`**

Append a `test('repository license migrated to PolyForm-Noncommercial-1.0.0 with upstream Tsubasa Required Notice', ...)` block in `frontend/tests/spec-compliance.mjs` reading `../LICENSE`, `../NOTICE`, `../THIRD_PARTY_NOTICES.md`, `../README.md`, and `../backend/Cargo.toml`, asserting:
- `LICENSE` starts with `# PolyForm Noncommercial License 1.0.0` and includes `<https://polyformproject.org/licenses/noncommercial/1.0.0>` and does not contain `GNU GENERAL PUBLIC LICENSE`.
- `NOTICE` includes exact lines `Required Notice: Copyright 2026 Veilink Authors (https://github.com/aurorax-neo/veilink)` and `Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)` and `SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0`, and contains no obsolete `internal/tunnel/hysteria_bbr.go` or `sing-mux` Go claims.
- `THIRD_PARTY_NOTICES.md` and `README.md` declare `PolyForm-Noncommercial-1.0.0` and `THIRD_PARTY_NOTICES.md` lists `argon2` (`MIT OR Apache-2.0`) and `AFK-in-RL/tsubasa`.
- `backend/Cargo.toml` contains `license = "PolyForm-Noncommercial-1.0.0"` and `argon2 = "0.5"`.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /Users/wunk/code/veilink/frontend && node --test tests/spec-compliance.mjs`
Expected: FAIL because `LICENSE` is still GPLv3 and `Cargo.toml` lacks `license` and `argon2`.

- [ ] **Step 3: Update `LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES.md`, `README.md`, and `backend/Cargo.toml`**

- Copy the complete official `PolyForm Noncommercial License 1.0.0` text (matching `https://polyformproject.org/licenses/noncommercial/1.0.0`) into `LICENSE`.
- Rewrite `NOTICE` with the two `Required Notice:` lines at the top, `SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0`, pure-Rust architecture provenance, and Tsubasa v2 protocol attribution.
- Update `THIRD_PARTY_NOTICES.md` (root license header, `argon2` row in Section 1, Tsubasa v2 reference + `Required Notice` in Section 2, PolyForm Noncommercial + unmodified `MPL-2.0` `webpki-roots` Larger Work compliance notes in Section 4) and `README.md` lines 551–555.
- Add `license = "PolyForm-Noncommercial-1.0.0"` under `[package]` and `argon2 = "0.5"` under `[dependencies]` in `backend/Cargo.toml`.

- [ ] **Step 4: Run compliance test and Cargo check to verify they pass**

Run: `cd /Users/wunk/code/veilink/frontend && node --test tests/spec-compliance.mjs && cd /Users/wunk/code/veilink/backend && cargo check --tests`
Expected: PASS (`spec-compliance.mjs` 0 failed; `cargo check --tests` exits 0 and locks `argon2` in `Cargo.lock`).

- [ ] **Step 5: Commit**

```bash
git add LICENSE NOTICE THIRD_PARTY_NOTICES.md README.md backend/Cargo.toml backend/Cargo.lock frontend/tests/spec-compliance.mjs
git commit -m "chore(license): migrate to PolyForm-Noncommercial-1.0.0 with Tsubasa notices and argon2 dep"
```

---

### Task 2: `Tsubasa` Data Model, Port-Range Overlap Validation, Client Derivation & `/nodes/generate`

**Files:**
- Create: `backend/src/tunnel/tsubasa/mod.rs`
- Modify: `backend/src/model.rs:245-280, 645-755, 955-1015`
- Modify: `backend/src/tunnel/mod.rs:25-35, 587-695, 1823-1875`
- Modify: `backend/src/store.rs:2583-2590, 2725-2745, 2985-3130`
- Modify: `backend/src/httpapi.rs:2485-2500, 2710-2720`

**Interfaces:**
- Produces:
  - `model::Tsubasa` (`password`, `look`, `obfs_prefix`, `look_domain`, `fallback_site`, `port_count`, `paths`, `fec: Option<bool>`, `max_rate`) with:
    - `pub fn is_default(&self) -> bool`
    - `pub fn enabled(&self) -> bool` (`!self.password.trim().is_empty()`)
    - `pub fn effective_look(&self) -> &str` (`"quic"` if `look == "quic"` or (`look.is_empty()` && `!look_domain.trim().is_empty()`), else `"obfs"`)
    - `pub fn effective_obfs_prefix(&self) -> &str` (`"tls"` if `obfs_prefix == "tls"`, else `"plain"`)
    - `pub fn effective_port_count(&self) -> u16` (`self.port_count.clamp(1, 16) as u16`)
    - `pub fn effective_paths(&self) -> usize` (`if self.paths > 0 { self.paths as usize } else if self.effective_port_count() > 1 { (self.effective_port_count() as usize).min(4) } else { 2 }`)
    - `pub fn effective_fec(&self) -> bool` (`self.fec.unwrap_or(true)`)
  - `tsubasa::validate_tsubasa_config(role: &str, local: &LocalTLS) -> Result<(), String>`
  - `tsubasa::parse_fallback_site(raw: &str, look_domain: &str) -> Result<Option<(String, u16)>, String>` (`"none"` -> `Ok(None)`, `""` -> `Ok(Some((look_domain.to_string(), 443)))`, `"host:port"` or `"[ipv6]:port"` -> `Ok(Some((host, port)))`)
  - `store::tunnel_port_range(t: &LocalTLS) -> (i64, i64)`

- [ ] **Step 1: Write failing unit tests in `backend/src/store.rs` and `backend/src/httpapi.rs`**

Add tests in `store::tests` and `httpapi::tests` covering:
- `tsubasa_default_omitted_in_mixed_version_snapshot`: A server gateway with Tab #1 `VLESS+REALITY` (bound to client A) and Tab #2 `Tsubasa` (`look: "quic", look_domain: "cloudflare.com", port_count: 4`, bound to client B). Assert client A's serialized `Snapshot` JSON contains zero occurrences of `"tsubasa"`, while client B's `Snapshot` delivers `tsubasa.password`, `look_domain == "cloudflare.com"`, `port_count == 4`, and `fallback_site == ""` (stripped).
- `tsubasa_port_range_overlap_and_tcp_udp_coexistence`:
  - `TCP :443 VLESS+REALITY` + `UDP :443 (port_count=4, 443..=446) Tsubasa` on the same gateway -> succeeds.
  - `UDP :445 Hysteria2` + `UDP :443 (port_count=4, 443..=446) Tsubasa` on overlapping listen hosts -> fails validation.
  - Enabled UDP `Mapping` on `:446` on the same gateway -> fails `validate_state`; TCP `Mapping` on `:446` -> succeeds.
  - Overflow `listen_port = 65534, port_count = 4` or `ConnectEndpoint { port: 65535 }` with `port_count = 2` -> fails validation (Review Focus #1).
- `tsubasa_config_exclusivity_and_fallback_parsing`:
  - Rejects `tsubasa` combined with `reality`, `hysteria2`, `xhttp`, `cert_pem`, `flow = "xtls-rprx-vision"`, or `transport_security = "tls"`.
  - Rejects `look: "quic"` when `look_domain` is empty, uppercase `"Cloudflare.COM"`, IP literal `"1.1.1.1"`, or has port `"cloudflare.com:443"` (Review Focus #4).
  - Accepts `fallback_site` values `""`, `"none"`, `"cloudflare.com:443"`, `"1.1.1.1:443"`, and `"[2606:4700:4700::1111]:443"`; rejects non-empty `fallback_site` on a `role == "client"` template.
- `generate_and_redact_tsubasa_secret`: `POST /api/v1/nodes/generate` with `{"role":"server","kind":"tsubasa"}` returns `200` with 43-char URL-safe base64 `password`; `redact_tunnel` clears `t.tsubasa.password`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd /Users/wunk/code/veilink/backend && cargo test --lib tsubasa`
Expected: FAIL to compile (`Tsubasa` struct and `tunnel::tsubasa` module do not exist yet).

- [ ] **Step 3: Implement `Tsubasa` model, validation, range overlap checks, redaction, and secret generation**

- Create `backend/src/tunnel/tsubasa/mod.rs` with `validate_tsubasa_config` and `parse_fallback_site` (using `crate::config::parse_ip_host` + `crate::store::host_ok` rules: `look_domain` must satisfy lowercase DNS hostname with at least two labels and not parse as an `IpAddr`; `fallback_site` supports `"none"`, `[ipv6]:port`, and `host:port` with `1..=65535`).
- Wire `Tsubasa` into `model.rs` (`LocalTLS::tsubasa` with `#[serde(default, skip_serializing_if = "Tsubasa::is_default")]`, `effective_protocol`, `merge`, `derive_client_tunnel` clearing `fallback_site`, `public_peer_tunnel` clearing `tsubasa = Tsubasa::default()`).
- Wire `check_exclusive`, `check_protocol` (`"tsubasa"` arm), and `validate_client_template` (`!result.tsubasa.fallback_site.is_empty()` check) in `backend/src/tunnel/mod.rs`.
- Update `store.rs`: `tunnel_transport_net` returns `"udp"` when `t.tsubasa.enabled()`; implement `tunnel_port_range(t)` and range intersection `(a0 <= b1 && b0 <= a1)` in `check_same_gateway_tunnel_overlaps` and `validate_state` (for UDP mappings), plus endpoint range bound checks (`ep.port + eff_count - 1 <= 65535` in `client_template` / `validate_server_node_tunnels`).
- Update `httpapi.rs`: add `"tsubasa"` arm in `/nodes/generate` (same 32-byte CSPRNG `URL_SAFE_NO_PAD` generator as `"hysteria2"`) and `t.tsubasa.password.clear()` in `redact_tunnel`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd /Users/wunk/code/veilink/backend && cargo test --lib tsubasa`
Expected: PASS (all new model/store/httpapi Tsubasa unit tests green).

- [ ] **Step 5: Commit**

```bash
git add backend/src/model.rs backend/src/store.rs backend/src/httpapi.rs backend/src/tunnel/mod.rs backend/src/tunnel/tsubasa/mod.rs
git commit -m "feat(model,store): add Tsubasa config schema, port-range overlap validation, and secret derivation"
```

---

### Task 3: Tsubasa v2 Cryptographic Session Core (`crypto.rs`) & Outer Obfuscation (`obfs.rs`)

**Files:**
- Create: `backend/src/tunnel/tsubasa/crypto.rs`
- Create: `backend/src/tunnel/tsubasa/obfs.rs`
- Modify: `backend/src/tunnel/tsubasa/mod.rs`

**Interfaces:**
- Consumes: `argon2::Argon2`, `aes_gcm::Aes256Gcm`, `aes::Aes256`, `ctr::Ctr128BE<Aes256>`, `hkdf::Hkdf<Sha256>`, `ml_kem::MlKem768`, `x25519_dalek`
- Produces in `tsubasa::crypto`:
  - Constants: `VERSION: u8 = 2`, `PSK_SIZE: usize = 32`, `HEADER_SIZE: usize = 12`, `SHORT_HEADER_SIZE: usize = 8`, `TAG_SIZE: usize = 16`, `HS_PAD_TO: usize = 128`, `HS_MAX: usize = 280`, `MAX_SKEW_SECS: i64 = 120`, `MAX_PATHS: usize = 16`, `REPLAY_WINDOW_BITS: u64 = 8128`
  - Capability bitflags `Caps(u64)`: `CAP_PQ = 1<<0`, `CAP_STREAM = 1<<3`, `CAP_DATAGRAM = 1<<4`, `CAP_310 = (1<<7)|(1<<8)`, `CAP_BACK = 1<<12`, `CAP_312 = 1<<15`, `CAP_TWO_KEYS = 1<<16`, `CAP_ALONG = 1<<17`, `CAP_WAITS = 1<<18`, `CAP_DATAGRAM_PACKET = 1<<19`, `CAP_PROBED = 1<<21`, `CAP_ELSEWHERE = 1<<22`
  - `pub fn derive_base_psk_sync(password: &str) -> [u8; 32]` (exact Argon2id `salt = b"tsubasa-psk-v1\0\0"`, `t=3, m=65536, p=4`)
  - `pub async fn derive_base_psk_cached(password: &str) -> Result<[u8; 32], String>` (32-entry LRU keyed by `SHA-256(password)`, bounded `Semaphore::new(2)` + `tokio::task::spawn_blocking`)
  - `pub fn derive_binding_psk(base_psk: &[u8; 32], binding_uuid: &str) -> [u8; 32]` (`HKDF-Expand-SHA256(prk = base_psk, info = b"veilink-tsubasa-binding-v1|" || binding_uuid)`)
  - Standard 2-step + KEM-upgrade handshake: `Initiator`, `MultiResponder` (holds `Vec<PeerKeyEntry { binding_id: String, psk: [u8; 32] }>`, `ephC` replay map pruned at `240s`), plus `KemUpgradeExchange` (`TypeKEM = 0x0E` GF(256)-coded 89B pieces so loss of up to 4 pieces still completes `Session::upgrade`)
  - 1-RTT Hybrid PQ handshake: `HybridInitiator`, `HybridInit`, `HybridReply`, `HybridMultiResponder`, `PathJoin { sid: u32, path: u8, back: bool }` (immediately upgrades to Phase 1 and zeroes Phase 0 keys)
  - `Session`: `id() -> u32`, `has(Caps) -> bool`, `upgraded() -> bool`, `seal_path(path: u8, initial: bool, frame: &[u8]) -> (Vec<u8>, u64)`, `open_packet(wire: &[u8]) -> Result<(Vec<u8>, PacketMeta), CryptoError>` (enforces Phase 0 `TypeKEM`-only gate before returning payload to upper layers via `Session::admit_frame_type(upgraded: bool, frame_type: u8) -> bool`)
- Produces in `tsubasa::obfs`:
  - `ObfsMode { Plain, Tls }`, `Obfuscator::new(psk: &[u8; 32], mode: ObfsMode)` (`key = SHA256(b"tsubasa-obfs-v1\0" || psk)`)
  - Full wrap (`[prefix:5][nonce:12][pkt XOR AES-256-CTR(key, nonce || 0u32)]`) & `Cap312` `ShortObfuscator` (`header[8] XOR first_8_bytes(AES-256-CTR(key, ciphertext[0..12] || 0u32))`, optional `0x17 0x03 0x03 <len:u16>` prefix) + `peek_sid(&self, pkt: &[u8]) -> Option<u32>`

- [ ] **Step 1: Write failing unit tests in `crypto.rs` and `obfs.rs`**

Create `crypto.rs` and `obfs.rs` with `#[cfg(test)] mod tests` asserting:
- `argon2id_matches_upstream_vector`: `hex::encode(derive_base_psk_sync("correct horse battery staple")) == "8399691072253d01966fddf6e7a364238da74e0d49f9415531ba12dea590ef75"` and `""` -> `"907a115508b7acec14018bb840ec9cde066b1182a99971c0a05e1c9f3f6e713b"`.
- `binding_psk_isolation_and_lru_cache`: Two different `binding.uuid`s produce distinct 32-byte `peer_psk`s; `derive_base_psk_cached` hits cache on repeated calls without re-running Argon2id.
- `standard_handshake_kem_upgrade_and_phase0_gate`: `Initiator` <-> `MultiResponder` with 3 bindings identifies the exact `binding_id`, rejects replayed `ephC` and `|ts - now| > 120s` and wrong PSK with `Err(CryptoError::Auth)` (caller sends 0 bytes), completes `KemUpgradeExchange` even when 3 of the `KEM` packets are dropped, flips to Phase 1 (`bit 63`), and rejects `TypeStream (0x0F)` / `TypeData (0x01)` sealed under Phase 0 keys (Review Focus #3).
- `hybrid_1rtt_handshake_destroys_phase0`: `HybridInitiator` <-> `HybridMultiResponder` establishes an already-upgraded Phase 1 `Session` whose Phase 0 slot is `None`, and supports `PathJoin` without creating a duplicate session.
- `short_header_counter_recovery_and_8128_replay_window`: Forged packet with `counter = 1_000_000` fails AEAD and does **not** advance the replay window (`counter = 1` subsequently opens); packets reordered `500` positions deep (`<= 8128`) all open; duplicate counter returns `Err(CryptoError::Replay)`; `Cap312` 24-bit wrap across `1 << 24` boundary reconstructs full 56-bit packet number (Review Focus #3).
- `obfs_full_and_short_roundtrip_and_peek_sid`: `ModePlain` and `ModeTLS` full & `Cap312` short packets round-trip and `peek_sid` recovers the exact `sid` without mutating the input slice.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd /Users/wunk/code/veilink/backend && cargo test --lib tunnel::tsubasa::`
Expected: FAIL (unimplemented stubs / failing assertions).

- [ ] **Step 3: Implement `crypto.rs` and `obfs.rs` with upstream Tsubasa v2 HKDF labels and wire layout**

Pin exact HKDF info strings matching upstream `crypto/crypto.go`, `crypto/hybrid.go`, and `internal/obfs/obfs.go`:
- `handshakeKey`: `b"tsubasa-handshake-v1|" || bind`
- `hybridInitKey`: `handshakeKey(psk, b"tsubasa-hybrid-v1|init|" || ephC)`; `hybridReplyKey`: `handshakeKey(psk, b"tsubasa-hybrid-v1|reply|" || ephC || ephS)`
- `newSession`: `prk = HKDF-Extract(salt=psk, ikm=dh)`, `transcript = ephC || ephS || [version]`, `b"tsubasa key c2s v0|" || transcript`, `b"tsubasa key s2c v0|" || transcript`, `b"tsubasa chain v1|" || transcript || caps.to_le_bytes()`
- `upgrade`: `prk = HKDF-Extract(salt=chain, ikm=shared)`, `h = SHA256(transcript)`, `b"tsubasa key c2s pq v1|" || h`, `b"tsubasa key s2c pq v1|" || h`; for 1-RTT hybrid `transcript = b"tsubasa-hybrid-v1|" || kem_ek || kem_ct`
- `obfs`: `SHA256(b"tsubasa-obfs-v1\0" || psk)` with `Ctr128BE<Aes256>` (16-byte IV = `[nonce[12], 0, 0, 0, 0]`).

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd /Users/wunk/code/veilink/backend && cargo test --lib tunnel::tsubasa::`
Expected: PASS (all `crypto` and `obfs` unit tests green).

- [ ] **Step 5: Commit**

```bash
git add backend/src/tunnel/tsubasa/mod.rs backend/src/tunnel/tsubasa/crypto.rs backend/src/tunnel/tsubasa/obfs.rs
git commit -m "feat(tsubasa): implement Argon2id/HKDF crypto core, PQ upgrade, 8128 replay window, and obfs shaper"
```

---

### Task 4: Chrome QUIC v1 Hybrid Look & RFC 9000 `<= 3x` Anti-Amplification `ProbeRelay` (`mimic_quic.rs`)

**Files:**
- Create: `backend/src/tunnel/tsubasa/mimic_quic.rs`
- Modify: `backend/src/tunnel/tsubasa/mod.rs`

**Interfaces:**
- Consumes: `tsubasa::crypto::{HybridInitiator, HybridMultiResponder, HybridInit, HybridReply, PathJoin, Session, SHORT_HEADER_SIZE, HEADER_SIZE}`
- Produces in `tsubasa::mimic_quic`:
  - `QuicClientHandshake::new(psk: [u8; 32], server_name: &str, path_join: Option<PathJoin>) -> Result<(Self, Vec<Vec<u8>>), String>`:
    - Builds Chrome TLS 1.3 `ClientHello` with SNI `server_name`, ALPN `"h3"`, QUIC transport parameters, standalone `X25519` share (`0x001d`, 32B) + `X25519MLKEM768` share (`0x11ec`, `1184B ek || 32B ephC` = `1216B`), and outer `encrypted_client_hello` (`0xfe0d`, payload length randomly chosen from `[144, 176, 208, 240]` carrying `nonce[12] || sealed_init`), split across two `1250`-byte RFC 9000 QUIC v1 Initial datagrams (encrypted under RFC 9001 Initial salt `38762cf7f55934b34d179ae6a4c80cadccbb7f0a` derived from client DCID).
    - `resend(&mut self) -> Result<Vec<Vec<u8>>, String>` (new packet numbers for `300/600/1200/2400ms` backoff) and `receive(&mut self, dgram: &[u8]) -> Result<Option<Session>, CryptoError>`.
  - `QuicServerAcceptor`: reassembles out-of-order/duplicate QUIC v1 Initial flights (`max 8 KiB`, `10s` TTL), checks `HybridMultiResponder`:
    - On match: returns `(binding_id, Session, Option<PathJoin>, Vec<Vec<u8>>)` containing `1250B` QUIC Initial (`ServerHello` with `0x11ec` `1088B ct || 32B ephS`, SCID = `DataShaper::conn_id(psk, sid, 0)`) + `1250B` QUIC Handshake datagram protected under `HKDF-Expand-SHA256(psk, b"tsubasa handshake hp|" || ephC || ephS, 16)`.
    - On mismatch / non-Tsubasa packet: returns `AcceptOutcome::Stranger` so the caller hands `(peer_addr, dgram)` to `ProbeRelay`.
  - `QuicDataShaper::new(psk: &[u8; 32], is_client: bool, short_hdr: bool)`:
    - Keys: `hp = HKDF-Expand-SHA256(psk, b"tsubasa quic data hp v1", 16)`, `cid = HKDF-Expand-SHA256(psk, b"tsubasa quic data cid v1", 16)`.
    - Client-to-server overhead `9` bytes (`first_byte | cid[8] | masked_hdr | ciphertext`); server-to-client overhead `1` byte (`first_byte | masked_hdr | ciphertext`); `peek_sid(&self, dgram: &[u8]) -> Option<u32>`.
  - `ProbeRelay`: transparent per-prober UDP relay to `Option<SocketAddr>` (`None` when `fallback_site == "none"` -> drops silently with `0` bytes sent), enforcing `sent_bytes <= 3 * received_bytes` until prober echoes a `>= 8`-byte DCID first seen as SCID from the upstream site (`max_flows = 1024`, `idle = 30s`, `max_held = 64 KiB`).

- [ ] **Step 1: Write failing unit & loopback tests in `mimic_quic.rs`**

Add tests in `mimic_quic::tests`:
- `quic_initial_hybrid_handshake_with_packet_loss_and_reorder`: Drop first Initial packet once, deliver second Initial before re-sent first Initial; verify `QuicServerAcceptor` reassembles, identifies `binding_id`, completes 1-RTT Phase 1 `Session`, and subsequent `QuicDataShaper` packets round-trip in both directions with `peek_sid` matching `session.id()`.
- `probe_relay_enforces_3x_amplification_limit_until_dcid_validated`: Spawn a mock upstream UDP "HTTP/3 site" socket on `[::1]:0` (also testing bracketed IPv6 fallback target, Review Focus #4) that replies with ten `1200B` datagrams (`12,000B` total, carrying `8B` server SCID `S_CID`) upon receiving one `1200B` stranger Initial:
  - Assert prober initially receives at most `3,600B` (`<= 3 * 1200B`), with remaining datagrams held.
  - Prober sends a `100B` packet addressed to `DCID = S_CID` -> address becomes validated -> held datagrams flush and subsequent site packets pass unrestricted.
- `probe_relay_silent_drop_when_fallback_none`: With `fallback = None` (`fallback_site = "none"`), send random garbage, truncated QUIC Initials, and wrong-PSK Tsubasa Initials; assert `0` bytes are sent back.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd /Users/wunk/code/veilink/backend && cargo test --lib tunnel::tsubasa::mimic_quic`
Expected: FAIL (unimplemented module).

- [ ] **Step 3: Implement `mimic_quic.rs` (RFC 9001 Initial crypto, Chrome TLS 1.3 ClientHello/ServerHello, `QuicDataShaper`, and `ProbeRelay`)**

Use `aes` + `aes-gcm` + `hkdf` already in `Cargo.toml` for RFC 9001 Initial AEAD (`tls13 initial` / `tls13 client in` / `tls13 server in` / `tls13 quic key` / `tls13 quic iv` / `tls13 quic hp`) so Initial packets are genuine decryptable QUIC v1 Initial frames on the wire.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd /Users/wunk/code/veilink/backend && cargo test --lib tunnel::tsubasa::mimic_quic`
Expected: PASS (`3 passed; 0 failed`).

- [ ] **Step 5: Commit**

```bash
git add backend/src/tunnel/tsubasa/mimic_quic.rs backend/src/tunnel/tsubasa/mod.rs
git commit -m "feat(tsubasa): add Chrome QUIC v1 1-RTT hybrid PQ look, DataShaper, and <=3x ProbeRelay"
```

---

### Task 5: GF(256) Sliding-Window FEC (`fec.rs`) & Striped 0-RTT Reliable Stream Engine (`stream.rs`)

**Files:**
- Create: `backend/src/tunnel/tsubasa/fec.rs`
- Create: `backend/src/tunnel/tsubasa/stream.rs`
- Modify: `backend/src/tunnel/tsubasa/mod.rs`
- Modify: `backend/src/tunnel/mod.rs:50-125` (`split_box_stream` registration)

**Interfaces:**
- Produces in `tsubasa::fec`:
  - Primitive polynomial `0x11D` GF(256) arithmetic: `gmul(a: u8, b: u8) -> u8`, `ginv(a: u8) -> u8`, `add_mul(dst: &mut [u8], src: &[u8], coeff: u8)` using static `256x256` lookup table.
  - `SlidingFecEncoder` & `SlidingFecDecoder` (`CapAlong` `SOURCE` / `REPAIR` frames): systematic source emission (`0` decode overhead when loss-free), adaptive redundancy ratio driven by peer loss report (`0%..=50%`, min 1 repair per burst window when `fec_enabled`), bounded `256`-packet ring buffer, Incremental Gaussian-elimination row echelon solver reconstructing single and multi-packet burst losses up to `16` concurrent missing symbols.
- Produces in `tsubasa::stream`:
  - `TsubasaStreamMux::new(is_client: bool, pkt_tx: mpsc::Sender<Vec<u8>>, max_payload: usize) -> Arc<Self>`:
    - Client allocates odd stream IDs (`1, 3, 5, ...`); server allocates even stream IDs (`2, 4, 6, ...`).
    - `pub async fn open_stream(&self, target_addr: &str) -> Result<TsubasaBidiStream, std::io::Error>` (0-RTT: queues `OPEN(id, target_addr)` coalesced with the first `AsyncWrite` `STREAM` frame in the same packet, or flushed immediately if idle).
    - `pub async fn accept_stream(&self) -> Result<(TsubasaBidiStream, String), std::io::Error>` (yields incoming stream + `"host:port"` target string from `OPEN`).
    - `pub async fn send_datagram(&self, payload: Vec<u8>) -> Result<(), std::io::Error>` and `pub async fn recv_datagram(&self) -> Result<Vec<u8>, std::io::Error>` (for FEC-protected UDP port-mapping datagrams).
    - `pub fn ingest_frame(&self, plain_frame: &[u8])` and periodic `tick(&self, now_ms: u64)` driving striped packet repairs, selective `NACK` retransmission, `TALLY` delivery acknowledgement, and per-stream (`2 MiB`) / connection (`8 MiB`) `MAXDATA` flow-control windows.
  - `TsubasaBidiStream` implementing `AsyncRead + AsyncWrite + Unpin + Send + 'static` with `pub fn into_split(self) -> (TsubasaRecvStream, TsubasaSendStream)`, registered in `tunnel::split_box_stream`.

- [ ] **Step 1: Write failing unit & lossy-channel stream tests in `fec.rs` and `stream.rs`**

Add tests:
- `gf256_field_identities_and_gaussian_burst_recovery` (`fec.rs`): Verify `gmul(x, ginv(x)) == 1` for all `x in 1..=255`; encode 32 variable-length packets (`40B..1200B`) with 8 repair symbols, drop a contiguous burst of 6 source packets + 2 random packets, feed remaining packets + repairs out of order into `SlidingFecDecoder`, and assert all 8 dropped source packets are recovered byte-for-byte.
- `symmetric_0rtt_streams_and_1mib_transfer_under_20pct_loss` (`stream.rs`): Connect client `TsubasaStreamMux` and server `TsubasaStreamMux` across an in-memory link that deterministically drops `20%` of packets (including burst drops of 3 consecutive packets) and reorders up to `25ms` with `SlidingFecEncoder`/`Decoder` enabled:
  - Client opens odd stream `1` (`"127.0.0.1:1"`) and server opens even stream `2` (`"127.0.0.1:8080"`) simultaneously;
  - Stream `2` transfers `1 MiB` pseudo-random data in both directions simultaneously; assert SHA-256 of received bytes matches on both ends, half-close `shutdown()` delivers clean EOF, and `tunnel::split_box_stream(Box::new(stream))` takes the zero-lock `TsubasaBidiStream` fast path.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd /Users/wunk/code/veilink/backend && cargo test --lib tunnel::tsubasa::fec tunnel::tsubasa::stream`
Expected: FAIL (unimplemented modules).

- [ ] **Step 3: Implement `fec.rs`, `stream.rs`, and register `TsubasaBidiStream` in `tunnel/mod.rs:split_box_stream`**

Keep packet framing clean and bounded: outer inner-frame tags match `frame.go` (`TypeData = 0x01`, `TypeFrag = 0x02`, `TypeKeepalive = 0x03`, `TypeProbeReq = 0x04`, `TypeProbe = 0x05`, `TypeNack = 0x0D`, `TypeKem = 0x0E`, `TypeStream = 0x0F`, `TypeSource = 0x10`, `TypeRepair = 0x11`, `FlagFields = 0x80`, `FlagWant = 0x40`).

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd /Users/wunk/code/veilink/backend && cargo test --lib tunnel::tsubasa::fec tunnel::tsubasa::stream`
Expected: PASS (1 MiB bidirectional transfer under 20% packet loss completes cleanly with matching SHA-256).

- [ ] **Step 5: Commit**

```bash
git add backend/src/tunnel/tsubasa/fec.rs backend/src/tunnel/tsubasa/stream.rs backend/src/tunnel/tsubasa/mod.rs backend/src/tunnel/mod.rs
git commit -m "feat(tsubasa): implement GF(256) sliding-window FEC and striped 0-RTT bidirectional stream engine"
```

---

### Task 6: Multi-Path Port-Range Scheduler, Size-Blackhole Auto-Shaper (`path.rs`) & Veilink Reverse-Tunnel Bridge (`session.rs`)

**Files:**
- Create: `backend/src/tunnel/tsubasa/path.rs`
- Create: `backend/src/tunnel/tsubasa/session.rs`
- Modify: `backend/src/tunnel/tsubasa/mod.rs`
- Modify: `backend/src/tunnel/mod.rs` (server listener startup alongside `hysteria2`, `ClientSubchannelDialer::Tsubasa`, TCP & UDP mapping dispatch, client session loop, hot-reload eviction)

**Interfaces:**
- Consumes: `tsubasa::{crypto, obfs, mimic_quic, fec, stream}`, `BandwidthLimiter`, `mux_proto`, `hysteria2::{encode_hy2_udp_datagrams, Hy2UdpDefragmenter, format_hy2_addr, parse_hy2_addr}`
- Produces in `tsubasa::path`:
  - `PathScheduler`: manages `1..=16` paths across `[base_port ..= base_port + port_count - 1]`, emits/parses `FieldReport (0x01)` (`path, ctr, packets, bytes, recv_at, hold, came[128]`), scores paths every `250ms` by EWMA one-way delay gradient + loss bitmap, rotates dead/stalled client sockets to healthy ports while keeping old socket readable for `retiredFor = 2s`, and paces outgoing bytes under optional `max_rate` (`BandwidthLimiter`).
  - `SizeAutoShaper`: runs asynchronous `TypeProbeReq (0x04)` / `TypeProbe (0x05)` sweep (`[280, 312, 512, 800, 1100, 1250, 1360]`), detects dropped wire-size window `[drop_lo..=drop_hi]` and effective path MTU, and shapes outgoing frames (splitting large frames below `drop_lo` or padding small frames above `drop_hi` when within MTU, while `FieldShape (0x11)` informs peer).
- Produces in `tsubasa::session`:
  - `TsubasaServerEndpoint::bind(local: &LocalTLS, bindings_ref: Arc<parking_lot::RwLock<Vec<Binding>>>, stop_rx: watch::Receiver<bool>) -> Result<Arc<Self>, String>` (binds `eff_port_count` UDP sockets with `SO_REUSEADDR` and best-effort `2 MiB` socket buffers, dynamically rebuilds `TsubasaKeyring` whenever `bindings_ref` or password changes and immediately closes sessions of removed/rotated bindings).
  - `TsubasaServerSession` (`binding: Binding`, `mux: Arc<TsubasaStreamMux>`, `active_streams: AtomicUsize`, `last_data_ms: AtomicU64`, `is_closed() -> bool`, `open_reverse_tcp(&self, target_addr: &str) -> Result<TsubasaBidiStream, String>`).
  - `tsubasa_connect_session(endpoints: &[(SocketAddr, u16)], client_cfg: &LocalTLS, binding: &Binding, gw_host: &str) -> Result<Arc<TsubasaClientSession>, String>`.

- [ ] **Step 1: Write failing end-to-end fault-injection integration tests in `backend/src/tunnel/tsubasa/session.rs` (and `tunnel/mod.rs`)**

Write deterministic in-process tests exercising an actual Veilink Server Runtime + Client Runtime across an in-process programmable UDP fault-injection proxy covering all 5 spec acceptance scenarios:
- `e2e_tsubasa_obfs_and_quic_under_15pct_loss_and_reorder` (Scenario A): Full Veilink reverse TCP mapping (both direct and `smux`) + reverse UDP mapping transferring multi-chunk payloads over `15%` packet loss + `25ms` jitter in both `look: "obfs"` (`obfs_prefix: "tls"`) and `look: "quic"` (`fallback_site: "none"`) modes; assert byte-exact payload delivery and non-zero traffic counters.
- `e2e_tsubasa_size_blackhole_auto_dodge` (Scenario B): Fault proxy drops every UDP datagram with wire length `>= 312` bytes (or `700..=1100` bytes); assert handshake succeeds, `PROBE` detects the blackhole, and a `128 KiB` reverse TCP payload completes cleanly by splitting below the drop window.
- `e2e_tsubasa_multipath_port_failover` (Scenario C): Configure `port_count: 4, paths: 4`; start reverse TCP transfer, blackhole 2 of the 4 server UDP ports mid-stream in the proxy, and assert the active reverse TCP connection survives and finishes transferring without error.
- `e2e_tsubasa_gateway_tcp_udp_same_port_coexistence_and_password_rotation` (Scenario E): Single gateway node configured with Tab #1 `TCP :port VLESS+REALITY` and Tab #2 `UDP :port..port+1 Tsubasa (look: "quic")` on the exact same port number; assert both mappings pass traffic simultaneously, and rotating `tsubasa.password` (or removing the binding) evicts the old session within `< 1s` and reconnects cleanly once client snapshot updates.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd /Users/wunk/code/veilink/backend && cargo test --lib e2e_tsubasa_`
Expected: FAIL (unimplemented `path.rs`, `session.rs`, and `tunnel/mod.rs` wiring).

- [ ] **Step 3: Implement `path.rs`, `session.rs`, and wire Tsubasa into `backend/src/tunnel/mod.rs`**

Follow the exact integration pattern of `hysteria2` in `backend/src/tunnel/mod.rs`:
- Server side: spawn `TsubasaServerEndpoint` for enabled `tsubasa` tunnel entries; accept control stream (`PORT_CONTROL` = `1`) into `serve_established_session` and reverse subchannels (`PORT_APPLICATION` / `PORT_SING_MUX`) into `accept_reverse_subchannel`; add `tsubasa_sessions` map (`MAX_BINDING_SESSIONS = 64`) for server-initiated even-ID reverse streams and `4,096`-cap `peer_addr <-> udp_sid` UDP mapping NAT routing (with `60s` idle pruning).
- Client side: connect `TsubasaClientSession`, open control stream `1`, spawn inbound even-stream acceptor (dispatching `"host:port"` directly to internal TCP targets + `BandwidthLimiter` accounting) and inbound UDP datagram NAT forwarder, and add `ClientSubchannelDialer::Tsubasa`.

- [ ] **Step 4: Run all Tsubasa unit + E2E tests and full backend test suite**

Run: `cd /Users/wunk/code/veilink/backend && cargo test --lib`
Expected: PASS (all existing Veilink tests + all new Tsubasa unit and fault-injection E2E tests pass with 0 failures).

- [ ] **Step 5: Commit**

```bash
git add backend/src/tunnel/tsubasa/path.rs backend/src/tunnel/tsubasa/session.rs backend/src/tunnel/tsubasa/mod.rs backend/src/tunnel/mod.rs
git commit -m "feat(tunnel): integrate Tsubasa multi-path scheduler, size-blackhole shaper, and reverse TCP/UDP session bridge"
```

---

### Task 7: Web Console `Tsubasa` UI, 7-Locale `/about` License Attribution & Real-Browser Multi-Resolution Verification

**Files:**
- Modify: `frontend/src/types.ts:15-25, 80-98`
- Modify: `frontend/src/format.ts:245-415`
- Modify: `frontend/src/lib/nodePayload.ts:10-125, 250-430, 640-915`
- Modify: `frontend/src/components/NodeEditorModal.tsx:28-35, 160-385, 825-940`
- Modify: `frontend/src/views/TopologyView.tsx:95-110`
- Modify: `frontend/src/views/AboutView.tsx:55-90`
- Modify: `frontend/src/i18n.ts` (all 7 locales: `zh-CN`, `en`, `de`, `id`, `th`, `vi`, `ar`)
- Modify: `README.md` (add `Tsubasa` to protocol overview in `功能与架构` and `协议与配置参考`)
- Modify: `frontend/tests/node-payload.mjs`, `frontend/tests/routing-i18n.mjs`, `frontend/tests/topology-page.mjs`, `frontend/tests/spec-compliance.mjs`

**Interfaces:**
- Produces in `frontend/src/types.ts`:
  - `TsubasaConfig`: `{ password?: string; look?: 'quic' | 'obfs' | ''; obfs_prefix?: 'plain' | 'tls' | ''; look_domain?: string; fallback_site?: string; port_count?: number; paths?: number; fec?: boolean; max_rate?: string }`
  - `TunnelConfig.protocol?: 'vless' | 'hysteria2' | 'tsubasa' | ''` and `TunnelConfig.tsubasa?: TsubasaConfig`
- Produces in `frontend/src/lib/nodePayload.ts`:
  - `NodeDraft` extended with `protocol: 'vless' | 'hysteria2' | 'tsubasa'`, `tsubasaLook: 'quic' | 'obfs'`, `tsubasaObfsPrefix: 'plain' | 'tls'`, `tsubasaLookDomain: string`, `tsubasaFallbackSite: string`, `tsubasaPortCount: number`, `tsubasaPaths: number`, `tsubasaFec: boolean`, `tsubasaMaxRate: string`
  - `tunnelDraftNet(draft)` returns `'udp'` for `'tsubasa'`; `tunnelDraftPortRange(draft) -> [number, number]` returns `[port, port + effCount - 1]` for `'tsubasa'` and `[port, port]` otherwise.

- [ ] **Step 1: Write failing frontend unit tests across `frontend/tests/*.mjs`**

Add assertions in:
- `frontend/tests/node-payload.mjs`:
  - Builds valid `Tsubasa` payloads for both `look: 'quic'` (normalizing `"  Cloudflare.COM  "` -> `"cloudflare.com"`, accepting `fallback_site: "[2606:4700:4700::1111]:443"` or `"none"`, rejecting IP literal `look_domain: "1.1.1.1"`, Review Focus #4) and `look: 'obfs'` (`obfs_prefix: 'tls'`).
  - Rejects port-range overflow (`listenPort: '65534', tsubasaPortCount: 4` or custom endpoint `port: 65535, tsubasaPortCount: 2`, Review Focus #1).
  - Rejects same-gateway UDP overlap (`Hysteria2 :445` vs `Tsubasa :443` with `port_count: 4`) while allowing `VLESS+REALITY TCP :443` + `Tsubasa UDP :443..446`.
  - Switching a draft tab from `tsubasa` back to `vless` or `hysteria2` emits `undefined` for `tunnel.tsubasa` (Review Focus #5).
- `frontend/tests/routing-i18n.mjs`: All 7 locales (`zh-CN`, `en`, `de`, `id`, `th`, `vi`, `ar`) have `about.licenseName === 'PolyForm-Noncommercial-1.0.0'`, non-empty `about.requiredNoticesTitle`, and complete `Dict` parity.
- `frontend/tests/topology-page.mjs`: `nodeMatchesProtocol(serverWithTsubasa, 'tsubasa') === true`, `tunnelConfigBadges` returns neutral badges (`Tsubasa`, `QUIC` / `Obfs`, `FEC`, `:443-446` when `port_count > 1`), and `TopologyView.tsx` includes `{ value: 'tsubasa', label: 'Tsubasa' }`.
- `frontend/tests/spec-compliance.mjs`: `NodeEditorModal.tsx` uses `<Checkbox` (never `<Switch`) for `tsubasaFec`, introduces zero side drawers, keeps modal footer right-aligned, and `AboutView.tsx` renders `Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)` inside `.mono.ltr-force`.

- [ ] **Step 2: Run frontend tests to verify they fail**

Run: `cd /Users/wunk/code/veilink/frontend && node --test tests/*.mjs`
Expected: FAIL on the new Tsubasa payload, i18n, topology, and compliance assertions.

- [ ] **Step 3: Implement frontend types, formatters, payload builders, `NodeEditorModal`, `TopologyView`, `AboutView`, and 7-locale `i18n.ts`**

- `format.ts`: Update `validateNode` (skip PEM check when `protocol === 'tsubasa'`), `tunnelConfigShortName` (`'Tsubasa'`), `tunnelConfigBadges` / `tunnelCompactBadges` (all `tone: 'neutral'`), `nodeMatchesProtocol` (`target === 'tsubasa'`), and `tunnelConfigSummaryText`.
- `nodePayload.ts`: Implement `tunnelDraftPortRange`, round-trip `tunnelConfigToNodeDraft` <-> `buildSingleTunnelConfig` for `tsubasa`, range overlap validation in `buildMultiNodeSavePayload`, and `createNewTunnelDraftEntry` fallback scheduling.
- `NodeEditorModal.tsx`:
  - Add `'tsubasa'` to `GenerateKind` and third protocol selector card (`Tsubasa`); ensure `pemFields` is `[]` when `draft.protocol === 'tsubasa'` so stale PEM errors never block `Tsubasa` saves (`uploadErr` checks `pemFields` only, Review Focus #5);
  - Upgrade `portConflictHint` to compare `tunnelDraftPortRange` intervals and display range-aware UDP conflict or TCP+UDP coexistence hints (`UDP :443–446 与 TCP :443 互不冲突，可同时监听`);
  - Render the 2-column `Tsubasa` configuration form inside `.overlay-body` (`连续监听端口数 1–16` with live `:start–end` preview, `并发路径数 1–16`, password + `handleGenerate('tsubasa')`, `Segmented` for `QUIC` vs `Obfs`, conditional `look_domain` + `fallback_site` vs `obfs_prefix` `Segmented`, `<Checkbox>` for `tsubasaFec`, and optional `max_rate`).
- `TopologyView.tsx`: Add `{ value: 'tsubasa', label: 'Tsubasa' }` to the protocol filter `<select>`.
- `AboutView.tsx` & `i18n.ts`: Update all 7 locales to `PolyForm-Noncommercial-1.0.0` and render the `Required Notices` block containing `Required Notice: Copyright 2026 Veilink Authors (https://github.com/aurorax-neo/veilink)` and `Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)`.
- `README.md`: Update `功能与架构` (lines 31 & 48) and `协议与配置参考` to document `Tsubasa` (`obfs` / `quic` 1-RTT hybrid PQ disguise, GF(256) FEC, `1–16` multi-port/multi-path UDP, and `TCP + UDP` same-port gateway coexistence).

- [ ] **Step 4: Run frontend unit tests, TypeScript check, production build, and Rust embedded build/tests**

Run: `cd /Users/wunk/code/veilink/frontend && node --test tests/*.mjs && npm run build && cd /Users/wunk/code/veilink/backend && cargo test --lib`
Expected: PASS (`tests/*.mjs` 100% green, `tsc --noEmit && vite build` succeeds, `cargo test --lib` embeds fresh `frontend/dist` and passes 100%).

- [ ] **Step 5: Run real-Chromium multi-resolution & RTL visual/interaction verification**

Start the compiled `veilink` master binary on an ephemeral local port + temporary SQLite DB, drive headless Chromium across `1440×900`, `1280×800`, `768×1024`, and `390×844` (both dark & light themes + `ar` RTL locale) to verify:
- Creating a multi-protocol gateway with Tab #1 `VLESS+REALITY TCP :443` and Tab #2 `Tsubasa UDP :443 (port_count=4, look=quic, look_domain=cloudflare.com)` via `NodeEditorModal` (clicking random password generator, toggling `Checkbox` FEC, verifying green TCP+UDP coexistence hint, saving via right-aligned footer button);
- Inspecting `/servers` neutral `Tsubasa` / `QUIC` / `FEC` pills, `/topology` `Tsubasa` filter, and `/about` `PolyForm-Noncommercial-1.0.0` + `Required Notice` block;
- Asserting `scrollWidth <= innerWidth` (`0` horizontal overflow), `0` side drawers, modal footer `justify-content === 'flex-end'`, mobile inputs `fontSize >= 16px`, and `0` console/page/5xx errors; then stop the ephemeral local server cleanly.

- [ ] **Step 6: Commit**

```bash
git add README.md frontend/src/types.ts frontend/src/format.ts frontend/src/lib/nodePayload.ts frontend/src/components/NodeEditorModal.tsx frontend/src/views/TopologyView.tsx frontend/src/views/AboutView.tsx frontend/src/i18n.ts frontend/tests/node-payload.mjs frontend/tests/routing-i18n.mjs frontend/tests/topology-page.mjs frontend/tests/spec-compliance.mjs
git commit -m "feat(web): add Tsubasa gateway configuration, topology filter, and 7-locale PolyForm license notices"
```
