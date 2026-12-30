# Unified Peer Nodes, Forward/Multi-Hop Transit & EasyTier Overlay Base Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Upgrade Veilink from rigid `server/client` reverse-only FRP into unified equal `peer` nodes supporting 0-RTT forward transit, multi-hop zero-port stream/datagram relay (`A→B→C` and dual-NAT `A→B←C`), backward-compatible reverse penetration, mixed-version node safety, and an EasyTier-ready inner `PeerRouteHeader` overlay base across backend and frontend.

**Architecture:** Decouple physical anti-censorship links (`Binding { server_id: listener, client_id: dialer }`) from directed L4/L3 routes (`Mapping { ingress_node_id, egress_node_id, hops }`). Each node runs a unified 4-quadrant `PeerRuntime` (inbound tunnel listeners, outbound tunnel dialer pools, local ingress port listeners, and in-memory `PeerRouteHeader` transit/egress handlers) while outer wire fingerprints (REALITY, Chrome 158 QUIC Initial, Chromium H2/H3 XHTTP, Tsubasa PQ+FEC) remain 100% untouched. The React console merges `/servers` and `/clients` into unified `/nodes`, upgrades `/proxies` with a multi-hop route builder, and upgrades `/topology` into a multi-column layered Peer DAG.

**Tech Stack:** Rust 2021 (`tokio`, `rusqlite`, `quinn`, `rustls`, vendored `h2`, `tsubasa`), React 19 + TypeScript 5.8 + Vite 6, Node `node:test` (`tests/*.mjs`).

**Spec:** `docs/superpowers/specs/2026-12-30-unified-peer-transit-design.md`

## Global Constraints

- **Zero outer anti-censorship wire mutation:** Outer TLS ClientHello, REALITY, XHTTP H2/H3 pseudo-headers/settings, Hysteria2 QUIC Initial/Salamander, and Tsubasa outer packets MUST NOT contain any hop/peer metadata; `PeerRouteHeader` runs strictly inside authenticated encrypted tunnel streams.
- **Zero temporary plaintext relay ports:** Multi-hop transit nodes (`A -> B -> C` or `A -> B <- C`) MUST bridge streams/datagrams in process memory without opening auxiliary TCP/UDP ports on `B`.
- **Zero credential wipe or serde breakage on legacy `v0.7/v0.8` nodes:** Nodes pulling `/api/control/pull` without `?peer=1` MUST receive legacy-projected JSON (omitting all new fields via `skip_serializing_if` and restoring `snap.node.role` to `legacy_role`) so `#[serde(deny_unknown_fields)]` and `snap.node.role != role` never fail or wipe `state.json`.
- **Zero-HoL UDP on Hysteria2 & Tsubasa:** Single-hop and multi-hop Hysteria2/Tsubasa hops MUST carry UDP payloads via native unreliable QUIC/Tsubasa datagrams, bridging to/from `XudpFrame` only across VLESS TCP/XHTTP hops.
- **100% pure Rust static build:** Zero new C/C++ FFI dependencies; `cargo check --target x86_64-unknown-linux-musl` and `cargo test` must pass with 0 warnings.
- **Frontend hard UI rules (`AGENTS.md`):** Strictly ZERO side drawers (`Drawer` / `InspectorDrawer`); all overlays use viewport-centered `Modal` / `DetailModal` / `AlertDialog`; all action bars (`.overlay-foot`, `.popconfirm-actions`, `.form-actions`, `.mobile-card-actions`, `.action-group-end`) enforce physical right-alignment (`direction: ltr; justify-content: flex-end;`, buttons `flex: 0 0 auto`, secondary/danger on left, primary on physical far right); 4-tier typography (`24/18/14/12px`, mobile `<= 768px` inputs `16px`), single `--accent`, no `--purple`.
- **Git discipline:** Do NOT run `git commit` or `git push` unless explicitly instructed by the user.

## Review Focus

1. **Legacy `v0.8` node pulling after Master adds a forward/multi-hop rule or upgrades its role:** An un-upgraded node calling `POST /api/control/pull` without `?peer=1` must deserialize `Snapshot` cleanly under `#[serde(deny_unknown_fields)]`, see its original `"server"` / `"client"` role (never triggering `ControlError::Rejected` credential wipe), keep serving legacy single-hop reverse rules, and report `"upgrade_required"` on new forward/multi-hop hops until upgraded.
2. **Full-object `PUT /api/v1/mappings/{id}` round-trip (e.g., UI `Switch` toggling `enabled`):** Sending back a fetched `Mapping` JSON containing populated `binding_id`, `hops[*].binding_id`, `hops[*].resolved_direction`, and top-level `server_id == ingress_node_id` / `client_id == egress_node_id` must re-normalize cleanly without `400 Bad Request` or inverting forward endpoints.
3. **Orphan `Binding` leak on multi-hop route edit/delete:** Editing a 3-hop route `[A -> B -> C]` to `[A -> C]` or deleting it must garbage-collect every `Binding` from `old_m.all_binding_ids()` no longer referenced by any remaining `Mapping`.
4. **Unauthorized transit relay spoofing & hop loop exhaustion:** A peer receiving a `PeerRouteHeader` with `ttl == 0` or requesting a `(RouteID, next_binding_id)` / `(RouteID, FinalTarget)` not authorized in the node's active `Snapshot.mappings` must reject and close the stream immediately without dialing arbitrary internal hosts.
5. **Double/triple traffic accounting on multi-hop routes:** On a 2-hop route `A -> B -> C`, `Traffic` bytes must be counted solely at the ingress listener on `A` (`m.effective_ingress_id() == node.id`), never double-counted at transit `B` or egress `C`.

---

## File Structure Map

- **Backend Data Model & Inner Framing**
  - Modify `backend/src/model.rs`: Add `MAX_ROUTE_HOPS`, `PeerNetConfig`, `RouteHopSpec`, `MappingHopStatus`; extend `Node`, `Mapping`, and `MappingStatus` with default-omitted backward-compatible fields and helper methods.
  - Create `backend/src/tunnel/peer_route.rs`: Binary codec & async stream reader/writer for `PeerRouteHeader` (`"VP\x01"`, `PeerChannelKind`, `HopDirection`, `TargetAddr`, `TTL` decrement, `L3_IP_PACKET` & `PEER_ROUTE_ANNOUNCE` reserved constants).
- **Backend Store & Control/HTTP API**
  - Modify `backend/src/store.rs`: Persist `peer_capable_nodes` in `State`; generalize `save_node`, `save_mapping`, `delete_mapping`, `validate_state`, `affected_nodes`, `build_snapshot_from_state(..., peer_capable)`, `mapping_statuses`, `issue_join_token`, and `export_offline_snapshot`.
  - Modify `backend/src/httpapi.rs`: Parse `?peer=1` / `X-Veilink-Peer: 1` on `/api/control/pull` and `/api/control/events`, mark node `peer_capable`, clear server-derived `binding_id` fields on `POST/PUT /api/v1/mappings`, and emit `veilink node` join/offline CLI commands.
- **Backend Unified Runtime & CLI**
  - Modify `backend/src/cli.rs`, `backend/src/config.rs`, `backend/src/node.rs`, `backend/src/master.rs`: Add `veilink node [flags]` subcommand, append `?peer=1` on control requests, accept `"peer" | "server" | "client"` in `node.rs`, and run embedded master node as a full peer.
  - Modify `backend/src/tunnel/mod.rs`: Register `pub mod peer_route;`; unify `RunningInstance` & `reconcile_instance` so inbound tunnel listeners, outbound binding dialer pools, local ingress TCP/UDP listeners, and `PeerRouteHeader` transit/egress handlers reconcile concurrently in one process (including 0-RTT forward TCP, VLESS Vision 1-hop direct splice, and zero-HoL native datagram UDP on Hy2/Tsubasa).
- **Frontend Unified Console**
  - Modify `frontend/src/types.ts`, `frontend/src/lib/router.ts`, `frontend/src/i18n.ts`, `frontend/src/format.ts`, `frontend/src/lib/nodePayload.ts`: Add `'nodes'` page route (redirecting `/servers` & `/clients` with filter preset), `RouteHopSpec` & `MappingHopStatus` types, 7-locale translations, and optional-inbound node payload builder.
  - Modify `frontend/src/components/AppShell.tsx`, `frontend/src/components/NodeEditorModal.tsx`, `frontend/src/components/NodeOnboardingModal.tsx`, `frontend/src/views/NodesView.tsx`, `frontend/src/views/DashboardView.tsx`: Unified `/nodes` view, opt-in inbound listener stack checkbox in centered `NodeEditorModal`, `veilink node` onboarding command.
  - Modify `frontend/src/views/ProxiesView.tsx`, `frontend/src/lib/topologyLayout.ts`, `frontend/src/components/TopologyCanvas.tsx`, `frontend/src/views/TopologyView.tsx`, `frontend/src/styles/app.css`: Multi-hop route editor modal (`Ingress -> [0..3 Relays] -> Egress`), per-hop direction/protocol pills and status inspector, and multi-column layered Peer DAG topology canvas.
  - Modify `frontend/tests/{routing-i18n.mjs,node-payload.mjs,topology-page.mjs,spec-compliance.mjs}`: Comprehensive unit & spec compliance tests.

---

### Task 1: Unified Peer Model & Inner `PeerRouteHeader` Wire Codec

**Files:**
- Modify: `backend/src/model.rs`
- Create: `backend/src/tunnel/peer_route.rs`
- Modify: `backend/src/tunnel/mod.rs` (add `pub mod peer_route;`)

**Interfaces:**
- Produces in `crate::model`:
  - `pub const MAX_ROUTE_HOPS: usize = 4;`
  - `pub const ROLE_PEER: &str = "peer";`
  - `pub struct PeerNetConfig { pub virtual_ipv4: String, pub advertise_subnets: Vec<String> }` (`is_empty(&self) -> bool`)
  - `pub struct RouteHopSpec { pub next_node_id: String, pub dial_mode: String, pub tunnel_id: String, pub connect_endpoint_id: String, pub binding_id: String, pub resolved_direction: String }`
  - `Node` new fields (all `#[serde(default, skip_serializing_if = "...")]`): `pub legacy_role: String`, `pub peer_net: PeerNetConfig`; methods `pub fn is_valid_role(r: &str) -> bool`, `pub fn has_inbound_listeners(&self) -> bool`, updated `pub fn effective_tunnels(&self) -> Vec<TunnelEntry>` (independent of `self.role`).
  - `Mapping` new fields (all `#[serde(default, skip_serializing_if = "...")]`): `pub ingress_node_id: String`, `pub egress_node_id: String`, `pub hops: Vec<RouteHopSpec>`; methods:
    - `pub fn effective_ingress_id(&self) -> &str`
    - `pub fn effective_egress_id(&self) -> &str`
    - `pub fn effective_hops(&self) -> Vec<RouteHopSpec>`
    - `pub fn is_legacy_single_reverse(&self) -> bool`
    - `pub fn all_binding_ids(&self) -> Vec<String>`
    - `pub fn involved_node_ids(&self) -> Vec<String>`
  - `MappingHopStatus` in `crate::store` / `crate::model`: `pub struct MappingHopStatus { pub from_node_id: String, pub to_node_id: String, pub binding_id: String, pub direction: String, pub linked: bool, pub reason: String }`
- Produces in `crate::tunnel::peer_route`:
  - `pub const PORT_PEER_ROUTE: u16 = 2;`
  - `pub const FRAME_PEER_ROUTE: u8 = 9;`
  - `pub const MAGIC_V1: [u8; 3] = *b"VP\x01";`
  - `pub enum PeerChannelKind { L4Tcp = 0x01, L4Udp = 0x02, L3IpPacket = 0x10, PeerRouteAnnounce = 0x11 }`
  - `pub enum HopDirection { Forward = 0x00, Reverse = 0x01 }`
  - `pub struct NextHopEntry { pub next_peer_id: String, pub binding_id: String, pub direction: HopDirection }`
  - `pub enum TargetAddr { Ipv4([u8; 4], u16), Ipv6([u8; 16], u16), Domain(String, u16) }` (`from_host_port(host: &str, port: u16) -> Result<Self, String>`, `to_host_port_string(&self) -> (String, u16)`)
  - `pub struct PeerRouteHeader { pub channel: PeerChannelKind, pub ttl: u8, pub route_id: String, pub udp_flow_id: u32, pub remaining_hops: Vec<NextHopEntry>, pub final_target: TargetAddr }`
  - `impl PeerRouteHeader`:
    - `pub fn encode_with_payload(&self, initial_payload: &[u8]) -> Result<Vec<u8>, String>`
    - `pub fn decode_slice(buf: &[u8]) -> Result<(Self, usize), String>`
    - `pub async fn read_from_stream<R: AsyncRead + Unpin>(r: &mut R) -> Result<Self, String>`
    - `pub fn pop_next_hop(&mut self) -> Result<Option<NextHopEntry>, String>` (decrements `ttl`; errors if `ttl == 0`)

- [ ] **Step 1: Write failing unit tests in `backend/src/model.rs` and `backend/src/tunnel/peer_route.rs`**
  - Test 1 (`model::tests::legacy_serialization_omits_peer_fields_for_strict_old_nodes`): Serialize a default `Node` (`role = "server"`) and a single-hop reverse `Mapping` (empty `hops`/`ingress_node_id`/`egress_node_id`), then deserialize into strict mock structs mirroring `v0.8` `#[serde(deny_unknown_fields)]` schema — assert 0 unknown fields.
  - Test 2 (`model::tests::peer_node_effective_tunnels_works_regardless_of_role_label`): Assert `Node { role: "peer", tunnels: [enabled_entry], .. }` returns `has_inbound_listeners() == true` and `Node { role: "peer", tunnels: [], .. }` returns `has_inbound_listeners() == false`.
  - Test 3 (`peer_route::tests::roundtrip_multi_hop_header_with_coalesced_payload_and_ttl_guard`): Encode a 2-hop `PeerRouteHeader` (`L4Tcp`, `ttl = 3`, `route_id = "map-1"`, 2 `NextHopEntry` items, IPv6/Domain `TargetAddr`) + `b"GET / HTTP/1.1\r\n"`, read via `read_from_stream` from a chunked `tokio::io::SimplexStream`, assert remaining stream bytes equal `b"GET / HTTP/1.1\r\n"`, call `pop_next_hop()` twice, and assert `ttl == 0` rejects further pops (`Review Focus #4`).

- [ ] **Step 2: Run targeted tests to verify RED failure**
  - Run: `cd /Users/wunk/code/veilink/backend && cargo test peer_route model::tests::legacy_serialization`
  - Expected: FAIL (missing `peer_route` module and new `model` structs/methods).

- [ ] **Step 3: Implement `model.rs` extensions and `tunnel/peer_route.rs` codec**
  - Enforce bounds in `peer_route.rs`: `remaining_hops.len() <= MAX_ROUTE_HOPS`, identifier strings `<= 128` bytes, domain `<= 253` bytes, total header `<= 2048` bytes; include `udp_flow_id: u32` when `channel == PeerChannelKind::L4Udp` (via flag bit `0x02`).

- [ ] **Step 4: Run tests to verify GREEN**
  - Run: `cd /Users/wunk/code/veilink/backend && cargo test model::tests peer_route::tests`
  - Expected: PASS with 0 warnings.

---

### Task 2: Store Multi-Hop Graph Normalization, Legacy Safe Projection & HTTP Control Gating

**Files:**
- Modify: `backend/src/store.rs`
- Modify: `backend/src/httpapi.rs`
- Modify: `backend/src/config.rs` (accept `"node"` alongside `"server"` / `"client"` in `parse_flags_output`)

**Interfaces:**
- Consumes: Task 1 `model` types & helpers.
- Produces in `crate::store`:
  - `MappingStatus { pub server: MappingEndpointStatus, pub client: MappingEndpointStatus, #[serde(default, skip_serializing_if = "Vec::is_empty")] pub hops: Vec<MappingHopStatus> }`
  - `Store::mark_peer_capable(&self, node_id: &str) -> Result<(), StoreError>` (persists `node_id` in `State.peer_capable_nodes` on first observation)
  - `Store::is_node_peer_capable(&self, node_id: &str) -> bool`
  - `Store::snapshot_for_pull(&self, id: &str, credential: &str, peer_capable: bool) -> Result<Snapshot, StoreError>`
  - Generalized `Store::save_node`, `Store::save_mapping`, `Store::delete_mapping`, `Store::mapping_statuses`, `Store::issue_join_token`, `Store::export_offline_snapshot`.

- [ ] **Step 1: Write failing store & HTTP API tests in `backend/src/store.rs` and `backend/src/httpapi.rs`**
  - Test 1 (`store::tests::peer_nodes_support_forward_multihop_and_dual_nat_bridge_mappings`): Create `node_a` (`role="peer"`, no inbound tunnels), `node_b` (`role="peer"`, 1 REALITY inbound tunnel), `node_c` (`role="peer"`, no inbound tunnels). Save a 2-hop mapping `ingress = node_a`, `hops = [{ next: node_b, dial_mode: "auto" }, { next: node_c, dial_mode: "auto" }]`. Assert `hop[0].resolved_direction == "forward"` (`Binding(server=node_b, client=node_a)`), `hop[1].resolved_direction == "reverse"` (`Binding(server=node_b, client=node_c)`), top-level `m.server_id == node_a.id`, `m.client_id == node_c.id`, and all 3 nodes receive bumped `desired_revision`.
  - Test 2 (`store::tests::two_outbound_only_peers_without_relay_rejected_cleanly`): Saving `[node_a -> node_c]` where neither has inbound tunnels returns `Err(StoreError::Invalid(_))` with descriptive message; cycles `[A -> B -> A]` and `hops.len() > MAX_ROUTE_HOPS` are rejected.
  - Test 3 (`store::tests::full_object_put_roundtrip_and_orphan_binding_gc` — `Review Focus #2 & #3`): Round-trip `save_mapping(Mapping { enabled: false, ..saved_multihop })` without clearing `binding_id` / `hops[*].binding_id`; assert success and preserved directions. Then update `[A -> B -> C]` to `[B -> C]` and delete it; assert `st.bindings` is empty (`0` leaked bindings).
  - Test 4 (`store::tests::legacy_node_pull_without_peer_flag_preserves_role_and_strict_schema` — `Review Focus #1`): Start with legacy `srv` (`role="server"`) and `cli` (`role="client"`), convert `cli` by adding an inbound tunnel or adding a forward rule `[cli -> srv]`, then call `snapshot_for_pull(&cli.id, &cred, false)`. Assert returned `snap.node.role == "client"`, serialized JSON parses into a strict `v0.8` `#[serde(deny_unknown_fields)]` struct, `mapping_statuses()` reports `hop.reason == "upgrade_required"` and top-level `linked == false`. Then call `mark_peer_capable(&cli.id)` + `snapshot_for_pull(&cli.id, &cred, true)` and assert full peer snapshot is delivered.

- [ ] **Step 2: Run targeted tests to verify RED failure**
  - Run: `cd /Users/wunk/code/veilink/backend && cargo test peer_nodes_support_forward`
  - Expected: FAIL.

- [ ] **Step 3: Implement `store.rs`, `httpapi.rs`, and `config.rs` changes**
  - In `store.rs`:
    - Replace `resolve_server_tunnel` role check (`srv.role != "server"`) with inbound capability check (`srv.effective_tunnels()` non-empty);
    - In `save_node`: accept `"peer" | "server" | "client"`; when an existing `"server"` or `"client"` node transitions to `"peer"` (or modifies inbound capability), preserve `n.legacy_role = old.legacy_role.or(old.role)`; block removing/disabling an inbound `TunnelEntry` that is actively pinned by an existing `Mapping` hop unless no enabled/configured hop requires it;
    - In `save_mapping`: clear incoming `m.binding_id` and `hop.binding_id` / `hop.resolved_direction` before authoritative resolution; normalize legacy callers (empty `hops`) into 1-hop `reverse` (`ingress = server_id`, `egress = client_id`); when `hops` is non-empty, take `ingress = if !m.ingress_node_id.is_empty() { m.ingress_node_id } else { m.server_id }`, resolve each hop's `Binding`, set `m.egress_node_id = last_hop.next_node_id`, `m.server_id = m.ingress_node_id`, `m.client_id = m.egress_node_id`, `m.binding_id = m.hops[0].binding_id`, and GC unused bindings from `old.all_binding_ids()`;
    - In `report_traffic_with_change`: authorize traffic reports from `m.effective_ingress_id() == id` (matching `m.server_id == id`);
    - In `mapping_statuses`: compute `hops: Vec<MappingHopStatus>` for every hop; top-level `server` reflects `ingress_node` ack/apply status + all-hops `linked`, and top-level `client` reflects `egress_node` ack/online status + all-hops `linked` (so `status.server.linked && status.client.linked` is `true` iff **every** hop is linked and no node is `apply_failed` or `upgrade_required`).
  - In `httpapi.rs`:
    - On `PATH_PULL` and `PATH_EVENTS`, detect `params.get("peer") == Some("1")` or header `X-Veilink-Peer: 1`; when true, call `self.store.mark_peer_capable(&node_id)` and `snapshot_for_pull(..., true)`, otherwise `snapshot_for_pull(..., false)`;
    - Update `join` & `offline` command builders to emit `veilink node` subcommand (e.g., `veilink node -master-addr ...` and `veilink node -offline-state ...`).
  - In `config.rs`: accept `"node"` in `parse_flags_output` with the exact same node flags as `"server"` / `"client"`.

- [ ] **Step 4: Run backend tests to verify GREEN**
  - Run: `cd /Users/wunk/code/veilink/backend && cargo test store::tests httpapi::tests config::tests`
  - Expected: PASS with 0 warnings.

---

### Task 3: Unified `PeerRuntime` Data-Plane (Forward Transit, Multi-Hop Relay & Zero-HoL UDP)

**Files:**
- Modify: `backend/src/cli.rs`
- Modify: `backend/src/node.rs`
- Modify: `backend/src/master.rs`
- Modify: `backend/src/tunnel/mod.rs`

**Interfaces:**
- Consumes: Task 1 `PeerRouteHeader` & `model` methods; Task 2 `Snapshot` & `veilink node` CLI flags.
- Produces:
  - `veilink node [flags]` CLI command in `cli.rs`;
  - `node.rs` appends `?peer=1` to `PATH_PULL` and `&peer=1` to `PATH_EVENTS`, accepts any `snap.node.role` in `["peer", "server", "client"]`;
  - `master.rs` embedded node registers `peer_capable` and executes unified `Runtime`;
  - `tunnel::Runtime::apply(&self, s: Snapshot)` reconciles all 4 peer quadrants simultaneously in a single `RunningInstance`:
    1. Inbound tunnel stack (`reconcile_inbound_tunnels`: runs when `!s.node.effective_tunnels().is_empty()`, stops cleanly when empty);
    2. Outbound binding dialers (`reconcile_outbound_bindings`: runs for all `b in s.bindings` where `b.client_id == s.node.id`);
    3. Local ingress port listeners (`reconcile_ingress_mappings`: binds TCP/UDP `listen_host:listen_port` for all `m in s.mappings` where `m.enabled && m.effective_ingress_id() == s.node.id`, recording `Traffic` solely on ingress and isolating port bind conflicts in `failed_mappings`);
    4. Unified `PeerRouteHeader` stream/datagram handler on both inbound listener sessions (`PORT_PEER_ROUTE`) and outbound dialer sessions (`FRAME_PEER_ROUTE`), enforcing `Snapshot.mappings` authorization whitelist (`Review Focus #4`) and zero-HoL native datagram forwarding on Hysteria2/Tsubasa hops.

- [ ] **Step 1: Write failing end-to-end data-plane integration tests in `backend/src/tunnel/mod.rs` and `backend/src/cli.rs`**
  - Test 1 (`cli::tests::veilink_node_subcommand_parses_and_help_works`): Verify `veilink help node` and flag parsing for `veilink node -master-addr ...`.
  - Test 2 (`tunnel::tests::forward_1hop_true_transit_tcp_and_udp_across_protocols`): Spin up Peer A (no inbound tunnels, ingress TCP & UDP listeners) dialing Peer B (inbound VLESS-REALITY, XHTTP, Hysteria2, and Tsubasa tunnels) -> local target echo TCP & UDP servers behind B. Verify bidirectional payload echo, 0-RTT initial payload delivery, native datagram UDP on Hy2/Tsubasa, and `runtime_a.traffic()` counting exact up/down bytes while `runtime_b.traffic()` stays 0 for A's ingress mapping (`Review Focus #5`).
  - Test 3 (`tunnel::tests::multihop_chain_a_to_b_to_c_and_dual_nat_bridge_a_to_b_from_c`):
    - Case A (`A ──dial──> B ──dial──> C ──> Target`): Peer B simultaneously listens for A and dials C; verify TCP & UDP echo end-to-end with zero extra listening ports on B.
    - Case B (`A ──dial──> Relay B <──dial── C ──> Target`): Both A and C have `tunnels: []` (pure outbound NAT peers) dialing public Relay B; traffic enters A's `listen_port`, bridges in memory at B into C's reverse session, and reaches Target behind C!
  - Test 4 (`tunnel::tests::unauthorized_peer_route_target_or_expired_ttl_is_rejected` — `Review Focus #4`): Send a `PeerRouteHeader` over an established binding requesting an unconfigured target port or unconfigured `next_binding_id`; assert immediate stream reset/EOF without connecting to the forbidden port.

- [ ] **Step 2: Run targeted tests to verify RED failure**
  - Run: `cd /Users/wunk/code/veilink/backend && cargo test forward_1hop_true_transit multihop_chain_a_to_b_to_c`
  - Expected: FAIL.

- [ ] **Step 3: Implement unified `PeerRuntime`, forward/multi-hop stream & zero-HoL UDP engines, and `veilink node` CLI**
  - In `tunnel/mod.rs`:
    - Remove `if existing.role == s.node.role` teardown in `Runtime::apply` and remove `if s.node.role == "server" / else if "client"` exclusivity in `reconcile_instance` & `validate` & `build`; instead reconcile inbound listeners, outbound bindings, and ingress mappings orthogonal to `s.node.role`;
    - Implement `open_hop_stream(inst, binding_id, direction, mux_type, pool, ...)` unifying:
      - `HopDirection::Forward`: opens a stream on an outbound session where `self` is `b.client_id` (reusing pooled Hy2 `QuicConnection::open_tcp_stream(..., PORT_PEER_ROUTE)`, Tsubasa `Session::open_stream(..., PORT_PEER_ROUTE)`, VLESS mux pool `smux/yamux/h2mux` to `PORT_PEER_ROUTE`, or direct VLESS stream — using native VLESS `(target_host, target_port)` when 1-hop Vision unmuxed, otherwise `PORT_PEER_ROUTE` + `PeerRouteHeader`);
      - `HopDirection::Reverse`: opens a stream on an inbound session where `self` is `b.server_id` (reusing Hy2 `open_reverse_tcp_stream`, Tsubasa reverse bidi stream, or control session `FRAME_PEER_ROUTE` / standby stream);
    - Implement `handle_peer_route_stream(inst_ctx, current_binding_id, header, stream)` with strict `Snapshot.mappings` authorization check (`route_id` exists, `current_binding_id` matches the hop entering this node, and either `next_binding_id` matches the next hop or `final_target` matches `m.target_host:m.target_port` at egress);
    - Implement UDP hop forwarding: 1-hop Hy2/Tsubasa uses direct native datagrams; multi-hop / mixed-transport negotiates `udp_flow_id` via `PeerChannelKind::L4Udp` control stream and forwards datagrams natively across Hy2/Tsubasa legs while bridging `XudpFrame` across VLESS/XHTTP legs.
  - In `cli.rs`, `node.rs`, `master.rs`: wire `"node"` subcommand, `?peer=1` query params, role-agnostic `Snapshot` acceptance, and embedded peer support.

- [ ] **Step 4: Run full backend test suite to verify GREEN**
  - Run: `cd /Users/wunk/code/veilink/backend && cargo test`
  - Expected: All existing + new unit & integration tests PASS with 0 compiler warnings.

---

### Task 4: Frontend Unified Peer Nodes Management (`/nodes`), Router Compatibility & 7-Locale i18n

**Files:**
- Modify: `frontend/src/types.ts`
- Modify: `frontend/src/lib/router.ts`
- Modify: `frontend/src/i18n.ts`
- Modify: `frontend/src/format.ts`
- Modify: `frontend/src/lib/nodePayload.ts`
- Modify: `frontend/src/context/ConsoleContext.tsx`
- Modify: `frontend/src/components/AppShell.tsx`
- Modify: `frontend/src/components/NodeEditorModal.tsx`
- Modify: `frontend/src/components/NodeOnboardingModal.tsx`
- Modify: `frontend/src/views/NodesView.tsx`
- Modify: `frontend/src/views/DashboardView.tsx`
- Modify: `frontend/src/App.tsx`
- Modify: `frontend/tests/{routing-i18n.mjs,node-payload.mjs,spec-compliance.mjs}`

**Interfaces:**
- Produces in `frontend/src/types.ts`:
  - `PageId = 'dashboard' | 'topology' | 'nodes' | 'proxies' | 'logs' | 'audit' | 'settings' | 'account' | 'about'` (with router accepting legacy `/servers` -> `{ page: 'nodes', tab: 'inbound' }` and `/clients` -> `{ page: 'nodes', tab: 'outbound' }`)
  - `NodeRole = 'peer' | 'server' | 'client'`
  - `RouteHopSpec`, `MappingHopStatus`, extended `Node` (`legacy_role?`, `peer_net?`), `Mapping` (`ingress_node_id?`, `egress_node_id?`, `hops?`), `MappingStatus` (`hops?: MappingHopStatus[]`)
- Produces in `frontend/src/format.ts` & `frontend/src/lib/nodePayload.ts`:
  - `nodeHasInbound(node?: Node | null): boolean`
  - `buildPeerNodeSavePayload(meta, enableInbound, sharedEndpoints, tunnels)` (emits `role: 'peer'`, omits `tunnels`/`connect_endpoints` when `enableInbound === false`).

- [ ] **Step 1: Write failing frontend tests in `frontend/tests/routing-i18n.mjs` and `frontend/tests/node-payload.mjs`**
  - Assert `/nodes` is canonical, `/servers` and `/clients` parse cleanly into `page === 'nodes'` with `'inbound'` / `'outbound'` filter tab, all 7 locales (`zh-CN`, `en`, `de`, `id`, `th`, `vi`, `ar`) provide non-empty `pages.nodes` & peer route keys, and `buildPeerNodeSavePayload` builds both pure-outbound (`enableInbound: false`, `role: 'peer'`, empty tunnels) and multi-protocol inbound peer payloads.

- [ ] **Step 2: Run frontend tests to verify RED failure**
  - Run: `cd /Users/wunk/code/veilink/frontend && npm test`
  - Expected: FAIL on new `/nodes` routing, i18n keys, and `buildPeerNodeSavePayload` assertions.

- [ ] **Step 3: Implement unified `/nodes` experience, `NodeEditorModal` opt-in inbound checkbox, and `AppShell` / `DashboardView` updates**
  - In `AppShell.tsx` & `MobileBottomNav`: consolidate `servers` + `clients` into `nodes` (`节点管理`), keeping 4 crisp mobile dock items (`总览仪表盘 / 节点管理 / 端口转发 / 网络拓扑` + `更多`);
  - In `NodesView.tsx`: single-row `.toolbar` `Segmented` filter (`all | inbound | outbound | online | offline | attention | disabled`), synced with `routeTab` when navigated from legacy `/servers` or `/clients`; display inbound protocol stack badges or neutral `纯出站` badge, live telemetry load/speed, and total route participation count (ingress / relay / egress);
  - In `NodeEditorModal.tsx`: centered `Modal` (`size={enableInbound ? 'lg' : 'md'}`), `Checkbox` toggling `"开启入站抗审查隧道监听（允许其它节点主动连入本节点）"` — unchecked creates/saves an instant zero-config outbound-capable peer; checked expands shared public endpoints + 1..8 protocol listener configurator;
  - Keep all action footers physically right-aligned (`direction: ltr; justify-content: flex-end`).

- [ ] **Step 4: Run frontend tests & typecheck to verify GREEN**
  - Run: `cd /Users/wunk/code/veilink/frontend && npm test && npm run typecheck`
  - Expected: PASS.

---

### Task 5: Frontend Forward/Multi-Hop Route Builder (`ProxiesView`) & Layered Peer DAG Topology (`TopologyView` / `TopologyCanvas`)

**Files:**
- Modify: `frontend/src/format.ts`
- Modify: `frontend/src/views/ProxiesView.tsx`
- Modify: `frontend/src/lib/topologyLayout.ts`
- Modify: `frontend/src/components/TopologyCanvas.tsx`
- Modify: `frontend/src/views/TopologyView.tsx`
- Modify: `frontend/src/styles/app.css`
- Modify: `frontend/tests/{topology-page.mjs,spec-compliance.mjs}`

**Interfaces:**
- Consumes: Task 4 `RouteHopSpec`, `MappingHopStatus`, `nodeHasInbound`, 7-locale i18n keys.
- Produces:
  - `validatePeerMapping(draft, nodes, mappings, editingId)` in `format.ts`: validates 1..4 hops, zero cycles, ingress port non-overlap (against same-ingress mappings & ingress node's own inbound tunnel ports), and ensures every hop `(from, to)` has a valid dial direction (`forward` requires `nodeHasInbound(to)`, `reverse` requires `nodeHasInbound(from)`, `auto` resolves `forward` first then `reverse`, returning clear localized error if neither peer has inbound tunnels).
  - `buildTopologyLayout` in `lib/topologyLayout.ts`: generalizes from 2 fixed columns to `2..=5` dynamic DAG columns (`columns: TopologyColumn[]`, `nodes: PositionedNode[]`, `edges: PositionedEdge[]`) supporting multi-hop chains `A -> B -> C` and isolated peers while preserving Barycenter crossing reduction and backward-compatible fields.

- [ ] **Step 1: Write failing tests in `frontend/tests/topology-page.mjs` and `frontend/tests/spec-compliance.mjs`**
  - Test `validatePeerMapping` on: (a) 1-hop forward `[outboundA -> inboundB]`, (b) 1-hop reverse `[inboundB -> outboundC]`, (c) 2-hop dual-NAT bridge `[outboundA -> inboundB -> outboundC]`, (d) invalid `[outboundA -> outboundC]` without relay (must return actionable error), and (e) cycle `[A -> B -> A]` rejection.
  - Test `buildTopologyLayout` on a 3-node multi-hop chain `A -> B -> C` asserting 3 distinct horizontal column X coordinates (`x_A < x_B < x_C`) and valid `userSpaceOnUse` horizontal edge coordinates.

- [ ] **Step 2: Run frontend tests to verify RED failure**
  - Run: `cd /Users/wunk/code/veilink/frontend && npm test`
  - Expected: FAIL on `validatePeerMapping` and multi-column `buildTopologyLayout` tests.

- [ ] **Step 3: Implement `ProxiesView` multi-hop route builder & `TopologyCanvas` multi-column Peer DAG**
  - In `ProxiesView.tsx`:
    - Centered `Modal` (`size="md"`) route builder: Ingress Node `Select` + listen IP/Port -> optional Relay Hops list (`+ 添加中转节点`, up to 3 intermediate hops, remove/reorder) -> Egress Node `Select` + target Host/Port;
    - Between each consecutive pair `(from -> to)`, render a compact hop link card showing resolved direction (`X 主动拨号 → Y` vs `Y 反向回连 → X`) + protocol stack badge, with expandable per-hop selector for `dial_mode` (`自动推导 / 正向拨号 / 反向回连`), `tunnel_id`, and `connect_endpoint_id`;
    - Table & mobile cards & centered `DetailModal`: display route mode badge (`正向真转发` / `多跳中转` / `反向穿透`), full node chain `A → B → C`, and per-hop `MappingHopStatus` health badges (highlighting `"upgrade_required"` if an un-upgraded legacy node is in the path).
  - In `topologyLayout.ts`, `TopologyCanvas.tsx`, `TopologyView.tsx`:
    - Assign active peers to topological layers `0..K` along directed routes (`ingress -> relay -> egress`), render dynamic column headers and smooth cubic Bezier curves between any adjacent or span layers with directional arrowheads/pills, right-click context menu, and double-click centered `DetailModal` showing hop-by-hop status.

- [ ] **Step 4: Run full frontend test suite & production build to verify GREEN**
  - Run: `cd /Users/wunk/code/veilink/frontend && npm test && npm run build`
  - Expected: All frontend tests PASS and Vite production bundle builds cleanly.

---

### Task 6: End-to-End Integration, Static `musl` Build & Multi-Viewport Live Browser Verification

**Files:**
- Sync: `backend/internal/webui/dist/` (from `frontend/dist/`)
- Verify: `backend/` (`cargo test` + `cargo build --release --target x86_64-unknown-linux-musl`)

- [ ] **Step 1: Sync production WebUI assets and run full backend + static `musl` verification**
  - Run: `cd /Users/wunk/code/veilink/frontend && npm test && npm run build && rm -rf ../backend/internal/webui/dist && cp -R dist ../backend/internal/webui/dist && diff -rq dist ../backend/internal/webui/dist`
  - Run: `cd /Users/wunk/code/veilink/backend && cargo test && cargo check --target x86_64-unknown-linux-musl`
  - Expected: 100% tests pass, 0 diff, 0 warnings.

- [ ] **Step 2: Live multi-node cluster + real Chromium multi-viewport & RTL verification**
  - Start temporary local Master (embedded peer B with inbound listener) + two local `veilink node` processes (Peer A and Peer C) + a local TCP echo target;
  - Via the `browser` subagent (`Model: "flash"`):
    1. On `1440×900` (`zh-CN`): verify `/nodes` unified management, create/inspect peers, create a 2-hop transit route `Peer A -> Embedded B -> Peer C -> target` in `/proxies`, verify live `隧道已连通` status across all hops and 3-column DAG rendering in `/topology`;
    2. Verify real TCP payload forwarding through `Peer A`'s local listen port across `A -> B -> C` to the echo target;
    3. Check `1280×800`, mobile `390×844` (`.mobile-card-actions` compact right-alignment & 0 horizontal overflow), and Arabic `ar` (`[dir="rtl"]`) confirming `getBoundingClientRect()` physical right-alignment on all modals, forms, and cards, with `0` console/page errors;
    4. Capture final `zh-CN` desktop visual proof screenshots and clean up all temporary daemons and scratch directories.
