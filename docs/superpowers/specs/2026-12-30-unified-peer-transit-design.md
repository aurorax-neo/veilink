# Veilink 统一对等节点（Peer）、正向真转发/多跳中转与 EasyTier 组网底座设计规范

- **日期**：2026-12-30
- **状态**：待审批（Design Review）
- **选定方案**：方案 A — 统一对等节点（Peer）+ 多跳无落地中转网格 + 预留 EasyTier L3 路由帧

---

## 1. 背景与设计意图（Intent & Why）

Veilink 现有架构将所有节点硬性划分为互斥的 `server`（公网网关）与 `client`（内网节点）两种角色，并将底层加密隧道的建连方向（`client ──主动拨号──> server`）与上层业务流量的转发方向（`server:listen_port ──> client:target`）强绑定为单一的 **FRP 反向内网穿透**模型。

这一限制带来了三个核心痛点：
1. **无法实现「正向真转发 / 专线中转」**：在跨境或跨网中转场景中，常见拓扑是「国内/本地入口节点 A 监听端口，**主动发起抗审查隧道**连接远端落地节点 B（或经中转节点 B 主动连向落地节点 C），再由远端节点访问目标服务」。这种场景要求流量方向与主动建连方向一致（境内主动出站连境外，不在入口机暴露隧道服务端给境外反向回连），现有单向 FRP 模型无法表达。
2. **节点能力被人为割裂**：一台具备公网或专线可达性的中转节点往往既需要开放入站隧道接纳下游节点连入，又需要作为拨号客户端主动连向上游落地节点；两个无公网 IP 的 NAT 节点也需要都主动连向同一台公网中转节点实现互通转发。
3. **缺乏向去中心化虚拟组网（类 EasyTier）演进的统一底座**：类 EasyTier 组网的核心是对等的 Peer 节点与解耦的「链路层（Peer Links）+ 路由转发层（Overlay Routing）」。

本设计旨在**不破坏任何现有抗审查协议线上包纹（REALITY / VLESS-TLS / XHTTP H2&H3 / Hysteria2 / Tsubasa）且平滑兼容线上旧版节点**的前提下，将 Veilink 升级为**统一对等节点（Peer）+ 正反向与多跳无落地中转全支持 + EasyTier L3 组网就绪**的下一代架构。

---

## 2. 目标、非目标与反目标（Goals, Non-Goals & Anti-Goals）

### 2.1 本期目标（Goals）
1. **平等节点模型（Unified Peer Node）**：所有节点身份平等。任意节点均可按需开启 `0..=8` 个入站抗审查协议栈（供其它节点拨入），同时均可主动拨号连接其它开启了入站协议栈的节点；CLI 新增统一入口 `veilink node`，同时 100% 兼容 `veilink server` / `veilink client` 启动方式。
2. **正向真转发、多跳无落地中转与反向 FRP 穿透全支持**：
   - **单跳正向真转发**：`入口节点 A (监听端口) ──主动拨号──> 出口节点 B ──> 目标地址`（0 回拨 RTT）；
   - **多跳级联真转发**：`入口 A ──主动拨号──> 中转 B ──主动拨号──> 出口 C ──> 目标地址`（中转节点 B 内存流直通桥接，无需在 B 上暴露任何明文业务端口）；
   - **双内网经公网中转互通**：`内网 A (监听端口) ──主动拨号──> 公网中转 B <──主动拨号── 内网 C ──> 目标地址`（A 与 C 均无公网 IP，经 B 内存流零落地桥接）；
   - **单跳/多跳反向 FRP 穿透**：`公网 B (监听端口) <──主动拨号── 内网 C ──> 目标地址`（100% 兼容存量数据库与配置）。
3. **完整的 TCP 与 UDP（XUDP 源地址隔离）支持**：正向真转发、多跳中转与反向穿透均支持 TCP（含连接池 `pool`、`smux/yamux/h2mux` 多路复用、单跳 VLESS Vision 直通）与 UDP（XUDP 会话复用）。
4. **存量数据零损迁移与旧版节点混合兼容**：现有 SQLite 数据库启动自动平滑兼容；主控可同时管理新版 `peer` 节点与尚未升级的旧版 `v0.7.x / v0.8.x` `server/client` 节点（存量单跳反向规则在旧节点上继续无缝工作）。
5. **EasyTier 式组网协议底座预留**：定义统一的加密内层对等路由头 `PeerRouteHeader`（支持按 `peer_id` 逐跳寻址、TTL 防环、流通道类型区分 `L4_TCP` / `L4_UDP` 并预留 `L3_VIRTUAL_IP_PKT` 与 `PEER_ROUTE_ANNOUNCE`），数据模型预留虚拟 IPv4/IPv6 与子网声明结构。
6. **统一清爽的前端体验**：合并原「公网网关 / 内网节点」为统一的「节点管理」视图，升级「端口转发」路径编排器与对等「网络拓扑」画布，严格遵守居中 `Modal`（零侧边抽屉）与按钮物理右对齐硬规则。

### 2.2 本期非目标（Non-Goals — 划归二期 EasyTier 虚拟网卡专题）
1. **OS 级 TUN 虚拟网卡与内核路由表注入**：本期不引入 `/dev/net/tun`、`utun`、`wintun` 或 `CAP_NET_ADMIN` 权限依赖，先把无特权用户态 L4 真转发与多跳 Peer 中转网格做透，二期直接在 `PeerRouteHeader` 的 `0x10 L3_VIRTUAL_IP_PKT` 通道上挂载 TUN 设备与子网代理。
2. **STUN / UDP NAT 打洞直连与动态 OSPF 自动选路**：本期路由路径由控制台显式指定（确定性路径，便于抗审查链路精准选路），二期在 `0x11 PEER_ROUTE_ANNOUNCE` 通道上叠加动态代价选路与 P2P 打洞。

### 2.3 反目标（Anti-Goals — 即使功能跑通也绝对禁止的红线）
1. **严禁污染外层抗审查线上指纹**：任何多跳路由元数据、节点 ID 或通道类型**绝对禁止**出现在外层 TLS ClientHello、HTTP/2 & HTTP/3 伪头/请求头、QUIC Initial 或 Tsubasa 外层握手中；所有路由头必须 100% 封装在已完成认证与加密的隧道内层流（Encrypted Inner Payload）内部。
2. **严禁在中转节点开明文临时监听端口做跳板**：多跳中转必须在进程内存 `AsyncStream` 级别直接完成流桥接，绝不允许在中间机器偷偷绑定 `127.0.0.1:xxxxx` 或 `0.0.0.0:xxxxx` 明文端口串联。
3. **严禁破坏未升级旧节点的 `#[serde(deny_unknown_fields)]` 反序列化**：旧版节点二进制对 `Snapshot`、`Node`、`Binding`、`Mapping` 编译了严格未知字段拒绝，下发给未声明 `peer=1` 的旧节点 JSON 严禁夹带任何新字段。
4. **严禁违反前端硬性 UI 规范**：严禁出现任何侧边滑出抽屉（`Drawer` / `InspectorDrawer`），严禁任何弹窗底栏、表单提交栏或移动端卡片操作按钮左对齐、从左缘 `flex: 1` 拉伸或在 `[dir='rtl']` 下翻转到左下角。

---

## 3. 架构方案对比与选型记录（Approaches Considered）

| 维度 | 方案 A（已选定）：统一 Peer + 多跳无落地中转网格 + EasyTier 路由帧底座 | 方案 B：仅解除角色锁 + 单跳 `Mapping` 增加 `forward \| reverse` | 方案 C：本期同步实现跨平台 OS TUN 虚拟网卡 + L3/L4 全套组网 |
| :--- | :--- | :--- | :--- |
| **真转发与多跳能力** | 原生支持单跳真转发、多跳专线级联（`A→B→C`）、双内网经公网中转桥接（`A→B←C`）与 FRP 穿透 | 仅支持两节点单跳；三节点中转必须在中间机手动暴露本地监听端口串联 | 支持 L4 多跳与 L3 虚拟 IP 互访 |
| **EasyTier 演进衔接** | 底层 Peer 链路图与 `PeerRouteHeader` 一次到位，二期加 TUN 零重构 | 二期做组网需推翻单跳 `Mapping` 重写路由层 | 一步到位但耦合重 |
| **权限与部署复杂度** | 纯用户态、零特权（无需 root / `CAP_NET_ADMIN`），100% 纯 Rust 静态 `musl` 单二进制 | 纯用户态 | 依赖各 OS 内核 TUN 驱动、容器特权与系统路由表管理，交付风险高 |
| **选型结论** | **选定** — 兼顾当前真转发/中转核心刚需与长期 EasyTier 架构寿命 | 淘汰 — 无法原生支撑中转跳板与后续组网 | 淘汰 — 将 OS 特权网卡复杂度过早混入核心链路层改造 |

---

## 4. 核心架构设计（Detailed Architecture）

### 4.1 统一对等节点模型（Unified `Node` Model）

#### 数据结构演进（`backend/src/model.rs`）
- **节点角色与能力解耦**：
  - `Node.role` 支持 `"peer"`（新创建的对等节点默认值），同时继续接受并保留存量 `"server"` 与 `"client"` 字符串以兼容旧 API 调用与未升级节点。
  - 在新版逻辑中，节点**是否具备入站隧道监听能力**不再由 `role == "server"` 决定，而由 **`node.has_inbound_listeners()`**（即 `effective_tunnels()` 中存在至少 1 个 `enabled == true` 的入站 `TunnelEntry`）唯一决定！
  - `Node::effective_tunnels(&self)` 更新为：
    1. 若 `!self.tunnels.is_empty()`，返回 `self.tunnels.clone()`；
    2. 否则若 `!self.tunnel.is_zero()`（兼容旧单协议服务端节点），包装为单元素 `DEFAULT_TUNNEL_ID ("primary")`；
    3. 否则返回空 `Vec::new()`（纯出站节点，不监听任何入站抗审查端口）。
  - **解除角色变更锁与防旧节点自毁凭据保护（Credential-Wipe Protection）**：
    - 旧版 `v0.7.x / v0.8.x` 二进制在 `node.rs` 中包含严格检查 `if snap.node.role != role { return Err(ControlError::Rejected) }`（一旦角色字符串变化会误判为凭据失效并自动删除磁盘 `state.json`）且要求 `Snapshot.nodes` 条目的 `role == "server"`。
    - 为彻底杜绝升级主控后误伤任何在线旧版节点：
      1. `Node` 新增可选持久化字段 `legacy_role: String`（`#[serde(default, skip_serializing_if = "String::is_empty")]`，仅主控内部 SQLite 存储，不下发给旧节点），当存量 `"server"` / `"client"` 节点被编辑转换为 `"peer"` 时记录其原始角色；
      2. SQLite `State` 新增持久化集合 `peer_capable_nodes: BTreeSet<String>`，一旦某节点通过 `/api/control/pull?peer=1` 或 `/api/control/events?...&peer=1` 宣告新版能力即持久化落盘（Master 重启后依然记忆，不因心跳尚未到达而闪断）；新建 `role == "peer"` 节点与 `mode == "offline"` 脱机节点默认视为 `peer_capable`；
      3. 新版节点二进制（无论以 `veilink node`、`veilink server` 还是 `veilink client` 启动）全面放宽 `snap.node.role` 校验，接受 `"peer" | "server" | "client"` 任意角色并统一按 `Snapshot` 实际下发的入站/出站/映射配置驱动 `PeerRuntime`。
  - **内置网关（Embedded Node）升级为内置对等节点**：Master 进程内嵌节点同样运行完整的 `PeerRuntime`——既可开放入站隧道，也可主动拨号连接远端节点或直接作为控制台所在主机的转发入口/中转跳板！
  - **EasyTier L3 预留字段**（均带 `#[serde(default, skip_serializing_if = "...")]`，且不下发给旧版节点）：
    ```rust
    #[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
    pub struct PeerNetConfig {
        /// 预留：虚拟局域网 IPv4 CIDR（如 "10.144.144.1/24"）
        #[serde(default, skip_serializing_if = "String::is_empty")]
        pub virtual_ipv4: String,
        /// 预留：宣告导出给对等网络的子网列表（Subnet Proxy）
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub advertise_subnets: Vec<String>,
    }
    ```

#### CLI 与节点启动进程（`backend/src/cli.rs` & `backend/src/node.rs`）
- CLI 新增一级子命令：`veilink node [flags]`（参数集合与原 `server` / `client` 完全一致：`-master-addr`、`-node-id`、`-enroll-token`、`-state-dir`、`-bootstrap-state` / `-offline-state`、`-control-ca`、`-control-server-name`）。
- `veilink server [flags]` 与 `veilink client [flags]` 永久保留为兼容入口，底层统一进入对等节点运行时（仅在日志 `role=` 标签或旧配置校验中保持平滑过渡）。
- `NodeOnboardingModal` 为新建/在线接入及离线导出的节点统一生成 `veilink node ...` 命令。

---

### 4.2 解耦「底层加密链路 `Binding`」与「上层多跳转发路由 `Mapping`」

#### 4.2.1 底层对等加密链路：`Binding`（Who Dials Whom）
复用现有 `Binding` 结构表达**单跳物理抗审查隧道连接**，零冗余表结构：
- `Binding.server_id`：**隧道监听端节点 ID（Listener Peer）**——必须拥有至少 1 个启用的入站 `TunnelEntry`；
- `Binding.client_id`：**隧道主动拨号端节点 ID（Dialer Peer）**——主动向 `server_id` 节点的指定 `tunnel_id` 与 `connect_endpoint_id` 发起抗审查连接；
- **校验放宽与强化**：`valid_pair` 不再要求 `srv.role == "server" && cli.role == "client"`，改为：
  - `server_id != client_id`；
  - 两节点均存在且 `!revoked`；
  - `resolve_inbound_tunnel(listener_node, tunnel_id)` 存在且 `enabled == true`。
- **会话共享与去重**：同一对 `(listener_node_id, dialer_node_id, tunnel_id, connect_endpoint_id)` 在整个集群中**自动共享同一个 `Binding`（及其派生的 UUID 密钥与底层长连接池）**——无论上面跑了 1 条还是 50 条正向转发、反向穿透或多跳中转规则，底层都复用同一组抗审查隧道会话！

#### 4.2.2 上层转发路由：`Mapping`（单跳 & 多跳正反向统一表达）
为保持存量 REST API、SQLite JSON 与旧节点 100% 兼容，在 `Mapping` 上以向后兼容方式扩展显式跳路径 `hops` 与首跳方向：

```rust
pub const MAX_ROUTE_HOPS: usize = 4; // 最多 4 跳链路（5 个节点：入口 -> 跳1 -> 跳2 -> 跳3 -> 出口）

/// 单跳建连方向语义（相对于流量流向 from_node -> to_node）
/// - "auto": 默认自动推导（若 to_node 有启用入站隧道则 forward 主动连过去；否则若 from_node 有入站隧道则 reverse 复用反向会话）
/// - "forward": from_node 主动拨号连接 to_node 的入站隧道（真转发 / 主动出站）
/// - "reverse": to_node 主动拨号连接 from_node 的入站隧道（FRP 反向穿透 / 回连中转）
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteHopSpec {
    /// 这一跳的目标节点 ID（从入口节点出发依次经过的下一个节点，最后一跳即为出口节点）
    #[serde(default)]
    pub next_node_id: String,
    /// "auto" | "forward" | "reverse"（空字符串等价于 "auto"）
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dial_mode: String,
    /// 该跳监听端节点所使用的入站协议栈 ID（空则取监听端首个启用协议栈）
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tunnel_id: String,
    /// 该跳拨号端连接监听端所使用的公网入口地址 ID（空则取默认入口）
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub connect_endpoint_id: String,
    /// 主控保存时自动绑定/派生的底层 Binding ID（只读权威绑定）
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub binding_id: String,
    /// 主控归一化后锁定的实际物理建连方向："forward" | "reverse"
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resolved_direction: String,
}
```

`Mapping` 新增可选字段（均带 `#[serde(default, skip_serializing_if = "...")]`）：
- `ingress_node_id: String`：流量入口节点 ID（绑定 `listen_host:listen_port` 的节点）；
- `egress_node_id: String`：流量出口节点 ID（连接 `target_host:target_port` 的节点）；
- `hops: Vec<RouteHopSpec>`：从 `ingress_node_id` 到 `egress_node_id` 的有序跳列表（长度 `1..=MAX_ROUTE_HOPS`，最后一跳的 `next_node_id == egress_node_id`）。

**与传统 `server_id / client_id` 字段的统一契约（零反转歧义）**：
- **全局统一定义**：在所有 `Mapping`（无论单跳反向穿透、单跳正向真转发还是 `k >= 2` 多跳中转）中，顶层 `server_id` **始终同步等于 `ingress_node_id`（流量入口监听节点）**，顶层 `client_id` **始终同步等于 `egress_node_id`（最终目标访问出口节点）**！这保证了 `/api/v1/mappings` 顶层字段与 `GET /api/v1/mappings/status` 的 `status.server`（入口状态）/ `status.client`（出口状态）在任何模式下 100% 同向对应、永不反转；而物理上每一跳谁监听、谁主动拨号，统一由 `hops[i]` 及其关联的 `Binding { server_id: listener_id, client_id: dialer_id }` 权威表达。
1. **存量/旧 API 请求（未传 `hops`）**：
   - 自动等价于单跳反向规则：`ingress_node_id = m.server_id`，`egress_node_id = m.client_id`，`hops = [RouteHopSpec { next_node_id: m.client_id, dial_mode: "reverse", tunnel_id: m.tunnel_id, connect_endpoint_id: m.connect_endpoint_id, binding_id: m.binding_id, resolved_direction: "reverse" }]`。
   - 当规则本身就是传统单跳 `reverse` 时，下发给未带 `peer=1` 的旧版节点时省略 `ingress_node_id / egress_node_id / hops` 等全部新增字段，与历史 JSON 字节级一致。
2. **新式单跳正向真转发（`ingress = A, egress = B, hop[0].resolved_direction = "forward"`）**：
   - 底层创建的 `Binding` 中，`listener (Binding.server_id) = B`，`dialer (Binding.client_id) = A`；
   - `Mapping` 顶层保持：`ingress_node_id = server_id = A`，`egress_node_id = client_id = B`，`binding_id = hop[0].binding_id`。
   - 当前端或 API 客户端执行整对象 `PUT /api/v1/mappings/{id}`（例如列表快捷启停 `{ ...mapping, enabled: !enabled }`）时：只要请求携带非空 `hops`，主控以 `ingress_node_id`（若空则回退 `server_id`）+ `hops` 为唯一权威源，并自动重算覆盖顶层 `server_id / client_id / egress_node_id / binding_id`。
3. **新式多跳路由（`[A -> B -> C]`，共 `k >= 2` 跳）**：
   - `Mapping` 顶层同步写入 `server_id = ingress_node_id = A`、`client_id = egress_node_id = C`、`binding_id = hop[0].binding_id`；
   - 主控校验路径无环（`[ingress_node_id, hop[0].next_node_id, ..., hop[k-1].next_node_id]` 所有节点 ID 互不相同，`1 <= k <= MAX_ROUTE_HOPS`）；
   - 对每一跳 `(from_i, to_i)` 解析 `resolved_direction`：
     - `"forward"`：校验 `to_i` 具有启用的入站 `TunnelEntry`，查找或创建 `Binding(server_id = to_i, client_id = from_i, tunnel_id, connect_endpoint_id)`；
     - `"reverse"`：校验 `from_i` 具有启用的入站 `TunnelEntry`，查找或创建 `Binding(server_id = from_i, client_id = to_i, tunnel_id, connect_endpoint_id)`；
     - 若 `"auto"` 模式下 `to_i` 与 `from_i` 均无启用入站协议栈，立即返回可读的 `400 Bad Request`（指出哪一跳两端都缺少入站监听入口）。
   - 入口端口冲突校验按 **`ingress_node_id`** 聚合检查：同一入口节点上不能绑定重叠的 `(network, listen_host, listen_port)`，且不能与该节点自身的入站抗审查隧道监听端口冲突。

---

### 4.3 数据面协议与零畸形多跳流引擎（Data-Plane & `PeerRouteHeader`）

#### 4.3.1 外层抗审查零改动原则
- 所有节点间的物理连接 `Dialer -> Listener` 100% 走现有的 4 大抗审查传输实现（VLESS+REALITY、VLESS+TLS/Encryption、VLESS+XHTTP H2/H3、Hysteria2 QUIC、Tsubasa 多路径 QUIC/Obfs+FEC）。
- 外部网络观察者看到的握手、ALPN、扩展、Padding 与应用数据分片与现有单跳隧道**完全一致**。

#### 4.3.2 内层统一对等路由头 `PeerRouteHeader`（`backend/src/tunnel/peer_route.rs`）
在已加密的隧道双向流（或会话控制开流帧）之上引入紧凑二进制路由头：

```text
+-------------------+------------------+---------+---------+-------------------+
| Magic "VP\x01"(3B)| ChannelKind (1B) | TTL(1B) |Flags(1B)| RouteID (u8+utf8) |
+-------------------+------------------+---------+---------+-------------------+
| RemHopsCount (1B) | Hop[0..N]: NextPeerID(u8+s) + BindingID(u8+s) + Dir(1B)  |
+-------------------+----------------------------------------------------------+
| FinalTarget: AddrType(1B: 1=v4,2=domain,3=v6) + Addr + Port(u16 BE)          |
+------------------------------------------------------------------------------+
| Coalesced Initial Application Payload (0..N bytes, 0-RTT 首包合并)            |
+------------------------------------------------------------------------------+
```

- **常量与通道类型**：
  - `MAGIC_V1 = *b"VP\x01"`；
  - `CHANNEL_L4_TCP = 0x01`：双向字节流（TCP 真转发 / 中转 / 穿透）；
  - `CHANNEL_L4_UDP = 0x02`：UDP 路由信道（按底层跳传输自适应**零队头阻塞原生 Datagram** 与 **可靠流 XUDP**）：
    - **单跳正向/反向 Hysteria2 & Tsubasa**：直接使用各协议原生不可靠 Datagram 通道（`conn.send_datagram` + `encode_hy2_udp_datagrams` / `ts_sess.send_datagram`），保持 **0 队头阻塞（0 HoL Blocking）** 并完整发挥 Tsubasa GF(256) FEC 纠错优势；
    - **多跳及混合协议 UDP（如 `VLESS-XHTTP <-> Hysteria2/Tsubasa` 或多跳 `Hy2 -> Tsubasa`）**：通过 `PORT_PEER_ROUTE` 控制流发送 `CHANNEL_L4_UDP` 的 `PeerRouteHeader` 建立会话级路由绑定（分配 32-bit `udp_flow_id`，控制流存续期保活、断开即自动清理中转表项）；在支持原生 Datagram 的跳（Hysteria2 / Tsubasa）上数据报以 `udp_flow_id` 走**原生不可靠 Datagram** 零队头阻塞转发，在 TCP/HTTP（VLESS / XHTTP）跳上自动桥接为该流内的 `mux_proto::XudpFrame`；
  - `CHANNEL_L3_IP_PACKET = 0x10`（预留）：二期 EasyTier 虚拟网卡原始 IP 包隧道；
  - `CHANNEL_PEER_ROUTE_ANNOUNCE = 0x11`（预留）：二期 EasyTier 动态子网/拓扑广播与打洞协调；
- **内部信令端口区分（用于 VLESS / Hysteria2 / Tsubasa 目标地址分流）**：
  - `PORT_CONTROL = 1`（现有，`domain = b-<hash>.veilink.internal:1`）：维持 `Binding` 长连接保活、心跳检测 `linked` 状态及反向控制复用（`FRAME_PING/PONG/OPEN/DIAL_APP/DIAL_MUX`）；
  - `PORT_PEER_ROUTE = 2`（新增，`domain = b-<hash>.veilink.internal:2`）：承载带 `PeerRouteHeader` 的正向真转发与多跳中转双向流！
  - **单跳正向 VLESS Vision 特例优化**：当路由为单跳正向 TCP（`hops.len() == 1 && dir == "forward"`）且所选隧道开启了 `xtls-rprx-vision` 且未开 `mux` 时，Dialer 也可直接发送标准 VLESS 请求头 `(cmd=TCP, target_host, target_port)`（当对端是新版节点且 `binding.domain` 鉴权通过时，直接 splice 内层 TLS 流量，100% 发挥 Vision 内层 TLS 裸奔抗特征识别能力！）；其余所有正向/多跳/复用场景统一走 `PORT_PEER_ROUTE`（或反向会话内的 `FRAME_PEER_ROUTE = 9`），保证逻辑极度统一！

#### 4.3.3 统一节点运行时 `PeerRuntime`（单进程四象限协同）
重构 `RunningInstance` 与 `reconcile_instance`，使每个节点进程在一次 `apply(snapshot)` 中按配置同时对账（reconcile）四个正交子系统：

```text
                        +---------------------------------------+
                        |          PeerRuntime (Node)           |
                        +---------------------------------------+
                         /           |              |          \
                        v            v              v           v
              [1. 入站隧道监听] [2. 出站隧道拨号] [3. 业务入口监听] [4. 中转与出口执行]
               REALITY / TLS    Maintain Pool    Bind TCP/UDP     RemHops > 0:
               XHTTP / Hy2      to Remote        listen_host:       Bridge to Next
               Tsubasa          Peer Listeners   listen_port        Binding Stream!
                    \               /                 |           RemHops == 0:
                     v             v                  |             Dial FinalTarget
                +-----------------------+             |             TCP / UDP!
                | Unified Binding Pool  |<------------+                 ^
                | (Inbound + Outbound)  |-------------------------------+
                +-----------------------+
```

1. **入站隧道监听（Inbound Listeners）**：当 `s.node.effective_tunnels()` 非空时启动/热更新对应协议监听器；否则确保全部入站监听器关闭。
2. **出站隧道拨号（Outbound Dialers）**：对 `s.bindings` 中所有 `b.client_id == s.node.id` 的 `Binding`，启动保活控制会话（使两端同时上报 `links: [b.id]`）及正向子流拨号器（Hysteria2 `QuicConnection` 池、Tsubasa `Session` 池、VLESS `smux/yamux/h2mux` 连接池或直连拨号器，按 `pool: 1..=32` 弹性伸缩）。
3. **业务转发入口监听（Ingress Listeners）**：对 `s.mappings` 中所有 `m.enabled && m.effective_ingress_id() == s.node.id` 的规则，绑定本地 `listen_host:listen_port`（单端口冲突隔离记录进 `failed_mappings`，不影响同节点其它规则！）。新连接/UDP 包到达时：
   - 预读首包（TCP `peek_initial_visitor_bytes` / UDP 首帧 XUDP），构造含剩余跳链表的 `PeerRouteHeader`；
   - 按第 1 跳的 `(binding_id, resolved_direction)` 从统一会话池开流（`forward` 则在本节点主动拨出的会话上 0-RTT 开正向流；`reverse` 则在对端拨入本节点的会话上开反向流），合并写出首包并统计该 `mapping_id` 的权威上下行字节数 `Traffic`！
4. **中转桥接与出口落地（Transit & Egress Handler）**：不论从入站会话（别人拨我）还是出站会话（我拨别人后对方反向推流）收到携带 `PeerRouteHeader` 的流：
   - 校验 `TTL > 0` 且当前 `Binding` 合法（防伪造越权路由：校验下一跳 `Binding` 确属当前 `Snapshot` 授权范围）；
   - **若 `RemHopsCount > 0`（我是中转跳板节点）**：`TTL -= 1`，弹出下一跳 `(next_peer_id, next_binding_id, next_dir)`，从本地统一会话池获取 `next_binding_id` 的活跃会话并打开下一跳流，写入更新后的 `PeerRouteHeader` + 首包数据，随后执行双向流转发（零落地端口、零明文暴露）；
   - **若 `RemHopsCount == 0`（我是最终出口节点）**：
     - `CHANNEL_L4_TCP`：异步连接 `FinalTarget (host:port)`（复用 DNS 缓存与 Happy Eyeballs / 超时保护），写入合并首包后双向拷贝；
     - `CHANNEL_L4_UDP`：解包 `XudpFrame`，按 `session_id` 维护本地 UDP socket 转发至 `FinalTarget` 并将回包编码为 `XudpFrame` 回传。

---

### 4.4 控制面兼容、快照裁剪与状态可观测性

#### 4.4.1 最小权限快照下发（Least-Privilege `Snapshot` Projection）
主控 `build_snapshot_from_state(st, key, node_id, peer_capable)` 为每个节点按最小必要原则裁剪下发 `Snapshot`：
- **密钥隔离铁律不变**：其他节点的 TLS 私钥、REALITY 私钥、ML-DSA-65 种子、VLESS `decryption` 私钥永远在 `public_tunnel()` 中剥离清零，绝不下发给对端节点；
- **关联 `Binding` 与对端公钥模板下发**：凡当前节点作为任一跳的 `server_id`（监听端）或 `client_id`（拨号端）参与的 `Binding`，均包含进该节点的 `Snapshot.bindings`，并将对应监听端节点的脱敏公钥连接模板放入 `Snapshot.nodes`；
- **关联 `Mapping` 下发**：凡当前节点处于某条 `Mapping` 路径上（入口、中转或出口），下发该 `Mapping`（入口节点据此绑定 `listen_port`，中转/出口节点据此白名单校验路由权限与限速策略）；
- **旧版节点兼容保护（允许先保存配置、拉取时隔离保护，零凭据误删）**：
  - **保存时不阻塞（Save-time Permissive）**：`POST/PUT /api/v1/nodes` 与 `POST/PUT /api/v1/mappings` 允许管理员提前编排任意拓扑（不要求节点必须先在线上报 `peer=1` 才能保存配置，确保预创建节点、Master 刚重启或离线规划拓扑均畅通无阻）。
  - **拉取时安全投影（Pull-time Safe Projection for `peer_capable == false`）**：
    1. 当未携带 `?peer=1` 的旧版在线节点拉取 `/api/control/pull` 时，下发的 `Snapshot` 严格剥离全部新增字段（`ingress_node_id`、`egress_node_id`、`hops`、`legacy_role`、`peer_net` 均省略），将 `snap.node.role` 强制还原为该节点的 `legacy_role`（`"server"` 或 `"client"`），并将 `snap.nodes` 中对端监听节点的 `role` 投影为 `"server"`，**100% 避免触发旧版二进制的角色不匹配凭据擦除逻辑**；
    2. 对该旧节点仅下发与其 `legacy_role` 兼容的传统单跳反向规则与绑定；凡涉及该旧节点的新式正向拨号、多跳中转或跨角色监听规则暂不下发给该旧节点，并在 `GET /api/v1/mappings/status` 的对应 `hop.reason`（`"upgrade_required"`）及前端节点/路由状态中直观提示：`节点「xxx」版本较旧，升级二进制后自动激活对等转发/中转`。节点升级并以 `peer=1` 重连后立即自动下发激活，无需重新保存配置。

#### 4.4.2 逐跳链路状态与流量归因（`MappingStatus` & `Traffic`）
- **流量统计不重算**：一条多跳映射 `A -> B -> C` 的业务上下行流量统一由**入口节点 `A`**（`ingress_node_id`）权威计量上报（与原有单跳由入口网关 `server` 计量完全一致，避免多跳重复累加 `2x / 3x` 流量）。
- **逐跳连通状态（`GET /api/v1/mappings/status`）**：
  - 保留顶层 `server`（对应 `ingress_node` 就绪状态）与 `client`（对应 `egress_node` 就绪状态）字段，确保现有仪表盘/列表判断 `mappingLinked()` 零改动兼容；
  - 新增 `hops: Vec<MappingHopStatus>` 明细数组，每一项报告 `{ from_node_id, to_node_id, binding_id, direction, linked, reason }`；
  - 只有当**入口监听未失败（不在入口节点的 `failed_mappings` 中）且全部 `1..=K` 跳均处于 `linked == true`（或对应脱机节点已导出最新修订）**时，整条路由才标记为 `linked: true`！任何一跳中断，前端都能精确高亮是哪一段断连。

---

### 4.5 前端控制台交互与视觉设计（遵守 `AGENTS.md` 硬规则）

1. **导航整合（统一「节点管理」页 `/nodes`）**：
   - 侧边栏与顶栏域切换器将原「公网网关」与「内网节点」合并为单一一级入口 **「节点管理」（`/nodes`）**；访问旧路由 `/servers` 或 `/clients` 时平滑跳转到 `/nodes`（并自动选中对应的「含入站入口」或「纯出站节点」筛选胶囊）。
   - 7 国语言字典（`zh-CN`、`en`、`de`、`id`、`th`、`vi`、`ar`）同步补齐所有对等节点、正向真转发、多跳中转与逐跳状态词条。
2. **节点管理列表与居中编辑弹窗（`NodesView` + `NodeEditorModal`）**：
   - 列表列结构：`节点名称 / ID`、`在线状态`、`入站隧道协议栈`（无入站监听的节点显示低调中性标签 `纯出站节点`）、`实时负载 / 网速`、`参与路由数`（入 / 中转 / 出）、`配置同步`、`操作`。
   - 新建/编辑节点统一采用视口正中央 `Modal`（`size="lg"`）：
     - 顶部基础字段：节点名称、运行模式（在线受控 / 脱机独立）；
     - `Checkbox` 开关：**「开启入站抗审查隧道监听（允许其它节点主动连接本节点）」**；
       - 未勾选时：无需填写任何公网 IP、端口或证书密钥，一键即可创建轻量对等节点（如家宽 NAS、国内纯发起端入口机）；
       - 勾选后：展开熟悉的「节点默认可达地址 + 多协议监听栈（VLESS-REALITY / TLS / XHTTP / Hysteria2 / Tsubasa）」配置面板。
3. **端口转发路径编排弹窗（`ProxiesView` 居中 `Modal`）**：
   - 列表新增清晰的**路径与模式徽章**：例如 `正向真转发` / `多跳中转 (2跳)` / `反向穿透`，路径列直观显示 `入口 A ──> 中转 B ──> 出口 C`（或反向穿透图标提示）。
   - 新建/编辑转发规则居中 `Modal`（`size="md"`）：
     - **入口节点（本地监听端）** + 监听地址 `listen_host:listen_port` + 传输协议 `TCP / UDP`；
     - **中转跳板链（可选）**：点击 `+ 添加中转节点` 可按序插入 `1..=3` 个中转节点，支持上移/下移/移除；
     - **出口节点（目标访问端）** + 远端目标地址 `target_host:target_port`；
     - **逐跳建连策略条**：每一跳 `(节点 X → 节点 Y)` 自动显示推荐建连方式（如 `X 主动连 Y · Tsubasa` 或 `Y 主动回连 X · REALITY`），高级选项可单独指定该跳使用的协议入口、连接地址或强制 `正向拨号 / 反向回连`；
     - 并发连接池 `Pool 1..32`、TCP 多路复用（`关闭 / smux / yamux / h2mux`）与带宽限速配置保持一致。
4. **对等网络拓扑画布（`TopologyView` / `TopologyCanvas`）**：
   - 升级布局算法 `buildTopologyLayout` 为**有向分层 DAG 布局（Layered Peer Graph）**：按节点在活跃转发路由中的实际层级（入口层 -> 中转层 -> 出口层，以及未关联独立节点区）自动分列排布，支持 2 列及 3+ 列多跳中转拓扑无交叉连线渲染！
   - 连线同时体现**流量流向**，双击节点/连线或右键上下文菜单打开居中 `DetailModal` 查看逐跳健康状态。
5. **UI 硬规则防线**：
   - 全程 **0 侧边抽屉**，所有新建、编辑、接入命令、节点详情、路由逐跳详情与二次确认 100% 使用居中 `Modal` / `DetailModal` / `AlertDialog`；
   - 所有弹窗底栏（`.overlay-foot`）、气泡确认（`.popconfirm-actions`）、表单提交栏（`.form-actions`）、移动端卡片操作栏（`.mobile-card-actions`）与横幅操作组（`.action-group-end`）严格锁定 `direction: ltr; justify-content: flex-end;` 物理右对齐（左次右主，按钮 `flex: 0 0 auto`）。

---

## 5. 约束与边界条件（Constraints & Edge Cases）

1. **防环路双重保障**：
   - 控制面保存 `Mapping` 时强制校验 `[ingress, ...hops]` 节点集合无重复且跳数 `<= MAX_ROUTE_HOPS (4)`；
   - 数据面 `PeerRouteHeader` 携带 `TTL`（上限 `8`），每经过一跳严格递减，`TTL == 0` 立即关闭流并记录告警。
2. **中转权限边界（防任意跳板滥用）**：
   - 节点收到 `PeerRouteHeader` 请求转发至 `next_binding_id` 或访问本地 `FinalTarget` 时，校验当前入站/出站 `binding_id` 与路由 `RouteID` 确实存在于主控下发给本节点的活跃 `Snapshot.mappings` 白名单中（或匹配该 `Mapping` 授权的 `FinalTarget`），防止被攻陷的单一边缘节点越权扫描未授权的其它内网节点任意端口！
3. **脱机独立模式（Offline Standalone）兼容**：
   - 脱机节点导出 `offline-state.json` 时，只要路径上各跳对应的监听端隧道参数已在主控就绪，即可完整导出其作为入口、中转或出口所需的 `Snapshot` 独立运行。
4. **纯 Rust 静态构建与零额外 C 依赖**：
   - 保持 `100%` 纯 Rust 实现，`x86_64-unknown-linux-musl` 静态编译零警告通过。

---

## 6. 留给实施阶段的工程细化项（Left to the Builder）

1. `peer_route.rs` 编解码器的具体字节缓冲池复用与单元测试用例拆分；
2. 正向连接池在空闲期与高并发突发期的连接回收阈值微调（参考现有 `STANDBY_HOT_WINDOW_MS` 与 `HY2_SOFT_STREAMS_PER_CONN`）；
3. `DashboardView` 三栏流向矩阵适配统一对等节点后的摘要卡片排版细节（左栏「活跃对等节点」、中栏「转发与中转路由」、右栏「协议栈与链路健康」或同等高信噪比布局）；
4. 拓扑多跳 DAG 分层算法在同节点既当某条规则入口又当另一条规则出口时的层级分配（按最长路径拓扑排序 / 带环回边平滑贝塞尔弧线绘制）。
