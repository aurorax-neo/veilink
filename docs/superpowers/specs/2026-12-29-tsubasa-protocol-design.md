# Veilink Tsubasa v2 协议支持与许可证迁移设计规范

**日期:** 2026-12-29  
**选定方案:** 方案 A（纯 Rust 单二进制原生实现 Tsubasa v2 UDP 协议栈）+ 许可方案 ②（仓库整体迁移为 `PolyForm-Noncommercial-1.0.0` 并保留上游署名）  
**上游参考:** `https://github.com/AFK-in-RL/tsubasa`（Tsubasa Wire Protocol v2 / Generation 312）  
**规则基准:** [AGENTS.md](../../../AGENTS.md)、[AGY_PROJECTS_FRONTEND_DESIGN_SUMMARY.md](/Users/wunk/code/前端设计规范总结/AGY_PROJECTS_FRONTEND_DESIGN_SUMMARY.md)

---

## 1. 背景与设计意图（Intent & Why）

Veilink 当前已内置两套反向隧道传输协议栈：
- **VLESS**（TCP / XHTTP + TLS / REALITY / ML-KEM-768 Post-Quantum Encryption / XTLS Vision）：擅长精细伪装成标准 TLS 1.3 / HTTP/2 / HTTP/3 流量，但底层受限于 TCP 或标准 QUIC 的队头阻塞与丢包重传延迟。
- **Hysteria2**（QUIC v1 + HTTP/3 `/auth` + BBR/Brutal）：改善了高带宽时延积链路吞吐，但外层仍是标准 QUIC v1 包头特征，面对针对特定包长黑洞（如 `wire >= 312` 字节丢弃）、单五元组 UDP 限速/阻断，或 `10%–25%` 突发丢包时缺乏前向纠错（FEC）与多路径热切换能力。

引入 **Tsubasa v2** 旨在补齐恶劣跨境与受干扰 UDP 链路下的高可用反向穿透能力：
1. **GF(256) 前向纠错与条带化可靠流（Striped FEC + Reliable 0-RTT Streams）**：在 `10%–20%` 随机/突发丢包下无需等待完整 RTT 重传即可原地恢复丢失分片，直接承载 Veilink 控制信道、反向 TCP 映射流与 UDP 映射数据报。
2. **双形态外层伪装（`obfs` 与 `quic`）**：
   - `obfs` 模式：全包或 `Cap312` 8 字节短包头 AES-256-CTR 掩码（支持纯随机前缀 `plain` 与 TLS Application Data 记录头 `tls`），消除一切固定会话字节与包号特征。
   - `quic` 模式：复刻 Chrome QUIC v1 Initial 双包握手（内嵌 TLS 1.3 `X25519MLKEM768` `0x11ec` 混合后量子密钥共享与外层 `encrypted_client_hello` 载荷），1-RTT 完成抗量子双向认证；后续数据包采用标准 QUIC Short Header 掩码；未通过认证的主动探测流量按 RFC 9000 §8.1 `<= 3x` 防放大上限透明转发至真实 HTTP/3 站点（`ProbeRelay`）。
3. **多端口/多路径并发（`1..16` Flows）与包长黑洞自动规避**：支持网关连续多 UDP 端口监听、单向时延/丢包率路径打分与老化换流，并通过 `PROBEREQ` / `PROBE` 自动探测链路 MTU 与中间盒丢包尺寸区间，动态填充或切分报文。

---

## 2. 目标、非目标与反目标（Goals, Non-Goals & Anti-Goals）

### 2.1 本期目标（Phase 1 Goals）
1. **许可证合规迁移**：将 Veilink 仓库许可证由 `GPL-3.0-or-later` 完整迁移至 **`PolyForm-Noncommercial-1.0.0`**，在根目录 [LICENSE](../../../LICENSE)、[NOTICE](../../../NOTICE)、[THIRD_PARTY_NOTICES.md](../../../THIRD_PARTY_NOTICES.md)、[README.md](../../../README.md)、[Cargo.toml](../../../backend/Cargo.toml) 及 Web 控制台 `/about` 页面（覆盖全部 7 语种）完整保留上游 `Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)` 声明。
2. **纯 Rust 单二进制原生协议栈**：在 `backend/src/tunnel/tsubasa/` 下实现完整的 Tsubasa v2 UDP 协议栈，零外部二进制、零 CGO 依赖，兼容现有 5 平台静态交叉编译流水线（Linux amd64/arm64、macOS arm64/amd64、Windows amd64）。
3. **与 Veilink 反向隧道架构深度融合**：
   - 支持单网关多协议共存（例如同一公网网关同时开启 `TCP :443 VLESS+REALITY` 与 `UDP :443 Tsubasa (look=quic)`）；
   - 支持 TCP 端口映射（直连反向流、`smux` / `yamux` / `h2mux` 多路复用、连接池、单映射 `BandwidthLimiter`）与 UDP 端口映射（4,096 会话上限 NAT 路由表、60s 空闲回收、分片重组）；
   - 支持在线 Hub 实时配置下发、脱机独立节点配置导出、密码轮换/解绑即时踢下线、双向流量统计与链路状态上报。
4. **Web 控制台原生支持**：在居中弹窗 [NodeEditorModal.tsx](../../../frontend/src/components/NodeEditorModal.tsx)、节点/映射协议徽章、独立网络拓扑页 [TopologyView.tsx](../../../frontend/src/views/TopologyView.tsx) 协议筛选器、密钥生成接口 `/api/v1/nodes/generate` 及 `/about` 页面完成完整接入。

### 2.2 本期非目标（Phase 1 Non-Goals，明确延后至 Phase 2）
- **Fake-TCP 原始套接字传输（`faketcp` + `CAP_NET_ADMIN` + `nftables` / Windows `WinDivert`）**：需要特权原始套接字、改写宿主机防火墙及 Windows 内核驱动签名，破坏 Veilink 非特权容器/单二进制即开即用特性，Phase 1 不引入。
- **Tsubasa P2P Mesh / OS TUN 虚拟网卡（上游 `PROTOCOL.md §10` / `tsubasa-tun`）**：Veilink 定位于中心编排/脱机导出的无虚拟网卡反向端口映射网关，不创建宿主机 TUN 设备。
- **Tsubasa 多跳级联中继帧（`CapCarry` / `CapHops` / `tsubasa-middle`）**：Phase 1 聚焦 Veilink 内网节点至公网网关的直连多路径反向隧道。

### 2.3 反目标（Anti-Goals：即使功能跑通也视为失败的红线）
- **严禁任何侧边抽屉或滑出面板**：严格遵守 [AGENTS.md](../../../AGENTS.md) 第一条与第二条，严禁为 Tsubasa 高级参数或状态检视新增任何 `Drawer` / Slide-over；所有表单与详情统一使用居中 `Modal` / `DetailModal`，底栏按钮一律右对齐（`justify-content: flex-end`），表单布尔项一律使用 `Checkbox` 而非 `Switch`。
- **严禁 Argon2id 阻塞异步线程或引发多客户端内存放大 DoS**：Tsubasa 的 Argon2id 参数为 `64 MiB / pass=3 / lanes=4`；严禁在 Tokio 工作线程直接同步计算，也严禁为同一网关下的 $N$ 个绑定重复跑 $N$ 次 `64 MiB` Argon2id。
- **严禁在未验证探测源地址上产生 `> 3x` UDP 反射放大**：`look: "quic"` 的 `ProbeRelay` 在远端真实站点 DCID（`>= 8B`）完成源地址验证前，发往探测源的字节数严格不得超过收到字节数的 `3` 倍。
- **严禁在 AEAD 验签前推进重放窗口，或在第 0 密钥阶段（Phase 0）放行任何业务帧**：Phase 0 仅允许处理 `ML-KEM-768` 后量子升级片段，未完成 PQ 升级前严禁承载任何 `STREAM` / `DATA` 帧。
- **严禁破坏存量 `v0.7.x` / `v0.8.x` 节点的混合版本兼容性**：未配置 Tsubasa 的网关/节点快照序列化时不得输出多余 JSON 字段触发旧版 `#[serde(deny_unknown_fields)]` 报错。

---

## 3. 架构约束与混合版本兼容设计

1. **零 CGO 与依赖最小化**：
   - 复用 `backend/Cargo.toml` 现有纯 Rust 密码学与网络库：`aes`、`aes-gcm`、`ctr`、`hkdf`、`hmac`、`sha2`、`ml-kem = "0.3"`、`x25519-dalek`、`subtle`、`rand`、`socket2`、`tokio`、`parking_lot`。
   - **唯一新增 Rust 依赖**：`argon2 = "0.5"`（RustCrypto 官方纯 Rust 实现，许可证 `MIT OR Apache-2.0`，无 C 依赖）。
2. **`#[serde(deny_unknown_fields)]` 向后兼容保障**：
   - [backend/src/model.rs](../../../backend/src/model.rs) 中的 `LocalTLS` 带有 `#[serde(deny_unknown_fields)]`。
   - 新增字段必须声明为：
     ```rust
     #[serde(default, skip_serializing_if = "Tsubasa::is_default")]
     pub tsubasa: Tsubasa,
     ```
   - 当协议为 `vless` 或 `hysteria2` 时，`tsubasa.is_default()` 为 `true`，序列化 JSON 完全不出现 `"tsubasa"` 键；结合 `store.rs` 按客户端实际绑定的 `active_tids` 裁剪下发 `peer_node.tunnels` 的既有机制，升级后的主控/网关与未升级的 `v0.7.x` / `v0.8.x` VLESS/Hysteria2 节点可 100% 平滑共存。

---

## 4. 备选方案权衡与已定决策（Approaches Considered）

### 4.1 协议集成架构选型（用户已选定方案 A）
| 方案 | 核心思路 | 权衡结论 |
| :--- | :--- | :--- |
| **方案 A（已选定）**：纯 Rust 单二进制原生实现 | 在 `backend/src/tunnel/tsubasa/` 原生实现 Tsubasa v2 UDP 密码学、外层伪装、GF(256) FEC、条带化双向流与多路径引擎，直接对接 Veilink 反向流与 UDP NAT 路由 | **最优解**：保持单二进制零外部依赖、零进程间转发损耗，原生支持双向 0-RTT 反向流、热重载、流量精细统计与 5 平台静态编译 |
| **方案 B（已淘汰）**：外挂上游 Go `tsubasa` 子进程 | 主程序释放并拉起外部 Go 编译的 `tsubasa` 进程，通过本地回环端口转发 | 破坏单二进制交付与脱机配置导出模型，双进程内存翻倍，且多客户端凭证隔离、即时踢下线与单映射限速难以精确协同 |
| **方案 C（已淘汰）**：Go `c-archive` + Rust FFI 静态链接 | 将上游 Go 包编译为 C 静态库链入 Rust | 引入 CGO 与跨平台 C 工具链地狱，Go Runtime 与 Tokio Runtime 同进程共存带来线程调度与信号处理冲突 |

### 4.2 许可证兼容方案选型（用户已选定方案 ②）
- 上游 `AFK-in-RL/tsubasa` 采用 `PolyForm-Noncommercial-1.0.0`（允许任何非商业用途的阅读、修改、派生与分发，要求保留许可文本/链接及 `Required Notice:` 声明；与 `GPL-3.0-or-later` 禁止附加非商业限制的条款冲突）。
- 经核查，Veilink 全部历史提交均由项目唯一作者原创，所有 Rust / npm 第三方依赖均为宽松许可（`MIT` / `Apache-2.0` / `BSD-3-Clause` / `ISC` / `CC0-1.0`）或文件级弱传染 `MPL-2.0`（`webpki-roots`，MPL-2.0 §3.3 允许原封不动作为 Larger Work 组件组合分发）。
- **用户已明确决策采用方案 ②**：将 Veilink 整体迁移至 `PolyForm-Noncommercial-1.0.0`，并在根目录 `NOTICE` 与控制台 `/about` 页面显著保留上游署名与许可声明。

---

## 5. 许可证迁移与署名规范（License Migration Spec）

1. **[LICENSE](../../../LICENSE)**：
   - 替换为完整的 **PolyForm Noncommercial License 1.0.0** 官方原文（含 `<https://polyformproject.org/licenses/noncommercial/1.0.0>` 链接）。
2. **[NOTICE](../../../NOTICE)**：
   - 顶部严格按 PolyForm Noncommercial 1.0.0 §Notices 规范放置纯文本 `Required Notice:` 行（原样保留上游 `NOTICE` 内容）：
     ```text
     Required Notice: Copyright 2026 Veilink Authors (https://github.com/aurorax-neo/veilink)
     Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)
     ```
   - 清理 `v0.4.14` 之前遗留的旧版 Go 模块描述，更新为当前纯 Rust 架构与 Tsubasa v2 协议移植来源说明。
3. **[THIRD_PARTY_NOTICES.md](../../../THIRD_PARTY_NOTICES.md)** 与 **[README.md](../../../README.md)**：
   - 将根项目许可表述由 `GPL-3.0-or-later` 更新为 `PolyForm-Noncommercial-1.0.0`；
   - 在 Rust 依赖表补充 `argon2`（`MIT OR Apache-2.0`）；
   - 在「协议参考与实现说明」章节正式登记 `AFK-in-RL/tsubasa`（`PolyForm-Noncommercial-1.0.0`）及其 `Required Notice`；
   - 更新合规章节，说明非商业分发义务与 `webpki-roots`（`MPL-2.0` 未修改依赖）在 Larger Work 下的源码获取说明。
4. **[backend/Cargo.toml](../../../backend/Cargo.toml)**：
   - `[package]` 新增 `license = "PolyForm-Noncommercial-1.0.0"`。
5. **构建与发布打包核验**：
   - 既有 [Dockerfile](../../../Dockerfile)、[Dockerfile.release](../../../Dockerfile.release)、[release.yml](../../../.github/workflows/release.yml) 与 [development-artifacts.yml](../../../.github/workflows/development-artifacts.yml) 已包含 `COPY / cp LICENSE NOTICE THIRD_PARTY_NOTICES.md`，无需改动打包路径即可确保所有二进制压缩包与容器镜像自动随附新许可证与 `Required Notice`。
6. **Web 控制台 `/about` 页（[AboutView.tsx](../../../frontend/src/views/AboutView.tsx) + [i18n.ts](../../../frontend/src/i18n.ts) 全部 7 语种）**：
   - `licenseName` 更新为 `'PolyForm-Noncommercial-1.0.0'`；
   - `licenseDesc` 更新为非商业开源许可说明（覆盖 `zh-CN`、`en`、`de`、`id`、`th`、`vi`、`ar`）；
   - 在许可证卡片内新增简洁的「协议致谢与必选声明（Required Notices）」列表块，等宽字体（`.mono.ltr-force`）原样展示 `Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)`。

---

## 6. 配置数据模型、多租户密钥派生与端口范围校验

### 6.1 `Tsubasa` 配置结构（`backend/src/model.rs` & `frontend/src/types.ts`）

```rust
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Tsubasa {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    /// 外层伪装模式："obfs"（AES-256-CTR 混淆）或 "quic"（Chrome QUIC v1 Initial 1-RTT 混合后量子伪装）。
    /// [Builder Call] 为空时：若 look_domain 非空则归一为 "quic"，否则归一为 "obfs"。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub look: String,
    /// 仅 look == "obfs" 时有效："" | "plain"（默认，5B 随机前缀）| "tls"（5B 0x17 0x03 0x03 记录头）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub obfs_prefix: String,
    /// look == "quic" 时必填：ClientHello SNI 伪装的目标 HTTP/3 域名（小写合法域名，不含端口，如 "cloudflare.com"）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub look_domain: String,
    /// 仅服务端保存（derive_client_tunnel 时清空）：未认证探测流量的 UDP 透明回源目标（"host:port"），
    /// 为空时默认回源 "<look_domain>:443"；填 "none" 时关闭外部 UDP 回源，对未认证探测静默丢弃（0 字节响应）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fallback_site: String,
    /// 连续 UDP 监听端口数量：0 或 1 表示仅监听单端口 listen_port；2..=16 表示监听连续区间
    /// [listen_port ..= listen_port + port_count - 1]，客户端对应连接 [ep.port ..= ep.port + port_count - 1]。
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub port_count: i64,
    /// 客户端并发 UDP 路径数（1..=16）；0 表示自动（port_count > 1 时取 min(port_count, 4)，单端口取 2）。
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub paths: i64,
    /// 是否启用 GF(256) 自适应前向纠错；None 默认启用（true）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fec: Option<bool>,
    /// 单会话发送速率上限（如 "200Mbps"），为空或 "0" 表示不限速（由拥塞控制自适应步进），复用 model::bandwidth_bytes 校验。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub max_rate: String,
}
```

- **`LocalTLS::effective_protocol()`**：
  - `protocol` 非空时直接返回 `&self.protocol`（新增合法值 `"tsubasa"`）；
  - 否则依次检查 `self.hysteria2.enabled()` -> `"hysteria2"`、`self.tsubasa.enabled()` -> `"tsubasa"`，默认 `"vless"`。
- **字段互斥与边界校验（`check_exclusive` / `check_protocol` / `validate_tunnel`）**：
  - `protocol == "tsubasa"` 时：
    - `tsubasa.password` 必填（去除首尾空白后 `1..=128` 字节）；
    - 严禁同时携带 `reality`、`hysteria2`、`xhttp`、`flow`（非空且非 `"none"`）、`encryption`/`decryption`、`cert_pem`/`key_pem`/`ca_pem` 或 `transport_security == "tls" | "plain"`（Tsubasa 自带 X25519 + ML-KEM-768 双向认证加密，无需 X.509 PEM 证书）；
    - `look == "quic"` 时：`look_domain` 必须为合法小写 DNS 域名（禁止纯 IP Literal，因浏览器 ECH + SNI 伪装要求域名），且 `obfs_prefix` 必须为空；`fallback_site` 为空、`"none"` 或合法 `"host:port"`（端口 `1..=65535`）；
    - `look == "obfs"`（或空且无 `look_domain`）时：`look_domain` 与 `fallback_site` 必须为空，`obfs_prefix` 仅允许 `"" | "plain" | "tls"`；
    - `port_count` 取值 `0..=16`（有效值 `eff_count = port_count.max(1)`），服务端要求 `listen_port + eff_count - 1 <= 65535`，且所有关联 `ConnectEndpoint` 要求 `ep.port + eff_count - 1 <= 65535`；
    - `paths` 取值 `0..=16`；`max_rate` 通过 `model::bandwidth_bytes` 校验（空或 `1Kbps..=100Gbps`）。
- **客户端派生与脱敏规则**：
  - `model::derive_client_tunnel`：拷贝 `server_tunnel.tsubasa`，但清空服务端专有字段 `res.tsubasa.fallback_site.clear()`；`validate_client_template` 拒绝客户端模板出现非空 `tsubasa.fallback_site`（与 `reality.dest` 完全对称）。
  - `model::public_peer_tunnel` 与 `httpapi::redact_tunnel`：清空 `t.tsubasa.password.clear()`，防止管理面未脱敏接口泄露主密码（与 `t.hysteria2.password.clear()` 完全对称）。
  - `POST /api/v1/nodes/generate`：支持 `kind: "tsubasa"`，生成 32 字节 CSPRNG `URL_SAFE_NO_PAD` 高熵密码返回 `{"password": "..."}`。

### 6.2 `[Builder Call]` 两阶段密钥派生（防内存 DoS + 多客户端密码学隔离）
为同时兼顾上游 Tsubasa 的离线抗暴力破解强度、网关百级客户端并发低内存占用，以及单客户端独立吊销能力，采用**两阶段密钥派生**：
1. **阶段一（网关级缓存 Base PSK）**：
   $$\text{base\_psk} = \text{Argon2id}(\text{password},\ \text{salt}=\texttt{"tsubasa-psk-v1\textbackslash0\textbackslash0"},\ t=3,\ m=65536\text{ KiB},\ p=4,\ \text{len}=32)$$
   - 在 `tokio::task::spawn_blocking` 中执行（限制全局并发度 `<= 2`），并以 `SHA-256(password)` 为键缓存在进程内 `Mutex<LruCache<32>>` 中。同一密码在热重载或多绑定扩展时**仅计算一次**，彻底杜绝主线程阻塞与 `64 MiB × N` 内存尖峰。
2. **阶段二（绑定级独立 Peer PSK）**：
   $$\text{peer\_psk} = \text{HKDF-Expand-SHA256}(\text{prk}=\text{base\_psk},\ \text{info}=\texttt{"veilink-tsubasa-binding-v1|"} \parallel \text{binding.uuid},\ \text{len}=32)$$
   - `binding.uuid` 为主控生成的密封 128-bit UUID，仅下发给所属网关与对应单个客户端节点。
   - 服务端为当前网关协议栈关联的全部活跃 `Binding` 构建多密钥环（`TsubasaKeyring`）：握手到达时通过 `PeekSID` / 多密钥验签在 1-RTT 握手阶段直接定位唯一归属的 `Binding`；同一网关下的客户端 A 无法伪造或解密客户端 B 的流量，解绑客户端 A 或轮换网关 `password` 时立即从密钥环移除并关闭其全部会话。

### 6.3 端口范围重叠校验（Port-Range Overlap Rules）
- `store::tunnel_transport_net(t)` 对 `t.tsubasa.enabled()` 返回 `"udp"`。
- 新增辅助函数 `tunnel_port_range(t: &LocalTLS) -> (i64, i64)`：对 Tsubasa 返回 `(t.listen_port, t.listen_port + t.tsubasa.effective_port_count() - 1)`，其余协议返回 `(t.listen_port, t.listen_port)`。
- 区间重叠判定：`a_start <= b_end && b_start <= a_end`。
- 在以下三处统一升级为区间重叠校验：
  1. `store.rs:check_same_gateway_tunnel_overlaps`：同一网关启用的两个 UDP 协议栈端口区间在重叠监听地址上不得相交；而 **TCP 协议栈（如 `TCP :443 VLESS+REALITY`）与 UDP Tsubasa 协议栈（如 `UDP :443..446 Tsubasa`）完全允许同端口共存**。
  2. `store.rs:validate_state`：网关上任何启用的 UDP 端口映射 `m.listen_port` 不得落入同网关任何启用 UDP 协议栈的 `(start..=end)` 区间内。
  3. 前端 `frontend/src/lib/nodePayload.ts` 与 `NodeEditorModal.tsx`：实时区间冲突告警与 TCP+UDP 同端口共存绿色提示。

---

## 7. Rust 后端协议栈架构（`backend/src/tunnel/tsubasa/`）

### 7.1 模块划分
```text
backend/src/tunnel/tsubasa/
├── mod.rs          # 对外暴露 ServerListener / ClientSession / TsubasaBidiStream / 配置构建与入口
├── crypto.rs       # Argon2id 缓存 + Binding HKDF、X25519 + ML-KEM-768 握手（2-step 与 1-RTT Hybrid）、
│                   # Phase 0->1 密钥升级、Cap312 8B 短头 24-bit 包号恢复、8128 包后置防重放滑窗
├── obfs.rs         # -obfs 外层混淆：prefix[5] (ModePlain/ModeTLS) + nonce[12] + AES-256-CTR 及 Cap312 短头掩码
├── mimic_quic.rs   # -look quic：Chrome TLS 1.3 ClientHello/ServerHello 模板（X25519MLKEM768 0x11ec + outer ECH）、
│                   # 1250B QUIC v1 Initial 双包组装/重传、Handshake 包头保护、Short-Header DataShaper、
│                   # CapBack 路径休眠唤醒，以及 RFC 9000 §8.1 <=3x 防放大 ProbeRelay 透明回源器
├── fec.rs          # GF(256) (本原多项式 0x11D) 算子、CapAlong 滑动窗口 SOURCE/REPAIR 编解码与高斯消元恢复
├── path.rs         # 1..16 多路径套接字管理（multiWire）、端口范围轮转、report(0x01) 单向时延/丢包率评分、
│                   # PROBEREQ/PROBE(0x04/0x05) MTU 与丢包包长黑洞探测及自动填充/切分规避、速率步进器 (Pacer)
├── stream.rs       # 条带化可靠双向 0-RTT 流引擎（客户端奇数流 ID、服务端偶数流 ID）：
│                   # OPEN/STREAM/FIN/RST/MAXDATA/BLOCKED/NACK/TALLY + 条带级 GF(256) 修复包、AsyncRead/AsyncWrite 实现
└── session.rs      # Veilink 反向隧道桥接：TsubasaServerSession / TsubasaClientSession、控制流与反向子信道分发、
                    # UDP 端口映射数据报分片/重组与 4096 上限 NAT 路由表、热重载平滑排水与踢下线
```

### 7.2 握手、后量子升级与外层伪装状态机

```mermaid
sequenceDiagram
    participant C as Veilink Client (Tsubasa)
    participant S as Veilink Gateway (UDP :port..port+k-1)
    participant H3 as Real HTTP/3 Site (ProbeRelay)

    alt look == "quic" (1-RTT Hybrid Post-Quantum)
        C->>S: 2x 1250B QUIC v1 Initial (SNI=look_domain, Share=ML-KEM-768 ek||ephC, ECH=nonce||GCM_init)
        alt 验证通过某个 Binding 的 peer_psk
            S->>C: QUIC Initial (ServerHello: ML-KEM ct||ephS) + Handshake (GCM_reply: sid, caps, spare_ports)
            Note over C,S: 立即派生并激活 Phase 1 (X25519 + ML-KEM-768) 会话密钥，销毁 Phase 0！
            C<<->>S: QUIC Short-Header DataShaper 掩码数据包 (Cap312 8B 短头 + AEAD)
        else 未认证主动探测 / 陌生访客
            S->>H3: ProbeRelay 建立独立 UDP 回源套接字透明转发
            H3-->>S: 真实站点 QUIC Initial / 证书响应
            S-->>C: 受 RFC 9000 §8.1 <= 3x 防放大约束回传（站点 >=8B DCID 验证后解除限流）
        end
    else look == "obfs" (AES-256-CTR 外层混淆)
        C->>S: ObfsWrap(0x00000000 | ephC[32] | nonce[12] | GCM_init(ts, ver=2, caps, kem_piece_0)) [128..280B 随机长度]
        alt 验证通过某个 Binding 的 peer_psk 且 |ts - now| <= 120s 且 ephC 未重放(240s TTL)
            S->>C: ObfsWrap(ephS[32] | nonce[12] | GCM_resp(ts, sid, ver=2, caps, kem_ct_piece_0)) [128..280B 随机长度]
            C<<->>S: Phase 0 仅交换剩余 KEM 帧(0x0E, GF(256) 冗余分片) -> 升级至 Phase 1 (bit 63 = 1)
            C<<->>S: Cap312 Short-Obfs 8B 掩码数据包（Phase 0 永久拒绝非 KEM 业务帧）
        else 认证失败 / 重放 / 时间戳超差
            Note over S: 0 字节静默丢弃（绝不返回错误包）
        end
    end
```

### 7.3 可靠条带流与 Veilink 反向隧道精准映射
Tsubasa 的 `stream` 层原生支持**两端对称 0-RTT 开流**（客户端打开奇数流 ID `1, 3, 5...`，服务端打开偶数流 ID `2, 4, 6...`，`OPEN` 帧携带目标地址并在同一 UDP 包内附带首帧 `STREAM` 载荷），与 Veilink 的 `Hysteria2` 桥接模型完全同构且无需 HTTP/3 额外帧开销：

1. **流拆分零锁优化**：在 [backend/src/tunnel/mod.rs](../../../backend/src/tunnel/mod.rs) 的 `split_box_stream` 中注册 `tsubasa::TsubasaBidiStream`，调用其原生无锁读写半部拆分 `into_split() -> (TsubasaRecvStream, TsubasaSendStream)`，避免退化为带互斥锁的 `tokio::io::split`。
2. **控制信道与心跳**：
   - 客户端建连成功后，主动打开流 `1`（目标地址 `"127.0.0.1:1"` / `PORT_CONTROL`），复用 Veilink 既有 `serve_established_session` / 客户端控制循环承载 `FRAME_PING` / `FRAME_PONG` 与直连流管理，纳入 `MAX_BINDING_SESSIONS (64)` 会话池管理。
3. **反向 TCP 端口映射（直连与多路复用）**：
   - 当公网访客连接网关上的 TCP 映射端口时：
     - **非 Mux 直连模式 / 反向子信道模式**：网关从 `tsubasa_sessions` 选取当前 `Binding` 最优活跃会话，直接由服务端打开一条**偶数 ID 反向流**（或复用 `ClientSubchannelDialer::Tsubasa` 打开 `PORT_APPLICATION` / `PORT_SING_MUX` 子信道），首包 0-RTT 携带目标 `target_host:target_port` 发往内网客户端，客户端收到后直连内网目标服务并双向转发，完整保留每条映射的 `BandwidthLimiter` 与字节统计。
4. **反向 UDP 端口映射**：
   - 复用与 `hysteria2.rs` 一致的 UDP 分片/重组协议头（`session_id: u32 | pkt_id: u16 | frag_id: u8 | frag_count: u8 | addr`）跑在 Tsubasa 的 FEC 保护数据报通道上：
   - 网关侧维护每映射最高 `4,096` 条目的 `peer_addr <-> udp_sid` NAT 表（`>= 1024` 条目时每秒扫描清理 `> 60s` 空闲条目），内网客户端侧为每个 `udp_sid` 维护本地 UDP Socket 回传响应，在丢包链路上享受 GF(256) `SOURCE`/`REPAIR` 前向纠错保护。
5. **多路径、包长规避与热重载生命周期**：
   - 服务端在 `[listen_port ..= listen_port + eff_count - 1]` 绑定 `1..=16` 个 UDP Socket（开启 `SO_REUSEADDR` 及加大内核收发缓冲区尽力设置 `2 MiB`），汇总至同一 `TsubasaServerEndpoint`。
   - 客户端按 `paths` 打开 `1..=16` 个独立本地 UDP Socket，分布投递至服务端端口区间；每 `250ms` 依据 `report (0x01)` 的单向时延变化与 128 包接收位图动态分配各路径发送权重，连续静默/高丢包路径自动换端口重连（旧 Socket 保留 `2s` `retiredFor` 排空在途包）。
   - 会话建立后异步触发非阻塞 `PROBEREQ / PROBE` 探测，若发现中间盒丢弃特定长度区间（如 `>= 312B` 或 `> 1320B`），发送器自动切换至切分 + 随机填充规避窗口。
   - 配置热重载时：若仅映射变更，保持底层 Tsubasa UDP 会话不断流；若监听端口区间、伪装模式、主密码变化或某 `Binding` 被移除/禁用，精准关闭受影响的会话或平滑重建 Listener。

---

## 8. Web 控制台前端交互与视觉规范

严格执行 [AGENTS.md](../../../AGENTS.md) 与 [AGY_PROJECTS_FRONTEND_DESIGN_SUMMARY.md](/Users/wunk/code/前端设计规范总结/AGY_PROJECTS_FRONTEND_DESIGN_SUMMARY.md) 全部硬性约束：

1. **居中网关编辑弹窗（[NodeEditorModal.tsx](../../../frontend/src/components/NodeEditorModal.tsx)）**：
   - 在协议栈标签页顶部的「传输协议」切换器（`Segmented`）中新增第三项：**`Tsubasa`**（与 `VLESS`、`Hysteria2` 并列）。
   - 选中 `Tsubasa` 时，在**同一居中弹窗 `.overlay-body` 内部**采用紧凑双列网格渲染配置区（绝无侧边抽屉，底栏操作按钮严格靠右 `justify-content: flex-end`）：

   ```text
   ┌─ 协议栈 #2: Tsubasa :443 ──────────────────────────────────────────────┐
   │ 传输协议:  [ VLESS ]  [ Hysteria2 ]  [ ● Tsubasa ]                     │
   │ 监听地址:  [ 0.0.0.0              ]   监听端口: [ 443    ]             │
   │ 连续端口数:[ 4  ] (UDP :443–446)      并发路径: [ 4      ] (1–16)      │
   │ 认证密码:  [ •••••••••••••••••••••••••••••••••••• ] [ ↻ 随机生成 ]     │
   │ 外层伪装:  [ ● QUIC 浏览器混合后量子伪装 ] [ AES-CTR 随机混淆 (Obfs) ] │
   │   ├─ (当选择 QUIC 时显示):                                             │
   │   │  伪装域名 (SNI): [ cloudflare.com      ]                           │
   │   │  探测回源地址:   [ 留空默认 <SNI>:443，填 none 静默丢弃 ]          │
   │   └─ (当选择 Obfs 时显示):                                             │
   │      包头前缀形态:   [ ● 纯随机字节 (plain) ] [ TLS 记录头 (tls) ]     │
   │ 传输增强与限速:                                                        │
   │   [✓] 启用前向纠错（GF(256) 自适应 FEC，抗 10%–20% 突发丢包）          │
   │   单会话速率上限 (可选): [ 例如 200Mbps，留空自适应 ]                  │
   │ ⓘ 与「#1 REALITY :443」共享端口 :443（UDP :443–446 与 TCP :443 可共存）│
   └────────────────────────────────────────────────────────────────────────┘
   ```

   - **表单细节规范**：
     - 布尔项「启用前向纠错」必须使用 `Checkbox`（严禁使用即时 `Switch`）；
     - 数字输入框（`监听端口`、`连续端口数`、`并发路径`）统一沿用全局 `wheel` 防误触保护，移动端 `<= 768px` 字号 `>= 16px`；
     - 切换至 `Tsubasa` 时不展示 PEM 证书上传区（避免用户误以为需要配置 TLS 证书）。
2. **协议标签与拓扑筛选（中性克制视觉）**：
   - 遵循单主色与协议标签中性原则（无 `--purple`）：
     - 网关列表 / 客户端列表 / 映射列表的协议胶囊展示 `Tsubasa` 主标签 + 次级特性胶囊（`QUIC` 或 `Obfs`、开启 FEC 时显示 `FEC`、多端口时显示 `:443-446`），全部使用 `tone="neutral"`。
   - [TopologyView.tsx](../../../frontend/src/views/TopologyView.tsx) 与 [topologyLayout.ts](../../../frontend/src/lib/topologyLayout.ts)：协议筛选下拉新增 `Tsubasa` 选项，连线与网关节点摘要正常聚合展示 `Tsubasa` 协议栈及多端口范围。
3. **国际化（7 语种全量同步）**：
   - 在 [i18n.ts](../../../frontend/src/i18n.ts) 为 `zh-CN`、`en`、`de`、`id`、`th`、`vi`、`ar`（含 RTL 逻辑属性与 `.ltr-force` 域名/端口/许可证强制 LTR 保护）补齐 Tsubasa 表单文案、拓扑筛选项与 `/about` 许可证声明。

---

## 9. 留给实现者的工程自由度（Left to the Builder）

以下内部实现细节由实现者在遵循上述线协议与架构约束的前提下自主择优决定：
1. **GF(256) 查表加速实现**：可采用 `exp/log` 双 256 字节表 + 4-bit 半字节乘法表（无需手写平台特定 `vaes` 汇编，保持 100% 安全 Rust 跨平台可移植，单核吞吐即可轻松超过 `2 Gbps`）。
2. **Chrome ClientHello 字节模板构造**：按上游 `internal/mimic/chrome.go` 的扩展顺序与 GREASE 槽位在 Rust 中构造确定性模板生成器，无需引入外部 C TLS 库。
3. **拥塞控制与 Pacer 内部状态机粒度**：基于 `report (0x01)` 的单向排队时延梯度（Delay-gradient / BBR-lite）与配置的 `max_rate` 令牌桶联合步进，具体时间轮/唤醒合并间隔（建议 `1ms–2ms` 批次发送）由实现者调优。
4. **内部模块私有类型命名与单元测试夹具组织**：只要对外 `backend/src/tunnel/tsubasa/mod.rs` 接口、`LocalTLS::tsubasa` JSON 结构与上述线格式不变，内部子模块辅助结构可按 Rust 所有权习惯微调。

---

## 10. 测试与丢包仿真验收矩阵（Verification Matrix）

1. **密码学与线格式确定性单元测试（`cargo test --lib`）**：
   - Argon2id KDF 向量测试（验证与上游 `salt = "tsubasa-psk-v1\0\0", t=3, m=64MiB, p=4` 输出 32 字节完全一致）+ 缓存命中与并发上限测试；
   - 两阶段 `Binding` `peer_psk` 隔离测试（不同 `binding.uuid` 互不可解，密码轮换立即失效）；
   - `obfs`（`plain` / `tls` / `Cap312` 短头）与 `mimic_quic`（Chrome ClientHello `X25519MLKEM768` + outer ECH 编解码、Handshake 包头保护、Short-Header DataShaper）往返与篡改静默丢弃测试；
   - `8128` 包滑动防重放窗口边界测试（乱序包通过、重复包拒绝、验签失败包绝不污染窗口、Phase 0 非 KEM 帧永久拒绝）；
   - GF(256) 矩阵求逆与滑动窗口/条带化丢包恢复测试。
2. **确定性恶劣网络 UDP 仿真集成测试（In-Process Lossy / Blackhole Proxy Harness）**：
   - 在测试进程内构建可编程 UDP 故障注入代理，验证完整 Veilink `Server <-> Client` 反向 TCP 映射（直连 + `smux`/`yamux`/`h2mux`）与反向 UDP 映射在以下场景全部无损跑通：
     - **场景 A（高丢包 + 乱序）**：双向注入 `15%` 随机/突发丢包 + `25ms` 乱序抖动，验证开启 `FEC` 时大块数据流与并发映射无断流完成校验；
     - **场景 B（包长黑洞规避）**：中间代理丢弃一切 `wire >= 312`（或 `700..=1100`）字节的 UDP 包，验证握手（`128..280B` / 分片）与 `PROBE` 自动探测规避后大数据块正常传输；
     - **场景 C（多端口路径故障切换）**：配置 `port_count = 4, paths = 4`，中途彻底阻断其中 2 个服务端端口，验证流量自动迁移至存活端口且已建立的反向 TCP 映射不断开；
     - **场景 D（主动探测防护与 `ProbeRelay` `<= 3x` 防放大）**：向 `look: "quic"` 监听端口发送随机垃圾包、篡改 ECH 包及标准 QUIC Initial 探测包（指向本地测试用 `quinn` HTTP/3 站点），验证未验证源地址回传字节严格 `<= 3x` 请求字节，且 `fallback_site = "none"` 时严格返回 `0` 字节；
     - **场景 E（单网关 TCP + UDP 同端口共存与热重载踢下线）**：同一网关同时启用 `TCP :port VLESS+REALITY` 与 `UDP :port..port+3 Tsubasa (look=quic)`，同时承载映射互不干扰；轮换 Tsubasa 密码或解绑客户端后既有会话在 `1s` 内被踢下线。
3. **前端与全分辨率真机浏览器验收**：
   - `frontend` 单元测试（`node --test tests/*.mjs`，含端口区间冲突校验、`Tsubasa` payload 构造与无抽屉/按钮靠右规范守卫）、`npm run typecheck`、`npm run build` 全绿；
   - 启动含 `Tsubasa` 多协议网关的真实后端，使用无头 Chromium 在桌面/笔记本/平板/移动端及 RTL（`ar`）与亮暗双主题下实测 `NodeEditorModal`（`Tsubasa` 创建/编辑/随机生成密码/端口范围共存提示）、`/servers` 协议胶囊、`/topology` 协议筛选与 `/about` 新许可证及 `Required Notice` 渲染，确保 `0` 横向溢出、`0` 侧边抽屉、按钮 100% 右对齐、`0` 控制台报错。
