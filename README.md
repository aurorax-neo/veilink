<div align="center">

<img src="frontend/public/favicon.svg" width="56" height="56" alt="Veilink" />

# Veilink

**面向跨境专线中转与内网穿透的纯 Rust 私有抗审查对等（Peer）转发系统**

单文件静态二进制 · 内嵌 React 19 管理控制台 · 0-RTT 正向真转发 · 多跳无落地链式中转 · 双 NAT 桥接 · 原生反向穿透

<p align="center">
  <a href="https://github.com/aurorax-neo/veilink/releases"><img src="https://img.shields.io/github/v/release/aurorax-neo/veilink?style=flat-square&label=release&labelColor=555555&color=5e6ad2" alt="release" /></a>
  <a href="https://github.com/aurorax-neo/veilink/stargazers"><img src="https://img.shields.io/github/stars/aurorax-neo/veilink?style=flat-square&label=stars&labelColor=555555&color=e6b450" alt="stars" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/static/v1?label=license&message=PolyForm-Noncommercial-1.0.0&labelColor=555555&color=7c8ba1&style=flat-square" alt="license" /></a>
  <br />
  <a href="#架构与四种转发拓扑"><img src="https://img.shields.io/static/v1?label=control%20api&message=v1%20http%20%2B%20sse&labelColor=555555&color=16a97a&style=flat-square" alt="control api" /></a>
  <a href="https://github.com/aurorax-neo/veilink/pkgs/container/veilink"><img src="https://img.shields.io/static/v1?label=docker&message=amd64%20%2F%20arm64&labelColor=555555&color=2b90d9&style=flat-square" alt="docker" /></a>
  <a href="backend/Cargo.toml"><img src="https://img.shields.io/static/v1?label=built%20with&message=Rust%20%2B%20React%2019&labelColor=555555&color=38bdf8&style=flat-square" alt="built with" /></a>
</p>

[核心特性](#核心特性) · [架构与四种转发拓扑](#架构与四种转发拓扑) · [60 秒快速启动](#60-秒快速启动) · [对等节点接入](#对等节点接入veilink-node) · [抗审查协议栈与 CLI 参考](#抗审查协议栈与-cli-参考) · [实机性能基准](#实机性能基准) · [生产运维与升级](#生产运维与升级) · [故障排查](#故障排查)

</div>

---

## 简介

**Veilink** 是一套由 Web 集中编排、零外部代理内核依赖的**私有加密中转与内网穿透系统**。与传统将节点硬性割裂为 `Server / Client` 且仅支持单向反向回连的穿透工具不同，Veilink 将所有数据面节点统一为能力对称的**对等节点（Equal Peer，`veilink node`）**，将「底层抗审查隧道的建连方向」与「上层业务流量的转发方向」彻底解耦。

只需分发**同一个静态编译单文件二进制**（或统一多架构 Docker 镜像），即可在 Web 控制台中可视化编排 **单跳 0-RTT 正向真转发、最多 4 跳异构协议无落地链式中转、双 NAT 无公网桥接** 与 **传统 FRP 反向穿透**，同时在控制台实时观测各节点的主机硬件配置、CPU/内存负载与物理网卡网速。

> [!NOTE]
> **定位与安全边界**：Veilink 是面向自有基础设施的**私有授权四层（TCP/UDP）端口中转与内网穿透系统**，所有中转跳点与落地目标均由 Master 签发快照白名单严格钉死（防横向越权扫描）。它**不是**三层虚拟网卡组网工具（不创建 TUN/TAP 虚拟内网 IP），**不是**开放式正向代理（SOCKS/HTTP Proxy），也不承诺与外部第三方 Xray、mihomo、Hysteria2 或独立 Tsubasa CLI 客户端直接混连互通。

---

## 核心特性

- **统一对等节点（Equal Peer）与四种流量拓扑**：
  - 每个节点既可纯出站运行于 NAT/Bridge 环境，也可按需开启 `0–8` 路抗审查入站监听（支持同端口 `TCP REALITY :443` + `UDP Hysteria2 / Tsubasa :443` 并存），在同一进程内同时充当业务入口、无落地中间中继与出口节点。
- **零外部二进制的 100% 纯 Rust 抗审查协议栈**：
  - **VLESS + REALITY / TLS 1.3 + Vision**：支持 `xtls-rprx-vision` 无锁直通拼接（`RustlsSpliceStream::into_split`）、可选 `ML-DSA-65` 后量子证书签名扩展与 SpiderX/Y 爬虫回落伪装；
  - **VLESS PQ-Encryption**：内置 `mlkem768x25519plus`（`native` / `xorpub` / `random`）混合后量子内层加密与 0-RTT 会话票据恢复；
  - **Hysteria2（Chrome 158 PQ+ECH QUIC）**：纯 Rust 实现 `quinn::crypto::Session`，完整对齐 Chrome 158 QUIC v1 Initial 指纹（`0x11ec` `X25519MLKEM768`、GREASE ECH `0xfe0d`、ALPS `0x44cd`、纯 Rust Brotli 证书压缩 `0x001b` 与洗牌传输参数），支持 `TunnelBbr` / `TunnelBrutal` 与 Salamander UDP 混淆；
  - **Tsubasa v2 原生抗劣化 UDP**：1-RTT `X25519 + ML-KEM-768` 混合后量子握手（`quic` `1250B` Initial 伪装 + DNS `ProbeRelay` 回落，或 `obfs` 1-flight Cauchy KEM 升级），内置 `AVX2 / SSSE3 / NEON` 硬件加速的 `GF(256)` RREF 滑窗前向纠错（FEC）、`1–16` 多端口条带化调度与包长黑洞自适应分片规避；
  - **XHTTP（H1 / H2 / H3）**：覆盖 `packet-up`、`stream-up`、`stream-one`、`auto` 与上下行双入口分离；内置定制 `h2` 补丁严格对齐 Chromium `:method, :authority, :scheme, :path` 伪头顺序与 `PRIORITY` 帧。
- **零明文落地中继与原生 UDP Datagram 零队头阻塞桥接**：
  - 多跳路由在中间节点内存中直接流式桥接，无需在中间机暴露任何明文业务监听端口；`Hysteria2` 与 `Tsubasa` 跳采用原生不可靠 Datagram 承载 UDP 业务，并与 `VLESS / XHTTP` 跳上的 `XUDP` 自动无损互转。
- **单二进制内嵌控制台、纯 HTTP 控制面与脱机独立模式**：
  - `rust-embed` 单二进制内嵌 React 19 + TypeScript 控制台（支持多跳 Peer DAG 拓扑画布、7 语种含阿拉伯语 RTL、深浅双主题）；
  - 控制面全 HTTP REST / SSE（`/api/v1/stream`）与长轮询（`/api/control/*`），标准 Nginx `proxy_pass` 即插即用，无需 `grpc_pass`；
  - **按需主机遥测（Viewer-Gated Telemetry）**：打开控制台时自动唤醒节点以 `2s` 周期上报硬件配置、CPU/内存/磁盘与实时上下行网速，关闭页面后自动休眠零开销；
  - **Air-Gapped 脱机独立运行**：支持一键导出加密授权的 `offline-state.json`，节点无需连接 Master 即可在隔离网络独立承载单跳或多跳路由。

| 能力维度 | 传统反向穿透 (`frp` / `rathole`) | 手工拼装多跳代理 (`Xray` / `sing-box`) | **Veilink `v0.9.0`** |
| :--- | :--- | :--- | :--- |
| **建连与流量方向** | 仅支持 `Client -> Server` 反向穿透 | 支持正向/链式，但无内建集中编排 | **正向真转发 + 多跳链式 + 双 NAT 桥接 + 反向穿透全统一** |
| **抗审查协议指纹** | 普通 TLS / Noise，易被主动探测识别 | 完整抗审查协议，但需手写多端 JSON | **纯 Rust 原生 REALITY / Chrome 158 PQ QUIC / Tsubasa FEC / XHTTP MASP** |
| **配置与密钥分发** | 双端手动同步 TOML/INI | 每跳手工维护 UUID / 公私钥 / 端口 | **Web 集中编排，自动派生最小权限快照，服务端私钥永不下发** |
| **多跳中间节点安全** | 需逐跳开明文端口串联 | 可链式转发但缺少路由级目标钉死 | **内存零端口直通 + 路由后缀与 `FinalTarget` 全链路白名单校验** |
| **主机负载与拓扑可观测** | 仅基础连接计数 | 需额外部署探针面板 | **内置多跳 Peer DAG 拓扑工作台 + 按需零闲置开销实时主机遥测** |
| **交付与隔离部署** | 双二进制，无内嵌控制台 | 无中心控制台 | **单静态二进制内嵌 Web / 单 Docker 镜像 / 支持完全脱机独立运行** |

---

## 架构与四种转发拓扑

### 控制面与角色划分

同一可执行文件（及统一 Docker 镜像）通过子命令切换运行模式；只有 `master` 提供 Web 控制台与配置权威存储：

| 子命令 | 角色说明 | 推荐容器网络 |
| :--- | :--- | :--- |
| `veilink master` | 提供内嵌 Web 控制台、REST/SSE 管理 API 与节点控制面，可选运行内置对等节点（`default`） | `--network host` |
| `veilink node` | **统一对等节点（推荐）**：按 Web 下发快照动态启用 `0–8` 路入站隧道监听、本地业务入口端口、多跳内存转发或主动出站拨号 | 需监听入站/业务端口时用 `--network host`；纯出站拨号用默认 Bridge |
| `veilink server` / `client` | 向后兼容别名，底层运行同一对等节点引擎，100% 平滑兼容 `v0.8` 既有脚本与滚动升级 | 同上 |

### 四种业务转发拓扑

在 Web 控制台「转发与中转路由（`/proxies`）」中，可根据两端网络可达性自由选择四种拓扑（底层建连箭头与业务流量箭头独立解耦）：

```mermaid
flowchart LR
    subgraph Mode1["① 单跳 0-RTT 正向真转发 (Forward True Transit)"]
        direction LR
        V1["访问者"] -->|"本地业务端口"| A1["Peer A (入口节点)"]
        A1 ===|"A 主动拨号 B (0-RTT 携带目标)"| B1["Peer B (远端落地)"]
        B1 --> T1["目标服务"]
    end
```

```mermaid
flowchart LR
    subgraph Mode2["② 多跳无落地链式中转 (1~4 跳同构/异构协议混合)"]
        direction LR
        V2["访问者"] --> A2["Peer A (入口)"]
        A2 ===|"例如 REALITY"| B2["Peer B (中继 · 零明文端口)"]
        B2 ===|"例如 Hysteria2 / Tsubasa"| C2["Peer C (落地出口)"]
        C2 --> T2["目标服务"]
    end
```

```mermaid
flowchart LR
    subgraph Mode3["③ 双 NAT 无公网桥接 (Dual-NAT Relay Bridge)"]
        direction LR
        V3["访问者"] --> A3["Peer A (内网入口 · 无公网 IP)"]
        A3 ===|"A 主动拨号 B"| B3["Peer B (公网中继节点)"]
        C3["Peer C (内网出口 · 无公网 IP)"] ===|"C 主动拨号 B"| B3
        B3 -.->|"内存跨会话桥接"| C3
        C3 --> T3["内网目标服务"]
    end
```

```mermaid
flowchart LR
    subgraph Mode4["④ 传统反向内网穿透 (Reverse FRP Penetration)"]
        direction LR
        V4["访问者"] -->|"公网映射端口"| A4["Peer A (公网入口节点)"]
        B4["Peer B (内网节点 · 无公网 IP)"] ===|"B 主动拨号 A (预建连接池)"| A4
        A4 -.->|"反向复用流唤醒"| B4
        B4 --> T4["内网目标服务"]
    end
```

---

## 60 秒快速启动

### 1. 一行命令启动 Master 控制中心

```sh
docker pull ghcr.io/aurorax-neo/veilink:latest

docker run -itd --restart unless-stopped --name veilink-master \
  -e TZ=Asia/Shanghai \
  --network host \
  -v /opt/docker/veilink-master/data:/data \
  ghcr.io/aurorax-neo/veilink:latest master
```

容器启动时由 `docker-entrypoint.sh` 自动完成 `/data` 权限修复并降权至 `UID/GID 65532` 运行，同时自动启用**防访客抢注安装锁（Install Lock）**，生成一次性初始化安全令牌 `/data/.install_secret`（权限 `0600`）。

### 2. 获取一次性安全令牌并注册唯一管理员

```sh
docker exec veilink-master /usr/local/bin/veilink admin show-install-secret
# 也可直接查看容器启动横幅：docker logs veilink-master
```

默认情况下 Master 仅监听本机 `http://127.0.0.1:2545`（跨公网部署请先按[配置生产管理入口](#配置生产管理入口)配置 Nginx HTTPS 或内置 TLS）。打开浏览器进入首次安装向导，输入 `VLK-XXXX-XXXX-XXXX-XXXX` 安全令牌、管理员电子邮箱与高强度登录密码；注册完成后 `.install_secret` 自动销毁，公开注册入口永久锁定（返回 `403`）。

### 3. 在 Web 控制台编排节点与转发路由

1. **创建对等节点（`/nodes`）**：点击「新建节点」（名称默认自动生成随机 `UUIDv4`，可自定义备注名）：
   - **纯出站节点**（如国内拨号机或内网穿透客户端）：保持「开启入站隧道监听」未勾选，直接保存即可；
   - **可被连入的中转 / 落地 / 公网网关节点**：勾选「开启入站隧道监听」，配置 `1–8` 路协议（支持在弹窗内一键生成 X25519 / ML-DSA-65 / VLESS PQ-Enc / Tsubasa 密钥或自签 TLS 证书）及对外连接入口（`Connect Endpoints`）。
2. **一键复制接入命令**：在节点行点击「快捷接入」，填写 Master 外部可达 URL，直接复制自动生成的 Docker 或单二进制启动命令在目标机器执行。
3. **创建转发或中转路由（`/proxies`）**：点击「新建路由」，选择**正向真转发**、**反向穿透**或**多跳链式中转 / 双 NAT 桥接**，依次指定入口节点、中间跳（可选）、出口节点、监听端口、目标地址与连接池大小（`Pool 1–32`），保存后秒级热下发零重启生效。

---

## 配置生产管理入口

Master 与节点之间的控制面（`/api/control/*`）及管理面（`/api/v1/*`）均为纯 HTTP JSON / SSE 流量。生产环境按实际场景三选一：

### 方式一：Nginx 终止 HTTPS（推荐跨公网部署）

将以下 `server` 段加入 Nginx `http {}` 配置（替换域名与实际证书路径；首次开放公网前请确认防火墙或访问控制已就绪）：

```nginx
server {
    listen 8843 ssl;
    listen [::]:8843 ssl;
    http2 on;
    server_name panel.example.com;

    ssl_certificate     /etc/nginx/ssl/panel.example.com/fullchain.cer;
    ssl_certificate_key /etc/nginx/ssl/panel.example.com/private.key;

    if ($host != $server_name) {
        return 404;
    }

    location / {
        proxy_pass http://127.0.0.1:2545;
        client_max_body_size 1m;
        proxy_http_version 1.1;
        proxy_set_header Host $host:$server_port;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_read_timeout 60s;
        proxy_send_timeout 60s;
        proxy_buffering off;
    }
}
```

```sh
nginx -t && nginx -s reload
curl -fsS https://panel.example.com:8843/api/version
```

- **无需 `grpc_pass`**：控制面与管理面统一走标准 HTTP `proxy_pass`。
- **必须保留 `proxy_buffering off;` 与原始 `Host: $host:$server_port`**：确保 `/api/v1/stream`（Web 实时 SSE 事件与遥测流）和 `/api/control/events`（节点长轮询）零缓冲即时推送，同时通过服务端针对 Cookie 写请求的 `Sec-Fetch-Site` 与 `Origin/Host` CSRF 校验。
- **非回环反代信任**：若 Nginx 运行在独立 Bridge 容器而非 `127.0.0.1`，请在 Master 容器设置环境变量 `VEILINK_TRUSTED_PROXIES=<nginx容器IP>`。
- **端口职责分离**：该反代仅承载 Web 与控制面；业务入站隧道端口与映射监听端口须按协议（TCP/UDP）直通或四层透传。

### 方式二：Master 内置原生 HTTPS

将证书与私钥挂载至只读 `/config`（确保 `UID 65532` 可读），在 `master` 子命令后附加参数（设置会自动持久化至 SQLite）：

```sh
docker run -itd --restart unless-stopped --name veilink-master \
  -e TZ=Asia/Shanghai --network host \
  -v /opt/docker/veilink-master/config:/config:ro \
  -v /opt/docker/veilink-master/data:/data \
  ghcr.io/aurorax-neo/veilink:latest master \
  -listen-addr 0.0.0.0:2545 \
  -scheme https \
  -cert-file /config/cert.pem \
  -key-file /config/key.pem \
  -control-server-name panel.example.com
```

> 若使用私有自签 CA，请为 Master（含内置节点）及外部节点同时挂载 CA 并追加 `-control-ca /config/master-ca.pem`。已有 HTTPS 实例切回纯 HTTP 时，除 `-scheme http` 外需显式清空 `-control-server-name= -control-ca=`。

### 方式三：可信内网直接 HTTP

在纯隔离内网或 WireGuard/Tailscale 管理网内，可将 `-listen-addr` 设为内网 IP（如 `192.168.10.2:2545`），节点通过 `-master-addr 192.168.10.2:2545` 直连。HTTP 明文传输控制凭据，**严禁直接暴露于不可信公网**。

---

## 对等节点接入（`veilink node`）

在 Web 控制台 `/nodes` 创建节点后，推荐使用弹窗内「快捷接入」自动生成的命令。手工编写命令时，根据节点是否需要监听端口选择网络模式：

### 1. 承载入站隧道或本地业务入口的对等节点（Host 网络）

适用于：**公网落地机、中转中继机、本地正向转发入口机、公网反向穿透入口机**（需要动态绑定隧道入站端口或映射监听端口，使用 `--network host`，无需 `-p`）：

```sh
docker run -itd \
  --name veilink-node --restart unless-stopped --network host \
  -e TZ=Asia/Shanghai \
  -v /opt/docker/veilink-node/config:/config:ro \
  -v /opt/docker/veilink-node/data:/data \
  ghcr.io/aurorax-neo/veilink:latest node \
  -master-addr panel.example.com:8843 \
  -control-server-name panel.example.com \
  -node-id '<节点 ID>' \
  -enroll-token '<一次性或限时接入令牌>' \
  -state-dir /data/state
```

### 2. 纯出站拨号的内网节点（默认 Bridge 网络）

适用于：**仅作为反向穿透出口或双 NAT 桥接出口、不监听任何入站/映射入口端口的内网节点**（保持默认 Bridge 网络，不暴露宿主机网络命名空间；注意容器内 `127.0.0.1` 为容器自身，访问宿主机或局域网目标请填实际内网 IP）：

```sh
docker run -itd \
  --name veilink-edge --restart unless-stopped \
  -e TZ=Asia/Shanghai \
  -v /opt/docker/veilink-edge/config:/config:ro \
  -v /opt/docker/veilink-edge/data:/data \
  ghcr.io/aurorax-neo/veilink:latest node \
  -master-addr panel.example.com:8843 \
  -control-server-name panel.example.com \
  -node-id '<节点 ID>' \
  -enroll-token '<接入令牌>' \
  -state-dir /data/state
```

### 3. 脱机独立模式（Air-Gapped / 零控制面运行）

若目标环境无法访问 Master（或希望数据面节点在物理隔离环境中零控制面运行）：在控制台将节点模式设为「脱机独立」，配置好全部关联路由后点击「导出脱机配置」，将导出的 `offline-state.json` 挂载进节点即可独立运行：

```sh
veilink node \
  -master-addr 'offline' \
  -node-id '<节点 ID>' \
  -state-dir '/var/lib/veilink' \
  -offline-state '/etc/veilink/offline-state.json'
```

### 4. 首次注册后的令牌安全清理

节点首次使用 `-enroll-token` 连接 Master 成功后，会将独立长期节点凭据持久化至 `/data/state`。由于命令行参数会残留在 shell 历史与 `docker inspect` 中，生产环境建议在确认节点上线后：**保留 `/opt/docker/.../data` 目录**，删除容器并用去掉 `-enroll-token` 的命令重建，随后在控制台撤销接入令牌。

---

## 抗审查协议栈与 CLI 参考

### 1. 传输协议与安全组合矩阵

单台对等节点最多可同时启用 **8 路入站协议栈**（支持 TCP 与 UDP 共享同一端口号，例如 `REALITY TCP :443` + `Hysteria2 UDP :443` 或 `Tsubasa UDP :443–446`）。所有服务端私钥（TLS 私钥、REALITY 私钥、ML-DSA-65 种子、VLESS 解密材料）**仅保存在该入站节点快照中**，绝不下发至拨号对端。

| 协议栈 | 底层承载 | 核心特性与安全边界 |
| :--- | :--- | :--- |
| **VLESS + REALITY** | TCP | X25519 + ShortID 隐式认证与真实目标站回落；支持叠加 **Vision**（无锁 TLS 1.3 直通拼接）、**ML-DSA-65** 后量子证书扩展签名、**VLESS PQ-Encryption** 与 SpiderX/Y |
| **VLESS + TLS 1.3** | TCP | 标准 X.509 SAN 证书校验（客户端侧使用纯 Rust 浏览器指纹 TLS + Brotli `0x001b` 证书压缩）；可选叠加 **Vision** 与 **VLESS PQ-Encryption** |
| **VLESS + Plain** | TCP | 无外层 TLS，**强制要求启用 VLESS Encryption**（推荐 `mlkem768x25519plus`）；禁止启用 Vision |
| **XHTTP** | TCP / QUIC | 支持 `packet-up`、`stream-up`、`stream-one`、`auto` 及上下行双入口分离；覆盖 `HTTP/1.1`、`HTTP/2`（定制 Chromium `m,a,s,p` 伪头顺序与 `PRIORITY`）与 `HTTP/3`（Chrome 158 PQ+ECH QUIC），详参 [XHTTP 能力边界](backend/tests/deployment/xhttp-capability-matrix.md) |
| **Hysteria2** | UDP (QUIC) | 纯 Rust Chrome 158 PQ+ECH QUIC v1 Initial 指纹，HMAC-SHA256 绑定级 `/auth` 鉴权，支持 `TunnelBbr` / `TunnelBrutal` 拥塞控制、Salamander BLAKE2b 包混淆与**原生不可靠 QUIC Datagram 零队头阻塞 UDP 转发** |
| **Tsubasa v2** | UDP (`1–16` 端口) | 1-RTT `Argon2id + HKDF + X25519 + ML-KEM-768` 混合后量子隧道；支持 `quic`（`1250B` Initial + DNS `ProbeRelay` `<= 3x` 防放大回落）与 `obfs`（`plain`/`tls` + 1-flight Cauchy KEM 升级），内置 SIMD `GF(256)` 滑窗 FEC、多路径轮转、黑洞分片自动规避与**原生 Datagram UDP 转发** |

- **连接池（Pool `1–32`）与多路复用**：TCP 路由在 `VLESS` 上可选关闭 Mux（独立连接/热备池）或启用 `smux` / `yamux` / `h2mux`；`Hysteria2` 与 `Tsubasa v2` 原生内置多流无队头阻塞复用。
- **跨协议 UDP 自动桥接**：在多跳异构路由（如 `Peer A ──REALITY──> Peer B ──Hysteria2──> Peer C <──Tsubasa── Peer D`）中，节点自动在 `XUDP` 流帧与原生 `QUIC / Tsubasa Datagram` 之间完成无损协议转换。

### 2. CLI 子命令与参数速查

Veilink **不使用任何本地 YAML/TOML 业务配置文件**（拒绝 `-config` / `VEILINK_CONFIG`），所有隧道与路由策略均由 Master 集中签发。

<details>
<summary><b>展开查看完整 CLI 子命令与 Flags 参数表（<code>master</code> / <code>node</code> / <code>admin</code> / <code>keys</code> / 密钥工具）</b></summary>

#### `veilink master [flags]`

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `-listen-addr` | `127.0.0.1:2545` | Web 控制台、管理 API 与节点控制面监听地址（持久化至 SQLite） |
| `-scheme` | `http` | 监听协议：`http`（h2c/HTTP1.1）或 `https`（内置 TLS） |
| `-cert-file` / `-key-file` | 空 | `-scheme https` 时的服务端证书与私钥 PEM 路径 |
| `-database` | `/data/veilink.db` | SQLite 主数据库路径 |
| `-deployment-key` | `/data/veilink.key` | 主控数据库敏感凭据（AES-256-GCM）密封主密钥路径 |
| `-state-dir` | `/data/state` | 内置对等节点的默认运行状态目录 |
| `-control-server-name` | 空 | 内置节点校验 Master HTTPS 证书时使用的 SNI / SAN 名称 |
| `-control-ca` | 空 | 内置节点信任的私有 Master 控制面根证书 PEM 路径 |
| `-embedded-server-enabled` | `true` | 是否启用 Master 同进程内置对等节点（默认名称 `default`，首次默认端口 `8444`） |
| `-embedded-server-name` | `default` | 首次初始化时内置对等节点的显示名称 |
| `-embedded-server-address` | 空 | 首次初始化时内置对等节点的默认对外连接地址 |
| `-embedded-server-port` | `0`（自动 `8444`） | 首次初始化时内置对等节点的默认隧道端口 |
| `-embedded-server-state-dir` | 空（继承 `-state-dir`） | 内置对等节点独立状态目录 |

#### `veilink node [flags]`（兼容别名：`veilink server` / `veilink client`）

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `-master-addr` | 必填 | Master 控制面 `host:port`（脱机独立模式固定填 `offline`） |
| `-node-id` | 必填 | Web 控制台生成的节点唯一 ID |
| `-enroll-token` | 空 | 首次接入注册令牌（凭据落盘后可移除） |
| `-state-dir` | `/data/state` | 节点长期凭据与最后成功快照缓存目录 |
| `-control-server-name` | 空 | 开启控制面 HTTPS：指定校验 Master 证书的域名（留空则使用 HTTP 控制面） |
| `-control-ca` | 空 | Master 使用私有 CA 时指定的控制面根证书 PEM（仅作用于控制面，不影响业务隧道） |
| `-offline-state` | 空 | 脱机独立模式（或离线冷启动引导）快照文件路径或 Base64URL 字符串（同 `-bootstrap-state`） |

#### 运维与离线密钥生成子命令

| 命令 | 说明 |
| :--- | :--- |
| `veilink admin show-install-secret` | 读取未完成首次安装实例的一次性 `Install Secret` |
| `veilink admin reset-password [-email ...] [-password ...]` | 重置唯一管理员密码（可选更新邮箱），并立即吊销所有既有登录会话 |
| `veilink keys list \| create [name] \| revoke <id>` | 管理供自动化脚本调用管理 API 的编程式 `Bearer` API Key |
| `veilink x25519` / `veilink mldsa65` / `veilink vlessenc` | 离线生成 REALITY X25519 密钥对、ML-DSA-65 种子与公钥、VLESS 后量子加密配置对 |
| `veilink version` | 输出二进制编译版本号与 Git Commit 摘要 |

</details>

---

## 实机性能基准

以下数据在 Linux `x86_64` 实机（`Linux 7.0.0-48-generic`，24 vCPU Intel Xeon E5-2678 v3，静态 `x86_64-unknown-linux-musl` `--release --locked` LTO 单二进制）上采用独立多进程（`veilink master` + 2~4 个 `veilink node` 进程）与逐字节校验 C 压测器严格**串行**实测（全量 33 组常规组合 + 8 组弱网有损组合 `0` 字节错误通过）：

- **同机裸 TCP / UDP 直连物理基线**：单流 TCP `4,573.9 Mbps` · 8 流 TCP `36,691.0 Mbps` · `64B` RTT `p50 64.1 µs` · 无损 UDP `713.2 Mbps`

### 1. 代表性单跳与多跳拓扑实测吞吐、延迟与内存开销

| 拓扑架构 | 链路协议组合 | 节点进程数 | TCP 单流 | TCP 8 并发流 | 8 流每核效率 | `64B` RTT `p50` | 无损 UDP 吞吐 | 集群总稳态内存 |
| :--- | :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **单跳正向真转发** | `VLESS + REALITY (raw)` | 2 | **2.37 Gbps** | **13.83 Gbps** | 1.14 Gbps/core | 246.1 µs | 192.5 Mbps (`XUDP`) | 25.0 MiB |
| **单跳反向穿透** | `VLESS + REALITY (raw)` | 2 | **2.28 Gbps** | **13.52 Gbps** | 1.13 Gbps/core | 225.1 µs | 579.7 Mbps (`XUDP`) | 25.4 MiB |
| **单跳正向 0-RTT 直通** | `VLESS + TLS 1.3 + Vision` | 2 | **2.50 Gbps** | **14.19 Gbps** | **1.20 Gbps/core** | **214.3 µs** | — | 25.3 MiB |
| **单跳正向后量子加密** | `VLESS PQ-Enc (mlkem768 xorpub)` | 2 | **2.48 Gbps** | **14.45 Gbps** | 1.17 Gbps/core | 224.9 µs | — | 25.5 MiB |
| **单跳正向 / 反向** | `XHTTP (H2 + REALITY stream-one)` | 2 | 0.87–1.09 Gbps | **2.82–3.61 Gbps** | 400–478 Mbps/core | 237.6 µs | — | 38.4 MiB |
| **单跳正向 QUIC** | `Hysteria2 (Chrome 158 + Brutal 1G)` | 2 | 773.8 Mbps | **1.00 Gbps** | 273.9 Mbps/core | 295.3 µs | **199.7 Mbps** (`Dgram`) | 30.1 MiB |
| **单跳正向抗劣化 UDP** | `Tsubasa v2 (quic, GF256 FEC=on)` | 2 | 411.3 Mbps | 358.8 Mbps | 60.1 Mbps/core | 279.7 µs | **233.2 Mbps** (`Dgram`) | 26.1 MiB\* |
| **双跳无落地链式正向** | `A ──REALITY──> B ──REALITY──> C` | 3 | **1.91 Gbps** | **9.32 Gbps** | 663.1 Mbps/core | 312.3 µs | 150.4 Mbps (`XUDP`) | 38.7 MiB |
| **双跳无落地链式正向** | `A ──PQ-Enc──> B ──PQ-Enc──> C` | 3 | **1.93 Gbps** | **9.84 Gbps** | 698.9 Mbps/core | 317.6 µs | — | 39.2 MiB |
| **双跳异构链式正向** | `A ──REALITY──> B ──Hysteria2──> C` | 3 | 696.5 Mbps | 756.6 Mbps | 185.0 Mbps/core | 356.1 µs | **161.0 Mbps** (`混合`) | 42.4 MiB |
| **双 NAT 无公网桥接** | `A ──REALITY──> B <──REALITY── C` | 3 | 652.2 Mbps | **4.14 Gbps** | 410.7 Mbps/core | 318.5 µs | 184.5 Mbps (`XUDP`) | 44.1 MiB |
| **三跳四节点异构中转** | `A ──REALITY──> B ──Hy2──> C <──Tsubasa── D` | **4** | **388.9 Mbps** | **345.4 Mbps** | 46.7 Mbps/core | 485.3 µs | **153.7 Mbps** (`3跳混合`) | **58.4 MiB** |

> \*注：`Tsubasa v2` 在首次密钥派生阶段会按设计申请每节点 `64 MiB` 的一次性 `Argon2id` KDF 硬化内存，派生完成后立即释放，双节点稳态常驻内存合计仅 `26.1 MiB`（单节点 `~13 MiB`）。

### 2. 恶劣跨境弱网有损实测（`tc netem` `30ms RTT + 5%` 双向随机丢包）

在底层 UDP 链路上注入双向各 `15ms` 延迟与 `5%` 随机丢包（单跳往返复合路径丢包率 `~9.75%`，双跳 4 段有损链路复合丢包率 `~18.55%`）：

| 拓扑与协议组合 | 理论复合路径丢包 | 单流 TCP 实测有效吞吐 | `20 Mbps` 实时 UDP 实到速率 | 端到端 UDP 残余丢包率 |
| :--- | :---: | ---: | ---: | ---: |
| 单跳正向 `Hysteria2 (TunnelBbr)` | `9.75%` | **183.1 Mbps** | 17.53 Mbps | `12.46%` |
| 单跳反向 `Hysteria2 (TunnelBbr)` | `9.75%` | **176.8 Mbps** | 18.05 Mbps | `9.85%` |
| 单跳正向 `Tsubasa v2 (quic, GF256 FEC=on)` | `9.75%` | **159.8 Mbps** | **19.66 Mbps** | **`1.84%`（FEC 消除 >80% 丢包）** |
| 双跳链式 `Hysteria2 -> Hysteria2` | `18.55%` | **97.4 Mbps** | 16.18 Mbps | `19.20%` |
| 双跳链式 `Tsubasa -> Tsubasa (FEC=on)` | `18.55%` | **113.1 Mbps** | **19.27 Mbps** | **`3.76%`（逐跳 FEC 压降 5 倍）** |
| 双 NAT 桥接 `Hysteria2 -> B <- Tsubasa (FEC=on)` | `18.55%` | **99.0 Mbps** | **17.73 Mbps** | `11.47%` |

---

## 生产运维与升级

### 1. 状态信号语义与映射带宽限速

| 观测信号 | 代表的确切含义 | **不代表**的含义 |
| :--- | :--- | :--- |
| Master `/healthz` 返回 `200` | 管理进程与 SQLite 响应正常 | 数据面隧道已连通或目标服务可达 |
| 节点容器 Docker `healthy` | 容器内 `veilink node`（或 `server`/`client`）PID 1 存活 | 节点已完成控制面认证或配置应用成功 |
| 配置状态「已同步」 | 节点已确认应用最新期望修订（`applied == desired`） | 远端目标业务端口本身无故障 |
| 路由链路「已连通」 | 该跳两端对等节点隧道握手/会话池已就绪（脱机跳为已导出最新修订） | 已完成端到端应用层业务探针校验 |

- **映射带宽限速（令牌桶双向独立限速）**：Web 表单「带宽上限（Mbps）」支持 `0`（不限速）或 `0.001–100000`（API 字段 `bandwidth_limit` 支持 `1Kbps–100Gbps`）；同一路由的所有连接与 Pool 通道共享该限额，修改后实时热生效、不断开存量连接。仅统计业务净荷（不含外层 TLS/QUIC/FEC 开销）。
- **空闲保活**：业务 TCP 连接默认启用 OS TCP Keepalive（空闲 `60s`、探测间隔 `60s`、重试 `3` 次），握手与单次阻塞写保护期限为 `15s`（不影响长连接空闲存活寿命）。

### 2. 离线成套备份与隔离恢复

使用仓库提供的零依赖校验备份脚本 [tools/backup-master.sh](tools/backup-master.sh)（需宿主机 Python 3；**必须先停机离线备份**，目标路径必须是尚不存在的新目录，Master 数据库、`veilink.key` 与内置节点 `state` 必须成套保存）：

```sh
# 备份 Master
docker stop veilink-master
mkdir -p /opt/docker/veilink-master/backups
tools/backup-master.sh backup master \
  /opt/docker/veilink-master/data \
  /opt/docker/veilink-master/backups/$(date +%Y%m%d-%H%M%S)
docker start veilink-master

# 备份独立对等节点
docker stop veilink-node
mkdir -p /opt/docker/veilink-node/backups
tools/backup-master.sh backup node \
  /opt/docker/veilink-node/data \
  /opt/docker/veilink-node/backups/$(date +%Y%m%d-%H%M%S)
docker start veilink-node
```

恢复时校验 `manifest.json` 与 SHA-256 清单，恢复至**全新的隔离目录**验证无误后再切换挂载（严禁新旧两个 Master 同时对同一套节点提供写服务）：

```sh
tools/backup-master.sh restore master \
  /opt/docker/veilink-master/backups/20261231-010000 \
  /opt/docker/veilink-master/recovery-data
```

### 3. 从 `v0.8.x` 平滑滚动升级至 `v0.9.0`

- **完全支持「先升 Master、后逐台滚动升节点」**：
  - Master 升级至 `v0.9.0` 后，尚未升级的 `v0.8.x` `server` / `client` 节点拉取配置时会自动收到严格向后兼容的 `v0.8` 投影快照（保留既有单跳反向穿透业务零中断）；
  - 当旧节点原地替换镜像为 `v0.9.0`（即使保持原有 `server` 或 `client` 启动子命令无需改脚本），首次连入 Master 通过凭据认证后会自动提权为完整对等节点能力（`peer_capable`），立即解锁**正向真转发、多跳链式中转、双 NAT 桥接与实时主机遥测**；
  - 既有 `v0.8` 脱机节点在未绑定 `0.9` 新路由前继续导出 `v0.8` 兼容快照；一旦将其加入任何正向或多跳路由并重新导出，系统将自动升级为 `v0.9` `veilink node` 对等快照。

<details>
<summary><b>查看早期历史版本（<code>v0.4.x</code> / <code>v0.5.x</code> / <code>v0.7.x</code>）跨代升级说明</b></summary>

- **从 `v0.7.x` 升级至 `v0.8.0+`**：`Hysteria2` 在 `v0.8.0` 起将网关密码通过 HMAC-SHA256 绑定进 `/auth` 握手头以支持即时密码轮换吊销，使用 `Hysteria2` 的两端节点需同步升至 `>= v0.8.0`。
- **从 `v0.4.23` 及更早版本升级至 `v0.5.0+`**：节点、映射与长期凭据 100% 无损保留；Web 登录升级为唯一管理员邮箱 + 密码，升级启动后执行 `docker exec veilink-master /usr/local/bin/veilink admin show-install-secret` 获取一次性安全令牌完成管理员认领即可。
- **从 `v0.4.13`（早期 Go 版）升级至 Rust 版（`v0.4.14+`）**：SQLite Schema v1–v6 自动备份并事务迁移，`veilink.key`（AES-256-GCM）与节点 `state.json` 完全兼容；因控制面已由 gRPC 迁移至纯 HTTP `/api/control/*`，请将 Master 与节点二进制一并升级（Nginx 反代中旧的 `grpc_pass` 段落可直接移除）。

</details>

---

## 故障排查

请按 **「容器存活 → 控制面连通 → 快照修订同步 → 目标服务可达」** 顺序逐层定位，切勿以删库或关闭证书校验代替排障：

| 常见现象 | 排查要点与解决方案 |
| :--- | :--- |
| 容器启动返回 ID 后立即退出 | 执行 `docker logs veilink-master`（或节点容器）；确认角色子命令（`master` / `node`）写在所有 `-flag` 之前，检查监听端口是否被宿主机占用 |
| 远端浏览器打不开 `:2545` | Master 默认仅绑定 `127.0.0.1:2545`；跨机访问请配置 Nginx HTTPS 反代或修改 `-listen-addr` |
| Web 实时状态不更新或节点频繁重连 | 检查 Nginx 反代是否漏配 `proxy_buffering off;`、`proxy_http_version 1.1;` 或 `proxy_read_timeout 60s;` |
| 登录成功但保存配置报 `401 / 403` | 服务端对 Cookie 写操作强制执行 CSRF 源校验；确认 Nginx 保留了 `proxy_set_header Host $host:$server_port;` 与 `X-Forwarded-Proto $scheme;` |
| 路由提示「需升级节点（`upgrade_required`）」 | 该路由使用了 `v0.9.0` 正向转发或多跳中转特性，但路径上存在仍运行 `v0.8.x` 旧二进制的在线节点；升级该节点镜像后自动解除 |
| 路由「已同步 / 已连通」但业务不通 | ① 检查入口节点防火墙是否放行映射监听端口（TCP/UDP）；② 若出口节点运行在 Docker Bridge 模式，确认目标地址不是填了容器自身的 `127.0.0.1`；③ 核对目标服务协议（TCP vs UDP）与自身访问控制 |

---

## 开发与验证

### 仓库目录结构

| 路径 | 职责说明 |
| :--- | :--- |
| `backend/src/main.rs`、`cli.rs`、`config.rs` | 统一单二进制 CLI 入口、`master / node / server / client / admin / keys` 参数解析 |
| `backend/src/master.rs`、`control.rs`、`node.rs` | Master 服务生命周期、纯 HTTP 长轮询控制面、对等节点运行时与离线引导 |
| `backend/src/auth.rs`、`store.rs`、`httpapi.rs` | 防抢注安装锁、SQLite 状态机与多跳绑定拓扑生成、`v0.8` 兼容投影、REST + SSE API |
| `backend/src/sysmetrics.rs` | 跨平台（Linux / macOS）轻量级主机配置采集与观察者门控实时负载/网速遥测 |
| `backend/src/tunnel/mod.rs`、`peer_route.rs` | 统一对等隧道引擎、`PeerRouteHeader` 多跳路由封装、拓扑白名单鉴权与 `UdpFlowRegistry` |
| `backend/src/tunnel/reality*.rs`、`vision.rs`、`vless_enc.rs` | REALITY TLS 1.3、ML-DSA-65、无锁 Vision 拼接与 VLESS 后量子内层加密 |
| `backend/src/tunnel/quic_parrot.rs`、`quic_cc.rs`、`hysteria2.rs` | 纯 Rust Chrome 158 PQ+ECH QUIC TLS 引擎、`TunnelBbr / Brutal` 与 Hysteria2 协议栈 |
| `backend/src/tunnel/xhttp.rs`、`backend/vendor/h2` | XHTTP H1/H2/H3 传输引擎及 Chromium 伪头顺序（`m,a,s,p`）与 `PRIORITY` 定制 `h2` 补丁 |
| `backend/src/tunnel/tsubasa/` | 原生纯 Rust `Tsubasa v2` 协议栈（`crypto`、`fec` SIMD、`mimic_quic`、`obfs`、`path`、`stream`、`session`） |
| `frontend/` | React 19 + TypeScript + Vite 6 单页控制台（构建后同步至 `backend/internal/webui/dist/` 内嵌） |
| `tools/`、`scripts/` | 离线成套备份恢复工具（`backup-master.sh`）、部署引导脚本 |

### 本地构建与全量验证

构建环境要求：**Rust Stable (`>= 1.88`)** 与 **Node.js `22+`**。

```sh
# 1. 前端单元测试、类型检查、生产打包并同步至后端内嵌目录
(
  cd frontend &&
  npm ci &&
  npm test &&
  npm run build
)
rm -rf backend/internal/webui/dist/*
cp -R frontend/dist/. backend/internal/webui/dist/

# 2. 后端严格 Clippy 静态检查、全套单元测试与 Release 单二进制构建
(
  cd backend &&
  cargo clippy --locked --all-targets -- -D warnings &&
  cargo test --locked &&
  cargo build --release --locked
)

# 3. 格式与空白检查
git diff --check
```

补充工程与历史验证文档：

- [隧道协议矩阵与多跳覆盖说明](backend/tests/deployment/protocol-matrix.md)
- [XHTTP 能力边界与字段规范](backend/tests/deployment/xhttp-capability-matrix.md)
- [本地性能测试夹具与历史演进记录](backend/tests/perf/README.md)

---

## 许可证与第三方组件

Veilink 原创代码与文档（另有声明者除外）采用 **[PolyForm-Noncommercial-1.0.0](LICENSE)**（PolyForm Noncommercial License 1.0.0，非商业用途许可）授权；分发源码、可执行二进制或容器镜像时须保留完整许可文本及 [NOTICE](NOTICE) 中的全部 `Required Notice:` 声明。

第三方开源组件保留各自原有版权与许可证。直接依赖许可核查、未修改 `MPL-2.0` 组件（`webpki-roots`）的 Larger Work 合规说明、定制 `backend/vendor/h2`（`MIT`）补丁说明及上游 `AFK-in-RL/tsubasa` 署名归属详见 **[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)**。
