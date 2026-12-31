<div align="center">

<img src="frontend/public/favicon.svg" width="56" height="56" alt="Veilink" />

# Veilink

**纯 Rust 私有对等（Equal Peer）转发与内网穿透系统**

统一 Docker 镜像与单一可执行文件 · 内嵌 React 19 管理控制台 · 0-RTT 正向转发 · 1–4 跳无落地链式中转 · 双 NAT 桥接 · 反向内网穿透

<p align="center">
  <a href="https://aurorax-neo.github.io/veilink/"><img src="https://img.shields.io/static/v1?label=docs&message=official%20guide&labelColor=555555&color=0e7c86&style=flat-square" alt="docs" /></a>
  <a href="https://github.com/aurorax-neo/veilink/releases"><img src="https://img.shields.io/github/v/release/aurorax-neo/veilink?style=flat-square&label=release&labelColor=555555&color=5e6ad2" alt="release" /></a>
  <a href="https://github.com/aurorax-neo/veilink/stargazers"><img src="https://img.shields.io/github/stars/aurorax-neo/veilink?style=flat-square&label=stars&labelColor=555555&color=e6b450" alt="stars" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/static/v1?label=license&message=PolyForm-Noncommercial-1.0.0&labelColor=555555&color=7c8ba1&style=flat-square" alt="license" /></a>
  <br />
  <a href="https://aurorax-neo.github.io/veilink/#/architecture"><img src="https://img.shields.io/static/v1?label=control%20api&message=v1%20http%20%2B%20sse&labelColor=555555&color=16a97a&style=flat-square" alt="control api" /></a>
  <a href="https://github.com/aurorax-neo/veilink/pkgs/container/veilink"><img src="https://img.shields.io/static/v1?label=docker&message=amd64%20%2F%20arm64&labelColor=555555&color=2b90d9&style=flat-square" alt="docker" /></a>
  <a href="backend/Cargo.toml"><img src="https://img.shields.io/static/v1?label=built%20with&message=Rust%20%2B%20React%2019&labelColor=555555&color=38bdf8&style=flat-square" alt="built with" /></a>
</p>

[**官方文档站**](https://aurorax-neo.github.io/veilink/) · [60 秒快速启动](#60-秒快速启动) · [核心能力](#核心能力) · [从这里开始](#从这里开始) · [从源码构建](#从源码构建) · [许可证](#许可证与第三方组件)

</div>

---

## 简介

**Veilink** 是一套由 Web 集中编排、零外部代理内核依赖的**私有四层（TCP/UDP）加密中转与内网穿透系统**。它将所有数据面节点统一为能力对称的**对等节点（Equal Peer，`veilink node`）**，把「底层加密隧道的建连方向」与「上层业务流量的转发方向」彻底解耦。

只需部署**同一个多架构 Docker 镜像**（或单一纯 Rust 静态可执行文件），即可在内嵌的 React 19 控制台中可视化编排 **单跳 0-RTT 正向转发、1–4 跳异构协议无落地链式中转、双 NAT 无公网桥接** 与 **传统 FRP 反向穿透**，同时按需实时观测各节点的主机硬件配置、负载与网卡网速。

> [!NOTE]
> **安全边界**：Veilink 面向自有基础设施的私有授权四层端口中转与穿透，所有中转跳点与落地目标均由 Master 签发快照白名单严格钉死（`TTL <= 4`）。它**不是**三层虚拟网卡组网工具（不创建 TUN/TAP），**不是**开放式 SOCKS/HTTP 代理，也不承诺与外部第三方 Xray、mihomo、Hysteria2 或独立 Tsubasa CLI 直接混连。

---

## 核心能力

| 维度 | 说明 |
| :--- | :--- |
| **统一对等拓扑** | 同一 `veilink node` 进程可同时担任业务入口、零明文端口内存中继与出口拨号节点，统一覆盖正向转发、多跳链式、双 NAT 桥接与反向穿透 |
| **纯 Rust 协议栈** | 零 CGO 纯 Rust 原生实现 `VLESS + REALITY / TLS 1.3 / Vision / ML-DSA-65 / PQ-Enc`、`Hysteria2`（Chrome 158 PQ+ECH QUIC）、`Tsubasa v2`（SIMD `GF(256)` FEC）与 `XHTTP`（H1/H2/H3） |
| **异构 UDP 无损桥接** | 多跳路由在内存中零端口直通拼接，自动在 `VLESS / XHTTP` 的 `XUDP` 流帧与 `Hysteria2 / Tsubasa` 原生不可靠 `Datagram` 间无损互转 |
| **最小权限热下发** | 零本地 YAML/TOML 配置文件；Web 秒级热下发，服务端私钥（TLS / REALITY / ML-DSA-65 / VLESS 解密密钥）永不下发至拨号节点 |
| **内嵌控制台与按需遥测** | `rust-embed` 内嵌多跳 Peer DAG 拓扑工作台（7 语种含 RTL、深浅双主题）；打开页面唤醒 `2s` 实时主机遥测，关闭标签页自动零开销休眠 |
| **纯 HTTP 控制面与脱机运行** | 控制面全 HTTP JSON / SSE（标准 Nginx `proxy_pass` 即插即用，无需 `grpc_pass`）；支持导出 `offline-state.json` 在物理隔离网独立运行 |

---

## 从这里开始

完整架构图解、Nginx 生产反代模板、协议矩阵、CLI 全参数表、实机性能基准与排障手册均已托管于 **[Veilink 官方文档站](https://aurorax-neo.github.io/veilink/)**（支持中英双语、深浅主题与 `⌘K` 全文检索）：

| 我想了解 / 完成 | 文档入口 |
| :--- | :--- |
| 在 1 分钟内拉起 Master、认领唯一管理员并创建首条路由 | [60 秒快速启动](https://aurorax-neo.github.io/veilink/#/quickstart) |
| 理解 `master / node` 职责、四种转发拓扑与多跳白名单安全边界 | [对等架构与四种拓扑](https://aurorax-neo.github.io/veilink/#/architecture) |
| 配置跨公网 Nginx HTTPS 反代（`proxy_buffering off`）或内置原生 TLS | [生产管理入口与反代](https://aurorax-neo.github.io/veilink/#/production) |
| 选择 Host / Bridge 容器网络接入节点，或导出 `offline-state.json` 脱机部署 | [对等节点接入与脱机部署](https://aurorax-neo.github.io/veilink/#/nodes) |
| 查阅单节点 8 路 TCP+UDP 同端口并存协议栈、连接池与复用组合边界 | [协议栈与复用矩阵](https://aurorax-neo.github.io/veilink/#/protocols) |
| 查阅 `master`、`node`、`admin`、`keys` 与离线密钥工具全部 CLI 参数 | [CLI 子命令与参数参考](https://aurorax-neo.github.io/veilink/#/cli) |
| 查看 24 核实机 `14.45 Gbps` 吞吐基准与 `5%` 双向丢包弱网 FEC 实测表 | [实机性能与弱网基准](#实机性能基准) |
| 离线成套备份恢复、`v0.8.x -> v0.9.x` 零中断滚动升级与分层排障 | [生产运维、升级与排障](https://aurorax-neo.github.io/veilink/#/operations) |

### 实机性能基准

在 24 vCPU Linux `x86_64` 实机多进程串行压测中，单跳正向转发 8 并发流最高达 **`14.45 Gbps`**（`64B` RTT `p50 214.3 µs`，双节点稳态总内存 `~25.5 MiB`）；在 `30ms RTT + 5%` 双向随机丢包（单跳复合丢包 `9.75%`、双跳复合丢包 `18.55%`）弱网下，`Tsubasa v2` 开启 SIMD `GF(256)` FEC 后将单跳端到端 UDP 残余丢包率压降至 **`1.84%`**。完整 12 组拓扑与弱网实测表详见文档站 **[实机性能与弱网基准](https://aurorax-neo.github.io/veilink/#/benchmarks)**。

---

## 60 秒快速启动

```sh
# 1. 启动 Master 控制中心（自动修复 /data 权限、降权至 UID 65532 并生成一次性安装锁）
docker run -itd --restart unless-stopped --name veilink-master \
  -e TZ=Asia/Shanghai --network host \
  -v /opt/docker/veilink-master/data:/data \
  ghcr.io/aurorax-neo/veilink:latest master

# 2. 读取一次性初始化安全令牌（注册完成后自动销毁并永久锁定公开注册）
docker exec veilink-master /usr/local/bin/veilink admin show-install-secret
```

浏览器打开本机 `http://127.0.0.1:2545`（跨公网访问请先按[生产管理入口文档](https://aurorax-neo.github.io/veilink/#/production)配置 HTTPS）完成唯一管理员认领，随后在 `/nodes` 创建对等节点并复制「快捷接入」命令，在 `/proxies` 新建路由即可秒级热下发生效。

---

## 从源码构建

需 **Rust Stable (`>= 1.88`)** 与 **Node.js `22+`**：

```sh
(cd frontend && npm ci && npm test && npm run build)
rm -rf backend/internal/webui/dist/* && cp -R frontend/dist/. backend/internal/webui/dist/
(cd backend && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked && cargo build --release --locked)

# 可选：本地构建统一 Docker 镜像
docker build -f docker/Dockerfile -t veilink:local .
```

---

## 许可证与第三方组件

Veilink 原创代码与文档（另有声明者除外）采用 **[PolyForm-Noncommercial-1.0.0](LICENSE)**（PolyForm Noncommercial License 1.0.0，非商业用途许可）授权；分发源码、可执行二进制或容器镜像时须保留完整许可文本及 [NOTICE](NOTICE) 中的全部 `Required Notice:` 声明。

第三方开源组件保留各自原有版权与许可证；依赖许可核查、定制 `backend/vendor/h2`（`MIT`）补丁说明及上游 `AFK-in-RL/tsubasa` 署名归属详见 **[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)**。
