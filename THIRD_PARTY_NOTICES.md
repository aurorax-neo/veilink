# 第三方组件与开源许可证声明

Veilink 原创代码及文档（另有声明者除外）采用 **PolyForm-Noncommercial-1.0.0**（PolyForm Noncommercial License 1.0.0，非商业用途许可，条款地址：<https://polyformproject.org/licenses/noncommercial/1.0.0>）。完整许可正文见 [LICENSE](LICENSE)，授权与必备声明（含 `Required Notice:` 行）见 [NOTICE](NOTICE)。第三方代码保持各自的版权、许可证与免责声明，不能用根许可证覆盖或删除。

本项目不运行 Xray、frp、mihomo 等外部代理内核二进制；后端自 `v0.4.14` 起已全部迁移至原生 Rust 实现（`backend/Cargo.toml`），零 CGO，不再包含或链接任何 Go 模块代码。

## 1. Rust 后端直接依赖许可核查

以下直接依赖来自 `backend/Cargo.toml`（精确锁定版本见 `backend/Cargo.lock`）。此表不替代上游完整法律文件，也不是所有传递依赖或发布镜像的完整清单。

| Crate 名称 | 用途 | 开源许可证 |
| :--- | :--- | :--- |
| `tokio`、`tokio-util`、`tokio-stream` | 异步运行时与 I/O 工具 | MIT |
| `axum`、`tower`、`http`、`http-body`、`http-body-util` | Web / API 与控制面 HTTP 路由处理 | MIT |
| `hyper`、`hyper-util` | HTTP/1.1 与 HTTP/2 客户端/服务端适配层 | MIT |
| `h2`（含 `backend/vendor/h2` 定制补丁） | HTTP/2 协议栈及 `h2mux`（定制 Chromium 伪头顺序与 `PRIORITY` 帧支持） | MIT |
| `brotli-decompressor`、`alloc-no-stdlib`、`alloc-stdlib` | TLS `compress_certificate` (`0x001b`) 纯 Rust Brotli 证书解压 | BSD-3-Clause |
| `rustls`、`tokio-rustls`、`hyper-rustls`、`rustls-pemfile`、`rustls-pki-types`、`ring` | TLS 1.2/1.3 协议栈、硬件加速 AEAD 与 PEM 解析 | Apache-2.0 OR ISC OR MIT |
| `webpki-roots` | Mozilla 根证书集 | MPL-2.0 |
| `quinn`、`quinn-proto` | QUIC 传输层与状态机实现（用于 Hysteria2 与 HTTP/3） | MIT OR Apache-2.0 |
| `rusqlite`（含 `bundled` SQLite） | SQLite 数据库存储驱动 | MIT（SQLite 核心为 Public Domain） |
| `x25519-dalek`、`ed25519-dalek` | X25519 密钥交换与 Ed25519 签名 | BSD-3-Clause |
| `ml-kem`、`fips204` | ML-KEM-768 与 ML-DSA-65 后量子密码算法 | Apache-2.0 OR MIT |
| `argon2` | Argon2id 密钥派生（用于 Tsubasa v2 密钥派生） | MIT OR Apache-2.0 |
| `aes`、`aes-gcm`、`chacha20poly1305`、`ctr`、`hkdf`、`hmac`、`sha2`、`blake2`、`subtle` | 对称加密、AEAD、摘要与常时间比较 | Apache-2.0 OR MIT |
| `blake3` | BLAKE3 哈希 | CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception |
| `p256`、`rcgen` | ECDSA P-256 与自签/CA 证书生成 | Apache-2.0 OR MIT |
| `yamux` | Yamux 多路复用协议实现 | MIT OR Apache-2.0 |
| `rust-embed` | 前端静态资源单二进制内嵌 | MIT |
| `serde`、`serde_json`、`uuid`、`url`、`regex`、`chrono`、`base64`、`hex` | 序列化、编码与通用基础库 | MIT OR Apache-2.0 |
| `libc`、`socket2`、`parking_lot`、`rand`、`anyhow`、`thiserror`、`tempfile` | 系统调用 FFI、套接字控制、并发原语与错误处理 | MIT OR Apache-2.0 |

## 2. 协议参考与实现说明

- **Tsubasa v2 协议实现**：Veilink 中的 Tsubasa v2 协议栈参照上游项目 `AFK-in-RL/tsubasa`（`PolyForm-Noncommercial-1.0.0`）的协议设计与线格式在纯 Rust 中独立编写，未嵌入 Go 二进制或 CGO 依赖。任何分发副本必须按 PolyForm Noncommercial 1.0.0 要求保留上游声明：`Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)`。
- **其他协议设计参考**：VLESS、REALITY、VLESS Encryption、Vision、XHTTP 的握手报文格式与状态机转换对照 `Xray-core`、`clash-rs`、`meow-rs`、`mihomo` 的协议规范在 Rust 中独立编写，未嵌入上述外部项目的二进制或 Go 源码。
- **多路复用与 QUIC**：`yamux` 直接使用对应开源 Rust crate；`h2` 基于上游 `hyperium/h2` (`MIT`) 在 `backend/vendor/h2` 中维护本地补丁以支持 Chromium `:method, :authority, :scheme, :path` 伪头序列化顺序与 `PRIORITY` 帧（保留上游原始 `LICENSE` 与版权声明）；`smux`、`PeerRouteHeader` 多跳路由封装与 `XUDP` 帧封装在 `backend/src/tunnel/` 中由纯 Rust 原生实现；Hysteria2 与 XHTTP-H3 基于 `quinn` QUIC 传输层与纯 Rust `ChromeQuicSession` TLS 1.3 引擎实现。

## 3. 前端依赖与参考资料

`frontend/` 是 React 19 + TypeScript 静态单页控制台，构建产物通过 `rust-embed` 内嵌进单个二进制，仅 Master 提供其静态资源服务。以下列出前端主要直接组件的开源许可索引（精确锁定版本见 `frontend/package-lock.json`）。

| 模块 | 用途 | 开源许可证 |
| :--- | :--- | :--- |
| `react`、`react-dom` | 前端 UI 渲染框架 | MIT |
| `lucide-react` | 矢量图标组件库 | ISC |
| `vite` | 前端构建打包工具（编译期） | MIT |
| `typescript` | 静态类型系统与编译器（编译期） | Apache-2.0 |
| `@vitejs/plugin-react` | React 编译与热更新插件（编译期） | MIT |
| `@vitejs/plugin-basic-ssl` | 本地开发 HTTPS 插件（编译期） | MIT |
| `@types/react`、`@types/react-dom` | React TypeScript 类型定义（编译期） | MIT |

`ref/frp-panel`（AGPL-3.0）仅作为架构参考，未引入其代码或界面资源。`ref/` 参考检出本身不是发布资源；从上游复制到正式源码目录或通过模块引用的代码仍属于第三方组件，不能用排除 `ref/` 打包来否认其许可义务。不要改写 `ref/` 或 vendor 内的第三方许可证。

## 4. 兼容性与分发义务

以下是工程合规说明，不是法律意见或兼容性保证；应按实际代码、分发方式和适用法律复核，必要时咨询专业人士。

1. **非商业许可边界与组件许可分开**：Veilink 自身源码与派生作品受 **PolyForm Noncommercial License 1.0.0** 约束，仅允许非商业用途（个人研究/测试或符合条款的非营利/教育/公共机构使用）。MIT、BSD-3-Clause、ISC、Apache-2.0、CC0-1.0 等宽松许可依赖可组合进本项目，但仍须保留其原有版权、许可副本与免责声明，不能把第三方依赖重新标成项目自己的 PolyForm 原创代码。
2. **未修改 `MPL-2.0` 组件（`webpki-roots`）与 Larger Work 规则**：`webpki-roots` 采用 `MPL-2.0`，本项目仅作为未修改的上游 crate 依赖链接进更大的作品（Larger Work）。根据 MPL-2.0 第 3.3 条，Larger Work 的整体（即 Veilink 的非 MPL 原创代码与组合可执行文件）可以按其他条款（此处为 `PolyForm-Noncommercial-1.0.0`）分发，前提是履行 MPL-2.0 对 Covered Software（`webpki-roots`）的源码获取告知、许可证副本与版权保留义务，且不得限制接收者依 MPL-2.0 获取或使用该未修改组件本身。如未来直接修改或拷贝 MPL-2.0 源码文件，须单独提供其源码及修改告知。
3. **必备声明（Notices）传播义务**：根据 PolyForm Noncommercial 1.0.0 的 `Notices` 条款，向任何第三方分发本软件（源码、二进制或容器镜像）的任何部分时，必须同步提供 `LICENSE` 完整文本（或 URL `https://polyformproject.org/licenses/noncommercial/1.0.0`）以及 [NOTICE](NOTICE) 中全部以 `Required Notice:` 开头的纯文本行（包括 Veilink Authors 与 `AFK-in-RL` 两条声明）。
4. **随附法律材料与制品检查**：分发源码包、可执行二进制或容器镜像时，应随附 `LICENSE`、`NOTICE`、本声明及实际组件所需的完整许可/版权文本（如 `MIT`、`Apache-2.0`、`BSD-3-Clause`、`MPL-2.0`），并在可执行形式分发中告知接收者 `webpki-roots` 等 MPL-2.0 Covered Software 对应源码的获取方式（crates.io / 上游仓库）。本索引不是完整法律文件的替代品，也不表示发布镜像已自动包含全部法律材料。
5. **基础镜像与聚合组件**：若构建包含操作系统基础镜像或独立工具链的容器镜像，基础镜像与系统软件仍分别适用其各自许可证（如 GPL/LGPL/MIT 等），发布前须另行核验。未经实际发布审计，不应声称整个镜像已完成法律合规。
