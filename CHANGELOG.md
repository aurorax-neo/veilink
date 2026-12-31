# Changelog

本项目所有重要变更均记录于此文件。格式遵循
[Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循
[Semantic Versioning](https://semver.org/lang/zh-CN/)。正式发布时，GitHub Actions
只提取当前 SemVer 版本段落作为 Release Notes，不再把多个版本的内容拼接到同一条
Release。

## [Unreleased]

## [0.9.2] - 2026-12-31

### Bug Fixes

- **修复 Tsubasa v2 远端流 ID 水印被长连接阻塞导致的新连接静默黑洞（`stream.rs`）**：
  - 将原绑定在最低未回收流上的 `retired_remote_watermark` + `retired_remote_set` 重构为 QUIC 风格的前沿水位追踪器 `next_expected_remote_id: u64` 与有界未见空洞集 `unseen_remote_ids: BTreeSet<u32>`（单次前沿乱序窗口 `8,192`，空洞上限 `4,096`）。
  - 彻底解决当会话内存在任意长期存活连接（如数小时不断的 SSH / WebSocket 流或反向穿透 `PORT_CONTROL` 常驻控制流）且累计新建关闭超过 `5,120` 条短连接后，后续新 `ST_OPEN` / `ST_DATA` / `ST_FIN` 因超出旧水印窗口而被静默丢弃的“假活黑洞”问题，同时消除超过 `4,096` 条流后的已退役流墓碑 FIFO 淘汰复活隐患。
  - 修复流收到 `ST_RST` 后排空 `read_ready` 已缓冲数据时对连接级流控窗口 `conn_read_offset` 的重复记账，补齐流重置路径上的 `ST_MAXDATA(0)` 即时刷新，并在 31 位本地流 ID 空间耗尽时安全关闭当前 Mux 会话供连接池平滑换新（不回绕覆盖常驻低 ID 流）。
  - 线格式与外层包纹零改动，与既有 `v0.9.1` 节点 100% 互通，支持原地平滑滚动升级。

### Documentation & Repository Layout

- **官方文档门户上线与主分支目录深度归整**（`README.md` / `docker/*` / `tools/*` / `.github/workflows/*`）：
  - 在独立 `doc` 分支上线中英双语官方文档门户（https://aurorax-neo.github.io/veilink/ ，含四种对等拓扑交互沙盒、`⌘K` 全文检索、深浅双主题与 `/llms.txt`），并将主分支 `README.md` 精简为任务导向速查门面。
  - 归整仓库根目录：容器构建与探活脚本统一收拢至 `docker/`，部署引导与运维校验脚本统一合并至 `tools/`（`verify-node.py` 同步适配 `veilink node` 对等角色），加固 `.dockerignore` 并新增自动化打包路径契约单测。

## [0.9.1] - 2026-12-31

### Web Console UX & Interaction Polish

- **全局 Toast 通知、居中二次确认（`ConfirmModal`）与零布局偏移登录/初始化体验**（`ToastRegion.tsx` / `Overlays.tsx` / `ConsoleContext.tsx` / `LoginView.tsx` / `SetupView.tsx` / `AccountView.tsx`）：
  - 右上角通知升级为统一 `360px` 定宽卡片（最多并列 2 条，按 `key`/文案原地去重更新并支持鼠标悬停/键盘聚焦暂停自动关闭计时）；节点管理页全局刷新收敛为单条汇总通知，非节点页手动刷新收敛至 `<= 3.8s` 并提供统一完成反馈。
  - 全站二次确认（脏表单放弃修改、未提交草稿恢复/丢弃、节点凭据与令牌轮换、Master 监听保存、注销其它会话与退出登录）统一采用视口正中央叠层 `ConfirmModal`（`z-index: 1680`，最顶层 `Escape` 独立拦截不穿透底表）。
  - 重构 `LoginView`、`SetupView` 与 `AccountView` 表单校验反馈为右上角去重 Toast + 自动焦点定位，补齐账户页全部密码框显隐切换与常驻强度指示条，实现 `0px` CLS 零高度跳动。
- **节点编辑器公网地址防呆、多协议跨 Tab 错误定位与快捷接入实时上线闭环**（`nodePayload.ts` / `NodeEditorModal.tsx` / `NodeOnboardingModal.tsx` / `NodesView.tsx`）：
  - 新建入站监听节点默认公网地址留空（杜绝静默预填 `127.0.0.1` 导致远端拨号回环），编辑已上线节点时自动预填上报的真实公网 IP，手动填入回环地址时显示醒目告警；新建节点默认 `UUIDv4` 名称支持聚焦一键全选与快捷随机/清空。
  - `<Modal>` 表单统一接管跨字段/跨协议校验，错误提示自动平滑滚入视野并同步弹出右上角错误 Toast；多协议节点保存校验失败时按 `tunnelIndex` 自动切换回出错协议 Tab。
  - 快捷接入弹窗实时订阅节点状态（不重复刷掉已签发令牌），展示令牌到期时刻，并在节点连入控制面后即时切换展示绿色在线与配置修订同步横幅。
- **多跳路由编排效率增强、拓扑画布交互升级与实时日志暂停缓冲**（`ProxiesView.tsx` / `DashboardView.tsx` / `TopologyView.tsx` / `TopologyCanvas.tsx` / `LogsView.tsx` / `AuditView.tsx` / `SettingsView.tsx` / `AboutView.tsx` / `Controls.tsx` / `Tour.tsx`）：
  - 路由构建器新增一键「反转链路方向」、双纯出站跳段内联「插入入站中转节点」、下拉节点占用/停用标注与环路即时提示；总览仪表盘移除顶部冗余新建路由按钮与旧拓扑横条，并将已导出的脱机独立路由计入就绪态。
  - 拓扑页单击选中节点或链路时在顶部工具栏提供零遮挡「查看详情」入口，支持 `> 4px` 全画布任意位置拖拽平移、`Enter` 查看详情 / `Space` 子图高亮、右键菜单键盘自动聚焦及筛选键控防 SSE 重置缩放。
  - 实时日志流升级为真 `liveFollow` 暂停/跟随开关（暂停期间后台 SSE 新日志进入 `pendingLogs` 计数缓冲，绝不刷走当前阅读行）；全站 5 处列表工具栏统一接入带 `×`/`Esc` 清空的 `SearchInput` 与无匹配一键「清除筛选」；`Select` 与 `Dropdown` 按视口上下可用空间动态钳制高度并在父滚动容器裁剪越界时自动收起；修复移动端 `<= 768px` 新手引导聚光灯定位与二级页面底部「更多」导航高亮；系统设置增加脏数据防静默刷新覆盖保护；全站 7 种语言统一术语为「正向转发」并清理前端敏感词。

## [0.9.0] - 2026-12-31

### Unified Equal Peer Nodes & Forward / Multi-Hop Transit

- **统一对等节点架构（`role="peer"` / `veilink node`）与四种转发及穿透拓扑**（`model.rs` / `store.rs` / `httpapi.rs` / `cli.rs` / `node.rs` / `tunnel/peer_route.rs` / `tunnel/mod.rs`）：
  - 将原本硬性割裂的 `server` / `client` 角色统一为能力对称的对等节点（`role="peer"`，新增 `veilink node` 子命令并 100% 向后兼容 `veilink server` / `veilink client` 别名与 `docker-healthcheck.sh` 探活）；每个节点默认零入站监听（纯出站拨号可跑默认 Bridge 网络），按需开启 `0..=8` 路抗审查入站协议栈即可同时承接下游连入与主动拨号上游。
  - 原生支持四种流量拓扑，底层建连方向与业务转发方向彻底解耦：
    1. **单跳 0-RTT 正向转发（`A ──主动拨号──> B ──> Target`）**：本地/境内入口节点 `A` 监听业务端口并主动拨号远端落地节点 `B`（支持单跳 `VLESS + REALITY/TLS + Vision` 零额外头部直通拼接）；
    2. **多跳无落地链式中转（`A -> B -> C -> Target`）**：最多 `4` 跳任意协议异构组合（如 `REALITY -> Hysteria2 -> Tsubasa`），中间节点零明文业务监听端口、内存流式直通转发；
    3. **双 NAT 无公网桥接（`A ──主动拨号──> B <──主动拨号── C`）**：两端无公网 IP 的节点同时主动连向公网中继节点 `B`，在 `B` 内部完成跨会话零端口桥接；
    4. **传统单跳/多跳反向穿透（FRP 模式，`A <──主动拨号── B`）**：保持原有内网穿透体验零改动。
  - **严格路由拓扑白名单鉴权与原生 UDP Datagram 无队头阻塞中继**：`authorize_peer_route_hop` 强制校验 `TTL <= 4` 并将 `route_id`、入站/出站 `binding_id`、剩余跳序列及 `final_target` 与本节点主控下发 `Snapshot.mappings` 逐项绑定，杜绝被攻陷边缘节点横向越权扫描；在 `Hysteria2` 与 `Tsubasa` 跳上采用带方向奇偶隔离与 `0x8000_0000` 空间标记的原生不可靠 Datagram（`UdpFlowRegistry`）零队头阻塞转发，并与 `VLESS / XHTTP` 跳上的 `XudpFrame` 自动无损互转。
  - **线上混合版本（`v0.8` Master / Node 与 `v0.9`）平滑滚动升级**：未携带 `?peer=1` / `X-Veilink-Peer: 1` 的旧版 `v0.8` 节点拉取配置时自动投影严格兼容 `#[serde(deny_unknown_fields)]` 的旧版快照；节点首次以 `v0.9` 凭据认证接入或脱机节点参与正向/多跳路由导出时自动原子递增修订并推送完整对等路由快照。

### Anti-Censorship Wire Alignment & Transport Engine

- **纯 Rust Chrome 158 PQ+ECH QUIC Initial 协议栈、Chromium H2/H3 MASP 伪装与无锁 Vision 直通**（`tunnel/quic_parrot.rs` / `tunnel/reality.rs` / `tunnel/reality_hello.rs` / `tunnel/vision.rs` / `tunnel/vless_enc.rs` / `tunnel/xhttp.rs` / `vendor/h2`）：
  - 在 `100%` 纯 Rust 静态 `musl` 构建下实现 `quinn::crypto::Session`（`ChromeQuicSession`），为 `Hysteria2` 与 `XHTTP-H3` 生成逐扩展对齐 Chrome 158 的 QUIC v1 Initial `ClientHello`：包含 `0x11ec`（`X25519MLKEM768` 独立密钥混合协商及 HRR `0x001d` 回退）、GREASE ECH (`0xfe0d`)、ALPS (`0x44cd`)、Brotli 证书压缩 (`0x001b` 纯 Rust 解压，同步覆盖非 REALITY `browser_tls_connect_stream`)、首尾双异值 GREASE 扩展及洗牌 QUIC Transport Parameters（剔除 `quinn` 非浏览器草案参数 `0xff04de1b`）。
  - 内置定制 `vendor/h2` 补丁，使 `XHTTP-H2` 请求严格按 Chromium 伪头顺序 `:method, :authority, :scheme, :path` 编码并支持 `PRIORITY` 帧；`RustlsSpliceStream::into_split` 消除 Vision Direct 双向转发锁竞争。

### Live Host Telemetry

- **按需唤醒的轻量级主机配置与实时负载/网速遥测**（`sysmetrics.rs` / `httpapi.rs` / `node.rs` / `store.rs`）：
  - 采集各对等节点的主机静态配置（主机名、OS/内核、架构、虚拟化类型、CPU 型号与核心数、内存/Swap/磁盘总量、最优公网/私网 IPv4/IPv6）与实时动态指标（CPU 使用率、Load 1/5/15、内存/磁盘占用、物理网卡实时上下行速率与累计流量、TCP/UDP 连接数与进程数，自动过滤容器/虚拟网卡与伪文件系统）。
  - 采用**严格观察者门控（Viewer-Gated）**：仅当管理员打开 Web 控制台（SSE `/api/v1/stream` 活跃或近期拉取节点列表）时才通过控制面唤醒节点以 `2s` 周期采样上报；无人查看时自动休眠实现零后台开销。

### Titanium Stage Web Console & Multi-Layer Peer Topology

- **Titanium Stage 控制台重设计、统一「节点管理」与多跳 Peer DAG 拓扑工作台**（`frontend/src/*`）：
  - 采用暗黑钛金层阶与暖纸浅色双主题重构全站界面，合并原「公网网关 / 内网节点」为统一 `/nodes` 节点管理页（保留 `/servers`、`/clients` 路由自动重定向），新建节点默认填充随机 `UUIDv4` 名称，支持入站监听按需开关与节点实时主机配置/CPU/内存/上下行网速展示。
  - 重构 `/proxies` 转发与中转路由构建器（直观切换「正向转发」「反向穿透」「多跳链式中转 / 双 NAT 桥接」，逐跳可视化拨号方向箭头与协议入口选择）以及 `/topology` `2..=5` 列自适应多跳有向无环图（Peer DAG）画布。
  - 全站严格执行居中模态弹窗（零侧边抽屉）与跨语言（含阿拉伯语 `[dir='rtl']`）底栏/表单/卡片操作按钮物理靠右停靠规范。

### Licensing & Upstream Attribution

- **迁移开源许可证至 `PolyForm-Noncommercial-1.0.0` 并补全上游署名**（`LICENSE` / `NOTICE` / `THIRD_PARTY_NOTICES.md` / `Cargo.toml` / `AboutView.tsx`）：
  - 将仓库根许可证更新为完整的 `PolyForm Noncommercial License 1.0.0`，并在 `NOTICE`、`THIRD_PARTY_NOTICES.md` 与 Web 控制台 `/about` 页面逐字保留 Veilink 与上游 `AFK-in-RL/tsubasa` 的 `Required Notice`，同步补齐 `brotli-decompressor` (`BSD-3-Clause`) 与定制 `vendor/h2` (`MIT`) 第三方组件声明。

### Tsubasa v2 Native UDP Protocol

- **原生纯 Rust 单文件 `Tsubasa v2` 抗劣化 UDP 隧道协议栈**（`tunnel/tsubasa/*` / `tunnel/mod.rs` / `model.rs` / `store.rs` / `httpapi.rs` / `master.rs`）：
  - **1-RTT 混合后量子密码与抗主动探测**：基于 `Argon2id`（`t=3, m=64 MiB, p=4` 异步缓存）与每条 `Binding.uuid` 独立 HKDF 派生隔离密钥，结合 `X25519 + ML-KEM-768` 混合密钥协商、`Cap312` 8B 短包头与 AEAD 验证后才推进的 `8128` 位抗重放滑窗；支持 `obfs`（`plain` / `tls` 首包伪装 + 1-flight `GF(256)` Cauchy `TYPE_KEM` 升级并即时销毁 Phase 0）与 `quic`（Chrome QUIC v1 Initial `1250B` 握手伪装、AES-128 包头保护与共享 `<= 3x` 放大上限的异步 DNS `ProbeRelay` 回落转发）。
  - **GF(256) 滑窗前向纠错、条带化 0-RTT 双向流与多路径自适应整形**：内置本原多项式 `0x11D` 增量 RREF 高斯消元滑窗 FEC（最大恢复 16 个并发丢失包）、带 SACK/NACK 与有界重传保护的 0-RTT 反向 TCP/UDP 多路复用器、`1–16` 连续 UDP 端口与多路径评分轮转调度器，以及非对称/对称包长黑洞自动探测与 `TYPE_FRAG` 分片规避（`SizeAutoShaper`）。
  - **多租户 UDP 回包隔离与凭据热轮换安全**：为 `Tsubasa` 与 `Hysteria2` 反向 UDP 映射统一引入 `(binding_id, sid)` 跨租户回包隔离路由表、AEAD 验证后的 `O(1)` `peer_hints` 快路径与按源 IP 未认证握手限流；单通道密码轮换或绑定移除在 `< 1s` 内即时驱逐旧会话，同网关 `REALITY` / `VLESS` TCP 连接零中断共存。
- **Web 控制台 `Tsubasa` 协议配置、端口范围冲突校验与拓扑可视化**（`NodeEditorModal.tsx` / `nodePayload.ts` / `format.ts` / `TopologyView.tsx` / `TopologyCanvas.tsx`）：
  - 在居中 `NodeEditorModal` 中新增 `Tsubasa` 协议配置面板（独立鉴权密码与后端一键生成、`QUIC / Obfs` 伪装切换、`:start–end` 连续监听端口实时预览与 `> 65535` 越界告警、同网关 TCP+UDP 同端口共存提示及 `Checkbox` FEC 开关），并在 `/topology` 协议筛选器与节点列表中支持中性 `Tsubasa` 协议标签展示。

## [0.8.3] - 2026-12-21

### Web Console Micro-Interaction Hardening

- **彻底禁用 SPA `<a href>` 导航链接与图片意外拖拽，消除灰底链接浮窗吞点击**（`AppShell.tsx` / `DashboardView.tsx` / `App.tsx` / `app.css`）：
  - 全站所有 SPA `<a href>` 导航项与图片统一添加 `draggable={false}` 及 `a[href], img { -webkit-user-drag: none; }`，根治 macOS 触控板或鼠标点击瞬间微移 `>= 3px` 触发浏览器原生「标题 + URL」灰底拖拽浮窗并取消 `click` 跳转的问题，同时完整保留中键、`Cmd/Ctrl + 点击` 与右键新标签打开。
- **消除侧栏残缺焦点环、幽灵 Tooltip 与原生系统灰底气泡冲突**（`AppShell.tsx` / `Badge.tsx` / `Overlays.tsx` / `TopologyView.tsx` / `TopologyCanvas.tsx` / `app.css`）：
  - 鼠标点击侧栏导航链接后主动 `blur()` 避免关闭弹窗或切窗口回焦时误亮绿框；全站所有位于 `overflow: auto / hidden` 容器内的交互项 `:focus-visible` 统一改用内描边 `box-shadow: inset` 防止被容器边缘裁切；
  - `Tooltip` 增加 `350ms` 悬停防抖延迟、仅 `:focus-visible` 才触发焦点显示，并在 `mousedown / click / Escape / blur` 时立即关闭；将顶栏语言按钮、拓扑缩放按钮及详情步进按钮的原生 `title=` 升级为统一 `<Tooltip>`，移除拓扑 SVG 节点/连线冗余 `<title>` 系统气泡并修复点击取消选中后的焦点残留高亮。
- **表单滚轮防误改数值与表格划词复制防劫持**（`main.tsx` / `format.ts` / `NodesView.tsx` / `ProxiesView.tsx` / `DashboardView.tsx` / `TopologyView.tsx`）：
  - 新增全局被动 `wheel` 守卫，滚动表单弹窗时自动对聚焦中的 `<input type="number">` 失焦，防止静默篡改 XHTTP/TLS 数值配置；
  - 为全部可点击数据表行补充 `hasActiveTextSelection()` 守卫，拖选行内 IP、端口或节点 ID 复制时不再误触发详情弹窗或跳转。

## [0.8.2] - 2026-12-21

### Web Console Focus & Visual Polish

- **消除拓扑 SVG 节点及鼠标点击控件透出的浏览器原生蓝色焦点框**（`app.css` / `spec-compliance.mjs`）：
  - 为 `.topology-svg [role='button']:focus` 与 `:focus-visible` 同时清除原生 `outline`（保留键盘 `Tab` 时的 `:focus-visible > rect` 主色描边），修复在 Chromium 浏览器中鼠标点击 SVG 拓扑节点时出现粗蓝框的问题；
  - 全局补齐 `:focus:not(:focus-visible) { outline: none; }` 与主题化 `:focus-visible` 焦点环，并移除 `.app-stage`、`.action-sheet`、`.tour-card`、`.cmdk-box` 聚焦时的默认蓝框。

## [0.8.1] - 2026-12-21

### Web Console UX & Visual Consistency

- **全站列表页视觉与工具栏统一、多分辨率防裁切精修**（`NodesView.tsx` / `app.css`）：
  - 将「公网网关」「内网节点」顶部筛选统一为与「端口映射」「网络拓扑」「实时日志流」「审计轨迹」完全一致的单行 `40px` `.toolbar`（`.segmented` 分段轨道 + `.toolbar-search` 搜索框），取消两行下划线页签割裂；
  - 统一表格内单通道与多通道网关的协议栈无边框左对齐排版，消除相邻行缩进锯齿；将列表行内「快捷接入」统一为克制的幽灵按钮（移动端收紧 `.btn-sm`），仅保留页头右上角唯一主 CTA 强调色；
  - 修复 `1280×800` 笔记本屏表格右侧吸顶操作列轻度压盖「配置同步」列的问题，优化 `390×844` 手机端五项状态分段零裁切显示，并去重移动端未上报节点卡片副标题。
- **拓扑画布交互升级：比例指数平滑缩放 + 光标处右键菜单**（`TopologyCanvas.tsx` / `TopologyView.tsx` / `app.css`）：
  - 以连续比例指数曲线（`computeWheelZoomFactor`）与浮点光标锚点替换离散倍乘滚轮缩放，彻底解决 macOS 触控板微幅手势过度灵敏与跳变过大的问题；
  - 移除画布底部满宽悬浮操作条，改为**左键选中高亮 + 双击直达居中详情弹窗 + 右键光标处就近弹出上下文菜单**（自动视口防溢出钳位，支持键盘 `ContextMenu` / `Shift+F10`）。
- **修复分页跳页框 CSS 优先级撑宽与日志流「跳至最新」遮挡正文**（`LogsView.tsx` / `app.css`）：
  - 使用复合选择器（`.pagination-bar input.pagination-jump`、`.select-popover input.select-search`）与跳页组 `nowrap` 防止全局 `input[type='text'] { width: 100% }` 覆盖撑宽导致的「跳至 / 1 / 页」三行折裂；
  - 将实时日志流向下滚动后出现的「↑ 跳至最新」按钮由视口底部悬浮移至 `.panel-head` 标题栏右侧，彻底消除对最后一行日志文字的遮盖。

### Observability & Master Logging Fixes

- **消除节点状态探测刷屏、补全资源 ID 与多节点日志按时间稳定排序**（`httpapi.rs` / `logring.rs`）：
  - 移除 `POST /api/v1/nodes/{id}/refresh` 主动探测接口写入的冗余 `management operation completed` 刷屏日志，并将 `POST /nodes`、`POST /mappings` 创建成功后的日志回填持久化后的真实资源 `id`；
  - `Ring::query` 聚合多节点内存日志时统一按事件时间戳 `at` 稳定降序重排，修复多节点混合日志时间倒序错乱的问题。

## [0.8.0] - 2026-12-20

### Web Console Redesign & Standalone Topology

- **扁平化 48px 控制台架构、History API 路由与 7 语种（含阿拉伯语 RTL）支持**（`AppShell.tsx` / `ConsoleContext.tsx` / `router.ts` / `releaseCheck.ts` / `i18n.ts` / `AboutView.tsx` / `httpapi.rs`）：
  - 全面切换至原生 History API 路由（`/dashboard`、`/topology`、`/servers`、`/clients`、`/proxies`、`/logs`、`/audit`、`/settings`、`/account`、`/about`），后端对 SPA 入口强制返回 `Cache-Control: no-cache, no-store, must-revalidate` 并对哈希 `/assets/*` 启用长效 `immutable` 缓存，配合前端版本轮询提醒实现平滑无闪断升级；新增独立 `/about` 版本与许可证页。
  - 建立严格四级字阶（`24 / 18 / 14 / 12px`，移动端 `<= 768px` 输入框保底 `16px`）、单主色 `--accent` 设计令牌体系与逻辑 CSS 属性，完整覆盖 `zh-CN`、`en`、`de`、`id`、`th`、`vi` 与 `ar`（RTL）七语种字典。
- **独立全屏 `/topology` 拓扑页与 Barycenter 少交叉自动布局**（`TopologyView.tsx` / `TopologyCanvas.tsx` / `topologyLayout.ts` / `DashboardView.tsx`）：
  - 将实时反向隧道拓扑图从仪表盘局部卡片抽离为独立全屏 `/topology` 工作台，采用已连线节点与待关联节点分区及 4 轮重心（Barycenter）排序算法最小化跨线交叉，内置 CJK 视觉宽度自适应截断消除长名称与右上角协议标签重叠。
  - 支持原生非被动滚轮锚点缩放、拖拽平移、`100%` / `适应全屏`、多维状态与协议筛选（精确覆盖 `VLESS` 各变体及 `Hysteria2` `QUIC+TLS`），移动端自动切换为触控健康分组列表并复用统一详情弹窗。
- **全站统一居中模态弹窗体系、多层浮层焦点栈与数据表标准化**（`Overlays.tsx` / `Controls.tsx` / `NodesView.tsx` / `ProxiesView.tsx` / `LogsView.tsx` / `AuditView.tsx` / `SettingsView.tsx` / `AccountView.tsx` / `NodeEditorModal.tsx`）：
  - 移除所有侧边滑出抽屉，新建、编辑、只读检视（`DetailModal`）与快捷接入统一采用居中分档模态框（`480 / 680 / min(92vw, 880px)`），底栏与表单提交按钮全视口统一靠右对齐，并与 `?inspect=` 浏览器历史后退栈无残留联动。
  - 引入模块级活动浮层栈与捕获阶段子浮层 `Esc` 拦截，为 `Modal`、`DetailModal`、`AlertDialog`、`CommandPalette`、`Tour`、`ActionSheet` 补齐焦点陷阱与焦点还原；新建网关与映射草稿自动保存绑定会话快照与 `isDirty` 保护。
  - 全站列表统一三态排序（支持 IPv4 数值序）、分页器、`PageTabBar`、骨架屏加载态、`Asia/Shanghai` 含当日审计时间预设及防 Excel 公式注入的 RFC 4180 UTF-8 BOM CSV 日志导出。

### Security & Wire-Protocol Hardening

- **`Hysteria2` 线协议 `/auth` 握手密码绑定与即时凭据轮换吊销**（`tunnel/hysteria2.rs`）：
  - 修复 `Hysteria2` 握手仅比对静态 `binding.uuid` 而忽略 `hysteria2.password` 的缺陷，通过 HMAC-SHA256（`compute_hy2_auth_token`）与常量时间校验将网关密码绑定进 `hysteria-auth` 请求头，轮换密码即可立即吊销旧客户端与已导出的脱机配置（升级提示：使用 `Hysteria2` 协议的网关与客户端节点需同步升级至 `v0.8.0`）。
- **前置防暴破限流拦截、异步有界 PBKDF2 隔离与邮箱时序对齐**（`httpapi.rs` / `auth.rs`）：
  - `FailWindow` 新增前置 `is_limited(&ip)` 校验与 `8,192` 容量淘汰上限，在 `/auth/setup`、`/auth/login`、`/auth/password`、`/auth/email` 及节点控制面鉴权执行哈希计算前先行拦截超限 IP，防止限流触发后继续穷举猜中密码；`210,000` 轮 PBKDF2 迁移至带全局 `Semaphore(8)` 的 `spawn_blocking` 线程池，并将 `DUMMY_PASSWORD_HASH` 对齐至同轮数消除管理员邮箱枚举时序侧信道。
- **`XHTTP` 请求头裸换行注入拦截与未认证死会话即时回收**（`tunnel/xhttp.rs` / `tunnel/vless_enc.rs`）：
  - `read_http_request_head` 严格拒绝请求行、非 `tchar` 头名称与含裸 `\r` / `\n` / `\0` 的头值，阻断 HTTP/1.1 响应拆分与 CORS 预检头注入；新增 `XhttpSessionStreamGuard`，未通过 VLESS UUID 鉴权的连接断开时毫秒级驱逐 `XhttpSession`，避免随机 `sid` 探测耗尽 `1,024` 会话槽位。

### Bug Fixes & Runtime Resilience

- **`Smux` 子流关闭帧保序、并发上限与数据面流控加固**（`tunnel/mux_proto.rs` / `tunnel/mod.rs`）：
  - 修复 `Smux` 子流 `Drop` 时 `SMUX_CMD_FIN` 经高优控制通道抢先于队列中 `SMUX_CMD_PSH` 数据帧发出导致尾部载荷被截断的问题，确保 `FIN` 严格排在已入队数据之后刷出；补齐重复 `SYN` 拒绝、`1,024` 并发流上限与 `SmuxReadHalf::drop` 缓冲释放；为 `Hysteria2` UDP 映射路由表增加 `4,096` 硬上限与 `1s` 节流清理，为公网映射 TCP `accept` 与客户端拨号补充并发信号量。
- **SSE 断线指数退避自愈、回退 DNS 防投毒与控制面细节加固**（`stream.ts` / `node.rs` / `logring.rs` / `store.rs` / `dbbackup.rs` / `build.rs`）：
  - 修复前端 `VeilinkStream` 在 Master 重启期间 `/stream/token` 单次失败后停止重连的问题，改为 `1.5s → 15s` 指数退避持续自愈重连；节点心跳日志改为 `O(N)` 有界批量排空且超限不丢日志；自研回退 UDP DNS 启用随机事务 ID、套接字源绑定与内网后缀免外泄保护；密钥与数据库文件创建统一原子 `0o600` 权限，清零全部 `cargo clippy -D warnings` 告警。

## [0.7.3] - 2026-12-01

### Stability & Long-Lived Tunnel Resilience

- **根治全协议 SSH 静默断流与单向半关误杀**（`tunnel/mod.rs`）：
  - 将已建立双向 TCP 应用流的空闲超时由 `5` 分钟（`300s`）提升至 `24` 小时（`86,400,000 ms`），写阻塞超时提升至 `120s`，控制信道读取超时提升至 `45s`，待命流最大存活收敛至 `60s`；拆分双向独立半关跟踪，修复客户端关闭 `stdin`（如管道或 `< /dev/null`）后 `60s` 误杀服务端仍在运行下行流的问题。
- **修复 `yamux` 连坐断流与空闲载体 SSH 握手卡顿、`smux` 队头死锁及 `h2mux` 保活**（`tunnel/mux_proto.rs`）：
  - 修复 `SingMuxOpener` 从连接池淘汰或关闭时直接退出驱动协程并杀死整条 `yamux::Connection` 上全部活跃子流的缺陷，改为保持底层连接直至活跃子流归零后优雅关闭；调整 `poll_new_outbound` 优先轮询并立即冲刷开流帧，消除静默载体上 SSH 等服务端先发问候协议的握手挂起。
  - 将 `smux` 子流接收缓冲由固定 `512` 帧通道重构为严格对齐 `16 MiB` 字节窗口的 `SmuxRecvState` 无阻塞字节队列，慢读子流不再阻塞整条载体读协程；底层读取改为按任意字节推进刷新的 `75s` 惰性超时；为 `h2mux` 与 `XHTTP H2` 补齐随机抖动 `PING` 保活。
- **加固 `XHTTP` / `QUIC` 弱网韧性与配置热重载平滑排空**（`tunnel/xhttp.rs` / `tunnel/hysteria2.rs` / `tunnel/mod.rs`）：
  - 已配对 `XHTTP` 会话空闲寿命提升至 `24` 小时；`packet-up` 上行改为 `6` 次指数退避重试（总跨度约 `3.3s`），新增 `PacketSeqWindow` 滑动窗口背压与 `JoinSet` 即时任务回收，彻底杜绝多连接重传滞后引发的乱序窗口溢出及长连接内存增长；修复 `xhttp_h3_open_bi` 误关活跃与健康 QUIC 连接；QUIC 空闲超时放宽至 `60s`、`time_threshold` 调至标准 `1.125`；节点入口改名或缩减 `pool` 改为平滑排空（Graceful Drain），不再切断存量活跃流。

### Protocol Camouflage & Anti-Probing

- **修复 `XTLS Vision` 大记录半包切裸流帧损坏**（`tunnel/vision.rs`）：
  - 新增 `VisionTlsWriteTracker` 精确追踪内层 TLS `0x17` 记录剩余字节，仅在完整内层记录末尾边界才发出 `VISION_CMD_DIRECT`（`0x02`）切换裸 TCP，杜绝 `> 8,171B` 内层记录分片裸写导致外层 TLS 帧结构损坏。
- **移除 `VLESS Encryption` 的 `native` 模式，全线去品牌化与统一伪装回包**（`tunnel/mod.rs` / `tunnel/vless_enc.rs` / `model.rs` / `httpapi.rs` / `tunnel/xhttp.rs` / `tunnel/hysteria2.rs` / `NodeEditorDrawer.tsx` / `nodePayload.ts`）：
  - 彻底移除存在裸公钥/熵特征风险的 `VLESS Encryption` `native` 模式代码与配置支持，仅保留 `random`（默认）与 `xorpub`，并在握手失败时引入随机字节耗尽与时延抖动。
  - 移除内置证书签发者 `Veilink` 字样、`XHTTP` `X-Veilink-*` 默认头及客户端 `X-Veilink-EOF` 发送、默认 UA 中的异常 `Electron` 标识；清空全部 QUIC `CONNECTION_CLOSE` 明文原因短语；未认证 HTTP/3、明文探测 `VLESS+TLS` 及 `XHTTP` 路由/Padding 异常统一返回标准静态 `404` 响应；全线传输层强制仅启用 `TLS 1.3`；控制流 `PING/PONG` 与 `SMUX_CMD_NOP` 增加 `16..96B` 随机填充与周期抖动；`REALITY` 补齐 `P-256` 协商、Chrome 扩展洗牌、真实长度 GREASE ECH、`<5B`/非 TLS 立即回源 `dest`、`60ms` 证书镜像窗口及 `ML-DSA-65` 大证书槽位自适应。

### Data-Plane Performance

- **重写 `TunnelBbr` 累计交付率采样并实现全链路无锁零拷贝转发**（`tunnel/quic_cc.rs` / `tunnel/mod.rs` / `tunnel/mux_proto.rs` / `tunnel/hysteria2.rs`）：
  - 修复 `TunnelBbr` 将单次微包 ACK 除以完整 RTT 导致跨洋 BDP 低估 `10–200` 倍及持续大流量卡死 `BbrMode::Drain` 的缺陷，改为基于发送快照的累计交付率采样与 `Drain -> ProbeBw` 保护迁移。
  - `Traffic` 升级为每映射独立缓存行对齐原子计数、`BandwidthLimiter` 无限速快路径零锁跳过；实现 `10` 类核心热流原生无锁 `into_split`、惰性固定定时器、`64 KiB` 批量合并 `flush`、零管道 `H2DirectStream`（放开 `4 MiB` 发送窗口与 `64 KiB` 帧上限，单流吞吐提升 `20–27%`）、`H3BodyStream` 零拷贝直读及全平台 UDP 缓冲区 `4 MiB -> 512 KiB` 阶梯自适应。

## [0.7.2] - 2026-12-01

### Performance & VLESS Protocol Fixes

- **切换 `REALITY` 与 `VLESS Encryption` 至 `ring` 硬件汇编 AEAD，单流吞吐提升 10–16 倍**（`tunnel/reality.rs` / `tunnel/vless_enc.rs` / `Cargo.toml` / `THIRD_PARTY_NOTICES.md`）：
  - 将 `REALITY`（`AES-128-GCM` / `AES-256-GCM` / `ChaCha20-Poly1305` 及 `session_id` 鉴权加解密）与 `VLESS Encryption` 数据面全面切换至 `ring::aead::LessSafeKey`（启用 x86_64 `AES-NI`/`VAES`/`CLMUL` 与 `ARMv8 Crypto`/`PMULL` 硬件加速），消除原纯软实现导致的单核吞吐瓶颈；同时将 `VLESS Encryption` 单帧写入块由 `8 KiB` 对齐至标准 TLS 记录上限 `16 KiB`、双向原始流转发缓冲提升至 `64 KiB`。
- **优化 `REALITY` 授权握手 `dest` 镜像缓存并消除 `80ms` 尾包超时等待**（`tunnel/reality.rs`）：
  - `reality_accept_stream` 改为先完成 `ClientHello` 读取与 `short_id` / HMAC 恒定时间鉴权，未授权主动探测仍 100% 实时建连回源透传真实 `dest`；对已授权隧道连接按 `(dest, pq_offer)` 维度以 `300s` TTL 缓存 `MirroredDestFlight` 并将首次镜像尾包聚合等待由 `80ms` 缩减至 `5ms`，在保持线级 `ServerHello` 指纹一致的前提下将建连延迟由 `86–227ms` 降至 `<1ms`，同时消除对伪装目标站的高频半开连接噪音。
- **修复 `h2mux` / `yamux` / `smux` 多连接池并发坍缩并扩大跨洋流控窗口**（`tunnel/mod.rs` / `tunnel/mux_proto.rs`）：
  - 修复 `v0.7.1` 中 `acquire_mux_opener` 对 `h2mux` 按 `active / 8` 分桶以及 `active_streams` 延迟至子流首包写完后才自增导致的并发连接堆积单核退化问题：改为在选路锁内同步原子预占 `MuxStreamGuard`，全类型 TCP `mux` 统一按最小活跃流优先（顺序单流优先复用热连接，并发突发流立即均摊至全部 `pool` 条载体连接并由各 `worker` 预热）。
  - 将 `smux` 初始流窗口由 `2 MiB` 提升至 `16 MiB`（单帧上限 `65520B`），`h2mux` 流窗口 / 连接窗口提升至 `16 MiB / 64 MiB`，`yamux` 发送分片由 `16 KiB` 提升至 `64 KiB`。
- **修复 `XHTTP H2` 共享连接池跨握手持锁与单连接瓶颈**（`tunnel/xhttp.rs`）：
  - 移除 `H2XmuxPool::acquire` 跨网络握手持有的异步 `Mutex`；空闲连接（`active_streams == 0`）优先直接复用以保留浏览器级长连接特征，并发流到达时无锁并行扩展至最多 `8` 条 HTTP/2 连接，并将 H2 流控窗口提升至 `16 MiB / 64 MiB`。
- **消除首包窥探空等待与待命流串行补池延迟，加固 `Vision` 延迟握手识别**（`tunnel/mod.rs` / `tunnel/vision.rs`）：
  - `peek_initial_visitor_bytes` 改为栈缓冲 + `yield_now` + `150 µs` 微轮询，消除服务端先发包协议的 `2ms` 固定等待；待命流池扩容至 `6` 条并改为并发异步抖动补池，`SessionHandle` 新增 `in_flight_dials` 计分使回退拨号均匀分布至全连接池；`VisionFilterState` 在识别到内层 TLS `ClientHello` 时重置 `8` 包过滤窗口，确保待命流上延迟或分片到达的内层 TLS 1.3 握手仍能 100% 触发 `VISION_CMD_DIRECT` 零拷贝裸流拼接。

## [0.7.1] - 2026-12-01

### Performance & Cross-Ocean Tunnel Optimization

- **Hysteria2 服务端直开反向双向流，消除 `mux=false` 新连接额外 2 RTT**（`tunnel/hysteria2.rs` / `tunnel/mod.rs`）：
  - 经 1-RTT `/auth` 恒定时间鉴权通过后的会话协商 `hysteria-rev: 1`（未授权主动探测者不可见），服务端接入访客连接并窥探首包（如 TLS `ClientHello`）后直接开启原生 QUIC 双向流（`0x403`），将目标地址、随机长度 Padding（`32..256B`）与首包载荷合并于同一 QUIC 首包发出，彻底消除原 `FRAME_DIAL_APP` → 客户端回拨 `0x401` → 阻塞等待响应 → `APP_STREAM_PREFACE` 的 4 次串行跨洋小包往返（`2 RTT`），并向下兼容旧版节点自动回退。
- **TCP / XHTTP 全协议栈零额外 RTT 建连与按需热窗口待命流池**（`tunnel/mod.rs` / `tunnel/mux_proto.rs` / `tunnel/vision.rs` / `tunnel/xhttp.rs`）：
  - TCP `mux=false` 新增按需热窗口反向待命流池（`APP_STANDBY_PREFACE`）：有真实业务访问时维持 `5` 分钟热池并附加随机建连间隔（`30..140ms`）与存活抖动（`135..195s`），无流量空闲期静默零重连；激活时将目标头与首包拆分为同次 `flush()` 内的两次独立写入，在实现 `0` 额外 RTT 首包转发的同时完整保留 `xtls-rprx-vision` 对内层 TLS `ClientHello`（`0x16 0x03`）的识别、`900–1400B` 长填充与 `VISION_CMD_DIRECT` 零拷贝裸流拼接。
  - `smux`（`sing-mux`）与 `h2mux` 子流升级为异步延迟状态校验（`DeferredSingMuxStream` / `wrap_h2mux_client_stream`），子流开启即合并发送首帧载荷，消除等待对端 `0x00` 或 HTTP/2 `200 OK` 响应头的 `1 RTT` 阻塞；非 `vless-encryption` 数据子通道启用延迟剥离 VLESS `[0x00, 0x00]` 响应头，同时完整保留 `vless-encryption` 0-RTT 票据失效自动恢复。
  - 修复 `XHTTP` 客户端 `H2XmuxPool` 每次拨号创建局部新池导致无法跨子通道复用的缺陷，改为按远端地址、传输安全与绑定指纹共享 `H2XmuxPool::shared`。
- **抗高丢包低延迟 QUIC BBR 拥塞控制与连接池热会话优先调度**（`tunnel/quic_cc.rs` / `tunnel/hysteria2.rs` / `tunnel/mod.rs`）：
  - 新增专为跨境高延迟链路设计的 `TunnelBbr` 拥塞控制器：补齐 `quinn-proto` 默认 BBR 未实现的静默期（Quiescence）跟踪并在轻载时自然刷新 `min_rtt`，彻底消除会话闲置超过 `10s` 后突发请求进入 `ProbeRtt`（压低至 `4*MTU` 并停顿 `200ms + 1 RTT`）引发的冷启动尖刺；提升初始窗口至 `64*MTU`、最小窗口 `32*MTU`，移除随机丢包下的保守锁窗并允许 `Startup` 与 `1.35×` `ProbeBw` 增益在 `20%` 随机丢包下持续爬坡。
  - 重构多连接池（如 `pool=12`）会话选路（`pick_session` / `pick_hy2_session` / `acquire_mux_opener`）：由无差别轮询冷连接改为优先打包复用 `8s` 热窗口内有真实流量的热会话，单会话并发达到软上限后再平滑扩展至下一连接。

### UI Fixes

- **修复开关按钮（`<Switch>`）内部白色滑块上下不居中**（`Controls.tsx` / `app.css` / `spec-compliance.mjs`）：移除内联 `border: 0` 对外框盒模型的覆盖，改用内阴影描边（`inset 0 0 0 1px`）配合 `inset-block: 0; margin-block: auto` 垂直居中定位，确保滑块上下左右四边留白严格对称（均为 `3px`）。

## [0.7.0] - 2026-11-30

### Features

- **单网关多协议并发监听与按映射选路**（`model.rs` / `store.rs` / `master.rs` / `httpapi.rs` / `tunnel/mod.rs` / `NodeEditorDrawer.tsx` / `ProxiesView.tsx` / `nodePayload.ts`）：
  - 公网网关新增 `Node.tunnels` 多协议监听栈（单网关最多同时配置 `8` 路协议实例），客户端绑定与端口映射同步支持 `tunnel_id` 精确选路，旧版单协议配置自动无损兼容与双向同步（`primary`）。
  - 放宽同网关跨传输层端口共存规则：完整支持四层传输分离监听（如 `VLESS + REALITY (TCP :443)` 与 `Hysteria2 (UDP :443)` 同端口并存；`XHTTP H3` 在同端口显式启用 TCP 协议时自动释放 TCP 回退监听），同时严格拦截同传输层端口重叠及内置网关与 `master.listen_addr` 的 TCP 端口冲突。
  - 服务端运行时升级为 `HashMap<String, ServerTransportHandle>` 多协议并发监听器：新增、修改或停用单路协议仅热重载对应协议实例与关联会话，其余协议及活跃转发零中断；控制面下发快照按最小权限原则仅向客户端投影其实际引用的协议公钥与入口凭证，只读角色对全部 `tunnels` 私钥完整脱敏。
  - 公网网关编辑弹窗升级为多协议标签页工作台：支持添加/切换/启停多协议栈、同端口 TCP+UDP 智能默认分配、实时端口共存/冲突提示，以及按协议复用网关公共连接入口或独立自定义 CDN 入口；新建协议采用不可复用随机 ID（`proto-<ts36>-<rand8>`），杜绝删增协议导致的映射误重绑。

### Bug Fixes & Runtime Resilience

- **单条映射端口冲突隔离、Linux `SO_REUSEPORT` 独占探测与自动自愈**（`tunnel/mod.rs` / `control.rs` / `node.rs` / `store.rs` / `httpapi.rs`）：
  - Linux 首次绑定新增非 `SO_REUSEPORT` 独占预探测（`ensure_exclusive_bind` + 进程内 `bound_addr_registry`），拒绝外部进程已占用的同端口 `SO_REUSEPORT` 套接字分流劫持，同时保留同进程热重载快速重绑能力。
  - 将单条端口映射监听失败隔离至 `ServerRuntime.failed_mappings`，不再因单个入站端口被占用而回滚整个公网网关修订或阻塞同网关其它映射的建立与带宽限速热更新；节点通过心跳上报 `failed_mappings`（精准标记对应映射为 `监听启动失败`，兼容旧版 Master 空列表省略序列化，滚动升级建议先升级 Master 再升级节点），并在后台以 `5s` 周期自动重试，端口释放后自动恢复监听。
- **修复节点在线状态同步饥饿与心跳延迟显示**（`store.rs` / `httpapi.rs` / `ConsoleContext.tsx`）：
  - 控制面在 `reported_nodes()`、`mapping_statuses()` 与 `compute_stats()` 中对持有活跃长轮询订阅（`g.listeners`）的在线节点实时投影最新在席时间，为 SSE `/api/v1/stream` 补充 `Cache-Control: no-cache, no-transform` 防缓冲头。
  - 前端拆分 `nodes`、`tunnel` 与 `stats` 独立同步时间戳，消除高频流量统计事件饿死节点状态同步的问题；当高优先级 `state`（`150ms`）事件在 `stats`（`3000ms`）等待窗口内到达时立即重设更快定时器，并对路由跳转与页面唤醒同步请求去重。

### Console UI & Wide-Screen Topology Redesign

- **全站工具栏、分段控制器与状态徽章单行紧凑排版**（`AppShell.tsx` / `Controls.tsx` / `NodesView.tsx` / `ProxiesView.tsx` / `DashboardView.tsx` / `LogsView.tsx` / `AuditView.tsx` / `format.ts` / `app.css`）：
  - 顶栏新增 `#page-header-slot`（`PageHeaderActions`），将「新建公网网关 / 新建内网节点 / 新建端口映射」等主操作按钮提升至标题栏右侧与「刷新」并排，释放筛选栏横向空间。
  - 分段筛选器（`.segmented`）与多协议标签栏（`.protocol-tabs`）改为单行不折行（窄屏平滑横向滚动），节点在线文案统一精简为「在线」，在线徽章与心跳时间、隧道状态徽章以及多协议栈紧凑胶囊条全面收敛为单行对齐排布。
- **宽屏实时反向隧道拓扑图重构**（`TopologyCanvas.tsx`）：引入有界走廊宽度（`maxCorridor`）与微妙点阵舞台背景，将公网网关列与内网节点列在超宽屏下居中聚拢，采用 `52%` 水平切线 S 型贝塞尔曲线、同心单环接入锚点与多连线扇形偏移计数胶囊，彻底消除宽屏下连线过度拉平与端口双圆环杂乱问题。

## [0.6.4] - 2026-11-30

### Performance & Control-Plane Optimization

- **大幅降低 Hub 状态轮询与 SSE 推送频率**（`node.rs` / `store.rs` / `httpapi.rs` / `ConsoleContext.tsx` / `NodesView.tsx` / `LogsView.tsx`）：
  - 节点控制面稳态长轮询周期由 `1s` 提升至 `15s`（稳态请求量降低约 93%），同时在长轮询等待期间监听本地 `runtime.state_notified()` 与 `ring.notified()`，隧道建连/断连或产生新日志时立即主动上报，Hub 侧配置下发继续通过事件订阅毫秒级唤醒。
  - Hub 端 `/api/v1/control/events` 按状态差异去重广播 SSE 事件，仅在节点上线/恢复、修订/错误/版本变更、主动刷新、活跃链路集合变化或流量增长时推送对应事件，消除无变化心跳引发的前端连环请求风暴。
  - 前端对 SSE 事件增加合并防抖与冷却窗口，按当前视图按需请求 `/traffic` 与 `/mappings/status`，并在 SSE 已连接时将兜底同步周期放宽至 `30s`。
- **修复套上 Cloudflare CDN 后修改节点/映射偶见保存返回缓慢问题**（`master.rs` / `httpapi.rs` / `api.ts` / `NodesView.tsx` / `ProxiesView.tsx`）：
  - 前端保存、启停与删除操作改为直接用写接口返回对象（保留 `ReportedNode` 版本信息）同步乐观更新列表并立即关闭弹窗，不再阻塞等待 5 个只读接口串行往返；`api.ts` 增加 `15s` `AbortController` 超时保护与 `cache: 'no-store'`。
  - Master 连接空闲超时由 `75s` 提升至 `620s`（覆盖 CDN 回源连接池复用窗口），启用 TCP Keepalive（`60s`）与 HTTP/1.1 `keep_alive`，并在 HTTP/2 SSE 响应上移除 RFC 9113 禁止的 `Connection: keep-alive` 头，消除非幂等 `PUT/POST` 命中源站刚断开回源连接的重连卡顿。

### UI & Topology Fixes

- **修复拓扑图同高度水平连线消失与客户端双圆点碰撞**（`TopologyCanvas.tsx`）：将连线 `<linearGradient>` 改为 `gradientUnits="userSpaceOnUse"`，修复网关与客户端处于同一垂直坐标（包围盒高度为 `0`）时 SVG `objectBoundingBox` 渐变失效导致连线完全不显示的问题；将客户端状态圆点移至卡片右侧外端，与左侧接入端口形成对称排布。
- **修复编辑弹窗滑动偶见画面闪烁并移除流量列无意义进度条**（`app.css` / `NodeEditorDrawer.tsx` / `NodesView.tsx` / `ProxiesView.tsx`）：将背景遮罩与 `backdrop-filter: blur(4px)` 剥离至独立静态伪元素 `.overlay-backdrop::before`，为弹窗启用独立硬件合成层与 `overscroll-behavior: contain` / `scrollbar-gutter: stable`，并在弹窗打开期间暂停背景脉冲动画与 `2s` 时钟重绘；同时移除端口映射累计流量列无配额含义的占比进度条。

## [0.6.3] - 2026-11-30

### UI Fixes

- **修复全站数据表格表头与单元格内容错位**（`app.css` / `spec-compliance.mjs`）：在基础样式新增 `th { text-align: inherit; }` 并在 `.data-table th` 与 `.data-table td` 显式声明 `text-align: start`，覆盖浏览器默认 `th { text-align: center }`，恢复公网网关、内网节点、端口映射及概览页全部 4 张数据表的列对齐（保留操作列右对齐并兼容 RTL）。
- **修复运行日志与审计列表网格列对齐**（`app.css`）：将 `.log-row` 徽章列由自适应 `auto` 调整为固定轨道 `164px 190px minmax(0, 1fr)`，消除不同来源标签长度导致日志正文参差不齐的问题；为 `.audit-item` 补充 `justify-items: start` 与子项宽度收敛，避免概览页最近审计中的徽章被网格默认拉伸。

## [0.6.2] - 2026-11-30

### Bug Fixes & Full IPv4/IPv6 Dual-Stack Support

- **彻底修复 IPv6 监听拼接错误并实现真双栈监听**（`tunnel/mod.rs` / `master.rs` / `config.rs`）：
  - 修复 `start_server_transport`、`start_server_mapping` 及 `resolve_socket_addrs` 直接 `format!("{}:{}", host, port)` 将 `::` 拼成非法地址 `:::8444` 导致 IPv6 监听失败的缺陷，全仓统一改用 `config::join_host_port` 自动为 IPv6 补齐中括号。
  - 在 TCP/UDP 隧道监听（`bind_tcp_with_retry` / `bind_udp_with_retry`）与 Master 监听（`bind_master_tcp`）中对 IPv6 套接字显式设置 `set_only_v6(!v6.ip().is_unspecified())`：监听 `::` 时强制启用跨平台真双栈（同时接入 IPv4 与 IPv6，不受 `net.ipv6.bindv6only=1` 限制），监听单播 IPv6（如 `fd00:17::6`、`::1`）时设为 `IPV6_V6ONLY`，与同端口 `0.0.0.0` 安全共存。
- **前后端统一支持裸 IPv6 与带括号 IPv6 输入、规范化及双栈冲突判定**（`config.rs` / `store.rs` / `format.ts` / `nodePayload.ts` / `ProxiesView.tsx` / `NodeEditorDrawer.tsx` / `AppShell.tsx`）：
  - 新增 `parse_ip_host`、`normalize_ip_host` 与前端 `stripIpBrackets`，在节点地址、多入口连接地址、本地监听地址与映射目标地址处同时接受裸 IPv6（`::`、`fd00:17::6`）与带括号 IPv6（`[::]`、`[fd00:17::6]`）并统一去括号持久化；拒绝非法带括号 IPv4，展示层 `endpoint()` 避免产生 `[[::1]]:8444` 双重括号。
  - 前后端端口重叠检测（`listen_overlap` / `listenOverlap`）对齐双栈语义：`::` 与任意 IPv4/IPv6 同端口冲突，`0.0.0.0` 仅覆盖 IPv4 与 `::` 而允许与单播 IPv6 共存。
- **全协议栈与控制面 IPv6 补齐**（`httpapi.rs` / `node.rs` / `xhttp.rs` / `hysteria2.rs` / `mux_proto.rs` / `tunnel/mod.rs`）：
  - `httpapi.rs` 在双栈监听下自动将 IPv4-mapped IPv6（`::ffff:a.b.c.d`）解映射回 IPv4，保证本地反代 XFF 信任与按 IP 限流准确生效；支持为带括号 IPv6（如 `[::1]`）直接签发 IP SAN 自签证书。
  - `node.rs` 控制面客户端与 UDP 回退 DNS 解析升级为同时查询 `A` + `AAAA` 记录并支持 IPv6 DNS 服务器；REALITY `check_dest` 支持带括号 IPv6（如 `[2606:4700::1]:443`）；补齐 XHTTP（H1/H2/H3 Authority）、Hysteria2 QUIC SNI、VLESS 与 XUDP/`sing-mux` 对 IPv6 地址的完整格式化与编码支持。

## [0.6.1] - 2026-11-28

### Bug Fixes & Runtime Stability

- **单条隧道热更新完全隔离**（`tunnel/mod.rs` / `store.rs`）：将服务端与客户端运行时重构为按 `mapping.id` 增量调和的 `ServerRuntime` / `ClientRuntime`，新增、编辑、启停或删除单条端口映射时仅操作目标映射，不再中断同一网关或客户端上其它活跃隧道连接与状态；移除 `mapping_policy` 跨映射依赖，消除无关映射状态闪断。
- **修复双向带宽限速与热生效缺陷**（`tunnel/mod.rs`）：服务端在 TCP（直连与 `smux` / `yamux` / `h2mux`）、`XUDP` 及 `Hysteria2 UDP` 全路径按精确 `mapping.id` 双向实时限速（`LiveLimiter`），修复多条映射共享同一内网目标时下行限速被不限速映射绕过的问题，并支持在线修改带宽上限对已建立连接实时生效。
- **修复 `Hysteria2` 多连接池（`pool > 1`）UDP 丢包竞态**（`tunnel/mod.rs`）：为所有支持 UDP 的 `Hysteria2` 客户端连接池 worker 均挂载 UDP 响应协程，消除非首 worker 先完成 QUIC 握手时服务端发出的 UDP 数据报无人接收导致超时的问题。
- **彻底消除内置 `default` 网关「撤销接入令牌」审计噪音**（`master.rs` / `store.rs`）：新增 `Store::ensure_embedded_credential` 在同进程内直接签发并复用嵌入式网关凭据，容器重建或丢失 `embedded-server/state.json` 后不再走临时 `enroll_token` 与 `revoke_enroll_token` 往返，实现零 `node.enroll.token` / `node.enroll.revoke` 审计噪音。
- **脱机节点有效配置指纹去误报**（`store.rs`）：持久化脱机节点导出时的规范化有效运行快照指纹（`exported_fingerprints`，并兼容历史库自动惰性回填），停用后再启用、映射停用后再启用、编辑后改回原值或新增未启用映射等未实质改变有效配置的操作不再误报「待导出 / 需重导出」。

### Console UX & Topology Polish

- **节点详情全面改用居中弹窗并清理残余侧栏**（`NodesView.tsx`）：公网网关与内网节点详情由侧边分栏/抽屉统一升级为居中模态框（`<Modal size="md">`），进入编辑或快捷接入前自动关闭详情框避免弹窗堆叠。
- **精简导航与消除入口冗余**（`AppShell.tsx` / `SettingsView.tsx` / `AccountView.tsx` / `i18n.ts`）：移除侧边栏左下角重复版本号（仅保留顶栏版本信息），将原「系统与账户」拆分为职责独立的「系统设置（`#/settings`）」与「账户与安全（`#/account`）」，并将「注销登录」收拢至左下角账户二级菜单内。
- **拓扑图防重叠排布与视觉优化**（`TopologyCanvas.tsx` / `app.css`）：沿贝塞尔曲线采样并结合胶囊防重叠与跨线避让评分彻底消除连线计数标签重叠；拆分曲线、标签、节点与端口连接点图层，多连线接入时端口均匀扇形展开，拓宽节点卡片消除名称截断并支持直接悬停连线高亮路径。

## [0.6.0] - 2026-11-28

### Features

- **新增节点运行模式（在线受控 / 脱机独立）完整闭环**（`model.rs` / `store.rs` / `httpapi.rs` / `NodeEditorDrawer.tsx` / `NodeOnboardingModal.tsx`）：
  - 公网网关与内网节点支持切换 `online`（在线受控）与 `offline`（脱机独立）两种运行模式（内置网关固定 `online`）。
  - 切换至 `offline` 模式时，自动清除控制面凭证、接入令牌、`last_seen` 与历史运行错误，彻底停用心跳超时检查、健康告警与主动刷新，控制面与拓扑图独立统计 `offline_nodes` 与修订导出就绪状态（`待导出 / 需重导出 / 已导出`）。
  - 新增 `POST /api/v1/nodes/{id}/offline` 导出接口，自动记录 `exported_revision` 并生成 Docker 一键运行、Docker 挂载文件、原生二进制启动命令及独立 `offline-state.json` 下载。
- **原生对齐上游内核协议细节（`sing-mux` / `XUDP` / `REALITY` / `Vision` / `VLESS Encryption` / `XHTTP` / `Hysteria2`）**（`mux_proto.rs` / `reality.rs` / `vision.rs` / `vless_enc.rs` / `xhttp.rs` / `hysteria2.rs`）：
  - 新增完整线级协议模块 `mux_proto.rs`：实现 `sing-mux` 握手头、`xtaci/smux` v2（小端帧头 + 增量窗口 `CMD_UPD`）、`hashicorp/yamux`（大端 12 字节帧头 + `256 KiB` 流控窗口）、`h2mux`（HTTP/2 `CONNECT` 复用流）以及 `Xray XUDP`（帧级 `NEW / KEEP / END` 会话复用与状态校验）。
  - `REALITY` 实现主动向 `dest` 发起真实 TLS 1.3 探测以镜像目标站证书链长度与加密扩展，并在握手校验失败时双向原样透传（Fallback Splice）至真实目标站点，且内置网关默认启用可直接探测的目标域名。

### Bug Fixes & Performance

- **高吞吐 `smux` v2 流控唤醒与控制帧优先级优化**（`mux_proto.rs`）：修复 `SmuxSubStream::poll_write` 在高并发满载下栈上临时 `Notify` 丢失唤醒注册及数据通道满时丢弃 `CMD_UPD` 窗口更新帧的问题；重构为锁内持久化 `Waker` + 独立高优先级控制帧通道 + `2 MiB` 初始窗口，8 并发吞吐达 `4.78–5.69 Gbps`。
- **修复 `h2mux` 与 `XHTTP` 半关闭提前中断下行流**（`mux_proto.rs` / `xhttp.rs`）：修复上行 `END_STREAM` 正常半关闭时提前中止写任务或过早移除会话导致的双向并发流截断问题。
- **消除控制面空操作「撤销接入令牌」审计噪音**（`master.rs` / `store.rs`）：内置网关启动自检未发生实质配置变更时不再重写节点或触发令牌撤销；`revoke_enroll_token` 仅在确实存在未消费接入令牌时才写入 `node.enroll.revoke` 审计记录。
- **服务端毫秒级时钟校准与消除「时钟超前」误报**（`httpapi.rs` / `store.rs` / `api.ts` / `format.ts`）：API 响应头统一下发 `X-Server-Time-Ms` 权威时间戳，前端新增 `serverNowMs()` 自动校准浏览器与服务端时钟偏差并保留真实历史 `last_seen`，叠加 `10s` 时钟抖动容差与实时渲染基准时间，彻底消除跨机时钟差及 2 秒定时器滞后引发的「时钟超前」与假离线告警。
- **UI 交互与视觉体验优化**（`NodeEditorDrawer.tsx` / `NodeOnboardingModal.tsx` / `ProxiesView.tsx` / `Overlays.tsx` / `tokens.css` / `app.css`）：
  - 公网网关、内网节点与端口映射的新建/编辑弹层统一由侧边抽屉改为与「快捷接入」一致的居中模态弹窗（`<Modal isForm>`），支持头部/底部固定与长表单独立滚动。
  - 修复「快捷接入」弹窗受父级 2 秒时钟与 SSE 重绘影响重复请求导致的画面闪烁。
  - 修复深浅双主题下 `TCP` 等传输层徽章、分段控制器与次级按钮和面板底色重色碰撞的问题。

## [0.5.1] - 2026-11-27

### Bug Fixes & UI Refinements

- **修复移动端复制按钮失效**：重构 `copyText()`，在触摸/点击手势同步栈内第一时间通过挂载于当前激活弹层内的 `readonly`、`16px` 隐藏 `<textarea>` 执行 `setSelectionRange` 与 `document.execCommand('copy')`，并叠加现代异步 Clipboard API 双通道兜底，彻底解决 iOS Brave（`WKWebView`）、Safari、内嵌浏览器及非 HTTPS 场景下剪贴板写入被拒或手势激活态过期失效的问题；同时为只读命令/配置文本框增加点击全选并放大移动端复制按钮触控热区。
- **新增注销登录二次确认与弹层层级修正**：桌面侧栏、移动端「更多」抽屉及设置页的「注销登录」统一接入二次确认弹窗（覆盖全部 7 种语言），并上调 `Modal / Drawer` 与 `Select / Dropdown / Popconfirm` 的全局 `z-index` 层级，避免移动端抽屉遮挡。
- **极简登录与全界面去冗余文案**：移除登录页与首次初始化页左侧长篇宣传栏、底部加密标语、「单管理员锁」徽章及折叠说明，桌面与手机端统一采用纯粹居中的极简卡片；同时清理全站页面副标题、快捷接入弹窗长段告警/折叠手册、抽屉提示句及装饰徽章。
- **优化首页网络拓扑图比例**：改为基于 `ResizeObserver` 容器真实像素宽度的 `1:1` 视图绘制（节点高 `38px`、行距 `46px`、最大高度 `240px`），消除宽屏下 `viewBox` 等比放大造成的巨型节点框与字号膨胀。

## [0.5.0] - 2026-11-27

### Authentication & Security

- 管理控制台认证体系重构为**唯一管理员电子邮箱 + 密码**，并引入类 Nginx-UI **首次安装引导与防访客抢注安装锁（Install Lock）**（`auth.rs` / `httpapi.rs` / `cli.rs`）：
  - 全新部署或旧实例首次升级启动时，服务端自动生成高熵一次性初始化令牌（`VLK-XXXX-XXXX-XXXX-XXXX`）写入 `<db_dir>/.install_secret`（Unix `0600` 权限）并在日志输出引导横幅；未持有该令牌的外部访客无法抢注管理员（返回 `401` 且按客户端 IP 速率限制）。
  - 登录用户名强制校验标准电子邮箱格式，密码采用 `PBKDF2-HMAC-SHA256`（发行版 `210,000` 轮）与随机盐派生；通过 SQLite `CHECK (id = 1)` 与 `IMMEDIATE` 事务从存储层强制保证全局仅存在唯一管理员账户。
  - 完成首次手工注册（`POST /api/v1/auth/setup`）后立即自动删除 `.install_secret` 文件、擦除内存令牌并永久锁定公开注册入口（重复请求返回 `403`）。
  - 会话支持 `Bearer vls_...` 与 `HttpOnly; SameSite=Lax` Cookie 双通道鉴权，写操作针对纯 Cookie 请求校验 `Sec-Fetch-Site` 与 `Origin/Host` 一致性以阻断跨站及同站子域 CSRF，并对 `X-Forwarded-Proto` 严格限定可信反代来源；控制台内支持修改管理员邮箱、修改密码（可选同步注销其他设备会话）与一键吊销其他活跃会话。
  - 新增运维恢复子命令 `veilink admin show-install-secret` 与 `veilink admin reset-password`（重置密码同时立即吊销全部旧会话）；原有节点、映射数据及编程式 `veilink keys` CLI 保持无损兼容。

### Frontend Rewrite & Multi-Platform UX

- 前端管理控制台彻底抛弃旧 Vue 3 界面，基于 **React 19 + TypeScript + Vite 6** 全新设计与实现：
  - 构建现代化双主题（暗黑墨色层阶 / 暖纸浅色）设计系统：支持实时反向隧道拓扑图（`TopologyCanvas`）、命令面板（`⌘K / Ctrl+K`）、公网网关/内网节点可拖拽双栏检视器（`SplitPane`）、四栏分段式脱机与容器快捷接入弹窗、渐进式协议配置抽屉、可逆操作底部撤销 `Snackbar` 及高危操作量化损失确认框（`AlertDialog`）。
  - 新增顶栏常驻**统一通知中心（Notification Center）**：集中收纳异常/待关注节点、版本兼容提示、流量/状态遥测异常与 SSE 重连状态，支持单条忽略、会话已读、恢复提醒与一键直达节点排查，彻底消除首页及子页面顶部告警横幅引发的内容下移（零 CLS）。
  - 全分辨率与全平台深度适配：覆盖 4K 超宽屏（`1680px` 流体画布）、标准桌面与紧凑笔记本（`1440px / 1280px` 单行五卡 KPI）、平板区间自动图标轨与零露边抽屉（`768px–1180px`）、移动端（`390px / 360px` 专用触控卡片列表、`30%/60%/80%` 三档跟手 `BottomSheet` 详情抽屉、底部五项安全区拇指导航栏、iOS `16px` 输入防放大）以及含德语长词与阿拉伯语 RTL 在内的 7 语言国际化。

## [0.4.23] - 2026-11-25

### Bug Fixes & Stability

- 全面加固隧道多路复用与会话稳定性（`tunnel/mod.rs`）：拆分控制帧与数据帧双优先级写入调度（`SessionSender` / `spawn_session_writer`），避免高负载下保活 `FRAME_PING/PONG` 与控制帧被大流量阻塞；优化多流解复用慢消费者隔离与 `FRAME_RESET` 清理、原子同步会话状态及可疑无响应会话摘除（`pick_session`）；修复突发 UDP 流量下客户端 NAT 源端口变更导致的流重建问题，并增加连接池建连重试与 DNS 缓存失效清理。
- 修复 `VLESS + REALITY + Vision + VLESS Encryption` 全组合稳定性与协议一致性（`reality.rs` / `reality_hello.rs` / `vision.rs` / `vless_enc.rs`）：
  - 将 `VLESS Encryption` 由独立中继任务重构为内联状态机 `VlessEncStream`，严格校验 X25519 低阶公钥、补齐分片双工刷新与半死连接写错误传播，并实现服务端重启后 `0-RTT` 票据自动失效回退至 `1-RTT` 恢复建连。
  - 修复 `REALITY` TLS 1.3 ClientHello 填充位置（置于尾部 GREASE 之前）与默认 ALPN / 180s 时间窗配置；严格校验 ML-DSA-65 握手抄本签名；修正 `max_time_diff = 0` 语义（关闭时钟偏移限制同时保留重放防护）。
  - 修复 `XTLS Vision` 首包伪装帧合并（`append_initial_camouflage` / `wrap_vision_stream_started`）、首帧 UUID 严格校验，以及 `poll_flush` / `poll_shutdown` 写错误状态清理。
- 补全 `XHTTP` 与 `Hysteria2` 协议栈规范实现及连接稳定性（`xhttp.rs` / `hysteria2.rs`）：
  - `XHTTP` 原生支持 HTTP/1.1、RFC 9113 HTTP/2（含 h2c）及 RFC 9114 HTTP/3（QUIC + RFC 9204 QPACK 静态表与 RFC 7541 Huffman 解码），完善 `PUT` 方法、`Host`/自定义请求头校验、CORS 与分片上行配置。
  - `Hysteria2` 统一 QUIC 传输窗口与超时配置，修复流关闭清理及客户端无自定义 CA 时的证书校验加固。
- 新增覆盖 REALITY、Vision、VLESS Encryption 0-RTT 恢复、XHTTP H2/H3/QPACK、Hysteria2、多路复用优先级与 UDP NAT 保活的自动化单元测试与集成测试。

## [0.4.22] - 2026-11-10

### Security & Protocol Camouflage

- 优化默认 `User-Agent` 伪装：将控制面（HTTP/2 与 HTTP/1.1）及 XHTTP 数据面默认的 `veilink/1.0` 统一替换为桌面 Chromium 内嵌客户端标识 `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36 Electron/35.1.2`。
- 补全 XHTTP 自定义请求头透传：在 `stream-one`、`stream-up` 与 `packet-up` 全模式下统一注入 `xhttp.headers` 配置的 `User-Agent`、`Accept-Language` 与 `X-Custom-*` 请求头，并同步更新前端请求头占位示例。

## [0.4.21] - 2026-11-10

### Performance & Stability

- 消除隧道下行二次限速与多路复用队头阻塞（HoL Blocking）：移除 Server 端 `in_rx` 消费后的重复 `down_lim.wait`（仅在源端 Socket 读取处执行限速），单流通道容量提升至 `256` 帧（`4 MiB`），并将共享解复用器阻塞等待上限收敛至 `3s`，防止单条慢连接冻结整条隧道会话。
- 修复长期运行下半关闭与静默死连接占满 `MAX_STREAMS = 512` 槽位泄漏：为每条流引入双向共享活动时间戳，长连接传输持续保活，死连接在 `60s`（半关闭）/ `300s`（全开）无数据后自动发送 `FRAME_RESET` 并释放槽位。
- 优化服务端隧道会话池调度与僵尸会话清理：实时记录每条会话的 `last_rx_ms`（含 `FRAME_PONG`）与活跃流数，`pick_session` 自动跳过断连滞留的僵尸会话并优先选择最低负载会话。
- 新增客户端目标域名有界内存 DNS 缓存（上限 `1024` 条，TTL `60s`），消除高频建连下重复解析开销。
- 优化 XHTTP、REALITY 与 Vision 长期运行内存占用：XHTTP 孤儿会话支持 `15s/120s` 自动回收，移除 HTTP 块解析逐字节 `drain().collect()` 拷贝，并对超过 `256 KiB` 的读写缓冲在消费后自动回缩至 `64 KiB`。
- 控制面 SQLite `audit` 审计表自动保留最新 `2000` 条记录，删除节点时同步清理全部关联内存状态。

## [0.4.20] - 2026-11-09

### Features & Improvements

- 节点接入令牌（`-enroll-token`）改为加密持久化保存且永不过期：多次生成接入命令始终复用同一节点令牌，不会覆盖或注销原有令牌。
- 重构“快捷接入”弹窗布局与交互：移除令牌到期提示、撤销接入令牌与重置节点凭据区域；将“标准容器 / 脱机容器 / 脱机二进制 / state.json”整合为单命令框四栏分段切换，打开弹窗即自动生成命令，并支持就地修改管理地址与一键更新。

## [0.4.19] - 2026-11-08

### Bug Fixes & UI Refinements

- 优化“快捷接入”弹窗布局与统一视觉风格：将参数与证书告警说明全部收纳进折叠面板，采用统一分段切换器（`Docker 含参` / `二进制含参` / `state.json`）展示脱机运行参数，并增加按钮与命令文本框及相邻操作按钮之间的间距。
- 修复移动端与窄视口下服务端表格中“隧道”列（如 `VLESS / TCP · REALITY + Encryption`）与“连接地址”列被逐字符折行挤压的问题。

## [0.4.18] - 2026-11-08

### Features & Improvements

- 支持 `server` / `client` 节点在无法连接 Hub（Master）时通过 Hub 直接导出含完整运行参数的脱机/混合版本：
  - Hub 的 `/api/v1/nodes/{id}/join` 接口及前端“快捷接入”弹窗新增一键复制 **脱机含参 Docker 启动命令**、**脱机含参单二进制启动命令**，并支持一键导出/复制 `state.json` 脱机配置文件。
  - `server` 与 `client` 子命令新增 `-bootstrap-state`（兼容 `-offline-state`）参数，支持传入 Base64 编码参数、JSON 字符串或脱机文件路径；首次启动即刻应用内嵌的隧道、绑定与端口映射配置，无需依赖 Hub 网络可达，且在网络恢复时自动使用预置长期凭据与 Hub 同步。

## [0.4.17] - 2026-11-05

### Bug Fixes

- 修复节点访问未备案域名或跨网控制面（如 `vl.vekt.cc.cd:8843`）被运营商 DPI 按 TLS `ClientHello` 明文 SNI 注入 `TCP RST`（`SSL_ERROR_SYSCALL` / `os error 104`）及公共 DNS 解析失败的问题：当常规 TLS 握手被重置或超时时，自动使用纯净 UDP DNS（`119.29.29.29` / `180.76.76.76`）并回退为省略明文 SNI 扩展的 TLS 握手（仍严格校验服务端 `*.vekt.cc.cd` 证书并携带加密层 `Host` 头路由），且支持 `-master-addr https://<IP>:端口 -control-server-name <域名>` 直连模式。
- 修复隧道双向打流期间 `ping_interval.tick()` 在 `tokio::select!` 中取消未完成的 `read_frame` 导致帧边界错位断流的问题：将会话保活 `FRAME_PING` 拆分为独立异步任务，并在发送 `FRAME_RESET` 前先释放流接收端以避免通道满时死锁，同时为 XHTTP 响应头统一立即 `flush`。

## [0.4.16] - 2026-11-05

### Bug Fixes

- 修复端口映射限速（`bandwidth_limit`）在高带宽（`>130Mbps`）或小分片下因 `sleep_us > 1000` 阈值截断失效以及多并发连接未共享配额的问题：引入映射级共享令牌桶 `BandwidthLimiter`（50ms 突发窗口 + 动态读取分片），将上行/下行限速置于流读取侧，并补齐 UDP 映射限速。
- 修复各节点状态刷新与事件上报不及时的问题：为 `Ring` 与 `tunnel::Runtime` 增加异步状态变更通知（`Notify`），移除 `refresh` 时多余的快照重拉取（`PATH_PULL`），在控制面 SSE `node` 事件中补齐 `node_id` 字段并优化刷新等待窗口，使节点链路建立/断开、日志与手动刷新在单次 RTT 内即时上报。
- 提升隧道在持续流量与高并发下的稳定性：为服务端与客户端隧道会话增加 15 秒 `FRAME_PING` 保活与 45 秒读空闲超时检测，移除收到 `FRAME_HALF` 后 10 秒强制中断活跃对端传输的逻辑，消除 `FRAME_PING` 回复与分流通道阻塞，并修复 XHTTP `packet-up` 会话按创建时间误淘汰活跃连接及上行连接断开后自动重连重放。

## [0.4.15] - 2026-11-05

### Bug Fixes

- 修复节点通过 HTTPS/反向代理连接 Master 控制面时偶发 `Connection reset by peer (os error 104)` 的问题：支持 TLS `h2` / `http/1.1` ALPN 协商与回退、持久连接池复用、TCP Keepalive、IPv4 优先双栈拨号及瞬时传输错误自动重试。
- 修复内嵌 `default` 节点心跳排空 Master 全局日志环形缓冲区导致远程节点与 Master 日志被覆盖为 `default` 的问题，并将 `Ring` 日志注入 `tunnel::Runtime` 以完整采集各节点隧道事件。

## [0.4.14] - 2026-11-05

### Features

- 后端全量迁移至 Rust（Tokio + Axum + Hyper + Rustls + Quinn），移除全部 Go 代码；单二进制通过 `rust-embed` 内嵌 Web 静态资源，统一承载 `master`、`server`、`client` 三种角色，100% 兼容既有 `veilink.db`、`master.key` 与节点 `state.json` 永久凭证。
- 控制面由 gRPC 切换为纯 HTTP JSON（`/api/control/{enroll,pull,events}`，支持 `?wait_ms=` 长轮询即时唤醒），天然兼容 Nginx / Caddy 等标准 HTTP 反向代理，无需配置 `grpc_pass`。
- 管理台接入服务端事件流 SSE（`/api/v1/events`），节点心跳、隧道状态、流量统计与日志变更实时推送至前端并按需增量刷新，显著降低操作与状态感知延迟。
- 原生 Rust 实现完整隧道与安全协议栈：VLESS、REALITY（TLS 1.3 + X25519 + ShortID + 回落保护 + ML-DSA-65 后量子证书签名 + Chrome/Firefox/iOS ClientHello 指纹）、VLESS Encryption（X25519 / ML-KEM-768 0-RTT/1-RTT + native/xorpub/random）、Vision（零任务状态机）、Hysteria2（QUIC/HTTP3 QPACK `/auth` `233`）、XHTTP（`packet-up` / `stream-one` / `stream-up` / `auto` 及分离下行端点）与多路复用（`smux` / `yamux` / `h2mux` / `XUDP`）。
- 优化 Web 控制台交互：节点与映射编辑器统一采用居中弹窗，打开已配置节点时自动解析并完整回填已存储配置（从 X.509 证书反推有效期天数、自动识别 VLESS Encryption 模式、恢复 Flow 与 XHTTP 参数）；优化设置页、审计页（分类筛选、检索与 100 条分批加载）与登录页（移除密钥框提示并将退出按钮改为“注销登录”）。
- 补齐节点接入令牌签发（`node.enroll.token`）、撤销（`node.enroll.revoke`）与凭证重置（`node.credential.reset`）的数据库审计记录及前端中文标签，并支持通过 `VEILINK_TRUSTED_PROXIES` 配置受信任反代 IP。

### Bug Fixes

- 对齐 Xray-core 的 XHTTP `auto` 模式选择策略（REALITY 默认选 `stream-one`、配置下载端点选 `stream-up`、非 REALITY 选 `packet-up`），修复 REALITY + XHTTP `auto` 组合校验并在前端编辑器自动显示为只读有效模式。
- 统一前后端时区为 `Asia/Shanghai`（`UTC+8`），并在前端同步服务端响应头时钟偏移，彻底消除浏览器与服务端微小时间差导致的“时钟超前”误报。
- 修复 `VisionStream` 与 `RealityTlsStream` 在底层连接返回 `Poll::Pending` 时的帧缓冲背压跟踪，防止高负载网络背压下重复编码发送或缓冲滞留。
- 为 Master 控制面 TCP/TLS 连接增加 75 秒读写空闲超时回收（`IdleTimeoutIo`）与 HTTP/2 Keep-Alive 探测，防止空闲连接长期占用连接池信号量。
- 修复删除旧 API Key 后新建未命名 Key 触发 `UNIQUE` 约束冲突的问题；修复多路复用流 ID 回绕时跳过保留 ID `0` 与活跃流 ID；将 `RealityReplayCache` 升级为 `HashMap + VecDeque` 实现 $O(1)$ 满容量淘汰；支持节点拨号与目标转发的 IPv4/IPv6 双栈 DNS 回退。
- 移除 Hysteria2 客户端 `SkipServerVerification`，未配置自定义 CA 时默认使用 `webpki-roots` 系统根证书池，非空无效 `ca_pem` 直接报错拒绝。
- 加固 XHTTP 服务端会话表：校验 `sid` 合法性、限制并发会话上限为 1024、采用 64 包有界通道与乱序窗口、增加 15 秒请求头读取超时与 4 MiB 请求体上限，并自动清理孤儿会话。
- 控制面接入 `auth_fails` 防爆破限流并增加 `X-Veilink-Auth-Rejected: 1` 认证拒绝响应头，防止反向代理或 WAF 返回的 401/403 误触发节点擦除本地永久凭证。
- 强化隧道加密初始化错误传播（禁止异常配置静默降级为明文）、服务端监听并发上限信号量、UDP `peer_streams` 回收、多路复用子流 10 秒阻塞超时、客户端异步 DNS 解析与指数退避重连，以及旧版 4032 字节 ML-DSA-65 私钥配对校验。

### Maintenance

- 对标 `clash-rs` 与 `meow-rs` 优化数据面热路径（REALITY 原地加解密与游标读取、VLESS AEAD 批量封装、XHTTP 单缓冲 chunked 写入与流水线、多路复用 16 KiB 对齐聚合读写），120 项全协议矩阵往返耗时缩短 40%~52%，单流吞吐最高提升 157%。
- 收敛 `.github/workflows/release.yml` 最小权限并补齐 `aarch64-unknown-linux-musl` 交叉编译链接器配置，更新 `README.md` 与 `THIRD_PARTY_NOTICES.md`。

## [0.4.13] - 2026-11-04

### Features

- Web 控制台构建产物通过 Go `//go:embed` 直接嵌入 `veilink` 单二进制，发布压缩包与 Docker 镜像不再依赖外部 `html/` 或 `/opt/veilink-web` 目录。
- 按照前端设计规范全面重构 Web 控制台界面：新增深色/浅色双主题切换与持久化、左侧导航 Lucide 图标、自定义版本浮层、侧边抽屉式（Drawer / 移动端 Bottom Sheet）节点与映射编辑器。
- 移除浏览器原生 `<dialog>` 与 `<details>`，统一改为受控 Teleport 浮层（400/520/720px 三档尺寸、高危操作独立 AlertDialog 与后果动作文案）及 CSS Grid `0fr -> 1fr` 折叠面板。
- 持久化当前工作台导航标签页至 `sessionStorage`，刷新页面保持上下文不丢失。

### Bug Fixes

- 彻底修复页面切换时出现两个滚动条闪烁消失的问题：移除侧栏独立滚动、表格行入场位移动画与隐藏 DOM 滚动容器，全站仅保留 `main#main.stage` 唯一垂直滚动区。
- 优化 1440px 桌面视口下服务端表格列宽与长字段换行布局，确保操作列按钮完整显示。

### Maintenance

- 更新 `.github/workflows/release.yml`、`.github/workflows/development-artifacts.yml`、`Dockerfile` 与 `Dockerfile.release` 构建与打包契约测试，适配单二进制内嵌 Web 产物。

## [0.4.12] - 2026-10-31

### Bug Fixes

- 修复 REALITY listener 关闭生命周期：同时取消 REALITY 上下文、关闭包装 listener，并等待在途握手协程退出，避免连接和 cover 资源泄漏到后续会话。
- 降低连续协议矩阵运行时出现连接建立或 UDP 回包等待的概率。
- Master 嵌入式服务测试改用动态端口；失败时等待后台 Master 和 embedded server 完整退出。
- 普通 Go 包测试逐包执行并输出失败包诊断，移除 CI 对本地 `.gitignore` 参考目录 `ref/` 的错误依赖。

### Features

- 扩展原生协议回归覆盖：75 项 VLESS、REALITY、TLS、Hysteria2、mux、XUDP、XHTTP 往返矩阵。
- 增加 350 项 XHTTP 组合矩阵，以及 Hysteria2 绑定级凭据、跨绑定凭据和目标隔离验证。

### Maintenance

- 重构 GitHub Actions 发布流水线，拆分普通 Go 包、隧道回归、协议矩阵、XHTTP、vet、race、integration 和前端检查。
- 发布构建使用预编译二进制装配多架构 Docker 镜像，Docker 阶段不执行源码编译。
- 发布产物包含 Linux amd64/arm64、macOS amd64/arm64 和 Windows amd64 压缩包及 SHA256 校验和。

### Verification

- GHCR 发布 `linux/amd64` 与 `linux/arm64` 多架构镜像。

## [0.4.11] - 2026-10-29

### Bug Fixes

- 修复 `.table-scroll` 缺失 `overflow-y: hidden` 导致浏览器自动计算纵向滚动条的问题。
- 为 `.workspace` 明确指定 `overflow: hidden; height: 100%`，消除内容区与顶栏之间的滚动槽位争抢。
- 修复 HTML 元信息 `color-scheme`，保持浏览器系统控件主题一致。

### Maintenance

- 全站升级 `surface-0` 至 `surface-3` 暗色层级。
- 统一导航和操作按钮热区与按下反馈，加入精细暗色滚动条样式。

## [0.4.10] - 2026-10-29

### Features

- 重构“快捷接入”弹窗和表单，精简冗余文案。
- 将临时接入令与永久凭据重置解耦，把节点凭据重置移入高危操作区域并增加二次确认。

### Bug Fixes

- 移除根元素多余滚动槽位，杜绝切换视图时根视口与内容区双滚动条重叠闪烁。
- 优化暗色模式输入框聚焦样式和窄宽排版。

## [0.4.9] - 2026-10-29

### Features

- 支持节点凭据显式重置，重置后旧凭据立即失效。
- Master 启动时自动清理历史遗留的节点凭据过期时间戳，使存量凭据永久生效。

### Bug Fixes

- 修复节点凭据 30 天过期导致节点崩溃重启和断连的问题。
- 修复 Web 控制台切换视图时外层视口与内部内容滚动条同时出现的问题。

### Upgrade Notes

- 保持 schema 6 兼容；若节点本地 `state.json` 已被擦除并进入重启循环，升级 Master 后重新生成接入命令即可恢复。

## [0.4.8] - 2026-10-07

### Features

- 自动迁移 schema 5 数据库到 schema 6，并在迁移前备份包含 WAL 已提交数据的数据库和部署密钥。
- 支持新版种子配置，并兼容 v0.4.2 ML-DSA 展开私钥。
- 带宽上限改为纯数字输入，按映射共享双向独立令牌桶，支持 TCP 背压和限速热更新。
- 统一使用镜像内置 Web，发布统一的 master/server/client Docker 镜像。

### Bug Fixes

- 开启 TCP keepalive，修复 XHTTP 握手后残留的 15 秒写 deadline。
- 未知或损坏数据库结构继续严格拒绝，不覆盖或删除未知数据。

### Upgrade Notes

- Master、Server、Client 必须同步升级到 v0.4.8；升级前应备份持久化数据和部署密钥，不要同时运行新旧 Master。

## [0.4.7] - 2026-10-05

### Bug Fixes

- 调整 Mux 授权连接池调度，优先使用空闲且已授权的底层连接，避免慢读者阻塞仍有空闲连接的请求。
- 合并 Mux 应用记录的帧头和载荷写入，减少不必要的等待。

### Verification

- 通过 52 个 TCP 小数据组合、24 个非 XHTTP 慢读者组合和 4 种传输的 UDP 单包测试。
- 全量 Go 测试、go vet、integration、前端测试、生产构建和三角色本地统一镜像检查通过。

### Upgrade Notes

- 统一镜像为 `ghcr.io/aurorax-neo/veilink:v0.4.7`，支持 Linux amd64/arm64；前端资源版本为 `web-v0.4.7`。

## [0.4.6] - 2026-10-05

### Features

- 支持连接池增量扩缩容，保留未修改映射的监听器和已有业务连接。
- 缩容时排空退休连接，覆盖普通 TCP、UDP 控制连接以及 smux/yamux/h2mux。

### Bug Fixes

- 修复并发缩容时向排空连接分配新流的竞态和退休空闲 Mux 连接清理延迟。
- 配置应用失败不推进已应用修订，目标与授权撤销仍即时关闭受影响连接。

### Verification

- 通过 Go 全量测试、vet、integration、相关 race、前端构建和三角色本地启动检查。

## [0.4.5] - 2026-10-06

### Bug Fixes

- 为 REALITY 客户端握手增加 15 秒上限并响应取消。
- 将绑定认证改为不可变索引查找，避免认证成本随绑定数量线性增长。
- 修复 Xmux 最后租约释放后的空闲连接和配置键泄漏。
- 修复 XHTTP packet-up 上传路径、并发上传失败清理和写 deadline 更新。

### Verification

- 通过 579 个合法协议配置、5 条传输路径共 2895 项测量，以及追加的 120 项 XHTTP 测量。
- 通过 Go 全量测试、vet、race、integration、前端测试、生产构建和统一镜像三角色检查。

### Upgrade Notes

- 统一镜像为 `ghcr.io/aurorax-neo/veilink:v0.4.5`，后端修复需要更新镜像，单独拉取 Web 静态资源不会更新后端。

## [0.4.4] - 2026-10-05

### Bug Fixes

- 隧道配置增量应用时保留未变化的连接和监听器，应用失败保留最后成功配置。
- 修复 XHTTP 与 REALITY 的 HTTP/2、auto、stream-up、header/cookie 组合及非法请求校验。
- 修复 REALITY listener 关闭时的数据竞争和未完成握手的取消处理。
- 修复 Web auto 模式字段、REALITY 下错误强制填写 VLESS Encryption，以及窄屏设置页布局。

### Verification

- 通过 350 组有效 XHTTP 组合、17 组非法组合、24 组大数据组合和 8 组分离下行组合。
- 通过 Go 全仓测试、vet、相关 race、integration、前端测试、生产构建和统一 Docker 镜像检查。

### Upgrade Notes

- 三种角色使用统一镜像 `ghcr.io/aurorax-neo/veilink:v0.4.4`，前端资源版本为 `web-v0.4.4`。

## [0.4.3] - 2026-10-05

### Bug Fixes

- 修复 ML-DSA 握手、加密开关和 Web 发布更新流程。
- 该版本的原始线上 Release 仅包含自动比较链接，现已补齐为按 Tag 归档的版本条目。

## [0.4.2] - 2026-10-04

### Bug Fixes

- 修复 Web 更新超时、探测目标、设置页内边距、节点接入命令和刷新节流。
- 将镜像探测改为并发执行并限制单次探测超时，避免镜像不可用时阻塞页面。
- 修复节点刷新双击造成的重复请求。

## [0.4.1] - 2026-10-04

### Bug Fixes

- 增加可持久化的 Server URL 设置，并让登录、API 和 SSE 客户端使用该地址。
- 修复设置页居中、探测结果展示和预置 Web 模式下前端版本回退。
- 改进运行时镜像健康检查参数解析并补充 `curl`。

### Maintenance

- 修正 Master 卷挂载说明并统一镜像部署文档。

## [0.4.0] - 2026-10-04

### Bug Fixes

- 移除独立前端镜像和旧的 `-backend` 镜像别名，只发布统一 Veilink 镜像。
- 清理 Master 持久化的旧 `html_dir` 路径，启动时安全处理过期配置。
- 统一 Web 发布 Tag、候选资源路径和预置前端回退逻辑。

### Maintenance

- Docker 构建默认使用官方镜像源，修复跨架构 CI 构建依赖本地镜像配置的问题。
