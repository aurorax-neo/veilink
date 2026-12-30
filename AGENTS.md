# Veilink Project Rules

## Frontend UI Hard Rules

### 1. 严禁一切侧边弹出页面 / 抽屉（No Side Drawers or Slide-Overs）
- **绝对禁止**在任何业务场景中设计或使用从右侧（或左侧）滑出的弹出页面、抽屉或侧边检视面板（包括 `Drawer`、`InspectorDrawer`、Slide-over 详情页、侧边编辑页等）——**无论只读查看还是表单编辑一律禁止**。
- 所有需要弹层承载的交互（新建、编辑、配置修改、对象详情查看、节点/映射属性检查、快捷接入、二次确认）**必须统一使用视口正中央的居中模态弹窗（`Modal`）**。
- 信息密度高或需要大画布的视图（如网络拓扑图）必须做成**独立完整页面**，不要挤压在仪表盘局部卡片或侧边栏中。
- 唯一例外：移动端超窄屏的全局主导航汉堡菜单；桌面端与所有业务详情/编辑均严禁侧边弹出面板。

### 2. 居中弹窗（Modal）与按钮靠右对齐约束
- 分档定宽（`sm: 480px`、`md: 680px`、`lg: min(92vw, 880px)`），最大高度 `min(88vh, 88dvh)`，四周保留视口安全留白。
- 固定头尾、仅中间 `.overlay-body` 单区滚动（`scrollbar-gutter: stable`、`overscroll-behavior-y: contain`）。
- **底栏、表单与卡片操作按钮一律物理靠右对齐（`direction: ltr; justify-content: flex-end`）**：所有居中弹窗（`Modal` / `DetailModal` / `AlertDialog` 的 `.overlay-foot`）、气泡确认（`.popconfirm-actions`）、卡片表单提交区（`.form-actions`）、移动端列表卡片操作栏（`.mobile-card-actions`）及横幅/子面板操作组（`.action-group-end`），无论桌面端、移动端还是任何语言环境（含 `[dir='rtl']`），操作按钮**一律紧凑停靠在物理右侧**（按钮 `flex: 0 0 auto`，严禁 `flex: 1` 从左边缘铺满拉伸，严禁 `width: 100%` 左对齐包裹容器，严禁在 RTL 下被镜像翻转到左下角），并严格遵循「次操作/危险操作在左、主操作按钮固定在物理最右侧」，验收时须通过 `getBoundingClientRect()` 实测物理右边界。
- 表单弹窗禁止点击遮罩直接关闭，支持 `Esc` 脏数据防丢二次确认、焦点陷阱与关闭后焦点还原，表单内布尔项使用 `Checkbox` 而非即时 `Switch`。

### 3. 设计规范基线
- 遵循四级字阶（`--fs-metric: 24px`、`--fs-title: 18px`、`--fs-body: 14px`、`--fs-caption: 12px`；移动端 `<= 768px` 输入框 `16px`），单主色（`--accent`），无 `--purple`，常规协议标签保持中性。
- 逻辑 CSS 属性（支持 RTL），全局保留 `overscroll-behavior-x: auto`，严禁在滚动弹窗遮罩使用 `backdrop-filter: blur()`。
- 任何前端改动交付前必须通过单元测试、类型检查、生产构建（同步至 `backend/internal/webui/dist`）及真实 Chromium 多分辨率视觉/交互回归验证。

## Backend & Protocol Architecture Hard Rules

### 1. 统一对等节点（Equal Peer）与多跳安全边界
- 所有数据面节点统一采用对等模型（`role = "peer"`，`veilink node` CLI 子命令，同时 100% 保持 `veilink server` / `veilink client` 兼容别名及 `v0.8` 节点未携带 `?peer=1` 时的严格向下兼容快照投影）。
- 任何经由 `PeerRouteHeader` 的单跳或多跳中继转发（含 TCP/XUDP 流与 `UdpFlowRegistry` 原生不可靠 Datagram 流）**必须通过 `authorize_peer_route_hop` 严格校验**：将 `ttl <= 4`、`route_id`、`channel`、入站/出站 `binding_id`、剩余跳序列及 `final_target` 钉死在本节点 Master 签发的 `Snapshot.mappings` 白名单内，严禁产生可被边缘节点滥用的开放代理或任意内网端口扫描通道。
- 服务端敏感密钥材料（TLS 私钥、REALITY 私钥、ML-DSA-65 种子、VLESS 解密私钥）严禁下发至拨号侧节点的派生公共隧道模板。

### 2. 纯 Rust 静态构建与抗审查线上包纹零退化
- 后端必须保持 **100% 纯 Rust 实现**（零 CGO、不引入外部 C/C++ TLS 或 Brotli 库依赖，确保 `x86_64-unknown-linux-musl`、`aarch64-unknown-linux-musl`、`apple-darwin` 与 `windows-msvc` 五平台 `--locked` 编译与 `cargo clippy --locked --all-targets -- -D warnings` 零警告通过）。
- 内层路由封装（如 `PeerRouteHeader` `"VP\x01"`）必须严格运行在已完成认证与加密的隧道流内部，**绝对禁止向任何外层 TCP/UDP 线上报文泄漏自定义明文字节或破坏既有抗审查握手指纹**（REALITY、Vision、Chrome 158 PQ+ECH QUIC Initial、Chromium H2/H3 MASP、Tsubasa v2 `quic`/`obfs`）。
