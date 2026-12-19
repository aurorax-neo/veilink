# Veilink 前端重设计方案（Design Specification）

- **日期**：2026-12-19
- **状态**：待审阅（Draft for Approval）
- **参考规范**：
  - `/Users/wunk/code/前端设计规范总结/AGY_PROJECTS_FRONTEND_DESIGN_SUMMARY.md`（通用前端设计与工程细节规范）
  - `/Users/wunk/code/前端设计规范总结/FRONTEND_DESIGN_VIDEO_SPEC.md`（全量 36 期前端设计规范）
- **选定方案**：方案 A — 精密网络运维工作台（对标 Tailscale / Headplane + Linear）

---

## 1. 背景与目标（Intent & Why）

当前 Veilink 控制台（`frontend/`，React 19 + Vite + 内嵌 `rust-embed`）虽具备基本功能，但经逐条对照两份设计规范核查，存在多处结构性与视觉短板：

1. **视觉与“去 AI 味”不达标**：`app.css` 混用 15+ 种零碎字号（大量仅差 `0.5–1px`）、多处 `text-transform: uppercase` 小标题、6 种高饱和彩色胶囊与无配额上限进度条并存；缺失连续曲率圆角（`corner-shape: squircle`）、两层同光源卡片阴影、按钮光学居中（`text-box`）与等高扫光骨架屏。
2. **信息架构与数据视图断层**：顶栏右侧塞入 7 个入口且版本号在顶栏与设置页重复出现；总览顶部摆 5 张 KPI 卡且与下方表格无联动；节点与映射表缺统一分页与三态列排序；拓扑图在手机端仍直接硬塞桌面 SVG 横向滚动；`NodesView` 用 5 项 `Segmented` 突破 2–4 项限制。
3. **交互语义、路由与移动端细节欠缺**：`PageHeaderActions` 用 `useEffect` 导致首帧闪跳；`Tooltip` 未走 Portal 易被裁切；`Select` 缺键盘上下键导航；需要点「保存」的表单中误用立刻生效型 `Switch`；路由仅用 Hash（`#/...`）未同步 `history.pushState` / `popstate` 与 `document.title`；存在 `overscroll-behavior: contain` 阻断横向滑动返回风险；移动端缺 `enterkeyhint`/`inputmode`、登录页 `100dvh` 偏上平衡与发版旧页热检测。

本次重设计的目标是将 Veilink 控制台整体升级为一套**冷静克制、信息层级锐利、全分辨率零溢出、全交互高质感**的现代网络控制面，同时严格保持单二进制轻量内嵌与后端 API 契约兼容。

---

## 2. 目标、非目标与反目标（Goals / Non-Goals / Anti-Goals）

### Goals（必须达成）
- 建立严格收敛的单一语义令牌体系：**暖石墨灰表面阶梯** + **单一强调色** + **严格 4 档字号** + **零 `uppercase`/斜体滥用** + **光学居中与连续曲率圆角**。
- 重构导航与顶栏正交边界：新增独立一级页「关于（`/about`）」作为全站唯一版本落点，顶栏精简为单行 `48px`，全局页（设置 / 账户 / 关于）职责完全解耦。
- 落地完整数据界面体验：总览顶部收敛为 4 张核心 KPI（含更新时间与口径说明）、桌面/手机双形态拓扑（桌面正常灰/异常红置顶折叠 + 联动下方列表；手机折叠健康列表 + 底部半屏 `BottomSheet`）、全站统一 `Pagination` 组件与类型感知三态列排序。
- 严格执行编辑弹窗与控件语义规范：**所有新建/编辑/配置类窗口 100% 视口居中 `Modal`**（含 `Tab` 焦点锁、防遮罩误关、草稿保护、弹窗打开暂停后台重绘/脉冲动画），侧边 `Drawer` 仅用于只读详查与移动端导航；需点「保存」的表单统一改用 `Checkbox`。
- 完整 `history.pushState` + `popstate` 路由栈（兼容旧 `#/` 链接自动转换）、`overscroll-behavior-x: auto` 保留返回手势、移动端 `100dvh` / `>=16px` / `enterkeyhint` / `inputmode` 适配、发版后旧页哈希检测温和提醒。
- **国际化边界（设计决策）**：沿用现有 `frontend/src/i18n.ts` 的 `Dict` 边界——将所有新增壳层/导航/「关于」/统一分页/总览联动/审计时间档/日志导出与跳至最新等公共界面词条纳入 `Dict`，并在 7 种语言（`zh-CN` / `en` / `de` / `id` / `th` / `vi` / `ar` RTL）中补齐原生译文（消除新增词条缺漏与长译文溢出，确保德语/印尼语/泰语/越南语/阿拉伯语 RTL 实测达标）；复杂隧道协议表单内部说明与校验提示保持精简中文，不做全量数千条业务文案的 7 语种重写。
- 交付前完成 §14 全常见分辨率与全交互浏览器实测验收。

### Non-Goals（明确不做）
- 不修改隧道数据面或控制面 `/api/v1/*` JSON 协议与数据结构。
- 不引入重型第三方组件库或 CSS 框架（不引入 Tailwind、Ant Design、MUI、Radix），继续使用 React 19 + TypeScript + `lucide-react` + 模块化原生 CSS 令牌，控制内嵌包体。
- 不新增独立后端业务接口（仅允许在 `backend/src/httpapi.rs` 为 `index.html` 补齐 `Cache-Control: no-cache, no-store, must-revalidate`、为 `/assets/*` 补齐长缓存头，并验证 SPA 回退路由）。
- 不涉及原生桌面客户端（GPUI §12 规范不适用于本 Web 项目）。

### Anti-Goals（即使功能可用也视为失败）
- 任何页面出现“AI 味”残留：同一页超过 4 档字号或存在 1px 差字号、彩色胶囊大杂烩、卡片套卡片边框、卡片发光或内容卡片毛玻璃、无上限累计流量的满格进度条。
- 任何新建/编辑/配置修改窗口从右侧 `Drawer` 弹出或在表格行内手风琴展开。
- 任意必测分辨率（`360px` 至 `2560px`）出现非预期水平溢出（`scrollWidth > innerWidth`）、元素遮挡/裁切、表头错位或怪异竖排折字。
- 弹出 `Toast`、聚焦搜索框或挂载页面主按钮时发生布局抖动（CLS > 0px）。
- 阻断 macOS 双指或手机边缘横向滑动返回手势。
- 破坏现有后端 74 项单测、前端单测或认证/时钟校准安全边界。

---

## 3. 备选方案对比与选型（Approaches）

在进入设计前评估了 3 套对标不同开源标杆的架构方案：

| 方案 | 开源对标 | 核心结构 | 取舍 |
| :--- | :--- | :--- | :--- |
| **方案 A（已选定）** | Tailscale / Headplane + Linear | 左侧精简双态细栏（`224px` / `60px`）+ 单行 `48px` 压平顶栏 + 全宽内容画布；只读详查走侧栏/底部半屏（支持 `↑/↓` 巡检），编辑全走居中 `Modal` | 8–9 个一级页面切换最直接，德语/印尼语/RTL 抗溢出最稳，信息密度与留白最均衡；偏冷静克制，缺少大卡片画廊感 |
| 方案 B | Vercel / Cloudflare Zero Trust + Pangolin | 无左侧栏，改为单行 `52px` 顶栏 + `40px` 下划线一级子导航（低频项收纳「更多 ▾」），最大宽 `1360px` 居中画布 | 横向表格与拓扑视野最宽阔；但在 `1280px` 笔记本或长译文语言下顶导易折叠进「更多 ▾」，高频跨页切换效率略低 |
| 方案 C | NetBird + Grafana / Lens | 图标窄栏 + 全页等高主从双栏分屏（左 62% 吸顶表 + 右 38% 常驻只读检查面板，可拖拽分屏） | 连续多节点排障效率最高；但在 `1280–1366px` 笔记本下主表可用宽度偏紧，结构改造成本最高 |

用户最终选定 **方案 A**，并吸收方案 B 的压平单行顶栏克制感与方案 C 在节点/映射只读详查中的键盘 `↑/↓` 快速巡检体验。

---

## 4. 视觉系统与语义令牌设计（`tokens.css` & `app.css`）

### 4.1 表面层级与色温统一（零混用、零半透明透底）
- **暗色模式（默认）**：暖石墨深灰（禁止纯黑 `#000`）
  - `--surface-0`: `#0b0b0a`（画布底）
  - `--surface-1`: `#151515`（侧栏 / 顶栏 / 嵌套次区）
  - `--surface-2`: `#1a1a19`（主面板 / 卡片 / 表格面）
  - `--surface-3`: `#20201e`（居中弹窗 / 浮层 / 悬停面）
  - `--surface-4`: `#272724`（深层浮层 / 选中态 / 激活轨道）
  - `--surface-input`: `#121211`
- **浅色模式**：暖纸白不透明表面（禁用半透明叠底发灰）
  - `--surface-0`: `#f5f5f3`
  - `--surface-1`: `#fafaf8`
  - `--surface-2`: `#fcfcfb`
  - `--surface-3`: `#f0f0ec`
  - `--surface-4`: `#e6e6e0`
  - `--surface-input`: `#ffffff`
- **边框与单层边框纪律（§8.3）**：
  - 发丝线宽 `--hairline-width`（`2dppx` 下 `0.5px`，普通屏 `1px`），色调与表面暖灰一致（`rgba(255,255,255,0.07)` 暗 / `rgba(24,24,22,0.08)` 浅）。
  - 视线从外向内最多穿过 **1 层边框**；面板内部按钮与子行不画外边框，悬停仅靠底色微调反馈，彻底拆掉卡片套卡片结构。

### 4.2 色彩克制与单一强调色
- **全站单一强调色（Accent）**：冷青绿（暗色 `--accent: #14b8a6` / `--accent-strong: #2dd4bf`；浅色 `--accent: #0f766e` / `--accent-strong: #115e59`，对比度均满足 WCAG AA `>= 4.5:1`），**仅用于**主行动按钮（Primary CTA）、当前导航指示条、焦点环与选中态。
- **状态色严格限定于真实健康/风险信号**：
  - 成功/连通：`--good`（暗 `#34d399` / 浅 `#059669`）
  - 警告/待同步/待建连：`--warn`（暗 `#fbbf24` / 浅 `#b45309`）
  - 故障/危险/报错：`--bad`（暗 `#f87171` / 浅 `#dc2626`），危险实心按钮前景锁定 `#ffffff`
  - 信息/脱机模式：`--info`（暗 `#38bdf8` / 浅 `#0369a1`）
- **移除装饰性多色**：删除 `--purple` 等与状态无关的高饱和装饰色；`VLESS` / `Hysteria2` / `REALITY` / `XHTTP` / `TCP` / `UDP` / `Vision` / `Encryption` 等协议标签统一使用高分离度的**中性暖灰胶囊**（`--badge-neutral-bg` + `--badge-neutral-border` + `--badge-neutral-fg`），让页面视觉焦点自然落到真实状态点与主操作上。
- 表格行内删除/吊销/停用等次级危险操作使用中性幽灵图标按钮（悬停才显红），仅关键确认弹窗与危险主动作使用实心危险色。

### 4.3 严格 4 档字号与光学排版
- **严格 4 档字号体系（每档间距 `>= 2px`，禁止任意 0.5px/1px 零碎字号）**：
  - `--fs-metric`: `24px`（`line-height: 1.25`，仅用于 KPI 大数字）
  - `--fs-title`: `18px`（`line-height: 1.35`，用于页面主标题 `<h1>`、登录/初始化标题）
  - `--fs-body`: `14px`（`line-height: 1.5`，用于正文、区块标题 `<h2>` 配合 `--fw-semibold`、弹窗标题、输入框、按钮、表格内容；移动端 `<= 768px` 所有输入框强制 `16px` 防止 iOS 自动放大）
  - `--fs-caption`: `12px`（`line-height: 1.5`，用于表头、侧栏分组名、时间戳、徽章、次级说明、分页文字）
- **样式禁令**：全局清除 `text-transform: uppercase` 与说明性 `font-style: italic`；`--font-mono` 仅用于 IP:Port、节点 ID、版本号、命令、代码与实时数字，不用于普通文本标签。
- **光学微调**：
  - 暗色字重降档：`--fw-regular: 360`、`--fw-medium: 460`、`--fw-semibold: 560`、`--fw-bold: 660`；浅色：`400 / 500 / 600 / 700`。
  - `p { text-wrap: pretty; }`；数字/延迟/流量/IP/时间统一 `font-variant-numeric: tabular-nums`；行内图标 `vertical-align: -0.125em`。
  - 按钮与徽章启用 `text-box: trim-both cap alphabetic;`（不支持的浏览器无损回退）。

### 4.4 圆角、同光源阴影与动效
- **连续曲率与同心圆角**：卡片/弹窗/按钮/输入框声明 `corner-shape: squircle;`（带标准 `border-radius` 回退）；嵌套关系满足 `outer = inner + gap`（如外面板 `16px`、内边距 `8px`、内项 `8px`；模态框 `16px`、内容区与按钮 `8px`）。
- **单光源两层卡片阴影（V25）**：
  - 所有阴影仅向下投射（`x = 0`，`blur > y`，`spread <= 0`，透明度 `<= 20%`，取底色深调）：
  - 内容卡片（浅色）：`0 1px 2px rgba(24, 24, 22, 0.05), 0 4px 10px -2px rgba(24, 24, 22, 0.04)`（暗色仅靠表面阶梯 + 发丝边框区分，不压重黑影）。
  - 浮层（下拉 / 通知中心 / Popconfirm）：`0 4px 8px -2px rgba(..., 0.14), 0 12px 24px -4px rgba(..., 0.12)`（暗色适度加深至 `0.45 / 0.32` 保持清晰层次）。
  - 居中模态框：`0 6px 12px -3px rgba(..., 0.16), 0 20px 44px -8px rgba(..., 0.18)`。
  - **彻底禁用**按钮外发光、内容卡片 `backdrop-filter` 毛玻璃、`body { background-attachment: fixed }`。
- **控件六态与连点防选字**：所有按钮具备默认 / 悬停 / 按下（加深 + `translateY(1px)`）/ `:focus-visible` / 加载态（内置微转圈 + 锁点防穿透）/ 禁用态（`opacity: 0.5; cursor: not-allowed`）；交互控件统一 `user-select: none; touch-action: manipulation;`，拦截 `e.detail > 1` 连点扩选；输入框聚焦使用双层内咬合阴影（Spec §6.2），搜索框聚焦宽度恒定（`0px` 位移）。

---

## 5. 壳层、导航边界与路由历史栈

### 5.1 正交导航体系（9 个清晰一级路由）
| 分组 | 路由路径 | 页面 | 说明 |
| :--- | :--- | :--- | :--- |
| 概览 | `/dashboard` | 总览 | 4 项 KPI + 联动双形态拓扑 + 精简状态表 |
| 网络 | `/servers` | 公网网关 | 服务端网关管理、多协议监听栈、接入/脱机导出 |
| 网络 | `/clients` | 内网节点 | 内网客户端管理、上下游关联、接入/脱机导出 |
| 网络 | `/proxies` | 端口映射 | 映射规则、即时启停开关、实时流量统计 |
| 可观测性 | `/logs` | 实时日志 | SSE 增量内存事件流、筛选、智能跟随与导出 |
| 可观测性 | `/audit` | 审计轨迹 | 写操作时间线、快捷时间档、分页与定位 |
| 系统 | `/settings` | 系统设置 | 子页签 `?tab=service\|appearance`，仅保留服务配置与界面偏好 |
| 系统 | `/about` | 关于（新增） | **全站唯一版本号落点**、运行模式、开源协议与快捷键表 |
| 账户（底栏菜单） | `/account` | 账户与安全 | 邮箱/密码修改、活跃会话管理、注销其它会话与退出登录 |

- **导航正交校验**：
  - 「关于」独立于「设置」，顶栏彻底移除重复的版本号下拉与引导图标，「系统设置」彻底移除重复的版本号卡片。
  - 「账户与安全」与「退出登录」仅挂载在侧栏底部的账户菜单中，与「系统设置」完全解耦。
  - 所有侧栏导航项均为标准 `<a href="/...">`，支持中键 / `Cmd/Ctrl + 点击` 新标签打开，点击仅用 `:focus-visible` 显示焦点环。

### 5.2 压平顶栏与零位移页头插槽
- **顶栏高度 `48px`**，全局在 `:root` 声明 `--header-height: 48px; --shell-pad-top: 16px;`：
  - 左侧：移动端菜单按钮（`<=768px`）+ 简洁面包屑（控制平面实时 SSE 状态微点 + 当前页标题；进入 `/settings` / `/account` / `/about` 时提供清晰的「返回总览」图标链接）。
  - 右侧仅保留 4 项高频工具：`⌘K` 全局检索触发器、通知中心铃铛（右上角锚定、向左膨胀、超过 99 显示 `99+`）、语言切换 `Dropdown`、深浅主题一键切换按钮。
- **页面主标题行（单行紧凑）**：左侧 `<h1>`（无冗余副标题），右侧统一收敛「刷新」按钮与 `#page-header-slot` 主操作插槽（如「新建网关」「新建映射」「自动刷新」）；`PageHeaderActions` 改用 `useLayoutEffect` 同步解析目标插槽，就绪前返回 `null`，彻底消除首帧闪跳（Zero CLS）。
- **移动端底部 `Tab Bar`（`<= 768px` 固定露出）**：`总览 / 网关 / 节点 / 映射 / 更多`，每项触控目标 `>= 44px`，底部适配 `env(safe-area-inset-bottom)`。

### 5.3 完整浏览器历史栈、手势放行与发版热检测
- **History API 路由（`types.ts` + `ConsoleContext.tsx`）**：
  - 新增 `routeFromLocation()` / `pushRoute(page, params?)` 工具，使用 `window.history.pushState` 同步路径与查询参数（`?tab=`、`?inspect=`）；重复点击当前相同路由不重复入栈；首次加载若为旧 Hash 链接（如 `#/servers`）或根路径 `/` 自动 `replaceState` 规范化至 `/servers` 或 `/dashboard`。
  - 监听 `popstate` 双向同步主视图、子页签、只读详查抽屉并自动收起临时弹窗；每次切换同步更新 `document.title = "${title} · Veilink"`。
- **后端静态路由与防缓存（`backend/src/httpapi.rs`）**：
  - `index.html` 与 SPA 回退响应强制 `Cache-Control: no-cache, no-store, must-revalidate`；带指纹哈希的 `/assets/*` 返回 `Cache-Control: public, max-age=31536000, immutable`；未知 `/api/*` 与 `/assets/*` 维持真实 `404`。
  - `frontend/vite.config.ts` 保持 `base: '/'`（所有单段路由 `/servers` 与嵌套资源均稳定解析 `/assets/*`）。
- **保留横向滑动返回手势**：全局及所有滚动容器显式声明 `overscroll-behavior-y: contain`（根容器 `overscroll-behavior-y: none`）与 `overscroll-behavior-x: auto`，彻底移除一切会拦截横向返回手势的 `overscroll-behavior: contain/none` 或 `overscroll-behavior-x: contain`。
- **发版旧标签页热检测（`lib/releaseCheck.ts`，NEW）**：
  - 记录页面启动时加载的入口脚本路径（`script[src*="/assets/"]`）；在 `window` 回焦（节流 60s）及每 5 分钟静默请求 `/`（`cache: 'no-store'`）比对最新入口脚本哈希，同时监听 `window` 的 `vite:preloadError`。检测到版本更新时在视口底角弹出温和非阻断提示条（「控制台已更新，刷新以启用新版」+「立即刷新」/「稍后」）。

---

## 6. 核心共享组件升级

### 6.1 统一分页组件（`components/ui/Pagination.tsx`，NEW）
- 覆盖所有可增长列表：`NodesView`（网关/节点）、`ProxiesView`（映射）、`LogsView`（日志分页视图）、`AuditView`（审计时间线）。
- 统一规格：默认每页 `20` 条，可选档位 `[10, 20, 50, 100]`（使用自定义 `Select`），展示总条数、当前区间、首页/上一页/页码/下一页/末页及跳页输入框（`inputmode="numeric"`、`enterkeyhint="go"`）；组件自带顶部单一发丝分割线（外部容器不重复加线），翻页后平滑滚动回表格/列表顶部；窄屏自动切换紧凑两行形态保留完整功能。

### 6.2 类型感知三态列排序（`lib/tableSort.ts`，NEW）
- 点击可排序表头按 `降序 ↓ → 升序 ↑ → 恢复默认` 循环；表头显式 `th, td { text-align: start }`（操作列 `text-align: end`），表格表头统一 `position: sticky; top: 0` 吸顶，宽表最右侧操作列在横向滚动时 `position: sticky; inset-inline-end: 0` 吸顶不丢失。
- 内置比较器：状态语义权重（异常/报错优先）、IPv4 32 位数值序、时间戳毫秒序、字节/端口号数值序、自然字符串序；空值始终置底。

### 6.3 居中编辑弹窗与只读浮层分治（`components/ui/Overlays.tsx`）
- **编辑类窗口铁律**：`NodeEditorModal`（由原 `NodeEditorDrawer.tsx` 规范化重构并更名）与 `MappingEditorModal`（`ProxiesView.tsx` 内编辑表单）均严格使用视口正中央 `Modal`：
  - 宽度分档：`sm: 480px`（简单确认/轻量操作）、`md: 680px`（映射编辑、内网客户端编辑）、`lg: min(92vw, 880px)`（公网网关多协议栈编辑、节点接入与脱机配置导出）。
  - 高度上限 `min(88vh, 88dvh)`，桌面外留白 `>= 24px`、移动端 `>= 16px`；顶部标题与底部操作栏固定，仅中间 `.overlay-body` 单区纵向滚动（`scrollbar-gutter: stable`）。
  - 表单弹窗启用 `isForm`：禁用点击遮罩关闭、支持草稿自动暂存、`Esc` 遇未保存修改先提示确认；开启期间设置 `document.documentElement.dataset.modalOpen = 'true'` 锁定底层滚动并暂停底层 `.badge-dot-pulse` 动画；补齐完整 `Tab` / `Shift+Tab` 焦点锁与关闭还原焦点。
  - **遮罩零闪帧**：使用纯半透明遮罩（移除遮罩容器上的 `backdrop-filter: blur(4px)`），为 `.modal-panel` 启用 `isolation: isolate; transform: translateZ(0); backface-visibility: hidden;`。
- **只读详查抽屉与移动端半屏面板**：
  - 桌面端保留 `InspectorDrawer`（仅用于只读查看节点或映射详情，绝不承载表单编辑），支持打开时同步 URL `?inspect=<id>` 与键盘 `↑/↓` 切换上下条记录并自动回顶。
  - 移动端（`<= 768px`）自动转为 `BottomSheet`（`30% / 60% / 80% dvh` 三档吸附，支持速度感知弹簧阻力、顶部拖拽把手、显式关闭按钮及浏览器返回键关闭）。

### 6.4 控件、骨架屏与通知细节
- **`Select` & `Dropdown`（`Controls.tsx`）**：补齐 `ArrowDown` / `ArrowUp` / `Home` / `End` / `Enter` / `Escape` 完整键盘导航与高亮项滚动跟随；选项 `> 8` 项自动带搜索框且列表限高 `264px`；Portal `z-index: 1710` 高于弹窗 `1600`。
- **`Checkbox`（`Controls.tsx`，NEW）与 `Switch` 分治**：新增带半选态（`indeterminate`）与可点击标签的 `Checkbox`；`Switch` 仅保留在列表中「拨了立刻生效 + Undo Snackbar」的即时启停场景，所有「需要点保存」的表单布尔项全部改用 `Checkbox`（含 `AccountView` 修改密码注销其它会话、`NodeEditorModal` 协议启用/XHTTP 开关、`MappingEditorModal` 启用状态）。
- **Portal `Tooltip`（`Badge.tsx`）**：改由 `createPortal(..., document.body)` 定位渲染（`z-index: 1730`），自动避让视口四边，绝不被表格或面板 `overflow: hidden` 裁切。
- **`Skeleton`（`components/ui/Skeleton.tsx`，NEW）**：提供 `SkeletonKpiGrid`、`SkeletonTable`、`SkeletonTopology`、`SkeletonCards`，所有数据视图首次加载统一渲染等高骨架屏而非空白文字。
- **`Toast` 与 `NotificationCenter`**：`Toast` 悬浮于视口根层（常规 `3.5s`、错误 `6.5s`、手动 `×` 关闭、长文本限高折行防撑破）；`NotificationCenter` 铃铛红点右上锚定、向左膨胀、`>99` 显示 `99+`，支持单条忽略、全部已读、查看/恢复忽略项与一键跳转对应页面排查。

---

## 7. 全视图页面设计细节

### 7.1 登录与初始化页（`LoginView.tsx` / `SetupView.tsx`）
- 极简居中单卡片（登录 `400px`、初始化 `440px`），零宣传标语、零装饰徽章。
- 容器使用 `min-height: 100dvh`，移动端竖屏采用视觉偏上黄金位（`padding-block-start: clamp(3rem, 9svh, 5.5rem)`，当软键盘压缩视口高度 `< 560px` 时自动收缩上边距避免按钮被挡）。
- 桌面端仅自动聚焦邮箱/安装令牌输入框（移动端不抢焦点）；补齐 `inputmode="email"`、`autoCapitalize="none"`、`enterkeyhint="next"`（前序字段）与 `enterkeyhint="go"`（密码框）；初始化命令框保留点击全选与同步栈纯净复制。

### 7.2 总览页（`DashboardView.tsx` & `TopologyCanvas.tsx`）
- **顶部 4 张等高 KPI 卡片**（`4` 列桌面 / `2` 列平板与手机，`items-stretch` 像素等高）：
  1. `公网网关`：`ready / total`（副行：`在线 X · 脱机 Y` 或 `全部正常`）
  2. `内网节点`：`ready / total`（副行：`在线 X · 脱机 Y`）
  3. `端口映射`：`已连通 X / 已启用 Y`（副行：`共 Z 条规则`）
  4. `累计流量`：总字节数（副行：`↑ 上行 · ↓ 下行`，无虚假进度条）
  - 区块右上角显示 `数据更新于 HH:MM:SS`（显式锁定 `Asia/Shanghai` + 服务端时钟校准）与口径说明 `Tooltip`。
- **双形态拓扑模块（V11 6 步跨端）**：
  - **桌面端（`>= 769px`）**：`ResizeObserver` 1:1 像素画布、所有连线 `<linearGradient gradientUnits="userSpaceOnUse">` 防水平渐变消失；**正常节点与正常连线收归冷静中性灰**，仅**异常/离线/故障节点与待建连路径标红/琥珀并附状态图标与文字**（色弱友好）且自动置顶排序；当单侧节点超过 `8` 台时自动将正常节点收纳为分组摘要卡片（可展开/收起），异常节点始终展开置顶；点击任意节点或连线，**实时联动筛选下方公网网关与内网节点摘要表**（顶部呈现可清除的联动筛选条，并列出关联映射计数与一键跳转 `/proxies`）。
  - **移动端（`<= 768px`）**：不硬塞 SVG，切换为**异常优先的可折叠分组列表**（首屏直答「哪里出了问题」），单行点击热区 `>= 44px`，点击任意节点拉起 `BottomSheet` 展示状态、关联对端与一键排查跳转。
- **下方联动明细区（设计决策）**：默认保持视觉平衡的等高双栏（公网网关 + 内网节点精简状态表，随拓扑点击过滤）+ 最近 5 条审计轨迹（稳定业务签名 key，严禁数组下标 key）；当用户在桌面拓扑中**选中某条连线（`server → client`）**时，在联动筛选条下方动态展开紧凑的「该链路关联映射」明细卡片（展示映射名、监听→目标、连通态并支持一键跳转 `/proxies?inspect=<id>`），未选中连线时不额外堆叠第三张常驻表。

### 7.3 公网网关与内网节点（`NodesView.tsx` & `NodeEditorModal.tsx` & `NodeOnboardingModal.tsx`）
- **单行紧凑筛选栏**：使用单行下划线 `PageTabBar`（`全部 / 在线 / 脱机 / 待处理 / 已停用`，带数量计数）+ 定宽搜索框；主按钮「新建公网网关 / 新建内网节点」收敛至 `#page-header-slot`。
- **可排序吸顶分页表**：支持按名称、状态权重、映射数、同步状态三态排序；协议栈胶囊保持中性暖灰与单行防拆散；行尾保留快捷操作（查看接入/导出、编辑、更多 `Dropdown`、行内幽灵删除按钮），横向滚动时操作列右侧吸顶；节点单条刷新状态按 `node.id` 集合独立隔离。
- **只读详查与键盘巡检**：点击行打开只读详查抽屉/半屏面板（同步 `?inspect=<id>`），支持键盘 `↑ / ↓` 在当前页节点间连续切换并自动回顶，面板内可直接查看全部协议入口、绑定映射、错误诊断，并提供「编辑配置」「接入/导出」「刷新状态」动作。
- **居中 `NodeEditorModal`**：
  - 公网网关使用 `lg`（`min(92vw, 880px)`），内网节点使用 `md`（`680px`）。
  - 关联短字段采用 2 列等宽栅格（窄屏折叠单列），长字段（私钥、证书、XHTTP 路径/Headers）独占整行；多协议监听栈顶部单行页签分治；所有端口输入改为 `type="text" inputmode="numeric"`；表单内全部开关改为 `Checkbox`。
- **居中 `NodeOnboardingModal`**：
  - `lg` 宽居中弹窗，打开瞬间冻结节点参数快照防止后台轮询干扰；纯净零 `#` 注释命令复制、点击自动全选、WKWebView 同步栈复制兼容。

### 7.4 端口映射（`ProxiesView.tsx`）
- 筛选栏：`Segmented`（`全部 / 已启用 / 已停用`）+ 网关筛选 `Select` + 定宽搜索框；「新建映射」在 `#page-header-slot`。
- 可排序吸顶分页表：支持按名称、隧道状态权重、监听端口（数值）、累计流量（字节数值）三态排序；启用状态列保留**即时生效 `Switch`**（切换即发请求 + 底部 6s Undo `Snackbar`）；删除操作走不可逆 `AlertDialog`（明确告知受影响端口，禁用遮罩与 `Esc` 关闭）。
- **只读映射详查抽屉 / 半屏面板（设计决策，与 `NodesView` 对称）**：点击表格行（除 `Switch` 与操作按钮外，两者 `stopPropagation`）打开只读映射详查 `InspectorDrawer` / 移动端 `BottomSheet`（同步 URL `/proxies?inspect=<mappingId>`，支持键盘 `↑ / ↓` 在当前页映射间切换并自动回顶），集中展示服务端/客户端两段连通状态与故障原因、选用的协议栈与入口地址、监听→目标转发路径、Pool/Mux/带宽限速、上行/下行累计流量，并提供「编辑映射」「启停」「删除」快捷入口。
- **居中 `MappingEditorModal`（`size="md"` `680px`）**：完整保留多协议入口联动、连接地址联动、Pool 1–32 可搜索下拉、草稿自动保存与内联错误提示；端口用 `inputmode="numeric"`、带宽限速用 `inputmode="decimal"`、初始启用改用 `Checkbox`。

### 7.5 实时日志（`LogsView.tsx`）与审计轨迹（`AuditView.tsx`）
- **`LogsView`**：
  - 筛选栏：`Segmented` 来源（`全部 / Master / 节点`）+ 节点 searchable `Select` + `Segmented` 级别（`全部 / INFO / WARN / ERROR`）+ 定宽搜索框；`#page-header-slot` 放置「自动刷新」开关按钮与「导出日志」`Dropdown`。
  - **分页与实时流协同机制（设计决策）**：保留内部固定视口高度滚动容器 `.log-viewport` 与底部统一 `Pagination`（默认 `20` 条/页，`[10, 20, 50, 100]`）；仅当用户停留在**第 1 页且 `scrollTop <= 32px`** 时，新到达的 SSE 日志直接流式插入第 1 页顶部；若用户正在浏览**第 2 页及以上**或在**第 1 页向下翻阅（`scrollTop > 32px`）**，新到达的日志暂存至待刷新缓冲，不强行顶移当前页条目，同时在视口底部浮现「有 N 条新日志 · 跳至最新」（点击立即切回第 1 页顶部并合入最新日志；若仅向下滚动且暂无新日志，超过 `96px` 时显示「跳至最新」一键回顶）。
  - **导出日志范围（设计决策）**：采用轻量直接下载 `Dropdown`（针对当前筛选条件下的完整内存日志集，提供 `导出 .log 纯文本`、`导出 JSON`、`导出 CSV` 三项，其中 CSV 严格附带 UTF-8 BOM、CRLF 换行、RFC 4180 转义及 `= / + / - / @` 公式注入防护），不针对 500 条环形日志额外构建重型 A4 PDF 预览弹窗。
  - 排版：日志行采用固定列宽 CSS Grid（时间 `148px` + 级别 `64px` + 来源 `152px` + 弹性正文 `minmax(0, 1fr)`）保证左缘严格齐整，行 `key` 使用内容签名与出现次数，绝不使用数组下标。
- **`AuditView`**：`Segmented` 分类（`全部 / 节点 / 映射`）+ 快捷时间档（`全部 / 今天 / 近7天 / 近30天`，选中后明确写出具体起止日期范围如 `2026-12-13 至 2026-12-19，含今天共 7 天`）+ 定宽搜索框；固定列宽 Grid + 全站统一 `Pagination`（取代旧“加载更多”）。

### 7.6 系统设置（`SettingsView.tsx`）、账户与安全（`AccountView.tsx`）与关于（`AboutView.tsx`）
- **`SettingsView`**：顶部 `PageTabBar` 拆分「服务监听（`?tab=service`）」与「界面偏好（`?tab=appearance`）」并同步 URL；修改 Master 监听地址/协议触发居中二次确认弹窗（告知需重启生效）；不再重复渲染运行版本信息。
- **`AccountView`**：等高双栏表单（修改邮箱 / 修改密码），将「修改密码后注销其它会话」由 `Switch` 改为 `Checkbox`，补齐 `enterkeyhint` / `inputmode`；「注销其它会话」与「退出登录」统一受居中确认弹窗保护。
- **`AboutView`（新增）**：唯一展示 `backend_version`、`api_version`、`web_version`、前端资源运行模式与手动重新检测入口，展示开源许可证摘要（GPL-3.0-or-later）、引导重启入口及控制台快捷键说明表。

---

## 8. 测试与交付验收规划

1. **自动化测试（`frontend/tests/` + `backend`）**：
   - 更新 `frontend/tests/spec-compliance.mjs`、`node-payload.mjs`、`same-origin.mjs` 并补充新用例，自动化断言：4 档字号规范、零 `uppercase` 标题、单一强调色、`overscroll-behavior-x: auto`、居中 `Modal` 编辑、表单无误用 `Switch`、统一 `Pagination` 与三态排序、`history.pushState` / `popstate`、独立 `AboutView` 唯一版本、`i18n.ts` 公共 `Dict` 全键 7 语种完整性与 RTL 镜像断言。
   - 运行 `npm test && npm run build`（前端）与 `cargo test`（后端 `httpapi.rs` 缓存头与 SPA 路由测试）。
2. **真实浏览器强制审查（Engineering Spec §14）**：
   - 本地启动 `veilink master`（含测试节点与映射数据），通过 Chrome DevTools 真实浏览器逐档走查：`2560×1440`、`1920×1080`、`1440×900`、`1366×768`、`1280×800`、`1024×768`、`768×1024`、`390×844`、`360×740`，覆盖暗色与浅色主题及 `zh-CN` / `de` / `ar`（RTL）抽检。
   - 实测全页 `scrollWidth <= innerWidth`、`getBoundingClientRect()` 零遮挡/零重叠、全量交互控件六态与连点/键盘导航/历史前后退、编辑弹窗居中与表单闭环、以及全流程 `0` Console Error / PageError / 预期外 4xx/5xx。

---

## 9. 留给实施阶段自主决策的细节（Left to the Builder）

- CSS 文件内部模块拆分方式（保留 `tokens.css` + `app.css`，或拆出 `layout.css` / `components.css` 统一由 `main.tsx` 引入）。
- 骨架屏扫光动画渐变帧率与 `BottomSheet` 阻尼缓动微调系数。
- `lib/releaseCheck.ts` 解析 `index.html` 中入口 `<script>` 资源路径的具体正则与轮询退避细节。
- 单元测试文件拆分粒度与测试数据夹具构造方式。
