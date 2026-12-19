# Veilink 独立网络拓扑页与全居中详情弹窗设计规范

**日期:** 2026-12-20  
**选定方案:** 方案 A（全屏可缩放 + 最小交叉分层流向画布 + 全站严禁侧边抽屉）  
**规则基准:** [AGENTS.md](../../../AGENTS.md)、[no-side-drawer.mdc](../../../.cursor/rules/no-side-drawer.mdc)、[AGY_PROJECTS_FRONTEND_DESIGN_SUMMARY.md](/Users/wunk/code/前端设计规范总结/AGY_PROJECTS_FRONTEND_DESIGN_SUMMARY.md)

## 1. 目标与变更范围

1. **全站彻底移除侧边弹出面板/抽屉（`InspectorDrawer`、`Drawer` 及对应 CSS）**：
   - 无论只读详情查看还是表单编辑，全站一律使用视口正中央的居中模态弹窗（`Modal` / `DetailModal`），彻底消除任何右侧滑出页面。
   - `DetailModal` 复用 `Modal` 的居中容器、焦点陷阱、`data-modal-open="true"` 滚动锁、关闭焦点还原、固定头尾与单区 `.overlay-body` 滚动，并内建标题栏 `↑ / ↓` 记录切换按钮、键盘 `ArrowUp`/`ArrowDown` 步进、点击遮罩/按 `Esc`/浏览器返回键关闭，继续支持 `?inspect=<id>` 深链。
   - 唯一保留的侧边滑入结构仅限移动端 `<= 768px` 全局主导航汉堡菜单。

2. **首页 `/dashboard` 精简解耦**：
   - 从 [DashboardView.tsx](../../../frontend/src/views/DashboardView.tsx) 移除被截断的局部拓扑画布，避免大集群下网关与节点只看得到一半、连线密集重叠。
   - 保留 4 张等高 KPI 卡片、北京时间同步时间戳与口径说明、公网网关/内网节点状态双表，并在 KPI 下方放置一行紧凑的**隧道拓扑概览入口条**（展示网关/节点/链路就绪统计、异常提醒及直达 `/topology` 的 `<a href="/topology">` 主入口）。

3. **新增独立全屏一级页面 `/topology`（[TopologyView.tsx](../../../frontend/src/views/TopologyView.tsx)）**：
   - 路由与导航：`PageId` 增加 `'topology'`，支持 `/topology` 干净路径与浏览器前进/后退；侧边栏「网络拓扑」分组首位展示「网络拓扑」入口（同步加入 `⌘K` 命令面板与移动端底部 Dock「更多」菜单），7 语种原生文案完整覆盖。
   - **最小交叉分层布局引擎**（[topologyLayout.ts](../../../frontend/src/lib/topologyLayout.ts)）：
     - 自动将「已关联映射的网关/客户端」与「尚未绑定映射的独立节点」分组排布，避免孤立节点插入连线区制造交叉；
     - 对已关联节点运行多轮 **Barycenter 重心排序算法**，使有直连关系的公网网关与内网节点尽量水平对齐，显著减少连线交叉；
     - 输出节点坐标、多协议标签、去重端口连接点、平滑三次贝塞尔路径、无碰撞连线计数胶囊及整图包围盒（`boundsWidth`, `boundsHeight`）。
   - **全屏可缩放与平移交互画布**：
     - 占满主工作区视口高度（`clamp(520px, calc(100dvh - 208px), 920px)`），初始加载与筛选变更自动执行 **Fit-to-View** 适应画布，确保所有网关与节点一眼看全；
     - 顶部紧凑控制条：状态筛选（`全部` / `仅异常` / `已就绪`）、协议筛选下拉（`全部协议` / `REALITY` / `Hysteria2` / `XHTTP` / `TLS`）、节点/映射搜索框，以及缩放控制组（`适应全屏`、`100%`、`-`、`+` 与当前百分比）；
     - 支持鼠标滚轮以光标为中心缩放（`35%–180%`）、空白区域拖拽平移，以及点击任意网关、连线或节点高亮关联子图并淡化无关节点；
     - 选中节点或连线后，在画布底部浮现紧凑**选中摘要栏**（展示节点状态/关联映射列表 + 一键「查看详情」弹出居中 `DetailModal` + 「前往管理」跳转），严禁弹出任何侧边栏；
     - 移动端（`<= 768px`）渲染清晰的异常/正常分组触摸列表，点击任意节点打开居中 `DetailModal`（支持浏览器返回键关闭）。

## 2. 验收标准

- 前端测试新增强制守护：全站源码（TSX/CSS）中 **0 处** `InspectorDrawer`、`Drawer` 业务抽屉组件及 `.inspector-drawer` / `.drawer-panel` / `.overlay-backdrop.is-drawer` 样式。
- [topologyLayout.ts](../../../frontend/src/lib/topologyLayout.ts) 通过单元测试验证：Barycenter 最小交叉排序显著降低交叉数、孤立节点与连通节点分离、包围盒计算准确、空数据安全。
- 全量前端单元测试、`tsc --noEmit`、`vite build`、Rust 后端 `cargo test --lib` 全部通过。
- 真机无头 Chromium 多分辨率审计覆盖全部 9 档分辨率 × 10 条路由（含 `/topology`），确认 0 横向溢出、0 侧边抽屉、居中 `DetailModal` 误差 `<= 20px`、缩放/平移/筛选/选中正常、0 控制台与网络报错，并产出新截图图集。
