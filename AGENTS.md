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
- **底栏与表单操作按钮一律靠右对齐（`justify-content: flex-end`）**：所有居中弹窗（`Modal` / `DetailModal` / `AlertDialog`）底栏及卡片表单提交区，无论桌面端还是移动端，操作按钮**一律右对齐**，遵循「次操作/危险操作在左、主操作按钮固定在最右侧」，禁止使用 `width: 100%` 左对齐包裹容器把按钮顶到左侧。
- 表单弹窗禁止点击遮罩直接关闭，支持 `Esc` 脏数据防丢二次确认、焦点陷阱与关闭后焦点还原，表单内布尔项使用 `Checkbox` 而非即时 `Switch`。

### 3. 设计规范基线
- 遵循四级字阶（`--fs-metric: 24px`、`--fs-title: 18px`、`--fs-body: 14px`、`--fs-caption: 12px`；移动端 `<= 768px` 输入框 `16px`），单主色（`--accent`），无 `--purple`，常规协议标签保持中性。
- 逻辑 CSS 属性（支持 RTL），全局保留 `overscroll-behavior-x: auto`，严禁在滚动弹窗遮罩使用 `backdrop-filter: blur()`。
- 任何前端改动交付前必须通过单元测试、类型检查、生产构建及真实 Chromium 多分辨率视觉/交互回归验证。
