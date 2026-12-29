import type { LocaleCode, PageId } from './types'

export interface LocaleMeta {
  code: LocaleCode
  label: string
  native: string
  dir: 'ltr' | 'rtl'
}

export const LOCALES: readonly LocaleMeta[] = [
  { code: 'zh-CN', label: 'Chinese', native: '简体中文', dir: 'ltr' },
  { code: 'en', label: 'English', native: 'English', dir: 'ltr' },
  { code: 'de', label: 'German', native: 'Deutsch', dir: 'ltr' },
  { code: 'id', label: 'Indonesian', native: 'Bahasa Indonesia', dir: 'ltr' },
  { code: 'th', label: 'Thai', native: 'ภาษาไทย', dir: 'ltr' },
  { code: 'vi', label: 'Vietnamese', native: 'Tiếng Việt', dir: 'ltr' },
  { code: 'ar', label: 'Arabic (RTL)', native: 'العربية', dir: 'rtl' },
] as const

export interface Dict {
  appName: string
  controlPlane: string
  navGroups: { overview: string; network: string; observability: string; system: string }
  pages: Record<PageId, { title: string; subtitle: string }>
  common: {
    refresh: string
    refreshing: string
    save: string
    saving: string
    cancel: string
    close: string
    delete: string
    edit: string
    enable: string
    disable: string
    copy: string
    copied: string
    search: string
    reset: string
    all: string
    online: string
    standalone: string
    attention: string
    disabled: string
    revoked: string
    undo: string
    keepCurrent: string
    signOut: string
    signOutConfirm: string
    commandPalette: string
    tour: string
    sseConnected: string
    sseReconnecting: string
    sseDisconnected: string
    jumpToLatest: string
    version: string
    themeLight: string
    themeDark: string
    skipToMain: string
    more: string
    notifications: string
    backToDashboard: string
    updateAvailable: string
    reloadNow: string
    later: string
  }
  pagination: {
    total: string
    perPage: string
    jumpTo: string
    page: string
    prev: string
    next: string
  }
  about: {
    runtimeTitle: string
    backendVersion: string
    apiVersion: string
    webVersion: string
    deliveryMode: string
    prebundledLabel: string
    checkVersion: string
    licenseTitle: string
    licenseName: string
    licenseDesc: string
    requiredNoticesTitle: string
    shortcutsTitle: string
    shortcutCmdk: string
    shortcutStep: string
    shortcutEsc: string
    tourTitle: string
    tourDesc: string
  }
  login: {
    badge: string
    headline: string
    description: string
    emailLabel: string
    emailPlaceholder: string
    passwordLabel: string
    passwordPlaceholder: string
    submit: string
    submitting: string
    lockedNotice: string
    forgotTitle: string
    forgotDesc: string
    feature1Title: string
    feature1Desc: string
    feature2Title: string
    feature2Desc: string
    feature3Title: string
    feature3Desc: string
  }
  setup: {
    badge: string
    title: string
    subtitle: string
    step1: string
    step2: string
    step3: string
    guardTitle: string
    guardDesc: string
    secretLabel: string
    secretPlaceholder: string
    emailLabel: string
    passwordLabel: string
    confirmPasswordLabel: string
    singleAdminNote: string
    submit: string
    submitting: string
  }
  dashboard: {
    onlineServers: string
    onlineClients: string
    activeMappings: string
    totalTraffic: string
    attentionNodes: string
    topologyTitle: string
    topologyEmpty: string
    gatewaysTitle: string
    clientsTitle: string
    recentAuditTitle: string
    manageAll: string
    attentionBanner: string
    noAttention: string
    updatedAt: string
    metricHelp: string
    clearFilter: string
    matchedMappings: string
  }
  topology: {
    viewFull: string
    allProtocols: string
    ready: string
    searchPlaceholder: string
    zoomOut: string
    zoomIn: string
    zoomReset: string
    zoomFit: string
    emptyTitle: string
    emptyDesc: string
    noMatchTitle: string
    noMatchDesc: string
    linkedMappingsCount: string
    viewDetails: string
    manageNode: string
    manageMappings: string
    clearSelection: string
    edgeDetailKicker: string
    serverDetailKicker: string
    clientDetailKicker: string
    isolatedSection: string
    healthyGroup: string
    noLinkedMappings: string
    colMapping: string
    colIngress: string
    colTarget: string
    colStatus: string
    statusLinked: string
    statusPending: string
    labelStatus: string
    labelRevision: string
    labelEndpoint: string
    labelStack: string
  }
  nodes: {
    newServer: string
    newClient: string
    searchPlaceholder: string
    onboarding: string
    inspect: string
    viewConfig: string
    revoke: string
    noNodes: string
    noNodesHint: string
    selectHint: string
  }
  proxies: {
    newMapping: string
    searchPlaceholder: string
    noMappings: string
    noMappingsHint: string
    enabledOnly: string
    disabledOnly: string
  }
  logs: {
    sourceAll: string
    sourceMaster: string
    sourceNode: string
    autoRefresh: string
    stopAutoRefresh: string
    searchPlaceholder: string
    emptyTitle: string
    exportLogs: string
    pendingNew: string
  }
  audit: {
    catAll: string
    catNode: string
    catMapping: string
    searchPlaceholder: string
    loadMore: string
    rangeAll: string
    rangeToday: string
    rangeLast7: string
    rangeLast30: string
  }
  settings: {
    runtimeTitle: string
    serviceTitle: string
    accountTitle: string
    saveConfig: string
    appearanceTitle: string
    restartTour: string
  }
}

const zhCN: Dict = {
  appName: 'Veilink',
  controlPlane: '控制平面',
  navGroups: { overview: '概览', network: '网络拓扑', observability: '可观测性', system: '系统' },
  pages: {
    dashboard: { title: '总览仪表盘', subtitle: '节点健康度、活跃映射与全局吞吐概览' },
    topology: { title: '网络拓扑', subtitle: '全屏实时反向隧道连接图，支持缩放平移、协议筛选与链路排查' },
    servers: { title: '公网网关', subtitle: '承载反向隧道加密入口、证书与公网监听的 Server 节点' },
    clients: { title: '内网节点', subtitle: '主动连出至网关并将加密流量转发至内网服务的 Client 节点' },
    proxies: { title: '端口映射', subtitle: '公网监听端口到内网目标服务的 TCP / UDP 隧道路由表' },
    logs: { title: '实时日志流', subtitle: 'Master 控制面与已接入节点的实时内存运行事件流' },
    audit: { title: '审计轨迹', subtitle: '节点配置、接入令牌、凭据变更与映射写操作记录' },
    settings: { title: '系统设置', subtitle: 'Master 服务监听配置与界面偏好' },
    account: { title: '账户与安全', subtitle: '唯一管理员身份、登录邮箱、密码与多设备会话管理' },
    about: { title: '关于', subtitle: '软件版本、开源许可证与控制台快捷键' },
  },
  common: {
    refresh: '刷新',
    refreshing: '同步中…',
    save: '保存更改',
    saving: '正在保存…',
    cancel: '取消',
    close: '关闭',
    delete: '删除',
    edit: '编辑',
    enable: '启用',
    disable: '停用',
    copy: '复制',
    copied: '已复制',
    search: '搜索',
    reset: '重置筛选',
    all: '全部',
    online: '在线',
    standalone: '脱机独立',
    attention: '需关注',
    disabled: '已停用',
    revoked: '已吊销',
    undo: '撤销',
    keepCurrent: '保留当前状态',
    signOut: '注销登录',
    signOutConfirm: '确认注销登录？',
    commandPalette: '快速跳转',
    tour: '功能导览',
    sseConnected: 'SSE 实时连接',
    sseReconnecting: 'SSE 重连中',
    sseDisconnected: 'SSE 未连接',
    jumpToLatest: '跳至最新',
    version: '版本',
    themeLight: '切换浅色外观',
    themeDark: '切换深色外观',
    skipToMain: '跳转到主内容',
    more: '更多',
    notifications: '通知中心',
    backToDashboard: '返回仪表盘',
    updateAvailable: '检测到控制面已发布新版本，建议刷新页面。',
    reloadNow: '立即刷新',
    later: '稍后',
  },
  pagination: {
    total: '共 {n} 条',
    perPage: '条/页',
    jumpTo: '跳至',
    page: '页',
    prev: '上一页',
    next: '下一页',
  },
  about: {
    runtimeTitle: '版本与运行态',
    backendVersion: '后端核心版本',
    apiVersion: '控制面 API 版本',
    webVersion: '内嵌前端版本',
    deliveryMode: '分发模式',
    prebundledLabel: '单二进制内嵌（rust-embed）',
    checkVersion: '重新校验版本',
    licenseTitle: '开源许可',
    licenseName: 'PolyForm-Noncommercial-1.0.0',
    licenseDesc: 'Veilink 遵循 PolyForm Noncommercial License 1.0.0 发布，仅限非商业用途；其 Tsubasa 协议实现派生自 AFK-in-RL/tsubasa。',
    requiredNoticesTitle: '必需署名声明（Required Notices）',
    shortcutsTitle: '控制台快捷键',
    shortcutCmdk: '打开全局命令面板，跨页面检索节点、映射或快捷操作',
    shortcutStep: '在只读详情检视器打开时，快速切换上一条 / 下一条记录',
    shortcutEsc: '关闭当前弹窗、检视器或下拉菜单（脏表单将先二次确认）',
    tourTitle: '交互引导',
    tourDesc: '随时重播控制台导航、命令面板与主动刷新引导。',
  },
  login: {
    badge: 'Zero-Trust Reverse Tunnel Control Plane',
    headline: '高性能加密反向隧道控制台',
    description: '统一编排公网网关与内网节点，原生支持 VLESS、REALITY、Vision、后量子 ML-KEM-768、XHTTP（H1/H2/H3）、Hysteria2 与 Tsubasa。',
    emailLabel: '邮箱',
    emailPlaceholder: 'admin@example.com',
    passwordLabel: '密码',
    passwordPlaceholder: '',
    submit: '登录',
    submitting: '登录中…',
    lockedNotice: '仅限唯一已注册管理员登录 · 公开注册已永久锁定',
    forgotTitle: '忘记管理员密码？',
    forgotDesc: '请在部署 Master 的服务器终端执行重置命令，系统将立即注销旧会话并输出新密码：',
    feature1Title: '多协议抗审查隧道栈',
    feature1Desc: 'REALITY + ML-DSA-65、VLESS Encryption 0-RTT、XHTTP H2/H3 与 Hysteria2 统一编排下发。',
    feature2Title: '服务端集中派生，零手动漂移',
    feature2Desc: '仅维护网关侧配置，客户端证书信任、密钥对与接入快照由控制平面自动派生同步。',
    feature3Title: '实时 SSE 遥测与脱机韧性',
    feature3Desc: '毫秒级节点心跳与隧道状态回传，同时支持脱机容器 / 单二进制 / state.json 独立冷启动。',
  },
  setup: {
    badge: 'First-Time Installation · Install Lock Active',
    title: '初始化管理员',
    subtitle: '',
    step1: '安装令牌',
    step2: '管理员账户',
    step3: '完成',
    guardTitle: '安装令牌',
    guardDesc: '',
    secretLabel: '安装令牌',
    secretPlaceholder: 'VLK-XXXX-XXXX-XXXX-XXXX',
    emailLabel: '邮箱',
    passwordLabel: '密码',
    confirmPasswordLabel: '确认密码',
    singleAdminNote: '',
    submit: '完成注册',
    submitting: '提交中…',
  },
  dashboard: {
    onlineServers: '在线公网网关',
    onlineClients: '在线内网节点',
    activeMappings: '活跃端口映射',
    totalTraffic: '本进程累计流量',
    attentionNodes: '需关注节点',
    topologyTitle: '实时反向隧道拓扑',
    topologyEmpty: '创建服务端、客户端与端口映射后，此处自动绘制实时加密链路拓扑。',
    gatewaysTitle: '公网网关状态',
    clientsTitle: '内网节点状态',
    recentAuditTitle: '最近变更审计',
    manageAll: '查看全部',
    attentionBanner: '存在需要关注的节点（心跳超时、配置待同步或应用异常），点击对应节点可立即排查。',
    noAttention: '所有节点状态正常',
    updatedAt: '数据更新于',
    metricHelp: '在线数含正常心跳节点及已完成配置导出的脱机节点；流量为当前进程累计字节数（Asia/Shanghai）。',
    clearFilter: '清除筛选',
    matchedMappings: '该链路关联映射',
  },
  topology: {
    viewFull: '查看完整拓扑',
    allProtocols: '全部协议',
    ready: '正常',
    searchPlaceholder: '搜索节点、IP 或映射…',
    zoomOut: '缩小',
    zoomIn: '放大',
    zoomReset: '重置为 100%',
    zoomFit: '适应全屏',
    emptyTitle: '暂无节点拓扑',
    emptyDesc: '先创建公网网关与内网节点并配置端口映射，即可查看完整连接拓扑。',
    noMatchTitle: '当前筛选无匹配节点',
    noMatchDesc: '尝试清空搜索关键词或切换协议/状态筛选。',
    linkedMappingsCount: '{n} 条关联映射',
    viewDetails: '查看详情',
    manageNode: '管理节点',
    manageMappings: '管理映射',
    clearSelection: '清除选中',
    edgeDetailKicker: '隧道链路详情',
    serverDetailKicker: '公网网关详情',
    clientDetailKicker: '内网节点详情',
    isolatedSection: '待关联节点',
    healthyGroup: '正常节点',
    noLinkedMappings: '当前节点暂未关联任何端口映射。',
    colMapping: '映射',
    colIngress: '公网入口',
    colTarget: '内网目标',
    colStatus: '流量 / 状态',
    statusLinked: '已连通',
    statusPending: '待建连',
    labelStatus: '运行状态',
    labelRevision: '配置修订',
    labelEndpoint: '公网端点',
    labelStack: '隧道协议栈',
  },
  nodes: {
    newServer: '新建公网网关',
    newClient: '新建内网节点',
    searchPlaceholder: '搜索名称、ID、连接地址或错误…',
    onboarding: '快捷接入',
    inspect: '详情',
    viewConfig: '下发配置',
    revoke: '吊销凭据',
    noNodes: '暂无匹配节点',
    noNodesHint: '新建节点或清除当前筛选条件。',
    selectHint: '点击任意节点行即可打开居中详情弹窗查看实时遥测与配置。',
  },
  proxies: {
    newMapping: '新建端口映射',
    searchPlaceholder: '搜索映射名称、网关、客户端或地址…',
    noMappings: '暂无端口映射',
    noMappingsHint: '创建一条公网到内网的 TCP / UDP 映射规则开始转发流量。',
    enabledOnly: '已启用',
    disabledOnly: '已停用',
  },
  logs: {
    sourceAll: '全部来源',
    sourceMaster: '控制中心',
    sourceNode: '节点日志',
    autoRefresh: '5s 轮询',
    stopAutoRefresh: '停止轮询',
    searchPlaceholder: '过滤日志消息、节点名称或级别…',
    emptyTitle: '暂无近期日志',
    exportLogs: '导出日志',
    pendingNew: '有 {n} 条新日志 · 跳至最新',
  },
  audit: {
    catAll: '全部事件',
    catNode: '节点变更',
    catMapping: '映射变更',
    searchPlaceholder: '搜索操作类型、目标名称或对象 ID…',
    loadMore: '加载更多记录',
    rangeAll: '全部时间',
    rangeToday: '今天',
    rangeLast7: '近 7 天',
    rangeLast30: '近 30 天',
  },
  settings: {
    runtimeTitle: '运行态概览',
    serviceTitle: 'Master 服务监听配置',
    accountTitle: '唯一管理员账户与会话安全',
    saveConfig: '保存监听配置',
    appearanceTitle: '界面语言与外观',
    restartTour: '重新开始功能导览',
  },
}

const en: Dict = {
  appName: 'Veilink',
  controlPlane: 'Control Plane',
  navGroups: { overview: 'Overview', network: 'Mesh Network', observability: 'Observability', system: 'System' },
  pages: {
    dashboard: { title: 'Dashboard', subtitle: 'Node health telemetry, active port mappings, and throughput overview' },
    topology: { title: 'Topology', subtitle: 'Full-canvas live reverse-tunnel map with zoom, pan, and protocol filtering' },
    servers: { title: 'Public Gateways', subtitle: 'Edge server nodes hosting encrypted reverse-tunnel listeners' },
    clients: { title: 'Intranet Nodes', subtitle: 'Private client agents dialing outbound to forward local targets' },
    proxies: { title: 'Port Mappings', subtitle: 'TCP & UDP ingress-to-target tunnel routing table' },
    logs: { title: 'Live Logs', subtitle: 'Real-time in-memory stream from control plane and connected nodes' },
    audit: { title: 'Audit Trail', subtitle: 'Immutable record of administrative write operations' },
    settings: { title: 'System Settings', subtitle: 'Master listener configuration and interface preferences' },
    account: { title: 'Account & Security', subtitle: 'Administrator email, password, and active session management' },
    about: { title: 'About', subtitle: 'Software build versions, open-source license, and keyboard shortcuts' },
  },
  common: {
    refresh: 'Refresh',
    refreshing: 'Syncing…',
    save: 'Save Changes',
    saving: 'Saving…',
    cancel: 'Cancel',
    close: 'Close',
    delete: 'Delete',
    edit: 'Edit',
    enable: 'Enable',
    disable: 'Disable',
    copy: 'Copy',
    copied: 'Copied',
    search: 'Search',
    reset: 'Reset Filters',
    all: 'All',
    online: 'Online',
    standalone: 'Standalone',
    attention: 'Attention',
    disabled: 'Disabled',
    revoked: 'Revoked',
    undo: 'Undo',
    keepCurrent: 'Keep Current',
    signOut: 'Sign Out',
    signOutConfirm: 'Sign out of current session?',
    commandPalette: 'Jump to…',
    tour: 'Quick Tour',
    sseConnected: 'SSE Live',
    sseReconnecting: 'Reconnecting',
    sseDisconnected: 'Offline',
    jumpToLatest: 'Jump to Latest',
    version: 'Build',
    themeLight: 'Switch to Light Mode',
    themeDark: 'Switch to Dark Mode',
    skipToMain: 'Skip to main content',
    more: 'More',
    notifications: 'Notifications',
    backToDashboard: 'Back to Dashboard',
    updateAvailable: 'A newer control plane build is available. Reload to update.',
    reloadNow: 'Reload Now',
    later: 'Later',
  },
  pagination: {
    total: '{n} items',
    perPage: '/ page',
    jumpTo: 'Go to',
    page: 'Page',
    prev: 'Previous',
    next: 'Next',
  },
  about: {
    runtimeTitle: 'Runtime & Build Versions',
    backendVersion: 'Backend Core Version',
    apiVersion: 'Control API Version',
    webVersion: 'Embedded Web Version',
    deliveryMode: 'Distribution Mode',
    prebundledLabel: 'Single-Binary Embedded (rust-embed)',
    checkVersion: 'Verify Build',
    licenseTitle: 'Open-Source License',
    licenseName: 'PolyForm-Noncommercial-1.0.0',
    licenseDesc: 'Veilink is licensed under PolyForm Noncommercial License 1.0.0 (noncommercial use only); its Tsubasa transport derives from AFK-in-RL/tsubasa.',
    requiredNoticesTitle: 'Required Notices',
    shortcutsTitle: 'Keyboard Shortcuts',
    shortcutCmdk: 'Open global command palette to jump across nodes, mappings, and views',
    shortcutStep: 'Step to previous or next item while the read-only inspector is open',
    shortcutEsc: 'Close active modal, inspector, or menu (dirty forms prompt before discarding)',
    tourTitle: 'Interactive Guide',
    tourDesc: 'Replay the guided walkthrough of navigation, command palette, and live refresh.',
  },
  login: {
    badge: 'Zero-Trust Reverse Tunnel Control Plane',
    headline: 'Encrypted Reverse Tunnel Cockpit',
    description: 'Orchestrate edge gateways and intranet agents over VLESS, REALITY, Vision, ML-KEM-768, XHTTP (H1/H2/H3), Hysteria2, and Tsubasa.',
    emailLabel: 'Email',
    emailPlaceholder: 'admin@example.com',
    passwordLabel: 'Password',
    passwordPlaceholder: '',
    submit: 'Sign In',
    submitting: 'Signing in…',
    lockedNotice: 'Single administrator account only · Public registration is permanently locked',
    forgotTitle: 'Forgot administrator password?',
    forgotDesc: 'Run the recovery CLI command on your Master host to reset the password and invalidate active sessions:',
    feature1Title: 'Multi-Protocol Censorship-Resistant Stack',
    feature1Desc: 'REALITY + ML-DSA-65, VLESS Encryption 0-RTT, XHTTP H2/H3, and Hysteria2 managed in one place.',
    feature2Title: 'Derived Client Configs, Zero Drift',
    feature2Desc: 'Configure gateways once; client trust anchors, keypairs, and snapshots derive automatically.',
    feature3Title: 'Real-Time SSE & Offline Bootstrap',
    feature3Desc: 'Sub-second status updates with offline Docker, standalone binary, and state.json exports.',
  },
  setup: {
    badge: 'First-Time Installation · Install Lock Active',
    title: 'Initialize Admin',
    subtitle: '',
    step1: 'Install Secret',
    step2: 'Admin Account',
    step3: 'Done',
    guardTitle: 'Install Secret',
    guardDesc: '',
    secretLabel: 'Install Secret',
    secretPlaceholder: 'VLK-XXXX-XXXX-XXXX-XXXX',
    emailLabel: 'Email',
    passwordLabel: 'Password',
    confirmPasswordLabel: 'Confirm Password',
    singleAdminNote: '',
    submit: 'Complete Setup',
    submitting: 'Submitting…',
  },
  dashboard: {
    onlineServers: 'Online Gateways',
    onlineClients: 'Online Agents',
    activeMappings: 'Active Mappings',
    totalTraffic: 'Session Traffic',
    attentionNodes: 'Needs Attention',
    topologyTitle: 'Live Reverse-Tunnel Topology',
    topologyEmpty: 'Create a gateway, an intranet client, and a mapping to visualize live tunnel paths.',
    gatewaysTitle: 'Gateway Fleet',
    clientsTitle: 'Intranet Agents',
    recentAuditTitle: 'Recent Activity',
    manageAll: 'Manage',
    attentionBanner: 'Some nodes need attention (stale heartbeat, pending revision, or apply error).',
    noAttention: 'All systems nominal',
    updatedAt: 'Updated at',
    metricHelp: 'Ready counts include healthy online nodes plus exported offline nodes; traffic reflects current process cumulative bytes (Asia/Shanghai).',
    clearFilter: 'Clear Filter',
    matchedMappings: 'Mappings on Selected Path',
  },
  topology: {
    viewFull: 'Open Topology',
    allProtocols: 'All Protocols',
    ready: 'Healthy',
    searchPlaceholder: 'Filter nodes, IPs, or mappings…',
    zoomOut: 'Zoom Out',
    zoomIn: 'Zoom In',
    zoomReset: 'Reset to 100%',
    zoomFit: 'Fit Canvas',
    emptyTitle: 'No topology nodes yet',
    emptyDesc: 'Create a public gateway, an intranet node, and a port mapping to visualize live tunnel paths.',
    noMatchTitle: 'No matching nodes',
    noMatchDesc: 'Try clearing your search query or switching status and protocol filters.',
    linkedMappingsCount: '{n} linked mappings',
    viewDetails: 'Inspect',
    manageNode: 'Manage Node',
    manageMappings: 'Manage Mappings',
    clearSelection: 'Clear Selection',
    edgeDetailKicker: 'Tunnel Link',
    serverDetailKicker: 'Public Gateway',
    clientDetailKicker: 'Intranet Node',
    isolatedSection: 'Unlinked Nodes',
    healthyGroup: 'Healthy Nodes',
    noLinkedMappings: 'No port mappings linked to this node yet.',
    colMapping: 'Mapping',
    colIngress: 'Ingress',
    colTarget: 'Target',
    colStatus: 'Traffic / Status',
    statusLinked: 'Linked',
    statusPending: 'Pending',
    labelStatus: 'Status',
    labelRevision: 'Revision',
    labelEndpoint: 'Endpoint',
    labelStack: 'Protocol Stack',
  },
  nodes: {
    newServer: 'New Gateway',
    newClient: 'New Intranet Node',
    searchPlaceholder: 'Filter by name, ID, endpoint, or error…',
    onboarding: 'Onboard',
    inspect: 'Inspect',
    viewConfig: 'Derived Config',
    revoke: 'Revoke Credentials',
    noNodes: 'No matching nodes',
    noNodesHint: 'Create a node or adjust your search filter.',
    selectHint: 'Select any node row to inspect live telemetry, connect endpoints, and derived config.',
  },
  proxies: {
    newMapping: 'New Mapping',
    searchPlaceholder: 'Filter by mapping name, node, or host…',
    noMappings: 'No port mappings',
    noMappingsHint: 'Create a TCP or UDP mapping rule to expose an intranet service.',
    enabledOnly: 'Enabled',
    disabledOnly: 'Disabled',
  },
  logs: {
    sourceAll: 'All Sources',
    sourceMaster: 'Master',
    sourceNode: 'Nodes',
    autoRefresh: '5s Poll',
    stopAutoRefresh: 'Stop Poll',
    searchPlaceholder: 'Filter log messages, nodes, or levels…',
    emptyTitle: 'No recent logs',
    exportLogs: 'Export Logs',
    pendingNew: '{n} new logs · Jump to latest',
  },
  audit: {
    catAll: 'All Events',
    catNode: 'Nodes',
    catMapping: 'Mappings',
    searchPlaceholder: 'Filter by action, object name, or ID…',
    loadMore: 'Load More Entries',
    rangeAll: 'All Time',
    rangeToday: 'Today',
    rangeLast7: 'Last 7 Days',
    rangeLast30: 'Last 30 Days',
  },
  settings: {
    runtimeTitle: 'Runtime Status',
    serviceTitle: 'Master Listener Configuration',
    accountTitle: 'Administrator Account & Sessions',
    saveConfig: 'Save Configuration',
    appearanceTitle: 'Language & Appearance',
    restartTour: 'Replay Interactive Tour',
  },
}

const de: Dict = {
  ...en,
  controlPlane: 'Steuerungsebene',
  navGroups: { overview: 'Übersicht', network: 'Tunnel-Netzwerk', observability: 'Beobachtbarkeit', system: 'Systemverwaltung' },
  pages: {
    dashboard: { title: 'Übersichts-Dashboard', subtitle: 'Knotenstatus, aktive Weiterleitungen und Datenverkehr' },
    topology: { title: 'Netzwerktopologie', subtitle: 'Vollbild-Tunnelkarte mit Zoom, Schwenken und Protokollfilter' },
    servers: { title: 'Öffentliche Gateways', subtitle: 'Server-Knoten für verschlüsselte Reverse-Tunnel-Eingänge' },
    clients: { title: 'Intranet-Knoten', subtitle: 'Interne Agenten zur Weiterleitung lokaler Dienste' },
    proxies: { title: 'Portweiterleitungen', subtitle: 'TCP- und UDP-Tunnel-Routing-Konfiguration' },
    logs: { title: 'Echtzeit-Protokolle', subtitle: 'Laufende System- und Knotenprotokolle im Arbeitsspeicher' },
    audit: { title: 'Prüfprotokoll', subtitle: 'Nachvollziehbare Änderungs- und Sicherheitsereignisse' },
    settings: { title: 'Systemeinstellungen', subtitle: 'Master-Listener-Konfiguration und Oberflächeneinstellungen' },
    account: { title: 'Konto & Sicherheit', subtitle: 'Administratorkonto, E-Mail, Passwort und aktive Sitzungen' },
    about: { title: 'Über Veilink', subtitle: 'Softwareversionen, Open-Source-Lizenz und Tastenkürzel' },
  },
  common: {
    ...en.common,
    refresh: 'Aktualisieren',
    refreshing: 'Wird synchronisiert…',
    save: 'Änderungen speichern',
    saving: 'Wird gespeichert…',
    cancel: 'Abbrechen',
    close: 'Schließen',
    delete: 'Endgültig löschen',
    edit: 'Bearbeiten',
    enable: 'Aktivieren',
    disable: 'Deaktivieren',
    copy: 'Kopieren',
    copied: 'Kopiert',
    search: 'Suchen',
    reset: 'Filter zurücksetzen',
    all: 'Alle',
    online: 'Online',
    standalone: 'Autark',
    attention: 'Auffällig',
    disabled: 'Deaktiviert',
    revoked: 'Widerrufen',
    undo: 'Rückgängig',
    keepCurrent: 'Beibehalten',
    signOut: 'Abmelden',
    signOutConfirm: 'Aktuelle Sitzung abmelden?',
    commandPalette: 'Schnellsuche…',
    tour: 'Kurzführung',
    sseConnected: 'SSE aktiv',
    sseReconnecting: 'Verbinde neu',
    sseDisconnected: 'Getrennt',
    jumpToLatest: 'Zum Neuesten springen',
    version: 'Version',
    themeLight: 'Helles Design',
    themeDark: 'Dunkles Design',
    skipToMain: 'Zum Hauptinhalt springen',
    more: 'Mehr',
    notifications: 'Benachrichtigungen',
    backToDashboard: 'Zurück zum Dashboard',
    updateAvailable: 'Eine neuere Version ist verfügbar. Seite neu laden.',
    reloadNow: 'Jetzt neu laden',
    later: 'Später',
  },
  pagination: {
    total: '{n} Einträge',
    perPage: '/ Seite',
    jumpTo: 'Gehe zu',
    page: 'Seite',
    prev: 'Zurück',
    next: 'Weiter',
  },
  about: {
    runtimeTitle: 'Laufzeit & Versionen',
    backendVersion: 'Backend-Version',
    apiVersion: 'API-Version',
    webVersion: 'Web-Oberfläche',
    deliveryMode: 'Auslieferung',
    prebundledLabel: 'Einzel-Binärdatei (rust-embed)',
    checkVersion: 'Version prüfen',
    licenseTitle: 'Open-Source-Lizenz',
    licenseName: 'PolyForm-Noncommercial-1.0.0',
    licenseDesc: 'Veilink steht unter der PolyForm Noncommercial License 1.0.0 (nur nichtkommerzielle Nutzung); die Tsubasa-Implementierung basiert auf AFK-in-RL/tsubasa.',
    requiredNoticesTitle: 'Erforderliche Hinweise (Required Notices)',
    shortcutsTitle: 'Tastenkürzel',
    shortcutCmdk: 'Befehlspalette öffnen, um Knoten, Zuordnungen und Ansichten zu durchsuchen',
    shortcutStep: 'Im schreibgeschützten Inspektor zum vorherigen / nächsten Eintrag wechseln',
    shortcutEsc: 'Aktiven Dialog, Inspektor oder Menü schließen (bei Änderungen mit Rückfrage)',
    tourTitle: 'Interaktive Führung',
    tourDesc: 'Einführung für Navigation, Schnellsuche und Live-Synchronisierung erneut starten.',
  },
  login: {
    ...en.login,
    headline: 'Verschlüsselte Reverse-Tunnel-Steuerzentrale',
    description: 'Zentrale Verwaltung öffentlicher Gateways und Intranet-Agenten über VLESS, REALITY, Vision, ML-KEM-768, XHTTP und Hysteria2.',
    emailLabel: 'E-Mail',
    passwordLabel: 'Passwort',
    submit: 'Anmelden',
    submitting: 'Anmeldung…',
    lockedNotice: 'Nur ein einzelnes Administratorkonto · Öffentliche Registrierung dauerhaft gesperrt',
    forgotTitle: 'Administratorpasswort vergessen?',
    forgotDesc: 'Führen Sie den Wiederherstellungsbefehl auf dem Master-Server aus:',
  },
  setup: {
    ...en.setup,
    title: 'Administrator einrichten',
    step1: 'Installationsschlüssel',
    step2: 'Administratorkonto',
    step3: 'Fertig',
    guardTitle: 'Installationsschlüssel',
    secretLabel: 'Installationsschlüssel',
    emailLabel: 'E-Mail',
    passwordLabel: 'Passwort',
    confirmPasswordLabel: 'Passwort bestätigen',
    submit: 'Einrichtung abschließen',
    submitting: 'Wird eingerichtet…',
  },
  dashboard: {
    ...en.dashboard,
    onlineServers: 'Online-Gateways',
    onlineClients: 'Online-Knoten',
    activeMappings: 'Aktive Weiterleitungen',
    totalTraffic: 'Gesamtdatenverkehr',
    attentionNodes: 'Prüfung erforderlich',
    topologyTitle: 'Live-Tunnel-Topologie',
    gatewaysTitle: 'Öffentliche Gateways',
    clientsTitle: 'Intranet-Knoten',
    recentAuditTitle: 'Letzte Änderungen',
    manageAll: 'Alle verwalten',
    updatedAt: 'Aktualisiert um',
    metricHelp: 'Bereite Knoten umfassen aktive Online- und exportierte Offline-Knoten (Asia/Shanghai).',
    clearFilter: 'Filter aufheben',
    matchedMappings: 'Zugeordnete Weiterleitungen',
  },
  topology: {
    ...en.topology,
    viewFull: 'Topologie öffnen',
    allProtocols: 'Alle Protokolle',
    ready: 'Normal',
    searchPlaceholder: 'Knoten, IPs oder Weiterleitungen filtern…',
    zoomOut: 'Verkleinern',
    zoomIn: 'Vergrößern',
    zoomReset: 'Auf 100 % zurücksetzen',
    zoomFit: 'Ansicht einpassen',
    emptyTitle: 'Noch keine Topologie-Knoten',
    emptyDesc: 'Erstellen Sie ein Gateway, einen Intranet-Knoten und eine Weiterleitung, um Live-Pfade anzuzeigen.',
    noMatchTitle: 'Keine passenden Knoten',
    noMatchDesc: 'Suchbegriff löschen oder Status-/Protokollfilter wechseln.',
    linkedMappingsCount: '{n} Weiterleitungen',
    viewDetails: 'Details',
    manageNode: 'Knoten verwalten',
    manageMappings: 'Weiterleitungen',
    clearSelection: 'Auswahl aufheben',
    edgeDetailKicker: 'Tunnelverbindung',
    serverDetailKicker: 'Öffentliches Gateway',
    clientDetailKicker: 'Intranet-Knoten',
    isolatedSection: 'Nicht verknüpfte Knoten',
    healthyGroup: 'Normale Knoten',
    noLinkedMappings: 'Diesem Knoten sind noch keine Portweiterleitungen zugeordnet.',
    colMapping: 'Weiterleitung',
    colIngress: 'Eingang',
    colTarget: 'Ziel',
    colStatus: 'Verkehr / Status',
    statusLinked: 'Verbunden',
    statusPending: 'Ausstehend',
    labelStatus: 'Status',
    labelRevision: 'Revision',
    labelEndpoint: 'Endpunkt',
    labelStack: 'Protokoll-Stack',
  },
  nodes: {
    ...en.nodes,
    newServer: 'Neues Gateway erstellen',
    newClient: 'Neuen Intranet-Knoten anlegen',
    searchPlaceholder: 'Nach Name, ID, Endpunkt oder Fehler filtern…',
    onboarding: 'Schnelleinbindung',
    inspect: 'Details',
    viewConfig: 'Konfiguration',
    revoke: 'Zugangsdaten widerrufen',
    noNodes: 'Keine passenden Knoten',
    noNodesHint: 'Knoten anlegen oder Filter zurücksetzen.',
  },
  proxies: {
    ...en.proxies,
    newMapping: 'Neue Portweiterleitung',
    searchPlaceholder: 'Nach Name, Gateway, Knoten oder Ziel suchen…',
    noMappings: 'Keine Portweiterleitungen',
    enabledOnly: 'Aktiviert',
    disabledOnly: 'Deaktiviert',
  },
  logs: {
    ...en.logs,
    sourceAll: 'Alle Quellen',
    sourceMaster: 'Master',
    sourceNode: 'Knoten',
    autoRefresh: '5s Abruf',
    stopAutoRefresh: 'Abruf stoppen',
    searchPlaceholder: 'Protokollmeldungen, Knoten oder Stufe filtern…',
    emptyTitle: 'Keine aktuellen Protokolle',
    exportLogs: 'Protokolle exportieren',
    pendingNew: '{n} neue Einträge · Zum Neuesten',
  },
  audit: {
    ...en.audit,
    catAll: 'Alle Ereignisse',
    catNode: 'Knoten',
    catMapping: 'Weiterleitungen',
    searchPlaceholder: 'Nach Aktion, Objektname oder ID filtern…',
    rangeAll: 'Gesamter Zeitraum',
    rangeToday: 'Heute',
    rangeLast7: 'Letzte 7 Tage',
    rangeLast30: 'Letzte 30 Tage',
  },
  settings: {
    ...en.settings,
    runtimeTitle: 'Laufzeitstatus',
    serviceTitle: 'Master-Listener-Konfiguration',
    accountTitle: 'Administratorkonto & Sitzungen',
    saveConfig: 'Konfiguration speichern',
    appearanceTitle: 'Sprache & Darstellung',
    restartTour: 'Führung erneut starten',
  },
}

const id: Dict = {
  ...en,
  controlPlane: 'Panel Kendali',
  navGroups: { overview: 'Ringkasan', network: 'Jaringan Terowongan', observability: 'Pemantauan', system: 'Pengaturan Sistem' },
  pages: {
    dashboard: { title: 'Dasbor Ringkasan', subtitle: 'Kesehatan simpul, pemetaan aktif, dan ringkasan lalu lintas' },
    topology: { title: 'Topologi', subtitle: 'Peta terowongan layar penuh dengan zoom, geser, dan filter protokol' },
    servers: { title: 'Gerbang Publik', subtitle: 'Simpul server penerima koneksi terowongan terenkripsi' },
    clients: { title: 'Simpul Intranet', subtitle: 'Agen jaringan lokal untuk penerusan layanan internal' },
    proxies: { title: 'Pemetaan Port', subtitle: 'Aturan perutean TCP & UDP dari gerbang ke target internal' },
    logs: { title: 'Catatan Aktivitas', subtitle: 'Aliran log memori langsung dari pusat kendali dan simpul' },
    audit: { title: 'Jejak Audit', subtitle: 'Riwayat perubahan konfigurasi dan kredensial keamanan' },
    settings: { title: 'Pengaturan Sistem', subtitle: 'Konfigurasi pendengar Master dan preferensi antarmuka' },
    account: { title: 'Akun & Keamanan', subtitle: 'Email administrator, kata sandi, dan pengelolaan sesi aktif' },
    about: { title: 'Tentang', subtitle: 'Versi perangkat lunak, lisensi sumber terbuka, dan pintasan papan ketik' },
  },
  common: {
    ...en.common,
    refresh: 'Segarkan',
    refreshing: 'Menyinkronkan…',
    save: 'Simpan Perubahan',
    saving: 'Menyimpan…',
    cancel: 'Batalkan',
    close: 'Tutup',
    delete: 'Hapus Permanen',
    edit: 'Ubah',
    enable: 'Aktifkan',
    disable: 'Nonaktifkan',
    copy: 'Salin',
    copied: 'Disalin',
    search: 'Cari',
    reset: 'Setel Ulang Filter',
    all: 'Semua',
    online: 'Daring',
    standalone: 'Mandiri',
    attention: 'Perlu Perhatian',
    disabled: 'Nonaktif',
    revoked: 'Dicabut',
    undo: 'Urungkan',
    keepCurrent: 'Pertahankan',
    signOut: 'Keluar Sesi',
    signOutConfirm: 'Keluar dari sesi saat ini?',
    commandPalette: 'Lompat Cepat…',
    tour: 'Panduan Cepat',
    sseConnected: 'SSE Aktif',
    sseReconnecting: 'Menyambung ulang',
    sseDisconnected: 'Terputus',
    jumpToLatest: 'Lompat ke Terbaru',
    version: 'Versi',
    themeLight: 'Mode Terang',
    themeDark: 'Mode Gelap',
    skipToMain: 'Lompat ke konten utama',
    more: 'Lainnya',
    notifications: 'Pusat Notifikasi',
    backToDashboard: 'Kembali ke Dasbor',
    updateAvailable: 'Versi panel baru tersedia. Muat ulang halaman untuk memperbarui.',
    reloadNow: 'Muat Ulang',
    later: 'Nanti',
  },
  pagination: {
    total: '{n} item',
    perPage: '/ halaman',
    jumpTo: 'Ke halaman',
    page: 'Halaman',
    prev: 'Sebelumnya',
    next: 'Berikutnya',
  },
  about: {
    runtimeTitle: 'Versi & Runtime',
    backendVersion: 'Versi Inti Backend',
    apiVersion: 'Versi API Kontrol',
    webVersion: 'Versi Antarmuka Web',
    deliveryMode: 'Mode Distribusi',
    prebundledLabel: 'Biner Tunggal Tertanam (rust-embed)',
    checkVersion: 'Periksa Versi',
    licenseTitle: 'Lisensi Sumber Terbuka',
    licenseName: 'PolyForm-Noncommercial-1.0.0',
    licenseDesc: 'Veilink dirilis di bawah PolyForm Noncommercial License 1.0.0 (khusus penggunaan nonkomersial); implementasi Tsubasa berasal dari AFK-in-RL/tsubasa.',
    requiredNoticesTitle: 'Pemberitahuan Wajib (Required Notices)',
    shortcutsTitle: 'Pintasan Papan Ketik',
    shortcutCmdk: 'Buka palet perintah global untuk mencari simpul, pemetaan, dan halaman',
    shortcutStep: 'Pindah ke entri sebelumnya / berikutnya saat panel inspeksi terbuka',
    shortcutEsc: 'Tutup modal, inspektor, atau menu aktif',
    tourTitle: 'Panduan Interaktif',
    tourDesc: 'Putar ulang panduan navigasi dan pencarian cepat.',
  },
  login: {
    ...en.login,
    headline: 'Konsol Terowongan Terbalik Terenkripsi',
    description: 'Kelola gerbang publik dan agen intranet melalui VLESS, REALITY, Vision, ML-KEM-768, XHTTP, dan Hysteria2.',
    emailLabel: 'Email',
    passwordLabel: 'Kata Sandi',
    submit: 'Masuk',
    submitting: 'Sedang masuk…',
    lockedNotice: 'Hanya satu akun administrator · Pendaftaran publik dikunci permanen',
    forgotTitle: 'Lupa kata sandi administrator?',
    forgotDesc: 'Jalankan perintah pemulihan CLI pada host Master untuk mengatur ulang kata sandi:',
  },
  setup: {
    ...en.setup,
    title: 'Inisialisasi Admin',
    step1: 'Kunci Instalasi',
    step2: 'Akun Admin',
    step3: 'Selesai',
    guardTitle: 'Kunci Instalasi',
    secretLabel: 'Kunci Instalasi',
    emailLabel: 'Email',
    passwordLabel: 'Kata Sandi',
    confirmPasswordLabel: 'Konfirmasi Kata Sandi',
    submit: 'Selesaikan Penyiapan',
    submitting: 'Menyimpan…',
  },
  dashboard: {
    ...en.dashboard,
    onlineServers: 'Gerbang Daring',
    onlineClients: 'Simpul Daring',
    activeMappings: 'Pemetaan Aktif',
    totalTraffic: 'Total Lalu Lintas',
    attentionNodes: 'Perlu Perhatian',
    topologyTitle: 'Topologi Terowongan Langsung',
    gatewaysTitle: 'Status Gerbang Publik',
    clientsTitle: 'Status Simpul Intranet',
    recentAuditTitle: 'Aktivitas Terbaru',
    manageAll: 'Kelola Semua',
    updatedAt: 'Diperbarui pada',
    metricHelp: 'Jumlah siap mencakup simpul daring sehat dan simpul luring terekspor (Asia/Shanghai).',
    clearFilter: 'Hapus Filter',
    matchedMappings: 'Pemetaan pada Jalur Terpilih',
  },
  topology: {
    ...en.topology,
    viewFull: 'Buka Topologi',
    allProtocols: 'Semua Protokol',
    ready: 'Normal',
    searchPlaceholder: 'Cari simpul, IP, atau pemetaan…',
    zoomOut: 'Perkecil',
    zoomIn: 'Perbesar',
    zoomReset: 'Atur ulang 100%',
    zoomFit: 'Sesuaikan Layar',
    emptyTitle: 'Belum ada simpul topologi',
    emptyDesc: 'Buat gerbang publik, simpul intranet, dan pemetaan port untuk melihat topologi.',
    noMatchTitle: 'Tidak ada simpul yang cocok',
    noMatchDesc: 'Coba hapus kata kunci pencarian atau ubah filter.',
    linkedMappingsCount: '{n} pemetaan terkait',
    viewDetails: 'Lihat Detail',
    manageNode: 'Kelola Simpul',
    manageMappings: 'Kelola Pemetaan',
    clearSelection: 'Hapus Pilihan',
    edgeDetailKicker: 'Tautan Terowongan',
    serverDetailKicker: 'Gerbang Publik',
    clientDetailKicker: 'Simpul Intranet',
    isolatedSection: 'Simpul Belum Terhubung',
    healthyGroup: 'Simpul Normal',
    noLinkedMappings: 'Belum ada pemetaan port yang terkait dengan simpul ini.',
    colMapping: 'Pemetaan',
    colIngress: 'Masuk Publik',
    colTarget: 'Target Lokal',
    colStatus: 'Lalu Lintas / Status',
    statusLinked: 'Terhubung',
    statusPending: 'Menunggu',
    labelStatus: 'Status',
    labelRevision: 'Revisi',
    labelEndpoint: 'Titik Akhir',
    labelStack: 'Tumpukan Protokol',
  },
  nodes: {
    ...en.nodes,
    newServer: 'Gerbang Baru',
    newClient: 'Simpul Intranet Baru',
    searchPlaceholder: 'Filter nama, ID, alamat, atau galat…',
    onboarding: 'Hubungkan Cepat',
    inspect: 'Detail',
    viewConfig: 'Konfigurasi',
    revoke: 'Cabut Kredensial',
    noNodes: 'Tidak ada simpul cocok',
    noNodesHint: 'Buat simpul baru atau sesuaikan filter pencarian.',
    selectHint: 'Pilih baris simpul untuk membuka dialog detail di tengah layar.',
  },
  proxies: {
    ...en.proxies,
    newMapping: 'Pemetaan Baru',
    searchPlaceholder: 'Filter nama pemetaan, simpul, atau alamat…',
    noMappings: 'Belum ada pemetaan port',
    noMappingsHint: 'Buat aturan TCP atau UDP untuk meneruskan layanan internal.',
    enabledOnly: 'Aktif',
    disabledOnly: 'Nonaktif',
  },
  logs: {
    ...en.logs,
    sourceAll: 'Semua Sumber',
    sourceMaster: 'Master',
    sourceNode: 'Simpul',
    autoRefresh: 'Polling 5d',
    stopAutoRefresh: 'Hentikan',
    searchPlaceholder: 'Filter pesan log, simpul, atau level…',
    emptyTitle: 'Belum ada log terbaru',
    exportLogs: 'Ekspor Log',
    pendingNew: '{n} log baru · Lompat ke terbaru',
  },
  audit: {
    ...en.audit,
    catAll: 'Semua Peristiwa',
    catNode: 'Simpul',
    catMapping: 'Pemetaan',
    rangeAll: 'Semua Waktu',
    rangeToday: 'Hari Ini',
    rangeLast7: '7 Hari Terakhir',
    rangeLast30: '30 Hari Terakhir',
  },
  settings: {
    ...en.settings,
    serviceTitle: 'Konfigurasi Pendengar Master',
    saveConfig: 'Simpan Konfigurasi',
    appearanceTitle: 'Bahasa & Tampilan',
    restartTour: 'Ulangi Panduan',
  },
}

const th: Dict = {
  ...en,
  controlPlane: 'ศูนย์ควบคุมระบบ',
  navGroups: { overview: 'ภาพรวม', network: 'โครงข่ายอุโมงค์', observability: 'การเฝ้าระวัง', system: 'ตั้งค่าระบบ' },
  pages: {
    dashboard: { title: 'แดชบอร์ดภาพรวม', subtitle: 'สถานะสุขภาพโหนด การแมปพอร์ต และปริมาณข้อมูลรวม' },
    topology: { title: 'โทโพโลยี', subtitle: 'แผนผังอุโมงค์แบบเต็มหน้าจอ รองรับการซูม เลื่อน และกรองโปรโตคอล' },
    servers: { title: 'เกตเวย์สาธารณะ', subtitle: 'โหนดเซิร์ฟเวอร์ที่รองรับอุโมงค์เข้ารหัสฝั่งขาเข้า' },
    clients: { title: 'โหนดเครือข่ายภายใน', subtitle: 'โหนดไคลเอนต์ที่เชื่อมต่อออกเพื่อส่งต่อบริการภายใน' },
    proxies: { title: 'การจับคู่พอร์ต', subtitle: 'เส้นทางการส่งต่อ TCP และ UDP ผ่านอุโมงค์เข้ารหัส' },
    logs: { title: 'บันทึกการทำงานสด', subtitle: 'สตรีมบันทึกเหตุการณ์แบบเรียลไทม์จากศูนย์ควบคุมและโหนด' },
    audit: { title: 'ประวัติการตรวจสอบ', subtitle: 'บันทึกการแก้ไขการตั้งค่าและการจัดการสิทธิ์ทั้งหมด' },
    settings: { title: 'ตั้งค่าระบบ', subtitle: 'การตั้งค่าพอร์ต Master และรูปแบบการใช้งาน' },
    account: { title: 'บัญชีและความปลอดภัย', subtitle: 'อีเมลผู้ดูแล รหัสผ่าน และการจัดการเซสชันที่ใช้งานอยู่' },
    about: { title: 'เกี่ยวกับ', subtitle: 'เวอร์ชันซอฟต์แวร์ สัญญาอนุญาตโอเพนซอร์ส และปุ่มลัด' },
  },
  common: {
    ...en.common,
    refresh: 'รีเฟรชข้อมูล',
    refreshing: 'กำลังซิงค์…',
    save: 'บันทึกการเปลี่ยนแปลง',
    saving: 'กำลังบันทึก…',
    cancel: 'ยกเลิก',
    close: 'ปิด',
    delete: 'ลบถาวร',
    edit: 'แก้ไข',
    enable: 'เปิดใช้งาน',
    disable: 'ปิดใช้งาน',
    copy: 'คัดลอก',
    copied: 'คัดลอกแล้ว',
    search: 'ค้นหา',
    reset: 'ล้างตัวกรอง',
    all: 'ทั้งหมด',
    online: 'ออนไลน์',
    standalone: 'ออฟไลน์อิสระ',
    attention: 'ต้องตรวจสอบ',
    disabled: 'ปิดใช้งาน',
    revoked: 'เพิกถอนแล้ว',
    undo: 'เลิกทำ',
    keepCurrent: 'คงค่าเดิม',
    signOut: 'ออกจากระบบ',
    signOutConfirm: 'ยืนยันการออกจากระบบ?',
    commandPalette: 'ค้นหาด่วน…',
    tour: 'แนะนำการใช้งาน',
    sseConnected: 'เชื่อมต่อสด SSE',
    sseReconnecting: 'กำลังเชื่อมต่อใหม่',
    sseDisconnected: 'ตัดการเชื่อมต่อ',
    jumpToLatest: 'ไปยังรายการล่าสุด',
    version: 'เวอร์ชัน',
    themeLight: 'โหมดสว่าง',
    themeDark: 'โหมดมืด',
    skipToMain: 'ข้ามไปยังเนื้อหาหลัก',
    more: 'เพิ่มเติม',
    notifications: 'ศูนย์การแจ้งเตือน',
    backToDashboard: 'กลับไปหน้าแดชบอร์ด',
    updateAvailable: 'พบเวอร์ชันใหม่ของศูนย์ควบคุม แนะนำให้รีเฟรชหน้าเว็บ',
    reloadNow: 'รีเฟรชตอนนี้',
    later: 'ภายหลัง',
  },
  pagination: {
    total: 'ทั้งหมด {n} รายการ',
    perPage: '/ หน้า',
    jumpTo: 'ไปที่หน้า',
    page: 'หน้า',
    prev: 'ก่อนหน้า',
    next: 'ถัดไป',
  },
  about: {
    runtimeTitle: 'เวอร์ชันและรันไทม์',
    backendVersion: 'เวอร์ชันแบ็กเอนด์',
    apiVersion: 'เวอร์ชัน API',
    webVersion: 'เวอร์ชันเว็บในตัว',
    deliveryMode: 'โหมดการติดตั้ง',
    prebundledLabel: 'ไบนารีเดี่ยวพร้อมเว็บในตัว (rust-embed)',
    checkVersion: 'ตรวจสอบเวอร์ชัน',
    licenseTitle: 'สัญญาอนุญาตโอเพนซอร์ส',
    licenseName: 'PolyForm-Noncommercial-1.0.0',
    licenseDesc: 'Veilink เผยแพร่ภายใต้ PolyForm Noncommercial License 1.0.0 (สำหรับการใช้งานที่ไม่ใช่เชิงพาณิชย์เท่านั้น) โดยโปรโตคอล Tsubasa พัฒนาต่อจาก AFK-in-RL/tsubasa',
    requiredNoticesTitle: 'ประกาศที่จำเป็น (Required Notices)',
    shortcutsTitle: 'ปุ่มลัดคีย์บอร์ด',
    shortcutCmdk: 'เปิดแถบคำสั่งเพื่อค้นหาโหนด การจับคู่ และหน้าต่าง ๆ',
    shortcutStep: 'เลื่อนไปยังรายการก่อนหน้าหรือถัดไปเมื่อเปิดหน้าต่างตรวจสอบ',
    shortcutEsc: 'ปิดหน้าต่างหรือเมนูที่เปิดอยู่',
    tourTitle: 'คู่มือแบบโต้ตอบ',
    tourDesc: 'เริ่มการแนะนำการใช้งานระบบใหม่อีกครั้ง',
  },
  login: {
    ...en.login,
    headline: 'คอนโซลควบคุมอุโมงค์ย้อนกลับแบบเข้ารหัส',
    description: 'จัดการเกตเวย์สาธารณะและโหนดภายในผ่าน VLESS, REALITY, Vision, ML-KEM-768, XHTTP และ Hysteria2',
    emailLabel: 'อีเมล',
    passwordLabel: 'รหัสผ่าน',
    submit: 'เข้าสู่ระบบ',
    submitting: 'กำลังเข้าสู่ระบบ…',
    lockedNotice: 'เฉพาะผู้ดูแลระบบคนเดียวเท่านั้น · ปิดการลงทะเบียนสาธารณะถาวร',
    forgotTitle: 'ลืมรหัสผ่านผู้ดูแลระบบ?',
    forgotDesc: 'รันคำสั่งรีเซ็ตบนเซิร์ฟเวอร์ Master เพื่อตั้งรหัสผ่านใหม่:',
  },
  setup: {
    ...en.setup,
    title: 'ตั้งค่าผู้ดูแลระบบเริ่มต้น',
    step1: 'รหัสติดตั้ง',
    step2: 'บัญชีผู้ดูแล',
    step3: 'เสร็จสิ้น',
    guardTitle: 'รหัสติดตั้ง',
    secretLabel: 'รหัสติดตั้ง',
    emailLabel: 'อีเมล',
    passwordLabel: 'รหัสผ่าน',
    confirmPasswordLabel: 'ยืนยันรหัสผ่าน',
    submit: 'เสร็จสิ้นการตั้งค่า',
    submitting: 'กำลังส่งข้อมูล…',
  },
  dashboard: {
    ...en.dashboard,
    onlineServers: 'เกตเวย์ออนไลน์',
    onlineClients: 'โหนดภายในออนไลน์',
    activeMappings: 'การจับคู่ที่ทำงาน',
    totalTraffic: 'ปริมาณข้อมูลสะสม',
    attentionNodes: 'โหนดต้องตรวจสอบ',
    topologyTitle: 'แผนผังอุโมงค์แบบเรียลไทม์',
    gatewaysTitle: 'สถานะเกตเวย์สาธารณะ',
    clientsTitle: 'สถานะโหนดภายใน',
    recentAuditTitle: 'กิจกรรมล่าสุด',
    manageAll: 'จัดการทั้งหมด',
    updatedAt: 'อัปเดตเมื่อ',
    metricHelp: 'จำนวนพร้อมใช้งานรวมโหนดออนไลน์และโหนดออฟไลน์ที่ส่งออกแล้ว (Asia/Shanghai)',
    clearFilter: 'ล้างตัวกรอง',
    matchedMappings: 'การจับคู่บนเส้นทางที่เลือก',
  },
  topology: {
    ...en.topology,
    viewFull: 'เปิดแผนผังเต็ม',
    allProtocols: 'ทุกโปรโตคอล',
    ready: 'ปกติ',
    searchPlaceholder: 'ค้นหาโหนด IP หรือการจับคู่…',
    zoomOut: 'ซูมออก',
    zoomIn: 'ซูมเข้า',
    zoomReset: 'รีเซ็ต 100%',
    zoomFit: 'พอดีหน้าจอ',
    emptyTitle: 'ยังไม่มีโหนดในโทโพโลยี',
    emptyDesc: 'สร้างเกตเวย์สาธารณะ โหนดภายใน และการจับคู่พอร์ตเพื่อแสดงแผนผังเชื่อมต่อสด',
    noMatchTitle: 'ไม่พบโหนดที่ตรงกับตัวกรอง',
    noMatchDesc: 'ลองล้างคำค้นหาหรือเปลี่ยนตัวกรองสถานะและโปรโตคอล',
    linkedMappingsCount: '{n} การจับคู่ที่เกี่ยวข้อง',
    viewDetails: 'ดูรายละเอียด',
    manageNode: 'จัดการโหนด',
    manageMappings: 'จัดการการจับคู่',
    clearSelection: 'ล้างการเลือก',
    edgeDetailKicker: 'รายละเอียดเส้นทางอุโมงค์',
    serverDetailKicker: 'เกตเวย์สาธารณะ',
    clientDetailKicker: 'โหนดเครือข่ายภายใน',
    isolatedSection: 'โหนดที่ยังไม่ได้จับคู่',
    healthyGroup: 'โหนดปกติ',
    noLinkedMappings: 'โหนดนี้ยังไม่มีการจับคู่พอร์ต',
    colMapping: 'การจับคู่',
    colIngress: 'ขาเข้าสาธารณะ',
    colTarget: 'ปลายทางภายใน',
    colStatus: 'ปริมาณข้อมูล / สถานะ',
    statusLinked: 'เชื่อมต่อแล้ว',
    statusPending: 'รอเชื่อมต่อ',
    labelStatus: 'สถานะ',
    labelRevision: 'เวอร์ชันตั้งค่า',
    labelEndpoint: 'จุดเชื่อมต่อ',
    labelStack: 'ชุดโปรโตคอล',
  },
  nodes: {
    ...en.nodes,
    newServer: 'สร้างเกตเวย์ใหม่',
    newClient: 'สร้างโหนดภายในใหม่',
    searchPlaceholder: 'กรองตามชื่อ ID ที่อยู่ หรือข้อผิดพลาด…',
    onboarding: 'เชื่อมต่อด่วน',
    inspect: 'รายละเอียด',
    viewConfig: 'ดูการตั้งค่า',
    revoke: 'เพิกถอนสิทธิ์',
    noNodes: 'ไม่พบโหนดที่ตรงกัน',
    noNodesHint: 'สร้างโหนดใหม่หรือล้างตัวกรองปัจจุบัน',
    selectHint: 'คลิกแถวโหนดเพื่อเปิดหน้าต่างรายละเอียดตรงกลางหน้าจอ',
  },
  proxies: {
    ...en.proxies,
    newMapping: 'สร้างการจับคู่พอร์ต',
    searchPlaceholder: 'กรองตามชื่อ โหนด หรือที่อยู่…',
    noMappings: 'ยังไม่มีการจับคู่พอร์ต',
    noMappingsHint: 'สร้างกฎ TCP หรือ UDP เพื่อส่งต่อบริการภายใน',
    enabledOnly: 'เปิดใช้งาน',
    disabledOnly: 'ปิดใช้งาน',
  },
  logs: {
    ...en.logs,
    sourceAll: 'ทุกแหล่งที่มา',
    sourceMaster: 'มาสเตอร์',
    sourceNode: 'โหนด',
    autoRefresh: 'ดึงทุก 5 วิ',
    stopAutoRefresh: 'หยุดดึงอัตโนมัติ',
    searchPlaceholder: 'กรองข้อความบันทึก ชื่อโหนด หรือระดับ…',
    emptyTitle: 'ยังไม่มีบันทึกล่าสุด',
    exportLogs: 'ส่งออกบันทึก',
    pendingNew: 'มีบันทึกใหม่ {n} รายการ · ไปล่าสุด',
  },
  audit: {
    ...en.audit,
    catAll: 'ทั้งหมด',
    catNode: 'โหนด',
    catMapping: 'การจับคู่',
    rangeAll: 'ทุกช่วงเวลา',
    rangeToday: 'วันนี้',
    rangeLast7: '7 วันล่าสุด',
    rangeLast30: '30 วันล่าสุด',
  },
  settings: {
    ...en.settings,
    serviceTitle: 'ตั้งค่าพอร์ต Master',
    saveConfig: 'บันทึกการตั้งค่า',
    appearanceTitle: 'ภาษาและรูปแบบหน้าจอ',
    restartTour: 'เริ่มคู่มืออีกครั้ง',
  },
}

const vi: Dict = {
  ...en,
  controlPlane: 'Trung tâm Điều khiển',
  navGroups: { overview: 'Tổng quan', network: 'Mạng Đường hầm', observability: 'Giám sát', system: 'Hệ thống' },
  pages: {
    dashboard: { title: 'Bảng điều khiển', subtitle: 'Trạng thái các nút mạng, ánh xạ cổng và lưu lượng tổng quan' },
    topology: { title: 'Sơ đồ mạng', subtitle: 'Bản đồ đường hầm toàn màn hình hỗ trợ thu phóng, kéo và lọc giao thức' },
    servers: { title: 'Cổng Công cộng', subtitle: 'Các nút máy chủ tiếp nhận kết nối đường hầm mã hóa' },
    clients: { title: 'Nút Mạng nội bộ', subtitle: 'Tác nhân kết nối ra ngoài để chuyển tiếp dịch vụ nội bộ' },
    proxies: { title: 'Ánh xạ Cổng', subtitle: 'Bảng định tuyến TCP và UDP từ cổng công cộng vào đích nội bộ' },
    logs: { title: 'Nhật ký Trực tiếp', subtitle: 'Luồng sự kiện thời gian thực từ trung tâm và các nút' },
    audit: { title: 'Nhật ký Kiểm toán', subtitle: 'Lịch sử các thao tác thay đổi cấu hình và khóa xác thực' },
    settings: { title: 'Cài đặt Hệ thống', subtitle: 'Cấu hình cổng lắng nghe Master và giao diện' },
    account: { title: 'Tài khoản & Bảo mật', subtitle: 'Email quản trị, mật khẩu và quản lý phiên đăng nhập' },
    about: { title: 'Giới thiệu', subtitle: 'Phiên bản phần mềm, giấy phép mã nguồn mở và phím tắt' },
  },
  common: {
    ...en.common,
    refresh: 'Làm mới',
    refreshing: 'Đang đồng bộ…',
    save: 'Lưu thay đổi',
    saving: 'Đang lưu…',
    cancel: 'Hủy bỏ',
    close: 'Đóng',
    delete: 'Xóa vĩnh viễn',
    edit: 'Chỉnh sửa',
    enable: 'Bật',
    disable: 'Tắt',
    copy: 'Sao chép',
    copied: 'Đã sao chép',
    search: 'Tìm kiếm',
    reset: 'Đặt lại bộ lọc',
    all: 'Tất cả',
    online: 'Trực tuyến',
    standalone: 'Độc lập',
    attention: 'Cần chú ý',
    disabled: 'Đã tắt',
    revoked: 'Đã thu hồi',
    undo: 'Hoàn tác',
    keepCurrent: 'Giữ nguyên',
    signOut: 'Đăng xuất',
    signOutConfirm: 'Xác nhận đăng xuất?',
    commandPalette: 'Đi nhanh…',
    tour: 'Hướng dẫn',
    sseConnected: 'SSE trực tiếp',
    sseReconnecting: 'Đang kết nối lại',
    sseDisconnected: 'Mất kết nối',
    jumpToLatest: 'Đi tới mới nhất',
    version: 'Phiên bản',
    themeLight: 'Chế độ sáng',
    themeDark: 'Chế độ tối',
    skipToMain: 'Chuyển đến nội dung chính',
    more: 'Thêm',
    notifications: 'Trung tâm thông báo',
    backToDashboard: 'Quay lại Bảng điều khiển',
    updateAvailable: 'Đã có bản cập nhật mới cho giao diện điều khiển. Hãy tải lại trang.',
    reloadNow: 'Tải lại ngay',
    later: 'Để sau',
  },
  pagination: {
    total: '{n} mục',
    perPage: '/ trang',
    jumpTo: 'Đến trang',
    page: 'Trang',
    prev: 'Trước',
    next: 'Sau',
  },
  about: {
    runtimeTitle: 'Phiên bản & Môi trường chạy',
    backendVersion: 'Phiên bản Backend',
    apiVersion: 'Phiên bản API',
    webVersion: 'Phiên bản Web nhúng',
    deliveryMode: 'Chế độ đóng gói',
    prebundledLabel: 'Tệp nhị phân đơn tích hợp (rust-embed)',
    checkVersion: 'Kiểm tra phiên bản',
    licenseTitle: 'Giấy phép Mã nguồn mở',
    licenseName: 'PolyForm-Noncommercial-1.0.0',
    licenseDesc: 'Veilink được phát hành theo PolyForm Noncommercial License 1.0.0 (chỉ sử dụng phi thương mại); giao thức Tsubasa kế thừa từ AFK-in-RL/tsubasa.',
    requiredNoticesTitle: 'Thông báo Bắt buộc (Required Notices)',
    shortcutsTitle: 'Phím tắt Bàn phím',
    shortcutCmdk: 'Mở bảng lệnh toàn cục để tìm nút mạng, ánh xạ và trang',
    shortcutStep: 'Chuyển mục trước / sau khi mở bảng chi tiết chỉ đọc',
    shortcutEsc: 'Đóng hộp thoại, bảng chi tiết hoặc menu hiện tại',
    tourTitle: 'Hướng dẫn tương tác',
    tourDesc: 'Xem lại hướng dẫn điều hướng và phím tắt nhanh.',
  },
  login: {
    ...en.login,
    headline: 'Bảng điều khiển Đường hầm Ngược Mã hóa',
    description: 'Điều phối cổng công cộng và nút mạng nội bộ qua VLESS, REALITY, Vision, ML-KEM-768, XHTTP và Hysteria2.',
    emailLabel: 'Email',
    passwordLabel: 'Mật khẩu',
    submit: 'Đăng nhập',
    submitting: 'Đang đăng nhập…',
    lockedNotice: 'Chỉ duy nhất một tài khoản quản trị · Đăng ký công khai đã khóa vĩnh viễn',
    forgotTitle: 'Quên mật khẩu quản trị?',
    forgotDesc: 'Chạy lệnh khôi phục trên máy chủ Master để đặt lại mật khẩu:',
  },
  setup: {
    ...en.setup,
    title: 'Khởi tạo Quản trị viên',
    step1: 'Mã cài đặt',
    step2: 'Tài khoản quản trị',
    step3: 'Hoàn tất',
    guardTitle: 'Mã cài đặt',
    secretLabel: 'Mã cài đặt',
    emailLabel: 'Email',
    passwordLabel: 'Mật khẩu',
    confirmPasswordLabel: 'Xác nhận mật khẩu',
    submit: 'Hoàn tất cài đặt',
    submitting: 'Đang gửi…',
  },
  dashboard: {
    ...en.dashboard,
    onlineServers: 'Cổng trực tuyến',
    onlineClients: 'Nút nội bộ trực tuyến',
    activeMappings: 'Ánh xạ đang hoạt động',
    totalTraffic: 'Tổng lưu lượng',
    attentionNodes: 'Nút cần chú ý',
    topologyTitle: 'Sơ đồ đường hầm trực tiếp',
    gatewaysTitle: 'Trạng thái Cổng công cộng',
    clientsTitle: 'Trạng thái Nút nội bộ',
    recentAuditTitle: 'Hoạt động gần đây',
    manageAll: 'Quản lý tất cả',
    updatedAt: 'Cập nhật lúc',
    metricHelp: 'Bao gồm các nút trực tuyến ổn định và nút ngoại tuyến đã xuất cấu hình (Asia/Shanghai).',
    clearFilter: 'Xóa bộ lọc',
    matchedMappings: 'Ánh xạ trên tuyến đã chọn',
  },
  topology: {
    ...en.topology,
    viewFull: 'Xem toàn bộ sơ đồ',
    allProtocols: 'Tất cả giao thức',
    ready: 'Ổn định',
    searchPlaceholder: 'Tìm nút mạng, IP hoặc ánh xạ…',
    zoomOut: 'Thu nhỏ',
    zoomIn: 'Phóng to',
    zoomReset: 'Đặt lại 100%',
    zoomFit: 'Vừa màn hình',
    emptyTitle: 'Chưa có sơ đồ nút mạng',
    emptyDesc: 'Tạo cổng công cộng, nút nội bộ và ánh xạ cổng để xem sơ đồ đường hầm trực tiếp.',
    noMatchTitle: 'Không có nút phù hợp',
    noMatchDesc: 'Thử xóa từ khóa tìm kiếm hoặc đổi bộ lọc trạng thái và giao thức.',
    linkedMappingsCount: '{n} ánh xạ liên kết',
    viewDetails: 'Xem chi tiết',
    manageNode: 'Quản lý nút',
    manageMappings: 'Quản lý ánh xạ',
    clearSelection: 'Bỏ chọn',
    edgeDetailKicker: 'Chi tiết tuyến đường hầm',
    serverDetailKicker: 'Cổng công cộng',
    clientDetailKicker: 'Nút mạng nội bộ',
    isolatedSection: 'Nút chưa liên kết',
    healthyGroup: 'Nút ổn định',
    noLinkedMappings: 'Nút này chưa có ánh xạ cổng nào.',
    colMapping: 'Ánh xạ',
    colIngress: 'Cổng vào',
    colTarget: 'Đích nội bộ',
    colStatus: 'Lưu lượng / Trạng thái',
    statusLinked: 'Đã kết nối',
    statusPending: 'Đang chờ',
    labelStatus: 'Trạng thái',
    labelRevision: 'Phiên bản cấu hình',
    labelEndpoint: 'Điểm cuối',
    labelStack: 'Ngăn xếp giao thức',
  },
  nodes: {
    ...en.nodes,
    newServer: 'Tạo cổng mới',
    newClient: 'Tạo nút nội bộ mới',
    searchPlaceholder: 'Lọc theo tên, ID, địa chỉ hoặc lỗi…',
    onboarding: 'Kết nối nhanh',
    inspect: 'Chi tiết',
    viewConfig: 'Xem cấu hình',
    revoke: 'Thu hồi thông tin xác thực',
    noNodes: 'Không có nút phù hợp',
    noNodesHint: 'Tạo nút mới hoặc xóa bộ lọc hiện tại.',
    selectHint: 'Nhấp vào hàng bất kỳ để mở hộp thoại chi tiết ở giữa màn hình.',
  },
  proxies: {
    ...en.proxies,
    newMapping: 'Ánh xạ cổng mới',
    searchPlaceholder: 'Lọc theo tên ánh xạ, nút hoặc địa chỉ…',
    noMappings: 'Chưa có ánh xạ cổng',
    noMappingsHint: 'Tạo quy tắc TCP hoặc UDP để chuyển tiếp dịch vụ nội bộ.',
    enabledOnly: 'Đã bật',
    disabledOnly: 'Đã tắt',
  },
  logs: {
    ...en.logs,
    sourceAll: 'Tất cả nguồn',
    sourceMaster: 'Trung tâm',
    sourceNode: 'Nút mạng',
    autoRefresh: 'Cập nhật 5s',
    stopAutoRefresh: 'Dừng cập nhật',
    searchPlaceholder: 'Lọc nội dung nhật ký, nút hoặc mức độ…',
    emptyTitle: 'Chưa có nhật ký gần đây',
    exportLogs: 'Xuất nhật ký',
    pendingNew: '{n} nhật ký mới · Đi tới mới nhất',
  },
  audit: {
    ...en.audit,
    catAll: 'Tất cả sự kiện',
    catNode: 'Nút mạng',
    catMapping: 'Ánh xạ',
    rangeAll: 'Toàn bộ',
    rangeToday: 'Hôm nay',
    rangeLast7: '7 ngày qua',
    rangeLast30: '30 ngày qua',
  },
  settings: {
    ...en.settings,
    serviceTitle: 'Cấu hình cổng lắng nghe Master',
    saveConfig: 'Lưu cấu hình',
    appearanceTitle: 'Ngôn ngữ & Giao diện',
    restartTour: 'Xem lại hướng dẫn',
  },
}

const ar: Dict = {
  ...en,
  controlPlane: 'لوحة التحكم',
  navGroups: { overview: 'نظرة عامة', network: 'شبكة الأنفاق', observability: 'المراقبة والسجلات', system: 'النظام' },
  pages: {
    dashboard: { title: 'لوحة القيادة', subtitle: 'حالة العقد وتوجيه المنافذ وحركة البيانات الإجمالية' },
    topology: { title: 'طوبولوجيا الشبكة', subtitle: 'خريطة الأنفاق بملء الشاشة مع التكبير والتحريك وتصفية البروتوكولات' },
    servers: { title: 'البوابات العامة', subtitle: 'عقد الخادم المستضيفة لمداخل الأنفاق المشفرة' },
    clients: { title: 'العقد الداخلية', subtitle: 'عقد العملاء المتصلة لإعادة توجيه الخدمات المحلية' },
    proxies: { title: 'توجيه المنافذ', subtitle: 'جدول توجيه حركة TCP و UDP عبر الأنفاق الآمنة' },
    logs: { title: 'السجلات المباشرة', subtitle: 'تدفق الأحداث المباشر من مركز التحكم والعقد المتصلة' },
    audit: { title: 'سجل التدقيق', subtitle: 'سجل عمليات التعديل وإدارة المفاتيح والشهادات' },
    settings: { title: 'إعدادات النظام', subtitle: 'إعدادات مستمع Master وتفضيلات الواجهة' },
    account: { title: 'الحساب والأمان', subtitle: 'حساب المسؤول والبريد الإلكتروني وكلمة المرور وإدارة الجلسات' },
    about: { title: 'حول النظام', subtitle: 'إصدارات البناء ورخصة المصدر المفتوح واختصارات لوحة المفاتيح' },
  },
  common: {
    ...en.common,
    refresh: 'تحديث',
    refreshing: 'جارٍ المزامنة…',
    save: 'حفظ التغييرات',
    saving: 'جارٍ الحفظ…',
    cancel: 'إلغاء',
    close: 'إغلاق',
    delete: 'حذف نهائي',
    edit: 'تعديل',
    enable: 'تفعيل',
    disable: 'تعطيل',
    copy: 'نسخ',
    copied: 'تم النسخ',
    search: 'بحث',
    reset: 'إعادة تعيين',
    all: 'الكل',
    online: 'متصل',
    standalone: 'مستقل',
    attention: 'يحتاج انتباه',
    disabled: 'معطل',
    revoked: 'ملغى',
    undo: 'تراجع',
    keepCurrent: 'الإبقاء على الحالي',
    signOut: 'تسجيل الخروج',
    signOutConfirm: 'تأكيد تسجيل الخروج؟',
    commandPalette: 'انتقال سريع…',
    tour: 'جولة تعريفية',
    sseConnected: 'اتصال مباشر',
    sseReconnecting: 'إعادة الاتصال',
    sseDisconnected: 'غير متصل',
    jumpToLatest: 'الانتقال للأحدث',
    version: 'الإصدار',
    themeLight: 'الوضع الفاتح',
    themeDark: 'الوضع الداكن',
    skipToMain: 'انتقل إلى المحتوى الرئيسي',
    more: 'المزيد',
    notifications: 'مركز الإشعارات',
    backToDashboard: 'العودة إلى لوحة القيادة',
    updateAvailable: 'يتوفر إصدار أحدث من لوحة التحكم. يُنصح بإعادة تحميل الصفحة.',
    reloadNow: 'إعادة التحميل الآن',
    later: 'لاحقاً',
  },
  pagination: {
    total: '{n} عنصر',
    perPage: '/ صفحة',
    jumpTo: 'الانتقال إلى',
    page: 'صفحة',
    prev: 'السابق',
    next: 'التالي',
  },
  about: {
    runtimeTitle: 'الإصدار وبيئة التشغيل',
    backendVersion: 'إصدار الخادم الخلفي',
    apiVersion: 'إصدار واجهة API',
    webVersion: 'إصدار الواجهة المدمجة',
    deliveryMode: 'وضع التوزيع',
    prebundledLabel: 'ملف تنفيذي واحد مدمج (rust-embed)',
    checkVersion: 'فحص الإصدار',
    licenseTitle: 'رخصة المصدر المفتوح',
    licenseName: 'PolyForm-Noncommercial-1.0.0',
    licenseDesc: 'يتم توزيع Veilink بموجب رخصة PolyForm Noncommercial License 1.0.0 (للاستخدام غير التجاري فقط)؛ ويستند بروتوكول Tsubasa إلى AFK-in-RL/tsubasa.',
    requiredNoticesTitle: 'الإشعارات المطلوبة (Required Notices)',
    shortcutsTitle: 'اختصارات لوحة المفاتيح',
    shortcutCmdk: 'فتح لوحة الأوامر السريعة للبحث في العقد والتوجيهات والصفحات',
    shortcutStep: 'التنقل بين السجل السابق والتالي أثناء فتح لوحة المعاينة',
    shortcutEsc: 'إغلاق النافذة المنبثقة أو المعاينة أو القائمة الحالية',
    tourTitle: 'الجولة التفاعلية',
    tourDesc: 'إعادة تشغيل الجولة التعريفية لواجهة التحكم.',
  },
  login: {
    ...en.login,
    headline: 'وحدة تحكم الأنفاق العكسية المشفرة',
    description: 'إدارة موحدة للبوابات العامة والعقد الداخلية عبر VLESS و REALITY و Vision و XHTTP و Hysteria2.',
    emailLabel: 'البريد الإلكتروني',
    passwordLabel: 'كلمة المرور',
    submit: 'تسجيل الدخول',
    submitting: 'جارٍ الدخول…',
    lockedNotice: 'حساب مسؤول وحيد فقط · التسجيل العام مغلق بشكل دائم',
  },
  setup: {
    ...en.setup,
    title: 'تهيئة حساب المسؤول الوحيد',
    subtitle: 'أدخل رمز التثبيت لمرة واحدة من الخادم لحماية التثبيت من الزوار ثم أنشئ البريد الإلكتروني وكلمة المرور.',
    guardTitle: 'حماية منع تسجيل الزوار مفعّلة',
    secretLabel: 'رمز التثبيت الآمن (Install Secret)',
    emailLabel: 'البريد الإلكتروني للمسؤول',
    passwordLabel: 'كلمة المرور (8 أحرف على الأقل)',
    confirmPasswordLabel: 'تأكيد كلمة المرور',
    submit: 'إكمال التهيئة وقفل التسجيل',
    submitting: 'جارٍ التهيئة…',
  },
  dashboard: {
    ...en.dashboard,
    onlineServers: 'البوابات المتصلة',
    onlineClients: 'العقد الداخلية المتصلة',
    activeMappings: 'التوجيهات النشطة',
    totalTraffic: 'إجمالي البيانات',
    attentionNodes: 'عقد تحتاج مراجعة',
    topologyTitle: 'مخطط الأنفاق المباشر',
    gatewaysTitle: 'حالة البوابات العامة',
    clientsTitle: 'حالة العقد الداخلية',
    recentAuditTitle: 'أحدث التغييرات',
    manageAll: 'إدارة الكل',
    updatedAt: 'آخر تحديث في',
    metricHelp: 'يشمل العدد العقد المتصلة والعقد المستقلة المصدّرة؛ حركة البيانات تراكمية للعملية الحالية (Asia/Shanghai).',
    clearFilter: 'مسح التصفية',
    matchedMappings: 'التوجيهات على المسار المحدد',
  },
  topology: {
    ...en.topology,
    viewFull: 'عرض الطوبولوجيا الكاملة',
    allProtocols: 'جميع البروتوكولات',
    ready: 'سليم',
    searchPlaceholder: 'ابحث عن عقدة أو عنوان IP أو توجيه…',
    zoomOut: 'تصغير',
    zoomIn: 'تكبير',
    zoomReset: 'إعادة إلى 100%',
    zoomFit: 'ملاءمة الشاشة',
    emptyTitle: 'لا توجد عقد في الطوبولوجيا',
    emptyDesc: 'أنشئ بوابة عامة وعقدة داخلية وتوجيه منفذ لعرض مخطط الأنفاق المباشر.',
    noMatchTitle: 'لا توجد عقد مطابقة',
    noMatchDesc: 'جرّب مسح كلمة البحث أو تغيير تصفية الحالة أو البروتوكول.',
    linkedMappingsCount: '{n} توجيهات مرتبطة',
    viewDetails: 'عرض التفاصيل',
    manageNode: 'إدارة العقدة',
    manageMappings: 'إدارة التوجيهات',
    clearSelection: 'مسح التحديد',
    edgeDetailKicker: 'تفاصيل مسار النفق',
    serverDetailKicker: 'تفاصيل البوابة العامة',
    clientDetailKicker: 'تفاصيل العقدة الداخلية',
    isolatedSection: 'عقد غير مرتبطة',
    healthyGroup: 'عقد سليمة',
    noLinkedMappings: 'لا توجد توجيهات منافذ مرتبطة بهذه العقدة حالياً.',
    colMapping: 'التوجيه',
    colIngress: 'المدخل العام',
    colTarget: 'الهدف الداخلي',
    colStatus: 'البيانات / الحالة',
    statusLinked: 'متصل',
    statusPending: 'قيد الانتظار',
    labelStatus: 'الحالة',
    labelRevision: 'المراجعة',
    labelEndpoint: 'نقطة الاتصال',
    labelStack: 'حزمة البروتوكولات',
  },
  nodes: {
    ...en.nodes,
    newServer: 'إضافة بوابة جديدة',
    newClient: 'إضافة عقدة داخلية',
    searchPlaceholder: 'تصفية حسب الاسم أو المعرّف أو العنوان أو الخطأ…',
    onboarding: 'الربط السريع',
    inspect: 'تفاصيل',
    viewConfig: 'عرض الإعدادات',
    revoke: 'إلغاء الاعتماد',
    noNodes: 'لا توجد عقد مطابقة',
    noNodesHint: 'أنشئ عقدة جديدة أو امسح عوامل التصفية.',
    selectHint: 'انقر على أي صف لفتح نافذة التفاصيل في منتصف الشاشة.',
  },
  proxies: {
    ...en.proxies,
    newMapping: 'توجيه منفذ جديد',
    searchPlaceholder: 'تصفية حسب الاسم أو العقدة أو العنوان…',
    noMappings: 'لا توجد توجيهات منافذ',
    noMappingsHint: 'أنشئ قاعدة توجيه TCP أو UDP لخدمة داخلية.',
    enabledOnly: 'مفعّل',
    disabledOnly: 'معطّل',
  },
  logs: {
    ...en.logs,
    sourceAll: 'جميع المصادر',
    sourceMaster: 'المركز الرئيسي',
    sourceNode: 'العقد',
    autoRefresh: 'تحديث كل 5ث',
    stopAutoRefresh: 'إيقاف التحديث',
    searchPlaceholder: 'تصفية السجلات أو العقد أو المستوى…',
    emptyTitle: 'لا توجد سجلات حديثة',
    exportLogs: 'تصدير السجلات',
    pendingNew: '{n} سجلات جديدة · الانتقال للأحدث',
  },
  audit: {
    ...en.audit,
    catAll: 'جميع الأحداث',
    catNode: 'العقد',
    catMapping: 'التوجيهات',
    rangeAll: 'كل الأوقات',
    rangeToday: 'اليوم',
    rangeLast7: 'آخر 7 أيام',
    rangeLast30: 'آخر 30 يوماً',
  },
  settings: {
    ...en.settings,
    runtimeTitle: 'حالة التشغيل',
    serviceTitle: 'إعدادات المستمع الرئيسي',
    accountTitle: 'حساب المسؤول الوحيد والجلسات',
    saveConfig: 'حفظ الإعدادات',
    appearanceTitle: 'اللغة والمظهر',
    restartTour: 'إعادة تشغيل الجولة',
  },
}

const DICTS: Record<LocaleCode, Dict> = {
  'zh-CN': zhCN,
  en,
  de,
  id,
  th,
  vi,
  ar,
}

export function getDict(code: LocaleCode): Dict {
  return DICTS[code] || zhCN
}

export function getLocaleDir(code: LocaleCode): 'ltr' | 'rtl' {
  return code === 'ar' ? 'rtl' : 'ltr'
}

export function readStoredLocale(): LocaleCode {
  try {
    const saved = globalThis.localStorage?.getItem('veilink_locale') as LocaleCode | null
    if (saved && saved in DICTS) return saved
  } catch { /* ignore */ }
  return 'zh-CN'
}

export function applyLocaleToDocument(code: LocaleCode): void {
  try {
    if (typeof document !== 'undefined') {
      document.documentElement.lang = code
      document.documentElement.dir = getLocaleDir(code)
    }
    globalThis.localStorage?.setItem('veilink_locale', code)
  } catch { /* ignore */ }
}
