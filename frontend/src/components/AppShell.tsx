import { useEffect, useMemo, useState, type MouseEvent, type ReactNode } from 'react'
import {
  ArrowLeft,
  ArrowLeftRight,
  ChevronsUpDown,
  Compass,
  FileClock,
  Globe,
  Info,
  Laptop,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  RefreshCw,
  Search,
  Server,
  Settings,
  ShieldCheck,
  Sun,
  Terminal,
  X,
} from 'lucide-react'
import { useConsole } from '../context/ConsoleContext'
import { endpoint } from '../format'
import { LOCALES } from '../i18n'
import { buildRouteUrl } from '../lib/router'
import type { PageId } from '../types'
import { NotificationCenter } from './NotificationCenter'
import { Tooltip } from './ui/Badge'
import { CommandPalette, type CommandEntry } from './ui/CommandPalette'
import { Dropdown } from './ui/Controls'
import { hasBlockingOverlay } from './ui/Overlays'
import { Tour, type TourStep } from './ui/Tour'

const NAV_GROUPS: Array<{
  key: 'overview' | 'network' | 'observability' | 'system'
  items: PageId[]
}> = [
  { key: 'overview', items: ['dashboard'] },
  { key: 'network', items: ['topology', 'servers', 'clients', 'proxies'] },
  { key: 'observability', items: ['logs', 'audit'] },
  { key: 'system', items: ['settings', 'about'] },
]

const TOUR_STEPS: TourStep[] = [
  {
    selector: '[data-tour="sidebar"]',
    title: '分层导航工作台',
    description: '按「概览 / 网络拓扑 / 可观测性 / 系统」分区组织，支持真实链接新标签打开及侧栏折叠。',
  },
  {
    selector: '[data-tour="cmdk"]',
    title: '全局快速跳转（⌘K / Ctrl+K）',
    description: '随时呼出命令面板，跨页面检索任意网关、客户端、端口映射或快速切换主题与刷新。',
  },
  {
    selector: '[data-tour="sse-pill"]',
    title: 'SSE 实时遥测状态',
    description: '绿点代表控制平面 Server-Sent Events 通道在线，实时接收节点心跳、隧道状态与运行日志。',
  },
  {
    selector: '[data-tour="page-refresh"]',
    title: '主动唤醒节点上报',
    description: '点击刷新不仅重新拉取状态，还会通过控制通道主动唤醒在线节点立即回传最新修订与应用结果。',
  },
]

function navIcon(id: PageId) {
  switch (id) {
    case 'dashboard':
      return <LayoutDashboard size={17} />
    case 'topology':
      return <Network size={17} />
    case 'servers':
      return <Server size={17} />
    case 'clients':
      return <Laptop size={17} />
    case 'proxies':
      return <ArrowLeftRight size={17} />
    case 'logs':
      return <Terminal size={17} />
    case 'audit':
      return <FileClock size={17} />
    case 'settings':
      return <Settings size={17} />
    case 'account':
      return <ShieldCheck size={17} />
    case 'about':
      return <Info size={17} />
  }
}

function isPlainLeftClick(e: MouseEvent): boolean {
  return !e.metaKey && !e.ctrlKey && !e.shiftKey && !e.altKey && e.button === 0
}

export function AppShell({ children }: { children: ReactNode }) {
  const {
    page,
    navigate,
    requestLogout,
    currentUser,
    nodes,
    mappings,
    loading,
    refreshing,
    triggerPageRefresh,
    updateAvailable,
    dismissUpdateAvailable,
    streamState,
    theme,
    toggleTheme,
    locale,
    setLocale,
    dict,
    tourOpen,
    setTourOpen,
  } = useConsole()

  const [isMobileViewport, setIsMobileViewport] = useState(() =>
    typeof window !== 'undefined' ? window.innerWidth <= 768 : false,
  )
  const [collapsed, setCollapsed] = useState(() =>
    typeof window !== 'undefined' ? window.innerWidth >= 769 && window.innerWidth <= 1180 : false,
  )
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false)
  const [cmdkOpen, setCmdkOpen] = useState(false)

  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return
    const mqMobile = window.matchMedia('(max-width: 768px)')
    const mqTablet = window.matchMedia('(min-width: 769px) and (max-width: 1180px)')
    const sync = () => {
      setIsMobileViewport(mqMobile.matches)
      if (!mqMobile.matches) {
        setMobileMenuOpen(false)
        setCollapsed(mqTablet.matches)
      }
    }
    sync()
    mqMobile.addEventListener?.('change', sync)
    mqTablet.addEventListener?.('change', sync)
    return () => {
      mqMobile.removeEventListener?.('change', sync)
      mqTablet.removeEventListener?.('change', sync)
    }
  }, [])

  const railCollapsed = !isMobileViewport && collapsed

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        if (hasBlockingOverlay()) return
        e.preventDefault()
        setCmdkOpen((v) => !v)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const serverCount = useMemo(() => nodes.filter((n) => n.role === 'server').length, [nodes])
  const clientCount = useMemo(() => nodes.filter((n) => n.role === 'client').length, [nodes])

  const badgeCount = (id: PageId): { count?: number; warn?: boolean } => {
    if (id === 'servers') return { count: serverCount }
    if (id === 'clients') return { count: clientCount }
    if (id === 'proxies') return { count: mappings.length }
    return {}
  }

  const sseLabel =
    streamState === 'connected'
      ? dict.common.sseConnected
      : streamState === 'reconnecting' || streamState === 'connecting'
        ? dict.common.sseReconnecting
        : dict.common.sseDisconnected
  const sseDotClass =
    streamState === 'connected'
      ? 'is-live'
      : streamState === 'reconnecting' || streamState === 'connecting'
        ? 'is-reconnecting'
        : ''

  const showBackToDashboard = page === 'settings' || page === 'account' || page === 'about'

  const commands = useMemo<CommandEntry[]>(() => {
    const navCmds: CommandEntry[] = (['dashboard', 'topology', 'servers', 'clients', 'proxies', 'logs', 'audit', 'settings', 'account', 'about'] as PageId[]).map(
      (id) => ({
        id: `nav-${id}`,
        group: '页面导航',
        label: dict.pages[id].title,
        hint: dict.pages[id].subtitle,
        icon: navIcon(id),
        onSelect: () => navigate(id),
      }),
    )
    const nodeCmds: CommandEntry[] = nodes.map((n) => ({
      id: `node-${n.id}`,
      group: n.role === 'server' ? '公网网关' : '内网节点',
      label: n.name,
      hint: n.address ? endpoint(n.address, n.port) : n.id.slice(0, 12),
      icon: n.role === 'server' ? <Server size={15} /> : <Laptop size={15} />,
      onSelect: () => navigate(n.role === 'server' ? 'servers' : 'clients', { inspect: n.id }),
    }))
    const mappingCmds: CommandEntry[] = mappings.map((m) => ({
      id: `mapping-${m.id}`,
      group: dict.pages.proxies.title,
      label: m.name,
      hint: `${m.listen_host || '0.0.0.0'}:${m.listen_port} → ${m.target_host}:${m.target_port}`,
      icon: <ArrowLeftRight size={15} />,
      onSelect: () => navigate('proxies', { inspect: m.id }),
    }))
    const actionCmds: CommandEntry[] = [
      {
        id: 'act-theme',
        group: '快捷操作',
        label: theme === 'dark' ? dict.common.themeLight : dict.common.themeDark,
        icon: theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />,
        onSelect: toggleTheme,
      },
      {
        id: 'act-refresh',
        group: '快捷操作',
        label: dict.common.refresh,
        icon: <RefreshCw size={15} />,
        onSelect: () => void triggerPageRefresh(),
      },
      {
        id: 'act-tour',
        group: '快捷操作',
        label: dict.common.tour,
        icon: <Compass size={15} />,
        onSelect: () => setTourOpen(true),
      },
    ]
    return [...navCmds, ...nodeCmds, ...mappingCmds, ...actionCmds]
  }, [dict, mappings, navigate, nodes, setTourOpen, theme, toggleTheme, triggerPageRefresh])

  const activeLocale = LOCALES.find((l) => l.code === locale)

  const handleLinkNav = (id: PageId) => (e: MouseEvent<HTMLAnchorElement>) => {
    if (!isPlainLeftClick(e)) return
    e.preventDefault()
    if (e.detail > 0) {
      e.currentTarget.blur()
    }
    navigate(id)
    setMobileMenuOpen(false)
  }

  return (
    <>
      <div className={`app-shell ${railCollapsed ? 'sidebar-collapsed' : ''}`}>
        {mobileMenuOpen && (
          <div
            className="overlay-backdrop"
            style={{ zIndex: 1440 }}
            onClick={() => setMobileMenuOpen(false)}
          />
        )}

        <aside className={`app-sidebar ${mobileMenuOpen ? 'mobile-open' : ''}`} data-tour="sidebar" aria-label="主导航侧栏">
          <div style={{ display: 'flex', flexDirection: 'column', minHeight: 0, flex: 1 }}>
            <div className="brand-bar">
              <a
                className="brand-link"
                href={buildRouteUrl('dashboard')}
                draggable={false}
                onClick={handleLinkNav('dashboard')}
              >
                <span className="brand-logo" aria-hidden="true">
                  <svg viewBox="0 0 32 32" width={16} height={16} fill="currentColor">
                    <path d="M7.5 8.5h4.4L16 20.2 20.1 8.5H24.5L17.4 24.5h-2.8L7.5 8.5z" />
                  </svg>
                </span>
                {!railCollapsed && <span>{dict.appName}</span>}
              </a>

              <button
                type="button"
                className="icon-btn icon-btn-compact"
                aria-label={isMobileViewport ? dict.common.close : railCollapsed ? '展开侧边栏' : '折叠侧边栏'}
                onClick={() => {
                  if (isMobileViewport) setMobileMenuOpen(false)
                  else setCollapsed((v) => !v)
                }}
              >
                {isMobileViewport ? <X size={16} /> : railCollapsed ? <PanelLeftOpen size={16} /> : <PanelLeftClose size={16} />}
              </button>
            </div>

            <nav className="nav-scroll" aria-label="控制台导航">
              {NAV_GROUPS.map((group) => (
                <div key={group.key} className="nav-group">
                  {!railCollapsed && <div className="nav-group-label">{dict.navGroups[group.key]}</div>}
                  {group.items.map((id) => {
                    const meta = badgeCount(id)
                    return (
                      <a
                        key={id}
                        className="nav-item"
                        href={buildRouteUrl(id)}
                        draggable={false}
                        aria-current={page === id ? 'page' : undefined}
                        title={railCollapsed ? dict.pages[id].title : undefined}
                        onClick={handleLinkNav(id)}
                      >
                        <span className="nav-item-icon inline-icon" aria-hidden="true">
                          {navIcon(id)}
                        </span>
                        {!railCollapsed && (
                          <>
                            <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                              {dict.pages[id].title}
                            </span>
                            {meta.count !== undefined && (
                              <span className={`nav-item-count tabular ${meta.warn ? 'has-warn' : ''}`}>
                                {meta.count}
                              </span>
                            )}
                          </>
                        )}
                      </a>
                    )
                  })}
                </div>
              ))}
            </nav>
          </div>

          <div className="sidebar-foot">
            <Dropdown
              align="start"
              menuLabel="账户菜单"
              trigger={(_open, toggle) => (
                <button
                  type="button"
                  className="nav-item sidebar-account-btn"
                  aria-current={page === 'account' ? 'page' : undefined}
                  title={railCollapsed ? currentUser?.email || dict.pages.account.title : undefined}
                  aria-label="账户菜单"
                  onClick={toggle}
                >
                  <span className="sidebar-avatar" aria-hidden="true">
                    {(currentUser?.email || 'A').slice(0, 1).toUpperCase()}
                  </span>
                  {!railCollapsed && (
                    <>
                      <span
                        className="ltr-force"
                        style={{
                          flex: 1,
                          minWidth: 0,
                          fontSize: 'var(--fs-caption)',
                          color: 'var(--text-primary)',
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                          textAlign: 'start',
                        }}
                      >
                        {currentUser?.email || dict.pages.account.title}
                      </span>
                      <ChevronsUpDown size={14} style={{ color: 'var(--text-muted)', flexShrink: 0 }} />
                    </>
                  )}
                </button>
              )}
              items={[
                {
                  id: 'account-security',
                  label: dict.pages.account.title,
                  icon: <ShieldCheck size={14} />,
                  onSelect: () => {
                    navigate('account')
                    setMobileMenuOpen(false)
                  },
                },
                {
                  id: 'account-logout',
                  label: dict.common.signOut,
                  icon: <LogOut size={14} />,
                  danger: true,
                  separatorBefore: true,
                  onSelect: () => {
                    setMobileMenuOpen(false)
                    requestLogout()
                  },
                },
              ]}
            />
          </div>
        </aside>

        <div className="app-workspace">
          <header className="app-topbar">
            <div className="topbar-start">
              <button
                type="button"
                className="icon-btn mobile-menu-btn"
                aria-label="打开导航菜单"
                onClick={() => setMobileMenuOpen(true)}
              >
                <Menu size={18} />
              </button>

              {showBackToDashboard && (
                <a
                  className="btn btn-sm btn-ghost topbar-desktop-only"
                  href={buildRouteUrl('dashboard')}
                  draggable={false}
                  onClick={handleLinkNav('dashboard')}
                >
                  <ArrowLeft size={14} className="rtl-flip" />
                  <span>{dict.common.backToDashboard}</span>
                </a>
              )}

              <nav className="breadcrumb" aria-label="面包屑">
                <span className="topbar-desktop-only">{dict.controlPlane}</span>
                <span className="topbar-desktop-only" aria-hidden="true">/</span>
                <strong>{dict.pages[page].title}</strong>
              </nav>

              <Tooltip content={sseLabel}>
                <span
                  data-tour="sse-pill"
                  className={`sse-status-dot ${sseDotClass}`.trim()}
                  role="status"
                  aria-label={sseLabel}
                  tabIndex={0}
                />
              </Tooltip>
            </div>

            <div className="topbar-end">
              <button
                type="button"
                className="cmdk-trigger"
                data-tour="cmdk"
                aria-label={dict.common.commandPalette}
                onClick={() => setCmdkOpen(true)}
              >
                <Search size={14} />
                <span className="topbar-desktop-only">{dict.common.commandPalette}</span>
                <span className="cmdk-kbd ltr-force topbar-desktop-only">⌘K</span>
              </button>

              <NotificationCenter />

              <Dropdown
                menuLabel="切换语言"
                trigger={(_open, toggle) => (
                  <Tooltip content={activeLocale?.native || '切换语言'}>
                    <button type="button" className="icon-btn" aria-label="切换语言" onClick={toggle}>
                      <Globe size={16} />
                    </button>
                  </Tooltip>
                )}
                items={LOCALES.map((item) => ({
                  id: item.code,
                  label: `${item.native}${item.dir === 'rtl' ? ' · RTL' : ''}`,
                  onSelect: () => setLocale(item.code),
                }))}
              />

              <Tooltip content={theme === 'dark' ? dict.common.themeLight : dict.common.themeDark}>
                <button
                  type="button"
                  className="icon-btn"
                  aria-label={theme === 'dark' ? dict.common.themeLight : dict.common.themeDark}
                  onClick={toggleTheme}
                >
                  {theme === 'dark' ? <Sun size={16} /> : <Moon size={16} />}
                </button>
              </Tooltip>
            </div>
          </header>

          <main id="main" className="app-stage" tabIndex={-1}>
            <div className="stage-inner">
              <div className="page-header">
                <h1>{dict.pages[page].title}</h1>
                <div className="page-header-actions">
                  <button
                    type="button"
                    className="btn btn-sm"
                    data-tour="page-refresh"
                    disabled={loading || refreshing}
                    onClick={() => void triggerPageRefresh()}
                  >
                    <RefreshCw size={14} className={loading || refreshing ? 'spin' : ''} />
                    <span>{loading || refreshing ? dict.common.refreshing : dict.common.refresh}</span>
                  </button>
                  <div id="page-header-slot" className="page-header-slot" />
                </div>
              </div>

              {children}
            </div>
          </main>
        </div>
      </div>

      {updateAvailable && (
        <div className="release-update-bar" role="status" aria-live="polite">
          <span style={{ flex: 1, minWidth: 0 }}>{dict.common.updateAvailable}</span>
          <button
            type="button"
            className="btn btn-sm btn-primary"
            onClick={() => window.location.reload()}
          >
            {dict.common.reloadNow}
          </button>
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            onClick={dismissUpdateAvailable}
          >
            {dict.common.later}
          </button>
        </div>
      )}

      {/* Mobile Thumb-Reachable Bottom Dock (<= 640px) */}
      <nav className="mobile-bottom-nav" aria-label="移动端快捷导航">
        {(['dashboard', 'servers', 'clients', 'proxies'] as PageId[]).map((id) => (
          <a
            key={id}
            className="mobile-dock-btn"
            href={buildRouteUrl(id)}
            draggable={false}
            aria-current={page === id ? 'page' : undefined}
            onClick={handleLinkNav(id)}
          >
            {navIcon(id)}
            <span>{dict.pages[id].title}</span>
          </a>
        ))}
        <button
          type="button"
          className="mobile-dock-btn"
          aria-expanded={mobileMenuOpen}
          onClick={() => setMobileMenuOpen((v) => !v)}
        >
          <Menu size={17} />
          <span>{dict.common.more}</span>
        </button>
      </nav>

      <CommandPalette open={cmdkOpen} onClose={() => setCmdkOpen(false)} commands={commands} />
      <Tour open={tourOpen} steps={TOUR_STEPS} onClose={() => setTourOpen(false)} />
    </>
  )
}
