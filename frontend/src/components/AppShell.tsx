import { useEffect, useMemo, useRef, useState, type MouseEvent, type ReactNode } from 'react'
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
import { attentionReasons, endpoint, nodeHasInbound, serverNowMs } from '../format'
import { LOCALES } from '../i18n'
import { buildRouteUrl } from '../lib/router'
import type { PageId } from '../types'
import { NotificationCenter } from './NotificationCenter'
import { Tooltip } from './ui/Badge'
import { CommandPalette, type CommandEntry } from './ui/CommandPalette'
import { Dropdown } from './ui/Controls'
import { acquireModalLock, hasBlockingOverlay } from './ui/Overlays'
import { Tour, type TourStep } from './ui/Tour'

const NAV_GROUPS: Array<{
  key: 'overview' | 'network' | 'observability' | 'system'
  items: PageId[]
}> = [
  { key: 'overview', items: ['dashboard'] },
  { key: 'network', items: ['topology', 'nodes', 'proxies'] },
  { key: 'observability', items: ['logs', 'audit'] },
  { key: 'system', items: ['settings', 'about'] },
]

const NETWORK_DOMAIN_TABS: PageId[] = ['nodes', 'proxies', 'topology']
const OBSERVABILITY_DOMAIN_TABS: PageId[] = ['logs', 'audit']

function navIcon(id: PageId) {
  switch (id) {
    case 'dashboard':
      return <LayoutDashboard size={17} />
    case 'topology':
      return <Network size={17} />
    case 'nodes':
      return <Server size={17} />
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
    setNotificationsOpen,
  } = useConsole()

  const [isMobileViewport, setIsMobileViewport] = useState(() =>
    typeof window !== 'undefined' ? window.innerWidth <= 768 : false,
  )
  // Titanium Stage defaults to the crisp 64px icon rail on desktop unless manually expanded by the operator
  const [collapsed, setCollapsed] = useState(() => {
    try {
      const saved = globalThis.localStorage?.getItem('veilink_rail_collapsed')
      if (saved === '0') return false
      if (saved === '1') return true
    } catch { /* ignore */ }
    return true
  })
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false)
  const [cmdkOpen, setCmdkOpen] = useState(false)
  const [now, setNow] = useState(() => serverNowMs())

  const collapseBtnRef = useRef<HTMLButtonElement>(null)
  const expandBtnRef = useRef<HTMLButtonElement>(null)

  const toggleRailCollapsed = () => {
    setCollapsed((prev) => {
      const next = !prev
      try {
        globalThis.localStorage?.setItem('veilink_rail_collapsed', next ? '1' : '0')
      } catch { /* ignore */ }
      if (typeof window !== 'undefined') {
        window.requestAnimationFrame(() => {
          const target = next ? expandBtnRef.current : collapseBtnRef.current
          target?.focus({ preventScroll: true })
        })
      }
      return next
    })
  }

  useEffect(() => {
    const timer = window.setInterval(() => setNow(serverNowMs()), 10_000)
    return () => window.clearInterval(timer)
  }, [])

  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return
    const mqMobile = window.matchMedia('(max-width: 768px)')
    const sync = () => {
      setIsMobileViewport(mqMobile.matches)
      if (!mqMobile.matches) {
        setMobileMenuOpen(false)
      }
    }
    sync()
    mqMobile.addEventListener?.('change', sync)
    return () => {
      mqMobile.removeEventListener?.('change', sync)
    }
  }, [])

  const railCollapsed = !isMobileViewport && collapsed

  useEffect(() => {
    if (!mobileMenuOpen) return
    setNotificationsOpen(false)
    const releaseLock = acquireModalLock()
    const onEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault()
        setMobileMenuOpen(false)
      }
    }
    window.addEventListener('keydown', onEsc)
    return () => {
      window.removeEventListener('keydown', onEsc)
      releaseLock()
    }
  }, [mobileMenuOpen, setNotificationsOpen])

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

  const nodeCount = nodes.length
  const nodeWarn = useMemo(
    () => nodes.some((n) => attentionReasons(n, now).length > 0),
    [nodes, now],
  )

  const badgeCount = (id: PageId): { count?: number; warn?: boolean } => {
    if (id === 'nodes') return { count: nodeCount, warn: nodeWarn }
    if (id === 'proxies') return { count: mappings.length }
    return {}
  }

  const sseLabel =
    streamState === 'connected'
      ? dict.common.sseConnected
      : streamState === 'reconnecting' || streamState === 'connecting'
        ? dict.common.sseReconnecting
        : dict.common.sseDisconnected
  const sseStateClass =
    streamState === 'connected'
      ? 'is-live'
      : streamState === 'reconnecting' || streamState === 'connecting'
        ? 'is-reconnecting'
        : ''

  const showBackToDashboard = page === 'settings' || page === 'account' || page === 'about'

  const domainTabs = useMemo<PageId[] | null>(() => {
    if (NETWORK_DOMAIN_TABS.includes(page)) return NETWORK_DOMAIN_TABS
    if (OBSERVABILITY_DOMAIN_TABS.includes(page)) return OBSERVABILITY_DOMAIN_TABS
    return null
  }, [page])

  const tourSteps = useMemo<TourStep[]>(
    () => [
      {
        selector: '[data-tour="sidebar"], [data-tour="mobile-menu"]',
        title: dict.common.tourStep1Title,
        description: dict.common.tourStep1Desc,
      },
      {
        selector: '[data-tour="cmdk"]',
        title: dict.common.tourStep2Title,
        description: dict.common.tourStep2Desc,
      },
      {
        selector: '[data-tour="sse-pill"]',
        title: dict.common.tourStep3Title,
        description: dict.common.tourStep3Desc,
      },
      {
        selector: '[data-tour="page-refresh"]',
        title: dict.common.tourStep4Title,
        description: dict.common.tourStep4Desc,
      },
    ],
    [dict],
  )

  const commands = useMemo<CommandEntry[]>(() => {
    const navCmds: CommandEntry[] = (['dashboard', 'topology', 'nodes', 'proxies', 'logs', 'audit', 'settings', 'account', 'about'] as PageId[]).map(
      (id) => ({
        id: `nav-${id}`,
        group: dict.controlPlane,
        label: dict.pages[id].title,
        hint: dict.pages[id].subtitle,
        icon: navIcon(id),
        onSelect: () => navigate(id),
      }),
    )
    const nodeCmds: CommandEntry[] = nodes.map((n) => {
      const hasIn = nodeHasInbound(n)
      return {
        id: `node-${n.id}`,
        group: dict.pages.nodes.title,
        label: n.name,
        hint: hasIn && n.address ? endpoint(n.address, n.port) : dict.nodes.pureOutboundBadge,
        icon: hasIn ? <Server size={15} /> : <Laptop size={15} />,
        onSelect: () => navigate('nodes', { inspect: n.id }),
      }
    })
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
        group: dict.common.more,
        label: theme === 'dark' ? dict.common.themeLight : dict.common.themeDark,
        icon: theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />,
        onSelect: toggleTheme,
      },
      {
        id: 'act-refresh',
        group: dict.common.more,
        label: dict.common.refresh,
        icon: <RefreshCw size={15} />,
        onSelect: () => void triggerPageRefresh(),
      },
      {
        id: 'act-tour',
        group: dict.common.more,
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

        <aside className={`app-sidebar ${mobileMenuOpen ? 'mobile-open' : ''}`} data-tour="sidebar" aria-label={dict.controlPlane}>
          <div style={{ display: 'flex', flexDirection: 'column', minHeight: 0, flex: 1 }}>
            <div className="brand-bar">
              <Tooltip content={railCollapsed ? dict.appName : ''} placement="inline-end">
                <a
                  className="brand-link"
                  href={buildRouteUrl('dashboard')}
                  draggable={false}
                  aria-label={dict.appName}
                  onClick={handleLinkNav('dashboard')}
                >
                  <span className="brand-logo" aria-hidden="true">
                    <svg viewBox="0 0 32 32" width={16} height={16} fill="currentColor">
                      <path d="M7.5 8.5h4.4L16 20.2 20.1 8.5H24.5L17.4 24.5h-2.8L7.5 8.5z" />
                    </svg>
                  </span>
                  {!railCollapsed && <span>{dict.appName}</span>}
                </a>
              </Tooltip>

              {!railCollapsed && (
                <button
                  ref={collapseBtnRef}
                  type="button"
                  className="icon-btn icon-btn-compact"
                  aria-label={isMobileViewport ? dict.common.close : dict.common.collapseRail}
                  aria-expanded={!isMobileViewport ? true : mobileMenuOpen}
                  onClick={() => {
                    if (isMobileViewport) setMobileMenuOpen(false)
                    else toggleRailCollapsed()
                  }}
                >
                  {isMobileViewport ? <X size={16} /> : <PanelLeftClose size={16} />}
                </button>
              )}
            </div>

            <nav className="nav-scroll" aria-label={dict.controlPlane}>
              {NAV_GROUPS.map((group) => (
                <div key={group.key} className="nav-group">
                  {!railCollapsed && <div className="nav-group-label">{dict.navGroups[group.key]}</div>}
                  {group.items.map((id) => {
                    const meta = badgeCount(id)
                    const countSuffix = meta.count !== undefined ? ` (${meta.count})` : ''
                    const warnSuffix = meta.warn ? ` · ${dict.common.attention}` : ''
                    const fullLabel = `${dict.pages[id].title}${countSuffix}${warnSuffix}`
                    const tipLabel = railCollapsed ? fullLabel : ''
                    return (
                      <Tooltip key={id} content={tipLabel} placement="inline-end" wrapClassName="tooltip-wrap-block">
                        <a
                          className="nav-item"
                          href={buildRouteUrl(id)}
                          draggable={false}
                          aria-label={railCollapsed ? fullLabel : undefined}
                          aria-current={page === id ? 'page' : undefined}
                          onClick={handleLinkNav(id)}
                        >
                          <span className="nav-item-icon inline-icon" aria-hidden="true">
                            {navIcon(id)}
                          </span>
                          {railCollapsed && meta.warn && <span className="nav-item-warn-dot" aria-hidden="true" />}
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
                      </Tooltip>
                    )
                  })}
                </div>
              ))}
            </nav>
          </div>

          <div className="sidebar-foot">
            {railCollapsed && !isMobileViewport && (
              <Tooltip content={dict.common.expandRail} placement="inline-end" wrapClassName="tooltip-wrap-block">
                <button
                  ref={expandBtnRef}
                  type="button"
                  className="nav-item"
                  aria-label={dict.common.expandRail}
                  aria-expanded={false}
                  onClick={toggleRailCollapsed}
                >
                  <PanelLeftOpen size={16} />
                </button>
              </Tooltip>
            )}

            <Dropdown
              align="start"
              menuLabel={dict.common.accountMenu}
              trigger={(_open, toggle) => (
                <Tooltip
                  content={railCollapsed ? currentUser?.email || dict.pages.account.title : ''}
                  placement="inline-end"
                  wrapClassName="tooltip-wrap-block"
                >
                  <button
                    type="button"
                    className="nav-item sidebar-account-btn"
                    aria-current={page === 'account' ? 'page' : undefined}
                    aria-label={dict.common.accountMenu}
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
                </Tooltip>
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
                data-tour="mobile-menu"
                aria-label={dict.common.openMenu}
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

              <h1 id="stage-page-title" className="stage-title">{dict.pages[page].title}</h1>

              {domainTabs && (
                <nav className="domain-switcher topbar-desktop-only" aria-label={dict.common.domainSwitcher}>
                  {domainTabs.map((id) => {
                    const meta = badgeCount(id)
                    return (
                      <a
                        key={id}
                        className="domain-tab"
                        href={buildRouteUrl(id)}
                        draggable={false}
                        aria-current={page === id ? 'page' : undefined}
                        onClick={handleLinkNav(id)}
                      >
                        <span>{dict.pages[id].title}</span>
                        {meta.count !== undefined && (
                          <span className="domain-tab-count tabular">{meta.count}</span>
                        )}
                      </a>
                    )
                  })}
                </nav>
              )}

              <Tooltip content={sseLabel}>
                <span
                  data-tour="sse-pill"
                  className={`sse-pill ${sseStateClass}`.trim()}
                  role="status"
                  aria-label={sseLabel}
                  tabIndex={0}
                >
                  <span className="sse-status-dot" aria-hidden="true" />
                  <span className="sse-pill-text topbar-desktop-only">{sseLabel}</span>
                </span>
              </Tooltip>
            </div>

            <div className="topbar-tools">
              <Tooltip content={dict.common.commandPalette}>
                <button
                  type="button"
                  className="cmdk-trigger"
                  data-tour="cmdk"
                  aria-label={dict.common.commandPalette}
                  onClick={() => setCmdkOpen(true)}
                >
                  <Search size={14} />
                  <span className="cmdk-label topbar-desktop-only">{dict.common.commandPalette}</span>
                  <span className="cmdk-kbd ltr-force topbar-desktop-only">⌘K</span>
                </button>
              </Tooltip>

              <NotificationCenter />

              <Dropdown
                menuLabel={dict.common.switchLanguage}
                trigger={(_open, toggle) => (
                  <Tooltip content={activeLocale?.native || dict.common.switchLanguage}>
                    <button type="button" className="icon-btn" aria-label={dict.common.switchLanguage} onClick={toggle}>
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
          </header>

          <main id="main" className="app-stage" aria-labelledby="stage-page-title" tabIndex={-1}>
            <div className="stage-inner">{children}</div>
          </main>
        </div>
      </div>

      {updateAvailable && (
        <div className="release-update-bar" role="status" aria-live="polite">
          <span style={{ flex: 1, minWidth: 0 }}>{dict.common.updateAvailable}</span>
          <div className="action-group-end">
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              onClick={dismissUpdateAvailable}
            >
              {dict.common.later}
            </button>
            <button
              type="button"
              className="btn btn-sm btn-primary"
              onClick={() => window.location.reload()}
            >
              {dict.common.reloadNow}
            </button>
          </div>
        </div>
      )}

      {/* Mobile Thumb-Reachable Bottom Dock (<= 640px) */}
      <nav className="mobile-bottom-nav" aria-label={dict.controlPlane}>
        {(['dashboard', 'nodes', 'proxies', 'topology'] as PageId[]).map((id) => (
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
        {(() => {
          const isMorePage = page === 'logs' || page === 'audit' || page === 'settings' || page === 'account' || page === 'about'
          return (
            <button
              type="button"
              className="mobile-dock-btn"
              aria-current={isMorePage ? 'page' : undefined}
              aria-expanded={mobileMenuOpen}
              onClick={() => setMobileMenuOpen((v) => !v)}
            >
              <Menu size={17} />
              <span>{dict.common.more}</span>
            </button>
          )
        })()}
      </nav>

      <CommandPalette open={cmdkOpen} onClose={() => setCmdkOpen(false)} commands={commands} />
      <Tour open={tourOpen} steps={tourSteps} onClose={() => setTourOpen(false)} />
    </>
  )
}
