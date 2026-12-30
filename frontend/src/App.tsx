import { ConsoleProvider, useConsole } from './context/ConsoleContext'
import { AppShell } from './components/AppShell'
import { SkeletonKpiGrid, SkeletonTable } from './components/ui/Skeleton'
import { SetupView } from './views/SetupView'
import { LoginView } from './views/LoginView'
import { DashboardView } from './views/DashboardView'
import { TopologyView } from './views/TopologyView'
import { NodesView } from './views/NodesView'
import { ProxiesView } from './views/ProxiesView'
import { LogsView } from './views/LogsView'
import { AuditView } from './views/AuditView'
import { SettingsView } from './views/SettingsView'
import { AccountView } from './views/AccountView'
import { AboutView } from './views/AboutView'

function readBootCollapsed(): boolean {
  try {
    if (typeof window !== 'undefined' && window.innerWidth <= 768) return false
    const saved = globalThis.localStorage?.getItem('veilink_rail_collapsed')
    if (saved === '0') return false
    if (saved === '1') return true
  } catch { /* ignore */ }
  return true
}

function RouterView() {
  const { phase, page, dict } = useConsole()
  const bootCollapsed = readBootCollapsed()

  return (
    <>
      <a className="skip-link" href={phase === 'app' ? '#main' : '#login-main'} draggable={false}>
        {dict.common.skipToMain}
      </a>

      {phase === 'boot' ? (
        <div className={`app-shell ${bootCollapsed ? 'sidebar-collapsed' : ''}`.trim()} aria-hidden="true">
          <aside className="app-sidebar">
            <div style={{ display: 'grid', justifyItems: bootCollapsed ? 'center' : 'stretch', gap: 10, paddingBlock: 4 }}>
              <span className="skeleton-box skeleton-shimmer" style={{ height: 34, width: bootCollapsed ? 34 : '76%', borderRadius: 9 }} />
              {Array.from({ length: 6 }).map((_, i) => (
                <span key={i} className="skeleton-box skeleton-shimmer" style={{ height: 38, width: bootCollapsed ? 40 : '100%', borderRadius: 8 }} />
              ))}
            </div>
          </aside>
          <div className="app-workspace">
            <div className="app-topbar">
              <span className="skeleton-box skeleton-shimmer" style={{ height: 22, width: 148 }} />
            </div>
            <div className="app-stage">
              <div className="stage-inner">
                <SkeletonKpiGrid count={4} />
                <div className="flow-matrix-3">
                  <div className="panel"><SkeletonTable rows={4} cols={2} /></div>
                  <div className="panel"><SkeletonTable rows={4} cols={2} /></div>
                  <div className="panel"><SkeletonTable rows={4} cols={2} /></div>
                </div>
              </div>
            </div>
          </div>
        </div>
      ) : phase === 'setup' ? (
        <SetupView />
      ) : phase === 'login' ? (
        <LoginView />
      ) : (
        <AppShell>
          {page === 'dashboard' && <DashboardView />}
          {page === 'topology' && <TopologyView />}
          {page === 'nodes' && <NodesView />}
          {page === 'proxies' && <ProxiesView />}
          {page === 'logs' && <LogsView />}
          {page === 'audit' && <AuditView />}
          {page === 'settings' && <SettingsView />}
          {page === 'account' && <AccountView />}
          {page === 'about' && <AboutView />}
        </AppShell>
      )}
    </>
  )
}

export default function App() {
  return (
    <ConsoleProvider>
      <RouterView />
    </ConsoleProvider>
  )
}
