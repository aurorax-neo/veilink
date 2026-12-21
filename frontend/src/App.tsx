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

function RouterView() {
  const { phase, page, dict } = useConsole()

  return (
    <>
      <a className="skip-link" href={phase === 'app' ? '#main' : '#login-main'} draggable={false}>
        {dict.common.skipToMain}
      </a>

      {phase === 'boot' ? (
        <div className="app-shell" aria-hidden="true">
          <aside className="app-sidebar">
            <div style={{ display: 'grid', gap: 10, padding: 8 }}>
              <span className="skeleton-box skeleton-shimmer" style={{ height: 34, width: '76%' }} />
              {Array.from({ length: 6 }).map((_, i) => (
                <span key={i} className="skeleton-box skeleton-shimmer" style={{ height: 36, width: '100%' }} />
              ))}
            </div>
          </aside>
          <div className="app-workspace">
            <div className="app-topbar" />
            <div className="app-stage">
              <div className="stage-inner">
                <span className="skeleton-box skeleton-shimmer" style={{ height: 26, width: 180 }} />
                <SkeletonKpiGrid count={4} />
                <div className="panel">
                  <SkeletonTable rows={5} cols={4} />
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
          {page === 'servers' && <NodesView role="server" />}
          {page === 'clients' && <NodesView role="client" />}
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
