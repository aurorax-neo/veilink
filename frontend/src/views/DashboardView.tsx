import { useEffect, useMemo, useRef, useState } from 'react'
import { Activity, AlertTriangle, ArrowLeftRight, ArrowRight, Laptop, Network, Server, ShieldCheck } from 'lucide-react'
import { useConsole } from '../context/ConsoleContext'
import { actionLabel, actionTone, attentionReasons, byNameAndId, effectiveServerTunnels, formatBytes, heartbeatOnline, isOfflineNode, mappingLinked, nodeOperational, presence, relativeAge, revisionState, serverNowMs, tunnelCompactBadges } from '../format'
import { askNodes, nodeBaseline, nodeChanged, registerPageRefresh, waitForReports } from '../pageRefresh'
import { Badge, EmptyState } from '../components/ui/Badge'
import { TopologyCanvas } from '../components/TopologyCanvas'

export function DashboardView() {
  const { nodes, mappings, mappingStatuses, traffic, audit, loaded, loading, error, reload, navigate, setNotificationsOpen, dict } = useConsole()
  const activeRef = useRef(true)
  const nodesRef = useRef(nodes)
  nodesRef.current = nodes
  const [now, setNow] = useState(() => serverNowMs())

  useEffect(() => {
    activeRef.current = true
    const clock = window.setInterval(() => setNow(serverNowMs()), 5000)
    const unregister = registerPageRefresh(async () => {
      const eligible = nodesRef.current.filter((n) => !n.revoked && !isOfflineNode(n))
      const baseline = new Map(eligible.map((n) => [n.id, nodeBaseline(n)]))
      const connected = await askNodes(eligible.map((n) => n.id))
      await waitForReports(
        () => reload({ silent: true }),
        () => activeRef.current && connected.some((id) => !nodeChanged(nodesRef.current.find((n) => n.id === id), baseline.get(id)!)),
      )
    })
    return () => {
      activeRef.current = false
      window.clearInterval(clock)
      unregister()
    }
  }, [reload])

  const renderNow = Math.max(now, serverNowMs())
  const servers = useMemo(() => nodes.filter((n) => n.role === 'server').sort(byNameAndId), [nodes])
  const clients = useMemo(() => nodes.filter((n) => n.role === 'client').sort(byNameAndId), [nodes])
  const onlineServers = useMemo(() => servers.filter((n) => !n.disabled && heartbeatOnline(n, renderNow)).length, [servers, renderNow])
  const onlineClients = useMemo(() => clients.filter((n) => !n.disabled && heartbeatOnline(n, renderNow)).length, [clients, renderNow])
  const offlineServers = useMemo(() => servers.filter((n) => !n.disabled && !n.revoked && isOfflineNode(n)).length, [servers])
  const offlineClients = useMemo(() => clients.filter((n) => !n.disabled && !n.revoked && isOfflineNode(n)).length, [clients])
  const readyServers = useMemo(() => servers.filter((n) => nodeOperational(n, renderNow)).length, [servers, renderNow])
  const readyClients = useMemo(() => clients.filter((n) => nodeOperational(n, renderNow)).length, [clients, renderNow])
  const enabledMappings = useMemo(() => mappings.filter((m) => m.enabled).length, [mappings])
  const linkedMappings = useMemo(
    () => mappings.filter((m) => m.enabled && mappingLinked(mappingStatuses[m.id])).length,
    [mappings, mappingStatuses],
  )
  const attention = useMemo(() => nodes.filter((n) => attentionReasons(n, renderNow).length > 0).sort(byNameAndId), [nodes, renderNow])
  const totalTraffic = useMemo(() => {
    let up = 0
    let down = 0
    for (const row of traffic) {
      up += row.up_bytes || 0
      down += row.down_bytes || 0
    }
    return { up, down, total: up + down }
  }, [traffic])

  if (!loaded && loading) {
    return (
      <div className="panel">
        <EmptyState title="加载中…" />
      </div>
    )
  }

  if (!loaded) {
    return (
      <div className="panel">
        <EmptyState title="加载失败" description={error} />
      </div>
    )
  }

  const serverRatio = servers.length ? Math.round((readyServers / servers.length) * 100) : 0
  const clientRatio = clients.length ? Math.round((readyClients / clients.length) * 100) : 0
  const mappingRatio = mappings.length ? Math.round((linkedMappings / mappings.length) * 100) : 0

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      <section className="kpi-grid" aria-label="关键指标">
        <button type="button" className="kpi-card" onClick={() => navigate('servers')}>
          <div className="kpi-top">
            <span>{dict.dashboard.onlineServers}</span>
            <Server size={14} />
          </div>
          <div className="kpi-value tabular">
            {readyServers}
            <span style={{ fontSize: 14, color: 'var(--text-muted)', fontWeight: 'var(--fw-regular)' }}> / {servers.length}</span>
          </div>
          {offlineServers > 0 && (
            <div className="kpi-sub tabular">在线 {onlineServers} · 脱机 {offlineServers}</div>
          )}
          <div className="kpi-bar">
            <div className="kpi-bar-fill" style={{ width: `${serverRatio}%` }} />
          </div>
        </button>

        <button type="button" className="kpi-card" onClick={() => navigate('clients')}>
          <div className="kpi-top">
            <span>{dict.dashboard.onlineClients}</span>
            <Laptop size={14} />
          </div>
          <div className="kpi-value tabular">
            {readyClients}
            <span style={{ fontSize: 14, color: 'var(--text-muted)', fontWeight: 'var(--fw-regular)' }}> / {clients.length}</span>
          </div>
          {offlineClients > 0 && (
            <div className="kpi-sub tabular">在线 {onlineClients} · 脱机 {offlineClients}</div>
          )}
          <div className="kpi-bar">
            <div className="kpi-bar-fill" style={{ width: `${clientRatio}%`, background: 'var(--good)' }} />
          </div>
        </button>

        <button type="button" className="kpi-card" onClick={() => navigate('proxies')}>
          <div className="kpi-top">
            <span>{dict.dashboard.activeMappings}</span>
            <ArrowLeftRight size={14} />
          </div>
          <div className="kpi-value tabular">
            {enabledMappings}
            <span style={{ fontSize: 14, color: 'var(--text-muted)', fontWeight: 'var(--fw-regular)' }}> / {mappings.length}</span>
          </div>
          <div className="kpi-bar">
            <div className="kpi-bar-fill" style={{ width: `${mappingRatio}%`, background: 'var(--purple)' }} />
          </div>
        </button>

        <button type="button" className="kpi-card" onClick={() => navigate('proxies')}>
          <div className="kpi-top">
            <span>{dict.dashboard.totalTraffic}</span>
            <Activity size={14} />
          </div>
          <div className="kpi-value tabular ltr-force" style={{ fontSize: 20 }}>
            {formatBytes(totalTraffic.total)}
          </div>
          <div className="kpi-sub tabular ltr-force">
            ↑ {formatBytes(totalTraffic.up)} · ↓ {formatBytes(totalTraffic.down)}
          </div>
        </button>

        <button
          type="button"
          className="kpi-card"
          onClick={() => {
            if (attention.length > 0) setNotificationsOpen(true)
            else navigate('servers')
          }}
        >
          <div className="kpi-top">
            <span>{dict.dashboard.attentionNodes}</span>
            {attention.length > 0 ? <AlertTriangle size={14} style={{ color: 'var(--warn)' }} /> : <ShieldCheck size={14} style={{ color: 'var(--good)' }} />}
          </div>
          <div className="kpi-value tabular" style={{ color: attention.length > 0 ? 'var(--warn)' : 'var(--good)' }}>
            {attention.length}
          </div>
        </button>
      </section>

      <section className="panel">
        <header className="panel-head" style={{ padding: '10px 16px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
            <Network size={15} style={{ color: 'var(--accent-strong)' }} />
            <h2>{dict.dashboard.topologyTitle}</h2>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Badge text="已连通" tone="good" dot />
            <Badge text="待建连" tone="warn" dot />
            <button type="button" className="btn btn-sm btn-ghost" style={{ minHeight: 28 }} onClick={() => navigate('proxies')}>
              <span>{dict.pages.proxies.title}</span>
              <ArrowRight size={13} className="rtl-flip" />
            </button>
          </div>
        </header>
        {servers.length > 0 || clients.length > 0 ? (
          <TopologyCanvas nodes={nodes} mappings={mappings} statuses={mappingStatuses} now={renderNow} onNavigate={navigate} />
        ) : (
          <EmptyState
            icon={<Network size={18} />}
            title="暂无拓扑"
            action={
              <button type="button" className="btn btn-sm btn-primary" onClick={() => navigate('servers')}>
                {dict.nodes.newServer}
              </button>
            }
          />
        )}
      </section>

      <div className="bento-2">
        <section className="panel">
          <header className="panel-head" style={{ padding: '10px 16px' }}>
            <h2>{dict.dashboard.gatewaysTitle}</h2>
            <button type="button" className="btn btn-sm btn-ghost" style={{ minHeight: 28 }} onClick={() => navigate('servers')}>
              <span>{dict.dashboard.manageAll}</span>
              <ArrowRight size={13} className="rtl-flip" />
            </button>
          </header>
          {servers.length === 0 ? (
            <EmptyState icon={<Server size={18} />} title="暂无网关" />
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>网关</th>
                    <th>状态</th>
                    <th>隧道栈</th>
                    <th>配置</th>
                  </tr>
                </thead>
                <tbody>
                  {servers.slice(0, 6).map((node) => {
                    const st = presence(node, renderNow)
                    const rev = revisionState(node)
                    return (
                      <tr key={node.id} style={{ cursor: 'pointer' }} onClick={() => navigate('servers')}>
                        <td className="cell-nowrap">
                          <div className="cell-primary-truncate" style={{ fontWeight: 'var(--fw-medium)', maxWidth: 168 }} title={node.name}>{node.name}</div>
                          <div className="cell-sub tabular ltr-force">
                            {mappings.filter((m) => m.server_id === node.id).length} 条映射
                          </div>
                        </td>
                        <td className="cell-nowrap"><Badge text={st.text} tone={st.tone} dot pulse={st.tone === 'good'} /></td>
                        <td className="cell-nowrap">
                          {(() => {
                            const activeEntries = effectiveServerTunnels(node).filter((e) => e.enabled)
                            const activeCount = activeEntries.length
                            const primary = activeEntries[0]?.tunnel ?? node.tunnel
                            return (
                              <div className="cell-inline-nowrap" style={{ gap: 4 }}>
                                {tunnelCompactBadges(primary).map((b) => (
                                  <Badge key={b.text} text={b.text} tone={b.tone} className="badge-sm" />
                                ))}
                                {activeCount > 1 && <Badge text={`+${activeCount - 1} 协议`} tone="accent" className="badge-sm" />}
                              </div>
                            )
                          })()}
                        </td>
                        <td className="cell-nowrap"><Badge text={rev.text} tone={rev.tone} /></td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="panel">
          <header className="panel-head" style={{ padding: '10px 16px' }}>
            <h2>{dict.dashboard.clientsTitle}</h2>
            <button type="button" className="btn btn-sm btn-ghost" style={{ minHeight: 28 }} onClick={() => navigate('clients')}>
              <span>{dict.dashboard.manageAll}</span>
              <ArrowRight size={13} className="rtl-flip" />
            </button>
          </header>
          {clients.length === 0 ? (
            <EmptyState icon={<Laptop size={18} />} title="暂无节点" />
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>节点</th>
                    <th>状态</th>
                    <th>映射</th>
                    <th>配置</th>
                  </tr>
                </thead>
                <tbody>
                  {clients.slice(0, 6).map((node) => {
                    const st = presence(node, renderNow)
                    const rev = revisionState(node)
                    return (
                      <tr key={node.id} style={{ cursor: 'pointer' }} onClick={() => navigate('clients')}>
                        <td className="cell-nowrap">
                          <div className="cell-primary-truncate" style={{ fontWeight: 'var(--fw-medium)', maxWidth: 180 }} title={node.name}>{node.name}</div>
                          <div className="cell-sub tabular ltr-force">{isOfflineNode(node) ? '脱机独立' : node.software_version || '—'}</div>
                        </td>
                        <td className="cell-nowrap"><Badge text={st.text} tone={st.tone} dot pulse={st.tone === 'good'} /></td>
                        <td className="tabular cell-nowrap">{mappings.filter((m) => m.client_id === node.id).length}</td>
                        <td className="cell-nowrap"><Badge text={rev.text} tone={rev.tone} /></td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      <section className="panel">
        <header className="panel-head" style={{ padding: '10px 16px' }}>
          <h2>{dict.dashboard.recentAuditTitle}</h2>
          <button type="button" className="btn btn-sm btn-ghost" style={{ minHeight: 28 }} onClick={() => navigate('audit')}>
            <span>{dict.dashboard.manageAll}</span>
            <ArrowRight size={13} className="rtl-flip" />
          </button>
        </header>
        {audit.length === 0 ? (
          <EmptyState title="暂无记录" />
        ) : (
          <ul className="audit-list">
            {audit.slice(0, 5).map((item, idx) => (
              <li key={`${item.at}-${item.action}-${idx}`} className="audit-item audit-item-compact">
                <span className="cell-sub tabular cell-nowrap">{relativeAge(item.at, renderNow)}</span>
                <Badge text={actionLabel(item.action)} tone={actionTone(item.action)} className="badge-sm" />
                <code className="cell-sub ltr-force" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {item.object || '—'}
                </code>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  )
}
