import { useEffect, useMemo, useRef, useState } from 'react'
import { Activity, ArrowLeftRight, ArrowRight, HelpCircle, Laptop, Network, Server } from 'lucide-react'
import { useConsole } from '../context/ConsoleContext'
import {
  actionLabel,
  actionTone,
  attentionReasons,
  byNameAndId,
  effectiveServerTunnels,
  formatBytes,
  formatTime,
  hasActiveTextSelection,
  heartbeatOnline,
  isOfflineNode,
  mappingLinked,
  nodeOperational,
  presence,
  relativeAge,
  revisionState,
  serverNowMs,
  tunnelCompactBadges,
} from '../format'
import { buildRouteUrl } from '../lib/router'
import { askNodes, nodeBaseline, nodeChanged, registerPageRefresh, waitForReports } from '../pageRefresh'
import { Badge, EmptyState, Tooltip } from '../components/ui/Badge'
import { SkeletonKpiGrid, SkeletonTable } from '../components/ui/Skeleton'

export function DashboardView() {
  const {
    nodes,
    mappings,
    mappingStatuses,
    traffic,
    audit,
    lastSyncedAt,
    loaded,
    loading,
    error,
    reload,
    navigate,
    dict,
  } = useConsole()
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
  const attentionServers = useMemo(() => servers.filter((n) => attentionReasons(n, renderNow).length > 0).length, [servers, renderNow])
  const attentionClients = useMemo(() => clients.filter((n) => attentionReasons(n, renderNow).length > 0).length, [clients, renderNow])
  const enabledMappings = useMemo(() => mappings.filter((m) => m.enabled).length, [mappings])
  const linkedMappings = useMemo(
    () => mappings.filter((m) => m.enabled && mappingLinked(mappingStatuses[m.id])).length,
    [mappings, mappingStatuses],
  )
  const totalTraffic = useMemo(() => {
    let up = 0
    let down = 0
    for (const row of traffic) {
      up += row.up_bytes || 0
      down += row.down_bytes || 0
    }
    return { up, down, total: up + down }
  }, [traffic])

  const activePairCount = useMemo(() => {
    const pairs = new Set<string>()
    for (const m of mappings) {
      if (m.server_id && m.client_id) pairs.add(`${m.server_id}->${m.client_id}`)
    }
    return pairs.size
  }, [mappings])

  if (!loaded && loading) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        <SkeletonKpiGrid count={4} />
        <div className="bento-2">
          <div className="panel"><SkeletonTable rows={4} cols={4} /></div>
          <div className="panel"><SkeletonTable rows={4} cols={4} /></div>
        </div>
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

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      <div className="kpi-meta-bar">
        <span className="tabular ltr-force">
          {dict.dashboard.updatedAt} {formatTime(lastSyncedAt)} (Asia/Shanghai)
        </span>
        <Tooltip content={dict.dashboard.metricHelp}>
          <button type="button" className="btn-inline-help">
            <HelpCircle size={13} />
            <span>口径说明</span>
          </button>
        </Tooltip>
      </div>

      <section className="kpi-grid" aria-label="关键指标">
        <button type="button" className="kpi-card" onClick={() => navigate('servers')}>
          <div className="kpi-top">
            <span>{dict.dashboard.onlineServers}</span>
            <Server size={14} />
          </div>
          <div className="kpi-value tabular ltr-force">
            {readyServers}
            <span style={{ fontSize: 'var(--fs-body)', color: 'var(--text-muted)', fontWeight: 'var(--fw-regular)' }}> / {servers.length}</span>
          </div>
          <div className="kpi-sub tabular">
            {offlineServers > 0
              ? `在线 ${onlineServers} · 脱机 ${offlineServers}`
              : attentionServers > 0
                ? `${attentionServers} 台需关注`
                : '运行正常'}
          </div>
        </button>

        <button type="button" className="kpi-card" onClick={() => navigate('clients')}>
          <div className="kpi-top">
            <span>{dict.dashboard.onlineClients}</span>
            <Laptop size={14} />
          </div>
          <div className="kpi-value tabular ltr-force">
            {readyClients}
            <span style={{ fontSize: 'var(--fs-body)', color: 'var(--text-muted)', fontWeight: 'var(--fw-regular)' }}> / {clients.length}</span>
          </div>
          <div className="kpi-sub tabular">
            {offlineClients > 0
              ? `在线 ${onlineClients} · 脱机 ${offlineClients}`
              : attentionClients > 0
                ? `${attentionClients} 台需关注`
                : '运行正常'}
          </div>
        </button>

        <button type="button" className="kpi-card" onClick={() => navigate('proxies')}>
          <div className="kpi-top">
            <span>{dict.dashboard.activeMappings}</span>
            <ArrowLeftRight size={14} />
          </div>
          <div className="kpi-value tabular ltr-force">
            {linkedMappings}
            <span style={{ fontSize: 'var(--fs-body)', color: 'var(--text-muted)', fontWeight: 'var(--fw-regular)' }}> / {enabledMappings}</span>
          </div>
          <div className="kpi-sub tabular">已配置共 {mappings.length} 条</div>
        </button>

        <button type="button" className="kpi-card" onClick={() => navigate('proxies')}>
          <div className="kpi-top">
            <span>{dict.dashboard.totalTraffic}</span>
            <Activity size={14} />
          </div>
          <div className="kpi-value tabular ltr-force">
            {formatBytes(totalTraffic.total)}
          </div>
          <div className="kpi-sub tabular ltr-force">
            ↑ {formatBytes(totalTraffic.up)} · ↓ {formatBytes(totalTraffic.down)}
          </div>
        </button>
      </section>

      <section className="panel topology-entry-bar">
        <div className="topology-entry-main">
          <span className="topology-entry-icon" aria-hidden="true">
            <Network size={16} />
          </span>
          <div style={{ minWidth: 0 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <strong style={{ fontSize: 'var(--fs-body)', fontWeight: 'var(--fw-semibold)' }}>
                {dict.pages.topology.title}
              </strong>
              <Badge
                text={`${activePairCount} 条链路`}
                tone="neutral"
                className="badge-sm tabular"
              />
              {attentionServers + attentionClients > 0 ? (
                <Badge
                  text={`${attentionServers + attentionClients} 台需关注`}
                  tone="warn"
                  dot
                  className="badge-sm tabular"
                />
              ) : (
                <Badge text="全网正常" tone="good" dot className="badge-sm" />
              )}
            </div>
            <p className="cell-sub" style={{ marginBlockStart: 2 }}>
              {dict.pages.topology.subtitle}
            </p>
          </div>
        </div>
        <a
          href={buildRouteUrl('topology')}
          draggable={false}
          className="btn btn-sm btn-soft"
          onClick={(e) => {
            if (!e.metaKey && !e.ctrlKey && !e.shiftKey && !e.altKey && e.button === 0) {
              e.preventDefault()
              if (e.detail > 0) e.currentTarget.blur()
              navigate('topology')
            }
          }}
        >
          <span>{dict.topology.viewFull}</span>
          <ArrowRight size={14} className="rtl-flip" />
        </a>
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
                      <tr
                        key={node.id}
                        className="is-clickable"
                        onClick={() => {
                          if (hasActiveTextSelection()) return
                          navigate('servers', { inspect: node.id })
                        }}
                      >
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
                                {activeCount > 1 && <Badge text={`+${activeCount - 1} 协议`} tone="neutral" className="badge-sm" />}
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
                      <tr
                        key={node.id}
                        className="is-clickable"
                        onClick={() => {
                          if (hasActiveTextSelection()) return
                          navigate('clients', { inspect: node.id })
                        }}
                      >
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
            {(() => {
              const seen = new Map<string, number>()
              return audit.slice(0, 5).map((item) => {
                const sig = `${item.at}-${item.action}-${item.object}`
                const occ = (seen.get(sig) || 0) + 1
                seen.set(sig, occ)
                return (
                  <li
                    key={`${sig}#${occ}`}
                    className="audit-item audit-item-compact"
                  >
                    <span className="cell-sub tabular cell-nowrap">{relativeAge(item.at, renderNow)}</span>
                    <Badge text={actionLabel(item.action)} tone={actionTone(item.action)} className="badge-sm" />
                    <code className="cell-sub ltr-force" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {item.object || '—'}
                    </code>
                  </li>
                )
              })
            })()}
          </ul>
        )}
      </section>
    </div>
  )
}
