import { useEffect, useMemo, useRef, useState } from 'react'
import { Activity, ArrowLeftRight, Cpu, HelpCircle, Laptop, Network, Plus, Server } from 'lucide-react'
import { useConsole } from '../context/ConsoleContext'
import {
  actionLabel,
  actionTone,
  attentionReasons,
  byNameAndId,
  effectiveEgressId,
  effectiveIngressId,
  effectiveServerTunnels,
  endpoint,
  formatBytes,
  formatRateBps,
  formatTime,
  formatUsagePct,
  hasActiveTextSelection,
  heartbeatOnline,
  isOfflineNode,
  mappingApplyFailed,
  mappingLinked,
  nodeHasInbound,
  nodeMatchesProtocol,
  nodeName,
  nodeOperational,
  nodeRouteBreakdown,
  presence,
  relativeAge,
  resolveTunnelProtocol,
  revisionState,
  serverNowMs,
  tsubasaPortCount,
  tunnelCompactBadges,
  tunnelEntryEndpoints,
  usageTone,
  type Tone,
} from '../format'
import { buildRouteUrl } from '../lib/router'
import { askNodes, nodeBaseline, nodeChanged, registerPageRefresh, waitForReports } from '../pageRefresh'
import type { Mapping, Node } from '../types'
import { Badge, EmptyState, Tooltip } from '../components/ui/Badge'
import { PageHeaderActions } from '../components/ui/Controls'
import { SkeletonKpiGrid, SkeletonTable } from '../components/ui/Skeleton'

function primaryGatewayEndpoint(node: Node): string {
  const activeEntries = effectiveServerTunnels(node).filter((e) => e.enabled)
  const first = activeEntries[0]
  if (first) {
    const ep = tunnelEntryEndpoints(node, first).find((x) => x.enabled)
    const host = ep?.host || node.address
    const basePort = ep?.port || first.tunnel?.listen_port || node.port
    const isTsubasa = resolveTunnelProtocol(first.tunnel) === 'tsubasa'
    const portCount = isTsubasa ? tsubasaPortCount(first.tunnel) : 1
    if (host && basePort) {
      return portCount > 1 ? `${endpoint(host, basePort)}-${basePort + portCount - 1}` : endpoint(host, basePort)
    }
  }
  if (node.address) return endpoint(node.address, node.port)
  return node.id.slice(0, 12)
}

function fmt(tpl: string, vars: Record<string, string | number>): string {
  let out = tpl
  for (const [k, v] of Object.entries(vars)) {
    out = out.replace(`{${k}}`, String(v))
  }
  return out
}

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
  const allPeers = useMemo(() => [...nodes].sort(byNameAndId), [nodes])
  const inboundPeers = useMemo(() => nodes.filter((n) => nodeHasInbound(n)).sort(byNameAndId), [nodes])
  const outboundPeers = useMemo(() => nodes.filter((n) => !nodeHasInbound(n)).sort(byNameAndId), [nodes])
  const onlinePeers = useMemo(() => allPeers.filter((n) => !n.disabled && heartbeatOnline(n, renderNow)).length, [allPeers, renderNow])
  const offlinePeers = useMemo(() => allPeers.filter((n) => !n.disabled && !n.revoked && isOfflineNode(n)).length, [allPeers])
  const readyPeers = useMemo(() => allPeers.filter((n) => nodeOperational(n, renderNow)).length, [allPeers, renderNow])
  const readyInboundPeers = useMemo(() => inboundPeers.filter((n) => nodeOperational(n, renderNow)).length, [inboundPeers, renderNow])
  const attentionPeers = useMemo(() => allPeers.filter((n) => attentionReasons(n, renderNow).length > 0).length, [allPeers, renderNow])
  const attentionInbound = useMemo(
    () => inboundPeers.filter((n) => attentionReasons(n, renderNow).length > 0).length,
    [inboundPeers, renderNow],
  )
  const enabledMappings = useMemo(() => mappings.filter((m) => m.enabled).length, [mappings])
  const linkedMappings = useMemo(
    () => mappings.filter((m) => m.enabled && mappingLinked(mappingStatuses[m.id])).length,
    [mappings, mappingStatuses],
  )
  const degradedMappings = Math.max(0, enabledMappings - linkedMappings)

  const totalTraffic = useMemo(() => {
    let up = 0
    let down = 0
    for (const row of traffic) {
      up += row.up_bytes || 0
      down += row.down_bytes || 0
    }
    return { up, down, total: up + down }
  }, [traffic])

  const fleetTelemetry = useMemo(() => {
    const liveNodes = nodes.filter(
      (n) => !n.revoked && !n.disabled && !isOfflineNode(n) && heartbeatOnline(n, renderNow) && Boolean(n.telemetry?.metrics),
    )
    if (liveNodes.length === 0) return null
    let cpuSum = 0
    let cpuPeak = 0
    let memPctSum = 0
    let memPctCount = 0
    let memUsedTotal = 0
    let memUsedKnown = 0
    let memTotalSum = 0
    let netTxSum = 0
    let netRxSum = 0
    for (const n of liveNodes) {
      const m = n.telemetry!.metrics!
      const f = n.telemetry?.facts
      const cpu = Math.min(100, Math.max(0, Number.isFinite(m.cpu) ? m.cpu : 0))
      cpuSum += cpu
      if (cpu > cpuPeak) cpuPeak = cpu
      const usedBytes = Number.isFinite(m.mem_used) && m.mem_used > 0 ? m.mem_used : 0
      memUsedTotal += usedBytes
      const pct = formatUsagePct(m.mem_used, f?.mem_total)
      if (pct !== null && f?.mem_total) {
        memPctSum += pct
        memPctCount += 1
        memUsedKnown += usedBytes
        memTotalSum += f.mem_total
      }
      netTxSum += Number.isFinite(m.net_tx) && m.net_tx > 0 ? m.net_tx : 0
      netRxSum += Number.isFinite(m.net_rx) && m.net_rx > 0 ? m.net_rx : 0
    }
    const avgCpu = Math.round((cpuSum / liveNodes.length) * 10) / 10
    const peakCpu = Math.round(cpuPeak * 10) / 10
    const avgMem =
      memTotalSum > 0
        ? formatUsagePct(memUsedKnown, memTotalSum)
        : memPctCount > 0
          ? Math.round((memPctSum / memPctCount) * 10) / 10
          : null
    return {
      reportingCount: liveNodes.length,
      avgCpu,
      peakCpu,
      avgMem,
      memUsedSum: memUsedTotal,
      netTxSum,
      netRxSum,
    }
  }, [nodes, renderNow])

  const activePairCount = useMemo(() => {
    const pairs = new Set<string>()
    for (const m of mappings) {
      if (m.hops && m.hops.length > 0) {
        let fromId = effectiveIngressId(m)
        for (const h of m.hops) {
          if (fromId && h.next_node_id) pairs.add(`${fromId}->${h.next_node_id}`)
          fromId = h.next_node_id
        }
      } else if (effectiveIngressId(m) && effectiveEgressId(m)) {
        pairs.add(`${effectiveIngressId(m)}->${effectiveEgressId(m)}`)
      }
    }
    return pairs.size
  }, [mappings])

  const mappingCountByNode = useMemo(() => {
    const counts = new Map<string, number>()
    for (const n of nodes) {
      counts.set(n.id, nodeRouteBreakdown(n.id, mappings).total)
    }
    return counts
  }, [nodes, mappings])

  const totalActiveStacks = useMemo(
    () => inboundPeers.reduce((acc, s) => acc + effectiveServerTunnels(s).filter((e) => e.enabled).length, 0),
    [inboundPeers],
  )

  const protocolSummary = useMemo(() => {
    const specs: Array<{ key: string; label: string }> = [
      { key: 'reality', label: 'REALITY' },
      { key: 'tsubasa', label: 'Tsubasa' },
      { key: 'hysteria2', label: 'Hysteria2' },
      { key: 'xhttp', label: 'XHTTP' },
    ]
    return specs
      .map((sp) => ({
        label: sp.label,
        count: inboundPeers.filter((s) => !s.disabled && !s.revoked && nodeMatchesProtocol(s, sp.key)).length,
      }))
      .filter((x) => x.count > 0)
  }, [inboundPeers])

  // Prioritize peers/mappings needing attention so degraded items never hide below row 6
  const prioritizedInboundPeers = useMemo(() => {
    return [...inboundPeers].sort((a, b) => {
      const aWarn = attentionReasons(a, renderNow).length > 0 ? 1 : 0
      const bWarn = attentionReasons(b, renderNow).length > 0 ? 1 : 0
      if (aWarn !== bWarn) return bWarn - aWarn
      return byNameAndId(a, b)
    })
  }, [inboundPeers, renderNow])

  const prioritizedOutboundPeers = useMemo(() => {
    return [...outboundPeers].sort((a, b) => {
      const aWarn = attentionReasons(a, renderNow).length > 0 ? 1 : 0
      const bWarn = attentionReasons(b, renderNow).length > 0 ? 1 : 0
      if (aWarn !== bWarn) return bWarn - aWarn
      const aMaps = mappingCountByNode.get(a.id) || 0
      const bMaps = mappingCountByNode.get(b.id) || 0
      if (aMaps !== bMaps) return bMaps - aMaps
      return byNameAndId(a, b)
    })
  }, [outboundPeers, mappingCountByNode, renderNow])

  const prioritizedMappings = useMemo(() => {
    const rank = (m: Mapping): number => {
      if (!m.enabled) return 3
      const st = mappingStatuses[m.id]
      if (mappingApplyFailed(st)) return 0
      if (!mappingLinked(st)) return 1
      return 2
    }
    return [...mappings].sort((a, b) => {
      const r = rank(a) - rank(b)
      if (r !== 0) return r
      return a.name.localeCompare(b.name)
    })
  }, [mappings, mappingStatuses])

  const mappingBadge = (m: Mapping): { text: string; tone: Tone } => {
    if (!m.enabled) return { text: dict.common.disabled, tone: 'neutral' }
    const st = mappingStatuses[m.id]
    if (mappingApplyFailed(st)) return { text: dict.dashboard.mapApplyFailed, tone: 'bad' }
    if (mappingLinked(st)) return { text: dict.dashboard.mapLinked, tone: 'good' }
    return { text: dict.dashboard.mapPending, tone: 'warn' }
  }

  if (!loaded && loading) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
        <SkeletonKpiGrid count={4} />
        <div className="flow-matrix-3">
          <div className="panel"><SkeletonTable rows={4} cols={3} /></div>
          <div className="panel"><SkeletonTable rows={4} cols={3} /></div>
          <div className="panel"><SkeletonTable rows={4} cols={3} /></div>
        </div>
      </div>
    )
  }

  if (!loaded) {
    return (
      <div className="panel">
        <EmptyState title={dict.common.sseDisconnected} description={error} />
      </div>
    )
  }

  const totalAttention = attentionPeers + degradedMappings

  const peerKpiClass = allPeers.length === 0 ? '' : attentionPeers > 0 ? 'is-warn' : 'is-good'
  const peerKpiLine1 =
    allPeers.length === 0
      ? dict.dashboard.unconfigured
      : attentionPeers > 0
        ? fmt(dict.dashboard.nodesNeedAttention, { n: attentionPeers })
        : dict.dashboard.statusHealthy
  const peerKpiLine2 =
    offlinePeers > 0
      ? fmt(dict.dashboard.onlineOfflineSplit, { online: onlinePeers, offline: offlinePeers })
      : fmt(dict.dashboard.onlineCount, { n: onlinePeers })

  const mappingKpiClass = enabledMappings === 0 ? '' : degradedMappings > 0 ? 'is-warn' : 'is-good'
  const mappingKpiLine1 =
    enabledMappings === 0
      ? dict.dashboard.unconfigured
      : degradedMappings > 0
        ? fmt(dict.dashboard.pendingLinksCount, { n: degradedMappings })
        : dict.dashboard.allLinked
  const mappingKpiLine2 = fmt(dict.dashboard.pairsAndTotal, { pairs: activePairCount, total: mappings.length })

  const inboundKpiClass = inboundPeers.length === 0 ? '' : attentionInbound > 0 ? 'is-warn' : 'is-good'
  const inboundKpiLine1 =
    inboundPeers.length === 0
      ? dict.dashboard.unconfigured
      : attentionInbound > 0
        ? fmt(dict.dashboard.nodesNeedAttention, { n: attentionInbound })
        : dict.dashboard.statusHealthy
  const inboundKpiLine2 = fmt(dict.dashboard.protocolStacksCount, { n: totalActiveStacks })

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <PageHeaderActions>
        <button type="button" className="btn btn-sm btn-primary" onClick={() => navigate('proxies', { create: true })}>
          <Plus size={14} />
          <span>{dict.proxies.newMapping}</span>
        </button>
      </PageHeaderActions>

      {/* 4 Horizontal Instrument Telemetry Tiles */}
      <section className="kpi-grid" aria-label={dict.pages.dashboard.title}>
        <button type="button" className="kpi-card" onClick={() => navigate('nodes')}>
          <div className="kpi-main">
            <div className="kpi-top">
              <Server size={13} />
              <span>{dict.dashboard.onlinePeers}</span>
            </div>
            <div className="kpi-value tabular ltr-force">
              {readyPeers}
              <span style={{ fontSize: 'var(--fs-body)', color: 'var(--text-muted)', fontWeight: 'var(--fw-regular)' }}> / {allPeers.length}</span>
            </div>
          </div>
          <div className="kpi-aside">
            <div className={`kpi-sub tabular ${peerKpiClass}`.trim()}>{peerKpiLine1}</div>
            <div className="kpi-sub tabular">{peerKpiLine2}</div>
          </div>
        </button>

        <button type="button" className="kpi-card" onClick={() => navigate('proxies')}>
          <div className="kpi-main">
            <div className="kpi-top">
              <ArrowLeftRight size={13} />
              <span>{dict.dashboard.activeMappings}</span>
            </div>
            <div className="kpi-value tabular ltr-force">
              {linkedMappings}
              <span style={{ fontSize: 'var(--fs-body)', color: 'var(--text-muted)', fontWeight: 'var(--fw-regular)' }}> / {enabledMappings}</span>
            </div>
          </div>
          <div className="kpi-aside">
            <div className={`kpi-sub tabular ${mappingKpiClass}`.trim()}>{mappingKpiLine1}</div>
            <div className="kpi-sub tabular">{mappingKpiLine2}</div>
          </div>
        </button>

        <button type="button" className="kpi-card" onClick={() => navigate('nodes', { tab: 'inbound' })}>
          <div className="kpi-main">
            <div className="kpi-top">
              <Laptop size={13} />
              <span>{dict.dashboard.inboundPeers}</span>
            </div>
            <div className="kpi-value tabular ltr-force">
              {readyInboundPeers}
              <span style={{ fontSize: 'var(--fs-body)', color: 'var(--text-muted)', fontWeight: 'var(--fw-regular)' }}> / {inboundPeers.length}</span>
            </div>
          </div>
          <div className="kpi-aside">
            <div className={`kpi-sub tabular ${inboundKpiClass}`.trim()}>{inboundKpiLine1}</div>
            <div className="kpi-sub tabular">{inboundKpiLine2}</div>
          </div>
        </button>

        <button type="button" className="kpi-card" onClick={() => navigate('proxies')}>
          <div className="kpi-main">
            <div className="kpi-top">
              <Activity size={13} />
              <span>{dict.dashboard.totalTraffic}</span>
            </div>
            <div className="kpi-value tabular ltr-force">
              {formatBytes(totalTraffic.total)}
            </div>
          </div>
          <div className="kpi-aside">
            <div className="kpi-sub mono tabular ltr-force" style={{ color: 'var(--text-secondary)' }}>
              ↑ {formatBytes(totalTraffic.up)}
            </div>
            <div className="kpi-sub mono tabular ltr-force">
              ↓ {formatBytes(totalTraffic.down)}
            </div>
          </div>
        </button>
      </section>

      {/* Compact Posture & Sync Ribbon linking to standalone /topology */}
      <section className="panel topology-entry-bar">
        <div className="topology-entry-main">
          <span className="topology-entry-icon" aria-hidden="true">
            <Network size={15} />
          </span>
          {totalAttention > 0 ? (
            <Badge
              text={fmt(dict.dashboard.itemsNeedAttention, { n: totalAttention })}
              tone="warn"
              dot
              className="badge-sm tabular"
            />
          ) : (
            <Badge text={dict.dashboard.fleetHealthy} tone="good" dot className="badge-sm" />
          )}
          <Badge
            text={fmt(dict.dashboard.activeLinksCount, { n: activePairCount })}
            tone="neutral"
            className="badge-sm tabular"
          />
          <span className="cell-sub tabular ltr-force">
            {dict.dashboard.updatedAt} {formatTime(lastSyncedAt)} (Asia/Shanghai)
          </span>
          <Tooltip content={dict.dashboard.metricHelp}>
            <button type="button" className="btn-inline-help">
              <HelpCircle size={13} />
              <span>{dict.dashboard.metricHelpLabel}</span>
            </button>
          </Tooltip>
        </div>
        <a
          href={buildRouteUrl('topology')}
          draggable={false}
          className="btn btn-sm btn-ghost"
          onClick={(e) => {
            if (!e.metaKey && !e.ctrlKey && !e.shiftKey && !e.altKey && e.button === 0) {
              e.preventDefault()
              if (e.detail > 0) e.currentTarget.blur()
              navigate('topology')
            }
          }}
        >
          <span>{dict.topology.viewFull}</span>
        </a>
      </section>

      {/* Live Online Fleet Resource Overview Strip (rendered when >= 1 online node reports telemetry.metrics) */}
      {fleetTelemetry && (
        <section className="panel fleet-telemetry-strip" aria-label={dict.telemetry.fleetTitle}>
          <div className="fleet-telemetry-head">
            <span className="topology-entry-icon" aria-hidden="true">
              <Cpu size={15} />
            </span>
            <span className="fleet-telemetry-title">{dict.telemetry.fleetTitle}</span>
            <Badge
              text={fmt(dict.telemetry.reportingNodesCount, { n: fleetTelemetry.reportingCount })}
              tone="good"
              dot
              className="badge-sm tabular"
            />
          </div>
          <div className="fleet-telemetry-metrics">
            <div className="fleet-telemetry-item">
              <span>{dict.telemetry.fleetAvgCpu}</span>
              <strong className="mono tabular ltr-force">{fleetTelemetry.avgCpu.toFixed(1)}%</strong>
              <span className="telemetry-inline-meter" aria-hidden="true">
                <span
                  className={`telemetry-inline-fill tone-${usageTone(fleetTelemetry.avgCpu)}`}
                  style={{ width: `${fleetTelemetry.avgCpu}%` }}
                />
              </span>
              <span className="cell-sub tabular ltr-force">
                ({dict.telemetry.fleetPeakCpu} {fleetTelemetry.peakCpu.toFixed(1)}%)
              </span>
            </div>
            <span className="fleet-telemetry-sep" aria-hidden="true" />
            <div className="fleet-telemetry-item">
              <span>{dict.telemetry.fleetAvgMem}</span>
              <strong className="mono tabular ltr-force">
                {fleetTelemetry.avgMem !== null ? `${fleetTelemetry.avgMem.toFixed(1)}%` : formatBytes(fleetTelemetry.memUsedSum)}
              </strong>
              {fleetTelemetry.avgMem !== null && (
                <span className="telemetry-inline-meter" aria-hidden="true">
                  <span
                    className={`telemetry-inline-fill tone-${usageTone(fleetTelemetry.avgMem)}`}
                    style={{ width: `${fleetTelemetry.avgMem}%` }}
                  />
                </span>
              )}
            </div>
            <span className="fleet-telemetry-sep" aria-hidden="true" />
            <div className="fleet-telemetry-item">
              <span>{dict.telemetry.fleetLiveBandwidth}</span>
              <span className="telemetry-rate-row mono tabular ltr-force">
                <span className="telemetry-rate-up">↑ {formatRateBps(fleetTelemetry.netTxSum)}</span>
                <span className="telemetry-rate-down">↓ {formatRateBps(fleetTelemetry.netRxSum)}</span>
              </span>
            </div>
          </div>
        </section>
      )}

      {/* Titanium Stage 3-Column End-to-End Forwarding Matrix (Inbound/Relay Peers -> Forwarding Routes -> Outbound/Edge Peers) */}
      <div className="flow-matrix-3">
        <section className="panel flow-col">
          <header className="panel-head">
            <h2>{`${dict.dashboard.inboundPeersTitle} (${inboundPeers.length})`}</h2>
            <button type="button" className="btn btn-sm btn-ghost" style={{ minHeight: 28 }} onClick={() => navigate('nodes', { tab: 'inbound' })}>
              <span>{dict.dashboard.manageAll}</span>
            </button>
          </header>
          {prioritizedInboundPeers.length === 0 ? (
            <EmptyState
              icon={<Server size={18} />}
              title={dict.dashboard.emptyInboundPeers}
              action={
                <button type="button" className="btn btn-sm btn-primary" onClick={() => navigate('nodes', { tab: 'inbound', create: true })}>
                  <Plus size={14} />
                  <span>{dict.nodes.newNode}</span>
                </button>
              }
            />
          ) : (
            <>
              <div className="flow-list">
                {prioritizedInboundPeers.slice(0, 6).map((node) => {
                  const st = presence(node, renderNow)
                  const rev = revisionState(node)
                  const offline = isOfflineNode(node)
                  const activeEntries = effectiveServerTunnels(node).filter((e) => e.enabled)
                  const primary = activeEntries[0]?.tunnel ?? node.tunnel
                  const badges = tunnelCompactBadges(primary).slice(0, 2)
                  const statusText =
                    st.tone === 'good' && rev.tone !== 'good'
                      ? rev.text
                      : st.tone === 'good' && rev.tone === 'good'
                        ? `${st.text} · r${node.applied_revision}`
                        : st.text
                  const statusTone = st.tone === 'good' && rev.tone !== 'good' ? rev.tone : st.tone
                  return (
                    <button
                      key={node.id}
                      type="button"
                      className="flow-row"
                      onClick={() => {
                        if (hasActiveTextSelection()) return
                        navigate('nodes', { inspect: node.id })
                      }}
                    >
                      <div className="flow-row-main">
                        <div className="flow-row-title">
                          <span className="cell-primary-truncate" style={{ maxWidth: 148 }} title={node.name}>
                            {node.name}
                          </span>
                          {node.embedded && <Badge text={dict.dashboard.embeddedBadge} tone="neutral" className="badge-sm" />}
                        </div>
                        <div className="cell-sub mono tabular ltr-force cell-nowrap" style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>
                          {primaryGatewayEndpoint(node)}
                        </div>
                      </div>
                      <div className="flow-row-end">
                        {badges.map((b) => (
                          <Badge key={b.text} text={b.text} tone={b.tone} className="badge-sm" />
                        ))}
                        {activeEntries.length > 1 && (
                          <Badge text={`+${activeEntries.length - 1}`} tone="neutral" className="badge-sm tabular" />
                        )}
                        <Badge
                          text={statusText}
                          tone={statusTone}
                          dot={!offline}
                          pulse={st.tone === 'good' && rev.tone === 'good'}
                          className="badge-sm tabular"
                        />
                      </div>
                    </button>
                  )
                })}
              </div>

              {protocolSummary.length > 0 && (
                <div className="flow-col-foot">
                  <span className="cell-sub">{dict.dashboard.protocolDistribution}</span>
                  <div className="flow-proto-pills">
                    {protocolSummary.map((item) => (
                      <Badge key={item.label} text={`${item.label} · ${item.count}`} tone="neutral" className="badge-sm tabular" />
                    ))}
                  </div>
                </div>
              )}
            </>
          )}
        </section>

        <section className="panel flow-col">
          <header className="panel-head">
            <h2>{`${dict.pages.proxies.title} (${mappings.length})`}</h2>
            <button type="button" className="btn btn-sm btn-ghost" style={{ minHeight: 28 }} onClick={() => navigate('proxies')}>
              <span>{dict.dashboard.manageAll}</span>
            </button>
          </header>
          {prioritizedMappings.length === 0 ? (
            <EmptyState
              icon={<ArrowLeftRight size={18} />}
              title={dict.proxies.noMappings}
              action={
                <button type="button" className="btn btn-sm btn-primary" onClick={() => navigate('proxies', { create: true })}>
                  <Plus size={14} />
                  <span>{dict.proxies.newMapping}</span>
                </button>
              }
            />
          ) : (
            <div className="flow-list">
              {prioritizedMappings.slice(0, 6).map((m) => {
                const mb = mappingBadge(m)
                const net = (m.network || 'tcp').toUpperCase()
                const inId = effectiveIngressId(m)
                const outId = effectiveEgressId(m)
                const gwName = nodeName(nodes, inId)
                const cliName = nodeName(nodes, outId)
                const relayChain =
                  m.hops && m.hops.length > 1
                    ? m.hops
                        .slice(0, -1)
                        .map((h) => nodeName(nodes, h.next_node_id))
                        .join(' → ')
                    : ''
                const routeText = relayChain
                  ? `${gwName}:${m.listen_port} → ${relayChain} → ${cliName}:${m.target_port}`
                  : `${gwName}:${m.listen_port} → ${cliName}:${m.target_port}`
                return (
                  <button
                    key={m.id}
                    type="button"
                    className="flow-row"
                    onClick={() => {
                      if (hasActiveTextSelection()) return
                      navigate('proxies', { inspect: m.id })
                    }}
                  >
                    <div className="flow-row-main">
                      <div className="flow-row-title">
                        <span className="cell-primary-truncate" style={{ maxWidth: 168 }} title={m.name}>
                          {m.name}
                        </span>
                        <Badge text={net} tone="neutral" className="badge-sm" />
                      </div>
                      <div className="cell-sub mono tabular ltr-force cell-nowrap" style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>
                        {routeText}
                      </div>
                    </div>
                    <div className="flow-row-end">
                      <Badge text={mb.text} tone={mb.tone} dot={m.enabled} pulse={mb.tone === 'good'} className="badge-sm" />
                    </div>
                  </button>
                )
              })}
            </div>
          )}
        </section>

        <section className="panel flow-col">
          <header className="panel-head">
            <h2>{`${dict.dashboard.outboundPeersTitle} (${outboundPeers.length})`}</h2>
            <button type="button" className="btn btn-sm btn-ghost" style={{ minHeight: 28 }} onClick={() => navigate('nodes', { tab: 'outbound' })}>
              <span>{dict.dashboard.manageAll}</span>
            </button>
          </header>
          {prioritizedOutboundPeers.length === 0 ? (
            <EmptyState
              icon={<Laptop size={18} />}
              title={dict.dashboard.emptyOutboundPeers}
              action={
                <button type="button" className="btn btn-sm btn-primary" onClick={() => navigate('nodes', { tab: 'outbound', create: true })}>
                  <Plus size={14} />
                  <span>{dict.nodes.newNode}</span>
                </button>
              }
            />
          ) : (
            <div className="flow-list">
              {prioritizedOutboundPeers.slice(0, 6).map((node) => {
                const st = presence(node, renderNow)
                const rev = revisionState(node)
                const mCount = mappingCountByNode.get(node.id) || 0
                const offline = isOfflineNode(node)
                return (
                  <button
                    key={node.id}
                    type="button"
                    className="flow-row"
                    onClick={() => {
                      if (hasActiveTextSelection()) return
                      navigate('nodes', { inspect: node.id })
                    }}
                  >
                    <div className="flow-row-main">
                      <div className="flow-row-title">
                        <span className="cell-primary-truncate" style={{ maxWidth: 160 }} title={node.name}>
                          {node.name}
                        </span>
                      </div>
                      <div className="cell-sub mono tabular ltr-force cell-nowrap">
                        {offline
                          ? `${dict.common.standalone} · r${node.exported_revision || 0}`
                          : `${node.software_version || '—'} · ${fmt(dict.dashboard.mappingsCount, { n: mCount })}`}
                      </div>
                    </div>
                    <div className="flow-row-end">
                      <Badge
                        text={st.tone === 'good' && rev.tone !== 'good' ? rev.text : st.text}
                        tone={st.tone === 'good' && rev.tone !== 'good' ? rev.tone : st.tone}
                        dot={!offline}
                        pulse={st.tone === 'good' && rev.tone === 'good'}
                        className="badge-sm"
                      />
                    </div>
                  </button>
                )
              })}
            </div>
          )}
        </section>
      </div>

      <section className="panel">
        <header className="panel-head" style={{ padding: '10px 16px' }}>
          <h2>{dict.dashboard.recentAuditTitle}</h2>
          <button type="button" className="btn btn-sm btn-ghost" style={{ minHeight: 28 }} onClick={() => navigate('audit')}>
            <span>{dict.dashboard.manageAll}</span>
          </button>
        </header>
        {audit.length === 0 ? (
          <EmptyState title={dict.dashboard.emptyAudit} />
        ) : (
          <ul className="audit-list">
            {(() => {
              const seen = new Map<string, number>()
              return audit.slice(0, 5).map((item) => {
                const sig = `${item.at}-${item.action}-${item.object}`
                const occ = (seen.get(sig) || 0) + 1
                seen.set(sig, occ)
                return (
                  <li key={`${sig}#${occ}`} className="audit-item audit-item-compact">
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
