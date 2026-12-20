import { useEffect, useMemo, useRef, useState } from 'react'
import {
  ArrowLeftRight,
  ArrowRight,
  Eye,
  Maximize2,
  Network,
  Plus,
  RotateCcw,
  Search,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react'
import { useConsole } from '../context/ConsoleContext'
import {
  attentionReasons,
  effectiveServerTunnels,
  endpoint,
  formatBytes,
  heartbeatOnline,
  isOfflineNode,
  mappingLinked,
  presence,
  revisionState,
  serverNowMs,
  tunnelCompactBadges,
} from '../format'
import { buildTopologyLayout, computeFitTransform } from '../lib/topologyLayout'
import { askNodes, nodeBaseline, nodeChanged, registerPageRefresh, waitForReports } from '../pageRefresh'
import type { Mapping, Node } from '../types'
import { TopologyCanvas, type TopologySelection, type TopologyZoomCommand } from '../components/TopologyCanvas'
import { Badge, EmptyState } from '../components/ui/Badge'
import { PageHeaderActions, Segmented, Select } from '../components/ui/Controls'
import { DetailModal } from '../components/ui/Overlays'
import { SkeletonTopology } from '../components/ui/Skeleton'

type TopoStatusFilter = 'all' | 'abnormal' | 'ready'

const PROTOCOL_OPTIONS = [
  { value: '', label: '全部协议' },
  { value: 'reality', label: 'REALITY' },
  { value: 'hysteria2', label: 'Hysteria2' },
  { value: 'xhttp', label: 'XHTTP' },
  { value: 'tls', label: 'TLS' },
  { value: 'vless', label: 'VLESS' },
]

// Reference exports to keep layout helpers statically verified with TopologyView
void buildTopologyLayout
void computeFitTransform

function nodeMatchesProtocol(node: Node, proto: string): boolean {
  if (!proto) return true
  if (node.role !== 'server') return true
  const entries = effectiveServerTunnels(node).filter((e) => e.enabled)
  const hay = entries
    .flatMap((e) => tunnelCompactBadges(e.tunnel).map((b) => b.text.toLowerCase()))
    .join(' ')
  return hay.includes(proto)
}

export function TopologyView() {
  const {
    nodes,
    mappings,
    mappingStatuses,
    traffic,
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
  const [statusFilter, setStatusFilter] = useState<TopoStatusFilter>('all')
  const [protocolFilter, setProtocolFilter] = useState('')
  const [query, setQuery] = useState('')
  const [selection, setSelection] = useState<TopologySelection | null>(null)
  const [detailOpen, setDetailOpen] = useState(false)
  const [scale, setScale] = useState(1)
  const [zoomCmd, setZoomCmd] = useState<TopologyZoomCommand | null>(null)
  const cmdSeqRef = useRef(0)

  const dispatchZoom = (type: TopologyZoomCommand['type']) => {
    cmdSeqRef.current += 1
    setZoomCmd({ type, seq: cmdSeqRef.current })
  }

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

  const isNodeAbnormal = (node: Node) => {
    if (node.disabled || node.revoked) return false
    if (node.error || attentionReasons(node, renderNow).length > 0) return true
    if (!isOfflineNode(node) && !heartbeatOnline(node, renderNow)) return true
    return false
  }

  const trafficByMapping = useMemo(() => new Map(traffic.map((t) => [t.mapping_id, t])), [traffic])

  const filteredData = useMemo(() => {
    const q = query.trim().toLowerCase()
    const activeNodes = nodes.filter((n) => !n.revoked)
    const nodeById = new Map(activeNodes.map((n) => [n.id, n]))

    const matchedServers = activeNodes.filter((n) => {
      if (n.role !== 'server') return false
      if (!nodeMatchesProtocol(n, protocolFilter)) return false
      if (statusFilter === 'abnormal' && !isNodeAbnormal(n)) return false
      if (statusFilter === 'ready' && isNodeAbnormal(n)) return false
      if (!q) return true
      return [n.name, n.id, n.address].join(' ').toLowerCase().includes(q)
    })

    const matchedServerIds = new Set(matchedServers.map((s) => s.id))
    const matchedClients = activeNodes.filter((n) => {
      if (n.role !== 'client') return false
      if (statusFilter === 'abnormal' && !isNodeAbnormal(n)) return false
      if (statusFilter === 'ready' && isNodeAbnormal(n)) return false
      if (protocolFilter) {
        const linked = mappings.some((m) => m.client_id === n.id && matchedServerIds.has(m.server_id))
        if (!linked) return false
      }
      if (!q) return true
      return [n.name, n.id].join(' ').toLowerCase().includes(q)
    })

    // Keep partner endpoints of query-matched nodes visible so edges aren't orphaned when searching one side
    const keepIds = new Set([...matchedServers.map((n) => n.id), ...matchedClients.map((n) => n.id)])
    if (q) {
      for (const m of mappings) {
        const nameHit = m.name.toLowerCase().includes(q)
        if (nameHit || keepIds.has(m.server_id) || keepIds.has(m.client_id)) {
          if (nodeById.has(m.server_id)) keepIds.add(m.server_id)
          if (nodeById.has(m.client_id)) keepIds.add(m.client_id)
        }
      }
    }

    const finalNodes = activeNodes.filter((n) => keepIds.has(n.id))
    const finalMappings = mappings.filter((m) => keepIds.has(m.server_id) && keepIds.has(m.client_id))
    return { nodes: finalNodes, mappings: finalMappings }
  }, [nodes, mappings, query, statusFilter, protocolFilter, renderNow])

  const selectedNode = useMemo(() => {
    if (selection?.kind !== 'node' || !selection.nodeId) return null
    return nodes.find((n) => n.id === selection.nodeId) || null
  }, [selection, nodes])

  const selectedMappings = useMemo<Mapping[]>(() => {
    if (!selection) return []
    if (selection.kind === 'edge' && selection.serverId && selection.clientId) {
      return mappings.filter((m) => m.server_id === selection.serverId && m.client_id === selection.clientId)
    }
    if (selection.kind === 'node' && selection.nodeId) {
      return mappings.filter((m) => m.server_id === selection.nodeId || m.client_id === selection.nodeId)
    }
    return []
  }, [selection, mappings])

  const counts = useMemo(() => {
    const active = nodes.filter((n) => !n.revoked)
    let abnormal = 0
    for (const n of active) {
      if (isNodeAbnormal(n)) abnormal += 1
    }
    return { total: active.length, abnormal, ready: active.length - abnormal }
  }, [nodes, renderNow])

  if (!loaded && loading) {
    return <SkeletonTopology />
  }

  if (!loaded) {
    return (
      <div className="panel">
        <EmptyState title="加载失败" description={error} />
      </div>
    )
  }

  return (
    <div className="topology-page">
      <PageHeaderActions>
        <button type="button" className="btn btn-sm btn-soft" onClick={() => navigate('proxies')}>
          <ArrowLeftRight size={14} />
          <span>{dict.pages.proxies.title}</span>
        </button>
        <button type="button" className="btn btn-sm btn-primary" onClick={() => navigate('servers')}>
          <Plus size={14} />
          <span>{dict.nodes.newServer}</span>
        </button>
      </PageHeaderActions>

      {/* Compact single-row filter + zoom toolbar */}
      <div className="topology-toolbar">
        <div className="topology-toolbar-start">
          <Segmented<TopoStatusFilter>
            ariaLabel="拓扑节点状态筛选"
            value={statusFilter}
            onChange={setStatusFilter}
            options={[
              { value: 'all', label: `${dict.common.all} (${counts.total})` },
              { value: 'abnormal', label: `需关注 (${counts.abnormal})` },
              { value: 'ready', label: `正常 (${counts.ready})` },
            ]}
          />
          <div style={{ width: 148, flexShrink: 0 }}>
            <Select
              value={protocolFilter}
              onChange={setProtocolFilter}
              options={PROTOCOL_OPTIONS}
              placeholder="全部协议"
              ariaLabel="按隧道协议筛选"
            />
          </div>
          <div className="toolbar-search" style={{ minWidth: 180, maxWidth: 260 }}>
            <Search size={14} className="toolbar-search-icon" />
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="搜索节点、IP 或映射…"
              aria-label="搜索拓扑节点或映射"
            />
          </div>
        </div>

        <div className="topology-zoom-group" role="group" aria-label="画布缩放控制">
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            title="缩小"
            aria-label="缩小"
            onClick={() => dispatchZoom('out')}
          >
            <ZoomOut size={14} />
          </button>
          <span className="topology-zoom-readout tabular ltr-force">{Math.round(scale * 100)}%</span>
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            title="放大"
            aria-label="放大"
            onClick={() => dispatchZoom('in')}
          >
            <ZoomIn size={14} />
          </button>
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            title="重置为 100%"
            onClick={() => dispatchZoom('reset')}
          >
            <RotateCcw size={13} />
            <span>100%</span>
          </button>
          <button
            type="button"
            className="btn btn-sm btn-soft"
            title="适应全屏"
            onClick={() => dispatchZoom('fit')}
          >
            <Maximize2 size={13} />
            <span>适应全屏</span>
          </button>
        </div>
      </div>

      {/* Full-viewport interactive topology canvas */}
      <section className="panel topology-stage-panel">
        {filteredData.nodes.length > 0 ? (
          <TopologyCanvas
            nodes={filteredData.nodes}
            mappings={filteredData.mappings}
            statuses={mappingStatuses}
            now={renderNow}
            selection={selection}
            onSelect={setSelection}
            onNavigate={navigate}
            zoomCommand={zoomCmd}
            onScaleChange={setScale}
          />
        ) : (
          <EmptyState
            icon={<Network size={20} />}
            title={nodes.length === 0 ? '暂无节点拓扑' : '当前筛选无匹配节点'}
            description={nodes.length === 0 ? '先创建公网网关与内网节点并配置端口映射，即可查看完整连接拓扑。' : '尝试清空搜索关键词或切换协议/状态筛选。'}
            action={
              nodes.length === 0 ? (
                <button type="button" className="btn btn-sm btn-primary" onClick={() => navigate('servers')}>
                  {dict.nodes.newServer}
                </button>
              ) : (
                <button
                  type="button"
                  className="btn btn-sm btn-soft"
                  onClick={() => {
                    setStatusFilter('all')
                    setProtocolFilter('')
                    setQuery('')
                  }}
                >
                  {dict.common.reset}
                </button>
              )
            }
          />
        )}

        {/* Bottom floating selection summary bar (NO side drawer!) */}
        {selection && (
          <div className="topology-selection-bar" role="status">
            <div className="topology-selection-meta">
              <strong style={{ fontSize: 'var(--fs-body)' }}>{selection.label}</strong>
              <Badge text={`${selectedMappings.length} 条关联映射`} tone="neutral" className="badge-sm tabular" />
              {selectedNode && (
                <Badge text={presence(selectedNode, renderNow).text} tone={presence(selectedNode, renderNow).tone} dot className="badge-sm" />
              )}
            </div>
            <div className="topology-selection-actions">
              <button type="button" className="btn btn-sm btn-primary" onClick={() => setDetailOpen(true)}>
                <Eye size={14} />
                <span>查看详情</span>
              </button>
              {selectedNode ? (
                <button
                  type="button"
                  className="btn btn-sm btn-soft"
                  onClick={() => navigate(selectedNode.role === 'server' ? 'servers' : 'clients', { inspect: selectedNode.id })}
                >
                  <span>管理节点</span>
                  <ArrowRight size={13} className="rtl-flip" />
                </button>
              ) : (
                <button type="button" className="btn btn-sm btn-soft" onClick={() => navigate('proxies')}>
                  <span>管理映射</span>
                  <ArrowRight size={13} className="rtl-flip" />
                </button>
              )}
              <button
                type="button"
                className="icon-btn icon-btn-compact"
                aria-label="清除选中"
                onClick={() => {
                  setSelection(null)
                  setDetailOpen(false)
                }}
              >
                <X size={15} />
              </button>
            </div>
          </div>
        )}
      </section>

      {/* Centered DetailModal for selected node or edge */}
      <DetailModal
        open={detailOpen && !!selection}
        onClose={() => setDetailOpen(false)}
        kicker={selection?.kind === 'edge' ? '隧道链路详情' : selectedNode?.role === 'server' ? '公网网关详情' : '内网节点详情'}
        title={selection?.label || ''}
        size="md"
        footer={
          selection ? (
            <>
              <button type="button" className="btn btn-sm" onClick={() => setDetailOpen(false)}>
                {dict.common.close}
              </button>
              {selectedNode ? (
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={() => {
                    const target = selectedNode
                    setDetailOpen(false)
                    navigate(target.role === 'server' ? 'servers' : 'clients', { inspect: target.id })
                  }}
                >
                  <span>前往节点管理</span>
                  <ArrowRight size={14} className="rtl-flip" />
                </button>
              ) : (
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={() => {
                    setDetailOpen(false)
                    navigate('proxies')
                  }}
                >
                  <span>前往端口映射</span>
                  <ArrowRight size={14} className="rtl-flip" />
                </button>
              )}
            </>
          ) : undefined
        }
      >
        {selectedNode && (
          <div className="inspector-card" style={{ padding: 14 }}>
            <div className="kv-list">
              <div className="kv-row">
                <span className="cell-sub">运行状态</span>
                <Badge text={presence(selectedNode, renderNow).text} tone={presence(selectedNode, renderNow).tone} dot />
              </div>
              <div className="kv-row">
                <span className="cell-sub">配置修订</span>
                <Badge text={revisionState(selectedNode).text} tone={revisionState(selectedNode).tone} />
              </div>
              {selectedNode.address && (
                <div className="kv-row">
                  <span className="cell-sub">公网端点</span>
                  <code className="mono ltr-force">{endpoint(selectedNode.address, selectedNode.port)}</code>
                </div>
              )}
              {selectedNode.role === 'server' && (
                <div className="kv-row">
                  <span className="cell-sub">隧道协议栈</span>
                  <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap', justifyContent: 'flex-end' }}>
                    {effectiveServerTunnels(selectedNode)
                      .filter((e) => e.enabled)
                      .flatMap((e) =>
                        tunnelCompactBadges(e.tunnel).map((b, i) => (
                          <Badge key={`${e.id}-${b.text}-${i}`} text={b.text} tone={b.tone} className="badge-sm" />
                        )),
                      )}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        <div className="inspector-card" style={{ padding: 14, display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <strong style={{ fontSize: 'var(--fs-body)' }}>关联端口映射 ({selectedMappings.length})</strong>
          </div>
          {selectedMappings.length === 0 ? (
            <p className="cell-sub">当前节点暂未关联任何端口映射。</p>
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>映射</th>
                    <th>公网入口</th>
                    <th>内网目标</th>
                    <th>流量 / 状态</th>
                  </tr>
                </thead>
                <tbody>
                  {selectedMappings.map((m) => {
                    const linked = m.enabled && mappingLinked(mappingStatuses[m.id])
                    const tr = trafficByMapping.get(m.id)
                    const total = (tr?.up_bytes || 0) + (tr?.down_bytes || 0)
                    return (
                      <tr
                        key={m.id}
                        className="is-clickable"
                        onClick={() => {
                          setDetailOpen(false)
                          navigate('proxies', { inspect: m.id })
                        }}
                      >
                        <td className="cell-nowrap" style={{ fontWeight: 'var(--fw-medium)' }}>{m.name}</td>
                        <td className="mono tabular ltr-force cell-nowrap">{`${m.listen_host || '0.0.0.0'}:${m.listen_port}`}</td>
                        <td className="mono tabular ltr-force cell-nowrap">{`${m.target_host}:${m.target_port}`}</td>
                        <td className="cell-nowrap">
                          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                            {total > 0 && <span className="cell-sub tabular ltr-force">{formatBytes(total)}</span>}
                            <Badge
                              text={!m.enabled ? '已停用' : linked ? '已连通' : '待建连'}
                              tone={!m.enabled ? 'neutral' : linked ? 'good' : 'warn'}
                              dot
                              className="badge-sm"
                            />
                          </div>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </DetailModal>
    </div>
  )
}
