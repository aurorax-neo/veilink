import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type PointerEvent as ReactPointerEvent,
} from 'react'
import { AlertTriangle, ArrowRight, ChevronDown, ChevronRight, Laptop, Server } from 'lucide-react'
import {
  attentionReasons,
  effectiveServerTunnels,
  endpoint,
  heartbeatOnline,
  isOfflineNode,
  mappingLinked,
  presence,
  serverNowMs,
  truncateVisualText,
  tunnelCompactBadges,
  visualTextUnits,
} from '../format'
import { buildTopologyLayout, computeFitTransform, computeWheelZoomFactor } from '../lib/topologyLayout'
import type { Mapping, MappingStatus, Node, PageId } from '../types'
import { Badge } from './ui/Badge'
import { DetailModal } from './ui/Overlays'

export interface TopologySelection {
  kind: 'node' | 'edge'
  nodeId?: string
  serverId?: string
  clientId?: string
  label: string
}

export interface TopologyContextMenuRequest {
  x: number
  y: number
  target: TopologySelection | null
}

export interface TopologyZoomCommand {
  type: 'fit' | 'reset' | 'in' | 'out'
  seq: number
}

export interface TopologyCanvasLabels {
  serversHeader?: string
  clientsHeader?: string
  isolatedSection?: string
  healthyGroup?: string
  standalone?: string
  attention?: string
  mappingsUnit?: string
  close?: string
  manageNode?: string
}

interface Props {
  nodes: Node[]
  mappings: Mapping[]
  statuses: Record<string, MappingStatus>
  now?: number
  selection: TopologySelection | null
  onSelect: (next: TopologySelection | null) => void
  onInspectNode?: (node: Node) => void
  onInspectSelection?: (target: TopologySelection) => void
  onContextMenu?: (req: TopologyContextMenuRequest) => void
  onNavigate: (page: PageId, opts?: { inspect?: string; tab?: string }) => void
  zoomCommand?: TopologyZoomCommand | null
  onScaleChange?: (scale: number) => void
  labels?: TopologyCanvasLabels
}

const MIN_SCALE = 0.35
const MAX_SCALE = 1.8

function clampScale(s: number): number {
  return Math.max(MIN_SCALE, Math.min(MAX_SCALE, Number(s.toFixed(4))))
}

export function TopologyCanvas({
  nodes,
  mappings,
  statuses,
  now,
  selection,
  onSelect,
  onInspectNode,
  onInspectSelection,
  onContextMenu,
  onNavigate,
  zoomCommand,
  onScaleChange,
  labels,
}: Props) {
  const refNow = Math.max(now ?? 0, serverNowMs())
  const viewportRef = useRef<HTMLDivElement>(null)
  const [viewportSize, setViewportSize] = useState<{ w: number; h: number }>({ w: 1080, h: 640 })
  const [transform, setTransform] = useState<{ scale: number; x: number; y: number }>({ scale: 1, x: 0, y: 0 })
  const [panning, setPanning] = useState(false)
  const panStartRef = useRef<{ px: number; py: number; tx: number; ty: number; moved: boolean } | null>(null)
  const hasFittedKeyRef = useRef('')

  const [hoverNodeId, setHoverNodeId] = useState('')
  const [hoverEdgeKey, setHoverEdgeKey] = useState('')
  const [mobileHealthyOpen, setMobileHealthyOpen] = useState(true)
  const [mobileInspectId, setMobileInspectId] = useState('')
  const pushedMobileSheetRef = useRef(false)
  const [isMobile, setIsMobile] = useState(() =>
    typeof window !== 'undefined' ? window.innerWidth <= 768 : false,
  )

  const onScaleChangeRef = useRef(onScaleChange)
  onScaleChangeRef.current = onScaleChange

  useEffect(() => {
    onScaleChangeRef.current?.(transform.scale)
  }, [transform.scale])

  const openMobileInspect = (node: Node) => {
    if (onInspectNode) {
      onInspectNode(node)
      return
    }
    const id = node.id
    if (!mobileInspectId && typeof window !== 'undefined' && window.history?.pushState) {
      window.history.pushState({ ...(window.history.state || {}), veilinkTopoSheet: id }, '')
      pushedMobileSheetRef.current = true
    }
    setMobileInspectId(id)
  }

  const closeMobileInspect = () => {
    const hadPush = pushedMobileSheetRef.current
    pushedMobileSheetRef.current = false
    setMobileInspectId('')
    if (hadPush && typeof window !== 'undefined' && window.history?.state?.veilinkTopoSheet) {
      window.history.back()
    }
  }

  useEffect(() => {
    if (!mobileInspectId || typeof window === 'undefined') return
    const onPop = () => {
      pushedMobileSheetRef.current = false
      setMobileInspectId('')
    }
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [mobileInspectId])

  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return
    const mq = window.matchMedia('(max-width: 768px)')
    const sync = () => setIsMobile(mq.matches)
    sync()
    mq.addEventListener?.('change', sync)
    return () => mq.removeEventListener?.('change', sync)
  }, [])

  useEffect(() => {
    const el = viewportRef.current
    if (!el) return
    const measure = () => {
      const rect = el.getBoundingClientRect()
      if (rect.width > 120 && rect.height > 120) {
        setViewportSize({ w: Math.round(rect.width), h: Math.round(rect.height) })
      }
    }
    measure()
    if (typeof ResizeObserver !== 'undefined') {
      const ro = new ResizeObserver(measure)
      ro.observe(el)
      return () => ro.disconnect()
    }
    window.addEventListener('resize', measure)
    return () => window.removeEventListener('resize', measure)
  }, [isMobile])

  const isAbnormal = useCallback(
    (node: Node) => {
      if (node.disabled || node.revoked) return false
      if (node.error) return true
      if (attentionReasons(node, refNow).length > 0) return true
      if (!isOfflineNode(node) && !heartbeatOnline(node, refNow)) return true
      return false
    },
    [refNow],
  )

  const nodeMap = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes])
  const allServers = useMemo(() => nodes.filter((n) => n.role === 'server' && !n.revoked), [nodes])
  const allClients = useMemo(() => nodes.filter((n) => n.role === 'client' && !n.revoked), [nodes])

  const pairList = useMemo(() => {
    const serverIds = new Set(allServers.map((s) => s.id))
    const clientIds = new Set(allClients.map((c) => c.id))
    const map = new Map<
      string,
      {
        key: string
        serverId: string
        clientId: string
        serverName: string
        clientName: string
        count: number
        enabled: number
        linked: number
        abnormal: boolean
      }
    >()

    for (const m of mappings) {
      if (!serverIds.has(m.server_id) || !clientIds.has(m.client_id)) continue
      const key = `${m.server_id}->${m.client_id}`
      const srv = nodeMap.get(m.server_id)
      const cli = nodeMap.get(m.client_id)
      const existing = map.get(key) || {
        key,
        serverId: m.server_id,
        clientId: m.client_id,
        serverName: srv?.name || m.server_id,
        clientName: cli?.name || m.client_id,
        count: 0,
        enabled: 0,
        linked: 0,
        abnormal: false,
      }
      existing.count += 1
      if (m.enabled) {
        existing.enabled += 1
        const offlinePair = Boolean((srv && isOfflineNode(srv)) || (cli && isOfflineNode(cli)))
        if (mappingLinked(statuses[m.id]) || offlinePair) {
          existing.linked += 1
        }
      }
      map.set(key, existing)
    }

    for (const pair of map.values()) {
      const srv = nodeMap.get(pair.serverId)
      const cli = nodeMap.get(pair.clientId)
      const nodeIssue = Boolean((srv && isAbnormal(srv)) || (cli && isAbnormal(cli)))
      pair.abnormal = nodeIssue || (pair.enabled > 0 && pair.linked < pair.enabled)
    }
    return [...map.values()]
  }, [allServers, allClients, mappings, statuses, nodeMap, isAbnormal])

  const layout = useMemo(() => {
    return buildTopologyLayout({
      servers: allServers.map((s) => ({ id: s.id, name: s.name, abnormal: isAbnormal(s) })),
      clients: allClients.map((c) => ({ id: c.id, name: c.name, abnormal: isAbnormal(c) })),
      pairs: pairList,
      nodeWidth: 268,
      nodeHeight: 56,
      rowGap: 10,
      columnGap: 400,
      paddingX: 40,
      paddingY: 46,
    })
  }, [allServers, allClients, pairList, isAbnormal])

  const fitToView = useCallback(() => {
    const next = computeFitTransform(layout.boundsWidth, layout.boundsHeight, viewportSize.w, viewportSize.h, 24)
    setTransform(next)
  }, [layout.boundsWidth, layout.boundsHeight, viewportSize.w, viewportSize.h])

  // Auto-fit when graph dimensions or viewport first settle
  useEffect(() => {
    if (isMobile) return
    const key = `${layout.orderedServers.length}:${layout.orderedClients.length}:${layout.edges.length}:${viewportSize.w}x${viewportSize.h}`
    if (hasFittedKeyRef.current !== key) {
      hasFittedKeyRef.current = key
      fitToView()
    }
  }, [isMobile, layout.orderedServers.length, layout.orderedClients.length, layout.edges.length, viewportSize.w, viewportSize.h, fitToView])

  // Respond to external toolbar zoom commands
  useEffect(() => {
    if (!zoomCommand || isMobile) return
    if (zoomCommand.type === 'fit') {
      fitToView()
      return
    }
    if (zoomCommand.type === 'reset') {
      setTransform({
        scale: 1,
        x: Math.round((viewportSize.w - layout.boundsWidth) / 2),
        y: 20,
      })
      return
    }
    const factor = zoomCommand.type === 'in' ? 1.12 : 1 / 1.12
    setTransform((prev) => {
      const nextScale = clampScale(prev.scale * factor)
      const ratio = nextScale / prev.scale
      const cx = viewportSize.w / 2
      const cy = viewportSize.h / 2
      return {
        scale: nextScale,
        x: Number((cx - (cx - prev.x) * ratio).toFixed(2)),
        y: Number((cy - (cy - prev.y) * ratio).toFixed(2)),
      }
    })
  }, [zoomCommand, isMobile, fitToView, viewportSize.w, viewportSize.h, layout.boundsWidth])

  // Non-passive wheel listener so preventDefault() works without React passive wheel warnings
  useEffect(() => {
    if (isMobile) return
    const el = viewportRef.current
    if (!el) return
    const onWheel = (e: WheelEvent) => {
      if (e.deltaY === 0) return
      // Allow trackpad horizontal swipe-back naturally; zoom on vertical wheel / pinch
      if (Math.abs(e.deltaX) > Math.abs(e.deltaY) && !e.ctrlKey) return
      e.preventDefault()
      const rect = el.getBoundingClientRect()
      const pointerX = e.clientX - rect.left
      const pointerY = e.clientY - rect.top
      const factor = computeWheelZoomFactor(e.deltaY, e.deltaMode, e.ctrlKey)
      setTransform((prev) => {
        const nextScale = clampScale(prev.scale * factor)
        if (nextScale === prev.scale) return prev
        const ratio = nextScale / prev.scale
        return {
          scale: nextScale,
          x: Number((pointerX - (pointerX - prev.x) * ratio).toFixed(2)),
          y: Number((pointerY - (pointerY - prev.y) * ratio).toFixed(2)),
        }
      })
    }
    el.addEventListener('wheel', onWheel, { passive: false })
    return () => el.removeEventListener('wheel', onWheel)
  }, [isMobile])

  const handlePointerDown = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (e.button !== 0) return
    if ((e.target as HTMLElement | null)?.closest('[data-topo-interactive="true"]')) return
    setPanning(true)
    panStartRef.current = {
      px: e.clientX,
      py: e.clientY,
      tx: transform.x,
      ty: transform.y,
      moved: false,
    }
    e.currentTarget.setPointerCapture?.(e.pointerId)
  }

  const handlePointerMove = (e: ReactPointerEvent<HTMLDivElement>) => {
    const start = panStartRef.current
    if (!start) return
    const dx = e.clientX - start.px
    const dy = e.clientY - start.py
    if (Math.abs(dx) > 3 || Math.abs(dy) > 3) start.moved = true
    setTransform((prev) => ({
      ...prev,
      x: Math.round(start.tx + dx),
      y: Math.round(start.ty + dy),
    }))
  }

  const handlePointerUp = (e: ReactPointerEvent<HTMLDivElement>) => {
    const start = panStartRef.current
    if (!start) return
    panStartRef.current = null
    setPanning(false)
    if (!start.moved && !(e.target as HTMLElement | null)?.closest('[data-topo-interactive="true"]')) {
      onSelect(null)
    }
  }

  const handlePointerCancel = () => {
    if (!panStartRef.current) return
    panStartRef.current = null
    setPanning(false)
  }

  const pairByKey = useMemo(() => new Map(pairList.map((p) => [p.key, p])), [pairList])

  // Connected subgraph highlighting
  const activeNodeId = hoverNodeId || (selection?.kind === 'node' ? selection.nodeId || '' : '')
  const activeEdgeKey = hoverEdgeKey || (selection?.kind === 'edge' ? `${selection.serverId}->${selection.clientId}` : '')
  const activeEdge = activeEdgeKey ? pairByKey.get(activeEdgeKey) || null : null
  const hasFocus = Boolean(activeNodeId || activeEdge)

  const connectedToActive = useMemo(() => {
    const set = new Set<string>()
    if (activeNodeId) {
      set.add(activeNodeId)
      for (const p of pairList) {
        if (p.serverId === activeNodeId) set.add(p.clientId)
        if (p.clientId === activeNodeId) set.add(p.serverId)
      }
    } else if (activeEdge) {
      set.add(activeEdge.serverId)
      set.add(activeEdge.clientId)
    }
    return set
  }, [activeNodeId, activeEdge, pairList])

  const isEdgeHighlighted = (edge: { key: string; serverId: string; clientId: string }) => {
    if (activeEdge) return edge.key === activeEdge.key
    if (activeNodeId) return edge.serverId === activeNodeId || edge.clientId === activeNodeId
    return false
  }
  const isEdgeMuted = (edge: { key: string; serverId: string; clientId: string }) => hasFocus && !isEdgeHighlighted(edge)
  const isNodeMuted = (id: string) => hasFocus && !connectedToActive.has(id)

  const nodeSelection = (node: Node): TopologySelection => ({
    kind: 'node',
    nodeId: node.id,
    label: node.name,
  })

  const edgeSelection = (edgeKey: string): TopologySelection | null => {
    const pair = pairByKey.get(edgeKey)
    if (!pair) return null
    return {
      kind: 'edge',
      serverId: pair.serverId,
      clientId: pair.clientId,
      label: `${pair.serverName} → ${pair.clientName}`,
    }
  }

  const toggleNodeSelection = (node: Node) => {
    if (selection?.kind === 'node' && selection.nodeId === node.id) {
      onSelect(null)
    } else {
      onSelect(nodeSelection(node))
    }
  }

  const toggleEdgeSelection = (edgeKey: string) => {
    const sel = edgeSelection(edgeKey)
    if (!sel) return
    if (selection?.kind === 'edge' && selection.serverId === sel.serverId && selection.clientId === sel.clientId) {
      onSelect(null)
    } else {
      onSelect(sel)
    }
  }

  const openContextForTarget = (x: number, y: number, target: TopologySelection | null) => {
    if (target) onSelect(target)
    onContextMenu?.({ x, y, target })
  }

  // Mobile (<= 768px): clean touch list + centered DetailModal (NO side/bottom drawer)
  if (isMobile) {
    const allItems = [...allServers, ...allClients]
    const abnormalNodes = allItems.filter((n) => isAbnormal(n))
    const healthyNodes = allItems.filter((n) => !isAbnormal(n))
    const inspectedNode = mobileInspectId ? nodeMap.get(mobileInspectId) || null : null
    const inspectedPairs = inspectedNode
      ? pairList.filter((p) => p.serverId === inspectedNode.id || p.clientId === inspectedNode.id)
      : []

    return (
      <>
        <div className="topology-mobile-list">
          {abnormalNodes.map((node) => {
            const reasons = attentionReasons(node, refNow)
            const st = presence(node, refNow)
            return (
              <button
                key={node.id}
                type="button"
                className="topology-mobile-row is-abnormal"
                onClick={() => openMobileInspect(node)}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                  <AlertTriangle size={15} style={{ color: 'var(--bad)', flexShrink: 0 }} />
                  <div style={{ minWidth: 0 }}>
                    <div className="cell-primary-truncate" style={{ maxWidth: '52vw' }}>{node.name}</div>
                    <div className="cell-sub">{reasons[0] || st.text}</div>
                  </div>
                </div>
                <Badge text={st.text} tone={st.tone} dot />
              </button>
            )
          })}

          {healthyNodes.length > 0 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                style={{ justifyContent: 'space-between', width: '100%' }}
                aria-expanded={mobileHealthyOpen}
                onClick={() => setMobileHealthyOpen((v) => !v)}
              >
                <span>{`${labels?.healthyGroup || '正常节点'} (${healthyNodes.length})`}</span>
                {mobileHealthyOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} className="rtl-flip" />}
              </button>
              {mobileHealthyOpen &&
                healthyNodes.map((node) => {
                  const st = presence(node, refNow)
                  const linkCount = pairList.filter((p) => p.serverId === node.id || p.clientId === node.id).length
                  return (
                    <button
                      key={node.id}
                      type="button"
                      className="topology-mobile-row"
                      onClick={() => openMobileInspect(node)}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                        {node.role === 'server' ? (
                          <Server size={15} style={{ color: 'var(--text-muted)', flexShrink: 0 }} />
                        ) : (
                          <Laptop size={15} style={{ color: 'var(--text-muted)', flexShrink: 0 }} />
                        )}
                        <div style={{ minWidth: 0 }}>
                          <div className="cell-primary-truncate" style={{ maxWidth: '52vw' }}>{node.name}</div>
                          <div className="cell-sub tabular">{`${linkCount} · ${labels?.mappingsUnit || '链路'}`}</div>
                        </div>
                      </div>
                      <Badge text={st.text} tone={st.tone} dot />
                    </button>
                  )
                })}
            </div>
          )}
        </div>

        <DetailModal
          open={!!inspectedNode}
          onClose={closeMobileInspect}
          kicker={inspectedNode?.role === 'server' ? labels?.serversHeader || '公网网关' : labels?.clientsHeader || '内网节点'}
          title={inspectedNode?.name || ''}
          footer={
            inspectedNode ? (
              <>
                <button type="button" className="btn btn-sm" onClick={closeMobileInspect}>
                  {labels?.close || '关闭'}
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={() => {
                    const target = inspectedNode
                    setMobileInspectId('')
                    pushedMobileSheetRef.current = false
                    onNavigate(target.role === 'server' ? 'servers' : 'clients', { inspect: target.id })
                  }}
                >
                  <span>{labels?.manageNode || '前往节点详情'}</span>
                  <ArrowRight size={14} className="rtl-flip" />
                </button>
              </>
            ) : undefined
          }
        >
          {inspectedNode && (
            <div className="kv-list">
              <div className="kv-row">
                <span className="cell-sub">状态</span>
                <Badge text={presence(inspectedNode, refNow).text} tone={presence(inspectedNode, refNow).tone} dot />
              </div>
              {inspectedNode.address && (
                <div className="kv-row">
                  <span className="cell-sub">连接端点</span>
                  <span className="mono ltr-force">{endpoint(inspectedNode.address, inspectedNode.port)}</span>
                </div>
              )}
              <div className="kv-row">
                <span className="cell-sub">关联链路</span>
                <span className="tabular">{inspectedPairs.length} 条</span>
              </div>
              {inspectedPairs.map((p) => (
                <div key={p.key} className="kv-row">
                  <span className="cell-sub">
                    {inspectedNode.role === 'server' ? p.clientName : p.serverName}
                  </span>
                  <Badge
                    text={`${p.linked}/${p.enabled || p.count} 就绪`}
                    tone={!p.abnormal && p.enabled > 0 ? 'good' : 'warn'}
                  />
                </div>
              ))}
            </div>
          )}
        </DetailModal>
      </>
    )
  }

  return (
    <div
      ref={viewportRef}
      className={`topology-viewport ${panning ? 'is-panning' : ''}`}
      onPointerDown={handlePointerDown}
      onPointerMove={handlePointerMove}
      onPointerUp={handlePointerUp}
      onPointerCancel={handlePointerCancel}
      onLostPointerCapture={handlePointerCancel}
      onContextMenu={(e) => {
        e.preventDefault()
        openContextForTarget(e.clientX, e.clientY, null)
      }}
    >
      <svg
        className="topology-svg"
        width="100%"
        height="100%"
        role="img"
        aria-label={labels?.serversHeader ? `${labels.serversHeader} → ${labels.clientsHeader || ''}` : '实时反向隧道拓扑画布'}
      >
        <defs>
          <linearGradient
            id="topo-edge-normal"
            gradientUnits="userSpaceOnUse"
            x1={layout.leftX + layout.nodeWidth}
            y1="0"
            x2={layout.rightX}
            y2="0"
          >
            <stop offset="0%" stopColor="var(--line-strong)" stopOpacity="0.95" />
            <stop offset="100%" stopColor="var(--accent)" stopOpacity="0.82" />
          </linearGradient>
          <linearGradient
            id="topo-edge-active"
            gradientUnits="userSpaceOnUse"
            x1={layout.leftX + layout.nodeWidth}
            y1="0"
            x2={layout.rightX}
            y2="0"
          >
            <stop offset="0%" stopColor="var(--accent-strong)" stopOpacity="1" />
            <stop offset="100%" stopColor="var(--good)" stopOpacity="0.95" />
          </linearGradient>
          <linearGradient
            id="topo-edge-warn"
            gradientUnits="userSpaceOnUse"
            x1={layout.leftX + layout.nodeWidth}
            y1="0"
            x2={layout.rightX}
            y2="0"
          >
            <stop offset="0%" stopColor="var(--warn)" stopOpacity="0.9" />
            <stop offset="100%" stopColor="var(--bad)" stopOpacity="0.9" />
          </linearGradient>
        </defs>

        <g transform={`translate(${transform.x}, ${transform.y}) scale(${transform.scale})`}>
          {/* Column Headers */}
          <text
            x={layout.leftX}
            y="26"
            fill="var(--text-muted)"
            fontSize="12"
            fontWeight="600"
          >
            {`${labels?.serversHeader || '公网网关'} (${layout.orderedServers.length})`}
          </text>
          <text
            x={layout.rightX}
            y="26"
            fill="var(--text-muted)"
            fontSize="12"
            fontWeight="600"
          >
            {`${labels?.clientsHeader || '内网节点'} (${layout.orderedClients.length})`}
          </text>

          {/* Optional isolated section divider */}
          {layout.isolatedSectionY !== null && (
            <g>
              <line
                x1={layout.leftX}
                y1={layout.isolatedSectionY}
                x2={layout.rightX + layout.nodeWidth}
                y2={layout.isolatedSectionY}
                stroke="var(--line-hairline)"
                strokeDasharray="4 4"
              />
              <rect
                x={Math.round((layout.leftX + layout.rightX + layout.nodeWidth) / 2) - 68}
                y={layout.isolatedSectionY - 10}
                width="136"
                height="20"
                rx="10"
                fill="var(--surface-1)"
                stroke="var(--line-hairline)"
              />
              <text
                x={Math.round((layout.leftX + layout.rightX + layout.nodeWidth) / 2)}
                y={layout.isolatedSectionY + 4}
                textAnchor="middle"
                fill="var(--text-muted)"
                fontSize="12"
              >
                {labels?.isolatedSection || '待关联节点'}
              </text>
            </g>
          )}

          {/* Layer 1: Bezier Tunnel Edges */}
          <g className="topology-edges">
            {layout.edges.map((edge) => {
              const highlighted = isEdgeHighlighted(edge)
              const muted = isEdgeMuted(edge)
              const stroke = edge.abnormal
                ? 'url(#topo-edge-warn)'
                : highlighted
                  ? 'url(#topo-edge-active)'
                  : 'url(#topo-edge-normal)'
              return (
                <g key={edge.key} data-topo-interactive="true">
                  <path
                    d={edge.path}
                    fill="none"
                    stroke="transparent"
                    strokeWidth="16"
                    style={{ cursor: 'pointer' }}
                    onMouseEnter={() => setHoverEdgeKey(edge.key)}
                    onMouseLeave={() => setHoverEdgeKey('')}
                    onClick={() => toggleEdgeSelection(edge.key)}
                    onDoubleClick={(e) => {
                      e.stopPropagation()
                      const sel = edgeSelection(edge.key)
                      if (sel) onInspectSelection?.(sel)
                    }}
                    onContextMenu={(e) => {
                      e.preventDefault()
                      e.stopPropagation()
                      openContextForTarget(e.clientX, e.clientY, edgeSelection(edge.key))
                    }}
                  />
                  <path
                    d={edge.path}
                    fill="none"
                    stroke={stroke}
                    strokeWidth={highlighted ? 2.4 : edge.abnormal ? 1.65 : 1.35}
                    strokeDasharray={edge.abnormal ? '6 4' : undefined}
                    strokeOpacity={muted ? 0.14 : highlighted ? 1 : edge.abnormal ? 0.78 : 0.65}
                    style={{ transition: 'stroke-opacity 140ms ease, stroke-width 140ms ease', pointerEvents: 'none' }}
                  />
                </g>
              )
            })}
          </g>

          {/* Layer 2: Collision-Free Edge Count Pills */}
          <g className="topology-pills">
            {layout.edges.map((edge) => {
              const pair = pairByKey.get(edge.key)
              const highlighted = isEdgeHighlighted(edge)
              const muted = isEdgeMuted(edge)
              const pillStroke = edge.abnormal
                ? 'var(--bad-border)'
                : highlighted
                  ? 'var(--accent-border)'
                  : 'var(--line-subtle)'
              const textColor = edge.abnormal
                ? 'var(--bad)'
                : highlighted
                  ? 'var(--accent-strong)'
                  : 'var(--text-secondary)'
              return (
                <g
                  key={`pill-${edge.key}`}
                  data-topo-interactive="true"
                  role="button"
                  tabIndex={0}
                  aria-label={pair ? `${pair.serverName} → ${pair.clientName}` : edge.key}
                  transform={`translate(${edge.pillX}, ${edge.pillY})`}
                  opacity={muted ? 0.18 : 1}
                  style={{ transition: 'opacity 140ms ease', cursor: 'pointer' }}
                  onMouseEnter={() => setHoverEdgeKey(edge.key)}
                  onMouseLeave={() => setHoverEdgeKey('')}
                  onFocus={(e) => {
                    if (e.currentTarget.matches(':focus-visible')) setHoverEdgeKey(edge.key)
                  }}
                  onBlur={() => setHoverEdgeKey('')}
                  onClick={() => toggleEdgeSelection(edge.key)}
                  onDoubleClick={(e) => {
                    e.stopPropagation()
                    const sel = edgeSelection(edge.key)
                    if (sel) onInspectSelection?.(sel)
                  }}
                  onContextMenu={(e) => {
                    e.preventDefault()
                    e.stopPropagation()
                    openContextForTarget(e.clientX, e.clientY, edgeSelection(edge.key))
                  }}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault()
                      toggleEdgeSelection(edge.key)
                    } else if (e.key === 'ContextMenu' || (e.shiftKey && e.key === 'F10')) {
                      e.preventDefault()
                      const r = e.currentTarget.getBoundingClientRect()
                      openContextForTarget(Math.round(r.left + r.width / 2), Math.round(r.bottom + 4), edgeSelection(edge.key))
                    }
                  }}
                >
                  <rect
                    x={-edge.pillW / 2}
                    y={-edge.pillH / 2}
                    width={edge.pillW}
                    height={edge.pillH}
                    rx={edge.pillH / 2}
                    fill={highlighted ? 'var(--surface-4)' : 'var(--surface-2)'}
                    stroke={pillStroke}
                    strokeWidth={highlighted || edge.abnormal ? 1.25 : 1}
                  />
                  <text
                    x="0"
                    y="4"
                    textAnchor="middle"
                    fill={textColor}
                    fontSize="12"
                    fontWeight={highlighted || edge.abnormal ? '600' : '500'}
                    fontFamily="var(--font-mono)"
                  >
                    {edge.label}
                  </text>
                </g>
              )
            })}
          </g>

          {/* Layer 3: Public Gateway Cards */}
          {layout.orderedServers.map((item) => {
            const node = nodeMap.get(item.id)
            const pos = layout.serverCoords.get(item.id)
            if (!node || !pos) return null
            const abnormal = item.abnormal
            const offline = isOfflineNode(node)
            const online = !node.disabled && heartbeatOnline(node, refNow)
            const dotColor = node.disabled
              ? 'var(--text-muted)'
              : node.error
                ? 'var(--bad)'
                : abnormal
                  ? 'var(--warn)'
                  : offline
                    ? 'var(--info)'
                    : online
                      ? 'var(--good)'
                      : 'var(--warn)'
            const isSelected = selection?.kind === 'node' && selection.nodeId === node.id
            const isFocused = isSelected || activeNodeId === node.id || activeEdge?.serverId === node.id
            const muted = isNodeMuted(node.id)
            const activeEntries = effectiveServerTunnels(node).filter((e) => e.enabled)
            const protoLabels = (() => {
              const seen = new Set<string>()
              const labels: string[] = []
              for (const entry of activeEntries) {
                const badges = tunnelCompactBadges(entry.tunnel)
                const primary = badges[0]?.text
                if (primary && !seen.has(primary)) {
                  seen.add(primary)
                  labels.push(primary)
                }
              }
              return labels.slice(0, 2)
            })()
            const extraProtoCount = Math.max(0, activeEntries.length - protoLabels.length)
            const joinedProto = protoLabels.join(' · ')
            const protoText =
              protoLabels.length === 0
                ? ''
                : extraProtoCount > 0 || (protoLabels.length > 1 && joinedProto.length > 12)
                  ? `${protoLabels[0]} +${activeEntries.length - 1}`
                  : joinedProto
            const cardUnits = Math.max(14, Math.floor((pos.width - 28) / 8.2))
            const protoReserveUnits = protoText ? Math.ceil(visualTextUnits(protoText) * 0.96) + 2 : 0
            const nameBudgetUnits = Math.max(6, cardUnits - protoReserveUnits)
            const sub = abnormal
              ? attentionReasons(node, refNow)[0] || labels?.attention || '需关注'
              : node.address
                ? endpoint(node.address, node.port)
                : '—'

            return (
              <g
                key={node.id}
                data-topo-interactive="true"
                role="button"
                tabIndex={0}
                aria-label={node.name}
                transform={`translate(${pos.x}, ${pos.y})`}
                opacity={muted ? 0.22 : 1}
                style={{ cursor: 'pointer', transition: 'opacity 140ms ease' }}
                onMouseEnter={() => setHoverNodeId(node.id)}
                onMouseLeave={() => setHoverNodeId('')}
                onFocus={(e) => {
                  if (e.currentTarget.matches(':focus-visible')) setHoverNodeId(node.id)
                }}
                onBlur={() => setHoverNodeId('')}
                onClick={() => toggleNodeSelection(node)}
                onDoubleClick={(e) => {
                  e.stopPropagation()
                  onInspectSelection?.(nodeSelection(node))
                }}
                onContextMenu={(e) => {
                  e.preventDefault()
                  e.stopPropagation()
                  openContextForTarget(e.clientX, e.clientY, nodeSelection(node))
                }}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    toggleNodeSelection(node)
                  } else if (e.key === 'ContextMenu' || (e.shiftKey && e.key === 'F10')) {
                    e.preventDefault()
                    const r = e.currentTarget.getBoundingClientRect()
                    openContextForTarget(Math.round(r.left + r.width / 2), Math.round(r.bottom + 4), nodeSelection(node))
                  }
                }}
              >
                <rect
                  width={pos.width}
                  height={pos.height}
                  rx="10"
                  fill={isSelected ? 'var(--surface-3)' : abnormal ? 'var(--bad-soft)' : isFocused ? 'var(--surface-3)' : 'var(--surface-1)'}
                  stroke={isSelected ? 'var(--accent)' : abnormal ? 'var(--bad-border)' : isFocused ? 'var(--accent-border)' : 'var(--line-subtle)'}
                  strokeWidth={isSelected ? 1.75 : isFocused || abnormal ? 1.25 : 1}
                />
                {/* Left status bar */}
                <rect x="1" y="10" width="3" height={pos.height - 20} rx="1.5" fill={dotColor} />
                <text
                  x="14"
                  y="22"
                  fill="var(--text-primary)"
                  fontSize="14"
                  fontWeight="600"
                >
                  {truncateVisualText(node.name, nameBudgetUnits)}
                </text>
                <text
                  x="14"
                  y="40"
                  fill={abnormal ? 'var(--bad)' : 'var(--text-muted)'}
                  fontSize="12"
                  fontFamily={abnormal ? 'var(--font-sans)' : 'var(--font-mono)'}
                >
                  {truncateVisualText(sub, 31)}
                </text>
                {/* Neutral protocol summary badge at top-right */}
                {protoText && (
                  <g transform={`translate(${pos.width - 12}, 21)`}>
                    <text
                      x="0"
                      y="0"
                      textAnchor="end"
                      fill="var(--text-secondary)"
                      fontSize="12"
                      fontFamily="var(--font-mono)"
                    >
                      {protoText}
                    </text>
                  </g>
                )}
                {/* Port hub dot */}
                {pos.connected && (
                  <circle
                    cx={pos.width}
                    cy={pos.height / 2}
                    r="4"
                    fill={isFocused ? 'var(--accent-strong)' : abnormal ? 'var(--bad)' : 'var(--surface-4)'}
                    stroke="var(--surface-0)"
                    strokeWidth="1.5"
                  />
                )}
              </g>
            )
          })}

          {/* Layer 4: Intranet Client Cards */}
          {layout.orderedClients.map((item) => {
            const node = nodeMap.get(item.id)
            const pos = layout.clientCoords.get(item.id)
            if (!node || !pos) return null
            const abnormal = item.abnormal
            const offline = isOfflineNode(node)
            const online = !node.disabled && heartbeatOnline(node, refNow)
            const dotColor = node.disabled
              ? 'var(--text-muted)'
              : node.error
                ? 'var(--bad)'
                : abnormal
                  ? 'var(--warn)'
                  : offline
                    ? 'var(--info)'
                    : online
                      ? 'var(--good)'
                      : 'var(--warn)'
            const isSelected = selection?.kind === 'node' && selection.nodeId === node.id
            const isFocused = isSelected || activeNodeId === node.id || activeEdge?.clientId === node.id
            const muted = isNodeMuted(node.id)
            const routeCount = mappings.filter((m) => m.client_id === node.id).length
            const sub = abnormal
              ? attentionReasons(node, refNow)[0] || labels?.attention || '需关注'
              : offline
                ? `${labels?.standalone || '脱机独立'} · ${routeCount} ${labels?.mappingsUnit || '映射'}`
                : `${routeCount} · ${labels?.mappingsUnit || '映射'}`

            return (
              <g
                key={node.id}
                data-topo-interactive="true"
                role="button"
                tabIndex={0}
                aria-label={node.name}
                transform={`translate(${pos.x}, ${pos.y})`}
                opacity={muted ? 0.22 : 1}
                style={{ cursor: 'pointer', transition: 'opacity 140ms ease' }}
                onMouseEnter={() => setHoverNodeId(node.id)}
                onMouseLeave={() => setHoverNodeId('')}
                onFocus={(e) => {
                  if (e.currentTarget.matches(':focus-visible')) setHoverNodeId(node.id)
                }}
                onBlur={() => setHoverNodeId('')}
                onClick={() => toggleNodeSelection(node)}
                onDoubleClick={(e) => {
                  e.stopPropagation()
                  onInspectSelection?.(nodeSelection(node))
                }}
                onContextMenu={(e) => {
                  e.preventDefault()
                  e.stopPropagation()
                  openContextForTarget(e.clientX, e.clientY, nodeSelection(node))
                }}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    toggleNodeSelection(node)
                  } else if (e.key === 'ContextMenu' || (e.shiftKey && e.key === 'F10')) {
                    e.preventDefault()
                    const r = e.currentTarget.getBoundingClientRect()
                    openContextForTarget(Math.round(r.left + r.width / 2), Math.round(r.bottom + 4), nodeSelection(node))
                  }
                }}
              >
                <rect
                  width={pos.width}
                  height={pos.height}
                  rx="10"
                  fill={isSelected ? 'var(--surface-3)' : abnormal ? 'var(--bad-soft)' : isFocused ? 'var(--surface-3)' : 'var(--surface-1)'}
                  stroke={isSelected ? 'var(--accent)' : abnormal ? 'var(--bad-border)' : isFocused ? 'var(--accent-border)' : 'var(--line-subtle)'}
                  strokeWidth={isSelected ? 1.75 : isFocused || abnormal ? 1.25 : 1}
                />
                {/* Port hub dot */}
                {pos.connected && (
                  <circle
                    cx="0"
                    cy={pos.height / 2}
                    r="4"
                    fill={isFocused ? 'var(--accent-strong)' : abnormal ? 'var(--bad)' : 'var(--surface-4)'}
                    stroke="var(--surface-0)"
                    strokeWidth="1.5"
                  />
                )}
                <text
                  x="16"
                  y="22"
                  fill="var(--text-primary)"
                  fontSize="14"
                  fontWeight="600"
                >
                  {truncateVisualText(node.name, 27)}
                </text>
                <text
                  x="16"
                  y="40"
                  fill={abnormal ? 'var(--bad)' : 'var(--text-muted)'}
                  fontSize="12"
                >
                  {truncateVisualText(sub, 30)}
                </text>
                <circle cx={pos.width - 16} cy={pos.height / 2} r="4" fill={dotColor} />
              </g>
            )
          })}
        </g>
      </svg>
    </div>
  )
}
