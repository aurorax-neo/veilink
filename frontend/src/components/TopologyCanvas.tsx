import { useEffect, useMemo, useRef, useState } from 'react'
import { AlertTriangle, ArrowRight, ChevronDown, ChevronRight, Laptop, Server } from 'lucide-react'
import {
  attentionReasons,
  byNameAndId,
  effectiveServerTunnels,
  endpoint,
  heartbeatOnline,
  isOfflineNode,
  mappingLinked,
  nodeOperational,
  presence,
  serverNowMs,
  tunnelEntryLabel,
} from '../format'
import type { Mapping, MappingStatus, Node, PageId } from '../types'
import { Badge } from './ui/Badge'
import { InspectorDrawer } from './ui/Overlays'

export interface TopologySelection {
  kind: 'node' | 'edge'
  nodeId?: string
  serverId?: string
  clientId?: string
  label: string
}

interface Props {
  nodes: Node[]
  mappings: Mapping[]
  statuses: Record<string, MappingStatus>
  now?: number
  selection: TopologySelection | null
  onSelect: (next: TopologySelection | null) => void
  onNavigate: (page: PageId, opts?: { inspect?: string }) => void
}

interface PlacedEdge {
  key: string
  serverId: string
  clientId: string
  serverName: string
  clientName: string
  count: number
  linked: number
  offlineReady: number
  enabled: number
  abnormal: boolean
  d: string
  startX: number
  startY: number
  endX: number
  endY: number
  pillX: number
  pillY: number
  pillW: number
  pillH: number
  label: string
}

function cubicBezierPoint(
  p0x: number,
  p0y: number,
  p1x: number,
  p1y: number,
  p2x: number,
  p2y: number,
  p3x: number,
  p3y: number,
  t: number,
): { x: number; y: number } {
  const u = 1 - t
  const tt = t * t
  const uu = u * u
  const uuu = uu * u
  const ttt = tt * t
  return {
    x: uuu * p0x + 3 * uu * t * p1x + 3 * u * tt * p2x + ttt * p3x,
    y: uuu * p0y + 3 * uu * t * p1y + 3 * u * tt * p2y + ttt * p3y,
  }
}

export function TopologyCanvas({ nodes, mappings, statuses, now, selection, onSelect, onNavigate }: Props) {
  const refNow = Math.max(now ?? 0, serverNowMs())
  const wrapRef = useRef<HTMLDivElement>(null)
  const [hoverNodeId, setHoverNodeId] = useState<string>('')
  const [hoverEdgeKey, setHoverEdgeKey] = useState<string>('')
  const [canvasWidth, setCanvasWidth] = useState<number>(820)
  const [expandHealthyServers, setExpandHealthyServers] = useState(false)
  const [expandHealthyClients, setExpandHealthyClients] = useState(false)
  const [mobileHealthyOpen, setMobileHealthyOpen] = useState(true)
  const [mobileInspectId, setMobileInspectId] = useState<string>('')
  const pushedMobileSheetRef = useRef(false)
  const [isMobile, setIsMobile] = useState(() =>
    typeof window !== 'undefined' ? window.innerWidth <= 768 : false,
  )

  const openMobileInspect = (id: string) => {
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
      window.history.replaceState({ ...(window.history.state || {}), veilinkTopoSheet: null }, '')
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
    const el = wrapRef.current
    if (!el || isMobile) return
    const sync = () => {
      const w = el.clientWidth - 28
      if (w > 0) setCanvasWidth(Math.max(460, Math.min(1620, Math.round(w))))
    }
    sync()
    if (typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(sync)
    ro.observe(el)
    return () => ro.disconnect()
  }, [isMobile])

  const isAbnormal = (n: Node) => Boolean(n.error) || attentionReasons(n, refNow).length > 0

  const allServers = useMemo(
    () =>
      nodes
        .filter((n) => n.role === 'server' && !n.revoked)
        .sort((a, b) => Number(isAbnormal(b)) - Number(isAbnormal(a)) || byNameAndId(a, b)),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [nodes, refNow],
  )
  const allClients = useMemo(
    () =>
      nodes
        .filter((n) => n.role === 'client' && !n.revoked)
        .sort((a, b) => Number(isAbnormal(b)) - Number(isAbnormal(a)) || byNameAndId(a, b)),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [nodes, refNow],
  )

  const abnormalServers = useMemo(() => allServers.filter((n) => isAbnormal(n)), [allServers, refNow])
  const healthyServers = useMemo(() => allServers.filter((n) => !isAbnormal(n)), [allServers, refNow])
  const abnormalClients = useMemo(() => allClients.filter((n) => isAbnormal(n)), [allClients, refNow])
  const healthyClients = useMemo(() => allClients.filter((n) => !isAbnormal(n)), [allClients, refNow])

  const collapseServers = !expandHealthyServers && healthyServers.length > 8
  const collapseClients = !expandHealthyClients && healthyClients.length > 8

  const servers = useMemo(
    () => (collapseServers ? abnormalServers : allServers),
    [abnormalServers, allServers, collapseServers],
  )
  const clients = useMemo(
    () => (collapseClients ? abnormalClients : allClients),
    [abnormalClients, allClients, collapseClients],
  )

  const pairList = useMemo(() => {
    const nodeMap = new Map(nodes.map((n) => [n.id, n]))
    const map = new Map<
      string,
      {
        key: string
        serverId: string
        clientId: string
        serverName: string
        clientName: string
        count: number
        linked: number
        offlineReady: number
        enabled: number
      }
    >()
    for (const m of mappings) {
      const srv = nodeMap.get(m.server_id)
      const cli = nodeMap.get(m.client_id)
      if (!srv || !cli || srv.revoked || cli.revoked) continue
      const key = `${m.server_id}->${m.client_id}`
      const cur = map.get(key) || {
        key,
        serverId: m.server_id,
        clientId: m.client_id,
        serverName: srv.name,
        clientName: cli.name,
        count: 0,
        linked: 0,
        offlineReady: 0,
        enabled: 0,
      }
      cur.count += 1
      if (m.enabled) {
        cur.enabled += 1
        const st = statuses[m.id]
        if (mappingLinked(st)) {
          cur.linked += 1
        } else if (isOfflineNode(srv) && isOfflineNode(cli) && nodeOperational(srv, refNow) && nodeOperational(cli, refNow)) {
          cur.offlineReady += 1
        }
      }
      map.set(key, cur)
    }
    return [...map.values()]
  }, [mappings, nodes, statuses, refNow])

  // True 1:1 pixel geometry — centers server/client columns with a bounded routing corridor on wide screens
  const nodeW = Math.min(244, Math.max(162, Math.round(canvasWidth * 0.24)))
  const nodeH = 38
  const rowGap = 54
  const headerH = 22
  const padTop = 10 + headerH
  const padBottom = 14
  const padX = 12
  const serverRowCount = servers.length + (collapseServers ? 1 : 0)
  const clientRowCount = clients.length + (collapseClients ? 1 : 0)
  const rows = Math.max(serverRowCount, clientRowCount, 1)
  const height = rows * rowGap + padTop + padBottom
  const width = canvasWidth

  const rawAvailCorridor = width - padX * 2 - nodeW * 2
  const maxCorridor = Math.min(320, Math.max(210, 200 + Math.min(pairList.length, 8) * 12))
  const corridorW = Math.max(112, Math.min(rawAvailCorridor, maxCorridor))
  const graphW = nodeW * 2 + corridorW
  const leftX = Math.max(padX, Math.round((width - graphW) / 2))
  const rightX = leftX + nodeW + corridorW
  const serverPortX = leftX + nodeW
  const clientPortX = rightX
  const maxNameChars = Math.max(13, Math.floor((nodeW - 40) / 7.4))
  const maxSubChars = Math.max(17, Math.floor((nodeW - 36) / 6.1))

  const calcY = (idx: number, total: number) => {
    const span = height - padTop - padBottom
    const step = span / Math.max(total, 1)
    return Math.round(padTop + step * idx + step / 2)
  }

  const serverCoords = new Map(servers.map((s, i) => [s.id, { x: serverPortX, y: calcY(i, serverRowCount), idx: i }]))
  const clientCoords = new Map(clients.map((c, i) => [c.id, { x: clientPortX, y: calcY(i, clientRowCount), idx: i }]))
  const spanX = Math.max(112, clientPortX - serverPortX)
  const ctrlOffset = Math.round(spanX * 0.52)

  const placedEdges = useMemo<PlacedEdge[]>(() => {
    const serverGroups = new Map<string, typeof pairList>()
    const clientGroups = new Map<string, typeof pairList>()
    for (const edge of pairList) {
      if (!serverCoords.has(edge.serverId) || !clientCoords.has(edge.clientId)) continue
      const sg = serverGroups.get(edge.serverId) || []
      sg.push(edge)
      serverGroups.set(edge.serverId, sg)
      const cg = clientGroups.get(edge.clientId) || []
      cg.push(edge)
      clientGroups.set(edge.clientId, cg)
    }

    const raw = pairList
      .map((edge) => {
        const from = serverCoords.get(edge.serverId)
        const to = clientCoords.get(edge.clientId)
        if (!from || !to) return null
        const srvDeg = serverGroups.get(edge.serverId)?.length ?? 1
        const cliDeg = clientGroups.get(edge.clientId)?.length ?? 1
        const preferredT = srvDeg > 1 && cliDeg === 1 ? 0.62 : cliDeg > 1 && srvDeg === 1 ? 0.38 : 0.5
        const ready = edge.linked + edge.offlineReady
        const abnormal = edge.enabled > 0 && ready < edge.enabled
        const label = `${ready}/${edge.count}`
        const pillW = Math.max(44, label.length * 7 + 20)
        const pillH = 20
        const p0x = from.x
        const p0y = from.y
        const p1x = from.x + ctrlOffset
        const p1y = p0y
        const p2x = to.x - ctrlOffset
        const p2y = to.y
        const p3x = to.x
        const p3y = p2y
        const d = `M ${p0x} ${p0y} C ${p1x} ${p1y}, ${p2x} ${p2y}, ${p3x} ${p3y}`
        const samples: Array<{ x: number; y: number }> = []
        for (let i = 1; i <= 27; i += 1) {
          samples.push(cubicBezierPoint(p0x, p0y, p1x, p1y, p2x, p2y, p3x, p3y, i / 28))
        }
        return {
          ...edge,
          abnormal,
          label,
          pillW,
          pillH,
          d,
          p0x,
          p0y,
          p1x,
          p1y,
          p2x,
          p2y,
          p3x,
          p3y,
          preferredT,
          samples,
          sortY: (p0y + p3y) / 2,
          slope: Math.abs(p3y - p0y),
        }
      })
      .filter((x): x is NonNullable<typeof x> => x !== null)
      .sort((a, b) => a.slope - b.slope || a.sortY - b.sortY)

    const placedBoxes: Array<{ x: number; y: number; w: number; h: number }> = []
    const padGapX = 10
    const padGapY = 8
    const baseCandidates = [0.5, 0.62, 0.38, 0.44, 0.56, 0.32, 0.68, 0.26, 0.74]
    const minPillX = serverPortX + 34
    const maxPillX = clientPortX - 34
    const minPillY = padTop + 4
    const maxPillY = height - 12

    const overlapArea = (cx: number, cy: number, w: number, h: number) => {
      let area = 0
      const hw = w / 2 + padGapX / 2
      const hh = h / 2 + padGapY / 2
      for (const b of placedBoxes) {
        const dx = hw + b.w / 2 + padGapX / 2 - Math.abs(cx - b.x)
        const dy = hh + b.h / 2 + padGapY / 2 - Math.abs(cy - b.y)
        if (dx > 0 && dy > 0) area += dx * dy
      }
      return area
    }

    const crossingPenalty = (selfKey: string, cx: number, cy: number, w: number, h: number) => {
      let penalty = 0
      const hw = w / 2 + 7
      const hh = h / 2 + 6
      for (const other of raw) {
        if (other.key === selfKey) continue
        for (const pt of other.samples) {
          const dx = hw - Math.abs(cx - pt.x)
          const dy = hh - Math.abs(cy - pt.y)
          if (dx > 0 && dy > 0) {
            penalty += 120 + dx * dy
          }
        }
      }
      return penalty
    }

    return raw.map((item) => {
      let chosenX = Math.round((item.p0x + item.p3x) / 2)
      let chosenY = Math.round((item.p0y + item.p3y) / 2)
      let bestScore = Number.POSITIVE_INFINITY
      let bestOverlap = Number.POSITIVE_INFINITY

      const tCandidates = [item.preferredT, ...baseCandidates.filter((t) => t !== item.preferredT)]
      for (const t of tCandidates) {
        const pt = cubicBezierPoint(
          item.p0x,
          item.p0y,
          item.p1x,
          item.p1y,
          item.p2x,
          item.p2y,
          item.p3x,
          item.p3y,
          t,
        )
        const cx = Math.round(Math.min(maxPillX, Math.max(minPillX, pt.x)))
        const cy = Math.round(Math.min(maxPillY, Math.max(minPillY, pt.y)))
        const ov = overlapArea(cx, cy, item.pillW, item.pillH)
        const cross = crossingPenalty(item.key, cx, cy, item.pillW, item.pillH)
        const score = ov * 1000 + cross + Math.abs(t - item.preferredT) * 45
        if (score < bestScore) {
          bestScore = score
          bestOverlap = ov
          chosenX = cx
          chosenY = cy
        }
      }

      if (bestOverlap > 0) {
        for (const dy of [-24, 24, -48, 48, -14, 14]) {
          const ny = Math.round(Math.min(maxPillY, Math.max(minPillY, chosenY + dy)))
          if (overlapArea(chosenX, ny, item.pillW, item.pillH) === 0) {
            chosenY = ny
            break
          }
        }
      }

      placedBoxes.push({ x: chosenX, y: chosenY, w: item.pillW, h: item.pillH })
      return {
        key: item.key,
        serverId: item.serverId,
        clientId: item.clientId,
        serverName: item.serverName,
        clientName: item.clientName,
        count: item.count,
        linked: item.linked,
        offlineReady: item.offlineReady,
        enabled: item.enabled,
        abnormal: item.abnormal,
        d: item.d,
        startX: item.p0x,
        startY: item.p0y,
        endX: item.p3x,
        endY: item.p3y,
        pillX: chosenX,
        pillY: chosenY,
        pillW: item.pillW,
        pillH: item.pillH,
        label: item.label,
      }
    })
  }, [pairList, servers, clients, serverPortX, clientPortX, ctrlOffset, height, serverRowCount, clientRowCount])

  const selectedEdgeKey = selection?.kind === 'edge' && selection.serverId && selection.clientId ? `${selection.serverId}->${selection.clientId}` : ''
  const selectedNodeId = selection?.kind === 'node' ? selection.nodeId || '' : ''
  const focusEdgeKey = hoverEdgeKey || selectedEdgeKey
  const focusNodeId = hoverNodeId || selectedNodeId

  const activeEdge = placedEdges.find((e) => e.key === focusEdgeKey) || null
  const isEdgeHighlighted = (edge: PlacedEdge) => {
    if (focusEdgeKey) return edge.key === focusEdgeKey
    if (focusNodeId) return edge.serverId === focusNodeId || edge.clientId === focusNodeId
    return false
  }
  const isEdgeMuted = (edge: PlacedEdge) => {
    if (focusEdgeKey) return edge.key !== focusEdgeKey
    if (focusNodeId) return edge.serverId !== focusNodeId && edge.clientId !== focusNodeId
    return false
  }
  const isNodeMuted = (nodeId: string) => {
    if (focusEdgeKey && activeEdge) return nodeId !== activeEdge.serverId && nodeId !== activeEdge.clientId
    if (!focusNodeId) return false
    if (nodeId === focusNodeId) return false
    return !placedEdges.some(
      (e) =>
        (e.serverId === focusNodeId && e.clientId === nodeId) ||
        (e.clientId === focusNodeId && e.serverId === nodeId),
    )
  }

  const toggleNodeSelection = (node: Node) => {
    if (selection?.kind === 'node' && selection.nodeId === node.id) {
      onSelect(null)
    } else {
      onSelect({ kind: 'node', nodeId: node.id, label: node.name })
    }
  }

  const toggleEdgeSelection = (edge: PlacedEdge) => {
    if (selection?.kind === 'edge' && selection.serverId === edge.serverId && selection.clientId === edge.clientId) {
      onSelect(null)
    } else {
      onSelect({
        kind: 'edge',
        serverId: edge.serverId,
        clientId: edge.clientId,
        label: `${edge.serverName} → ${edge.clientName}`,
      })
    }
  }

  // Mobile (<769px): collapsible node list with abnormal nodes pinned + read-only BottomSheet
  if (isMobile) {
    const abnormalNodes = [...abnormalServers, ...abnormalClients]
    const healthyNodes = [...healthyServers, ...healthyClients]
    const inspectedNode = nodes.find((n) => n.id === mobileInspectId) || null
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
                onClick={() => openMobileInspect(node.id)}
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
                <span>正常节点 ({healthyNodes.length})</span>
                {mobileHealthyOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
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
                      onClick={() => openMobileInspect(node.id)}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                        {node.role === 'server' ? <Server size={15} style={{ color: 'var(--text-muted)', flexShrink: 0 }} /> : <Laptop size={15} style={{ color: 'var(--text-muted)', flexShrink: 0 }} />}
                        <div style={{ minWidth: 0 }}>
                          <div className="cell-primary-truncate" style={{ maxWidth: '52vw' }}>{node.name}</div>
                          <div className="cell-sub tabular">{linkCount} 条链路</div>
                        </div>
                      </div>
                      <Badge text={st.text} tone={st.tone} dot />
                    </button>
                  )
                })}
            </div>
          )}
        </div>

        <InspectorDrawer
          open={!!inspectedNode}
          onClose={closeMobileInspect}
          kicker={inspectedNode?.role === 'server' ? '公网网关' : '内网节点'}
          title={inspectedNode?.name || ''}
          footer={
            inspectedNode ? (
              <button
                type="button"
                className="btn btn-primary"
                style={{ width: '100%' }}
                onClick={() => {
                  const target = inspectedNode
                  closeMobileInspect()
                  onNavigate(target.role === 'server' ? 'servers' : 'clients', { inspect: target.id })
                }}
              >
                <span>前往节点详情</span>
                <ArrowRight size={14} className="rtl-flip" />
              </button>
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
                  <Badge text={`${p.linked + p.offlineReady}/${p.count} 就绪`} tone={p.linked + p.offlineReady >= p.enabled && p.enabled > 0 ? 'good' : 'warn'} />
                </div>
              ))}
            </div>
          )}
        </InspectorDrawer>
      </>
    )
  }

  return (
    <div ref={wrapRef} className="topology-canvas-wrap">
      <svg
        className="topology-svg"
        width={width}
        height={height}
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label="反向隧道拓扑"
      >
        <defs>
          <linearGradient id="edgeLinked" gradientUnits="userSpaceOnUse" x1={serverPortX} y1="0" x2={clientPortX} y2="0">
            <stop offset="0%" stopColor="var(--accent)" />
            <stop offset="100%" stopColor="var(--accent-strong)" />
          </linearGradient>
          <linearGradient id="edgePending" gradientUnits="userSpaceOnUse" x1={serverPortX} y1="0" x2={clientPortX} y2="0">
            <stop offset="0%" stopColor="var(--warn)" />
            <stop offset="100%" stopColor="var(--bad)" />
          </linearGradient>
          <pattern id="topoGridDots" width="18" height="18" patternUnits="userSpaceOnUse">
            <circle cx="9" cy="9" r="0.8" fill="var(--line-strong)" fillOpacity="0.32" />
          </pattern>
        </defs>

        <rect
          x={Math.max(4, leftX - 18)}
          y={4}
          width={Math.min(width - 8, graphW + 36)}
          height={height - 8}
          rx="12"
          fill="url(#topoGridDots)"
          opacity="0.5"
        />
        <text x={leftX + 4} y={17} fill="var(--text-muted)" fontSize="12" fontWeight="500">
          公网网关 ({allServers.length})
        </text>
        <text x={rightX + nodeW - 4} y={17} textAnchor="end" fill="var(--text-muted)" fontSize="12" fontWeight="500">
          内网节点 ({allClients.length})
        </text>

        {/* Layer 1: Edge Curves — restrained neutral for healthy paths, accent on focus, semantic red/amber for anomalies */}
        <g className="topology-edges">
          {placedEdges.map((edge) => {
            const activeLink = edge.linked > 0 && !edge.abnormal
            const highlighted = isEdgeHighlighted(edge)
            const muted = isEdgeMuted(edge)
            const stroke = edge.abnormal
              ? 'url(#edgePending)'
              : highlighted
                ? 'url(#edgeLinked)'
                : 'var(--line-strong)'
            return (
              <g
                key={edge.key}
                opacity={muted ? 0.25 : highlighted || edge.abnormal ? 1 : 0.85}
                style={{ transition: 'opacity 140ms ease', cursor: 'pointer' }}
                onMouseEnter={() => setHoverEdgeKey(edge.key)}
                onMouseLeave={() => setHoverEdgeKey('')}
                onClick={() => toggleEdgeSelection(edge)}
              >
                <path d={edge.d} fill="none" stroke="transparent" strokeWidth={14} />
                {(highlighted || edge.abnormal) && (
                  <path
                    d={edge.d}
                    fill="none"
                    stroke={stroke}
                    strokeWidth={highlighted ? 6 : 4.5}
                    strokeOpacity={0.18}
                    strokeLinecap="round"
                  />
                )}
                <path
                  d={edge.d}
                  fill="none"
                  stroke={stroke}
                  strokeWidth={highlighted ? 2.4 : edge.abnormal ? 2 : activeLink ? 1.65 : 1.35}
                  strokeDasharray={activeLink || edge.offlineReady > 0 ? undefined : '4 4'}
                  strokeLinecap="round"
                />
              </g>
            )
          })}
        </g>

        {/* Layer 2: Collision-Free Edge Count Pills */}
        <g className="topology-pills">
          {placedEdges.map((edge) => {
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
                role="button"
                tabIndex={0}
                aria-label={`${edge.serverName} → ${edge.clientName}`}
                transform={`translate(${edge.pillX}, ${edge.pillY})`}
                opacity={muted ? 0.32 : 1}
                style={{ transition: 'opacity 140ms ease', cursor: 'pointer' }}
                onMouseEnter={() => setHoverEdgeKey(edge.key)}
                onMouseLeave={() => setHoverEdgeKey('')}
                onClick={() => toggleEdgeSelection(edge)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    toggleEdgeSelection(edge)
                  }
                }}
              >
                <title>{`${edge.serverName} → ${edge.clientName}：${edge.label} 条已就绪（点击筛选）`}</title>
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
                  y="3.5"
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

        {/* Layer 3: Server Gateway Nodes */}
        {servers.map((node) => {
          const pos = serverCoords.get(node.id)!
          const abnormal = isAbnormal(node)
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
          const isFocused = focusNodeId === node.id || activeEdge?.serverId === node.id
          const muted = isNodeMuted(node.id)
          const activeEntries = effectiveServerTunnels(node).filter((e) => e.enabled)
          const sub = abnormal
            ? `! ${attentionReasons(node, refNow)[0] || '异常'}`
            : activeEntries.length > 1
              ? `${activeEntries.length} 协议 · ${node.address || endpoint(node.address, node.port)}`
              : node.address
                ? endpoint(node.address, node.port)
                : ''
          const hoverTip =
            activeEntries.length > 1
              ? `${node.name}（${activeEntries.map((e) => tunnelEntryLabel(e, node.port)).join(' / ')}）`
              : sub
                ? `${node.name} (${sub})`
                : node.name
          return (
            <g
              key={node.id}
              role="button"
              tabIndex={0}
              aria-label={node.name}
              transform={`translate(${leftX}, ${Math.round(pos.y - nodeH / 2)})`}
              opacity={muted ? 0.3 : 1}
              style={{ cursor: 'pointer', transition: 'opacity 140ms ease' }}
              onMouseEnter={() => setHoverNodeId(node.id)}
              onMouseLeave={() => setHoverNodeId('')}
              onClick={() => toggleNodeSelection(node)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault()
                  toggleNodeSelection(node)
                }
              }}
            >
              <title>{hoverTip}</title>
              <rect
                width={nodeW}
                height={nodeH}
                rx="8"
                fill={abnormal ? 'var(--bad-soft)' : isFocused ? 'var(--surface-3)' : 'var(--surface-1)'}
                stroke={abnormal ? 'var(--bad-border)' : isFocused ? 'var(--accent-border)' : 'var(--line-subtle)'}
                strokeWidth={isFocused || abnormal ? '1.25' : '1'}
              />
              <circle cx="13" cy={nodeH / 2} r="3.5" fill={dotColor} />
              <text x="23" y={sub ? 15.5 : 23} fill="var(--text-primary)" fontSize="12" fontWeight="500">
                {node.name.length > maxNameChars ? `${node.name.slice(0, maxNameChars - 1)}…` : node.name}
              </text>
              {sub && (
                <text
                  x="23"
                  y="29.5"
                  fill={abnormal ? 'var(--bad)' : 'var(--text-muted)'}
                  fontSize="12"
                  fontFamily={abnormal ? 'var(--font-sans)' : 'var(--font-mono)'}
                >
                  {sub.length > maxSubChars ? `${sub.slice(0, maxSubChars - 1)}…` : sub}
                </text>
              )}
            </g>
          )
        })}

        {collapseServers && (
          <g
            transform={`translate(${leftX}, ${Math.round(calcY(servers.length, serverRowCount) - nodeH / 2)})`}
            style={{ cursor: 'pointer' }}
            onClick={() => setExpandHealthyServers(true)}
          >
            <rect width={nodeW} height={nodeH} rx="8" fill="var(--surface-3)" stroke="var(--line-subtle)" strokeDasharray="4 3" />
            <text x={nodeW / 2} y={nodeH / 2 + 4} textAnchor="middle" fill="var(--text-secondary)" fontSize="12" fontWeight="500">
              正常网关 {healthyServers.length} 台 · 展开
            </text>
          </g>
        )}

        {/* Layer 4: Client Nodes */}
        {clients.map((node) => {
          const pos = clientCoords.get(node.id)!
          const abnormal = isAbnormal(node)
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
          const isFocused = focusNodeId === node.id || activeEdge?.clientId === node.id
          const muted = isNodeMuted(node.id)
          const routeCount = mappings.filter((m) => m.client_id === node.id).length
          const sub = abnormal ? `! ${attentionReasons(node, refNow)[0] || '异常'}` : `${routeCount} 映射`
          return (
            <g
              key={node.id}
              role="button"
              tabIndex={0}
              aria-label={node.name}
              transform={`translate(${rightX}, ${Math.round(pos.y - nodeH / 2)})`}
              opacity={muted ? 0.3 : 1}
              style={{ cursor: 'pointer', transition: 'opacity 140ms ease' }}
              onMouseEnter={() => setHoverNodeId(node.id)}
              onMouseLeave={() => setHoverNodeId('')}
              onClick={() => toggleNodeSelection(node)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault()
                  toggleNodeSelection(node)
                }
              }}
            >
              <title>{`${node.name} (${routeCount} 映射，点击筛选)`}</title>
              <rect
                width={nodeW}
                height={nodeH}
                rx="8"
                fill={abnormal ? 'var(--bad-soft)' : isFocused ? 'var(--surface-3)' : 'var(--surface-1)'}
                stroke={abnormal ? 'var(--bad-border)' : isFocused ? 'var(--accent-border)' : 'var(--line-subtle)'}
                strokeWidth={isFocused || abnormal ? '1.25' : '1'}
              />
              <text x="14" y="15.5" fill="var(--text-primary)" fontSize="12" fontWeight="500">
                {node.name.length > maxNameChars ? `${node.name.slice(0, maxNameChars - 1)}…` : node.name}
              </text>
              <text
                x="14"
                y="29.5"
                fill={abnormal ? 'var(--bad)' : 'var(--text-muted)'}
                fontSize="12"
                fontFamily={abnormal ? 'var(--font-sans)' : 'var(--font-mono)'}
              >
                {sub.length > maxSubChars ? `${sub.slice(0, maxSubChars - 1)}…` : sub}
              </text>
              <circle cx={nodeW - 13} cy={nodeH / 2} r="3.5" fill={dotColor} />
            </g>
          )
        })}

        {collapseClients && (
          <g
            transform={`translate(${rightX}, ${Math.round(calcY(clients.length, clientRowCount) - nodeH / 2)})`}
            style={{ cursor: 'pointer' }}
            onClick={() => setExpandHealthyClients(true)}
          >
            <rect width={nodeW} height={nodeH} rx="8" fill="var(--surface-3)" stroke="var(--line-subtle)" strokeDasharray="4 3" />
            <text x={nodeW / 2} y={nodeH / 2 + 4} textAnchor="middle" fill="var(--text-secondary)" fontSize="12" fontWeight="500">
              正常节点 {healthyClients.length} 台 · 展开
            </text>
          </g>
        )}

        {/* Layer 5: Deduplicated Node Port Hubs */}
        <g className="topology-ports" pointerEvents="none">
          {(() => {
            const portPoints = new Map<string, { x: number; y: number; abnormal: boolean; highlighted: boolean; anyVisible: boolean }>()
            const touch = (x: number, y: number, edge: PlacedEdge) => {
              const k = `${x},${y}`
              const prev = portPoints.get(k)
              const highlighted = isEdgeHighlighted(edge)
              const visible = !isEdgeMuted(edge)
              if (!prev) {
                portPoints.set(k, { x, y, abnormal: edge.abnormal, highlighted, anyVisible: visible })
              } else {
                prev.abnormal = prev.abnormal || edge.abnormal
                prev.highlighted = prev.highlighted || highlighted
                prev.anyVisible = prev.anyVisible || visible
              }
            }
            for (const edge of placedEdges) {
              touch(edge.startX, edge.startY, edge)
              touch(edge.endX, edge.endY, edge)
            }
            return [...portPoints.entries()].map(([k, p]) => {
              const color = p.abnormal ? 'var(--bad)' : p.highlighted ? 'var(--accent-strong)' : 'var(--text-muted)'
              return (
                <g key={`port-${k}`} opacity={p.anyVisible ? 1 : 0.3} style={{ transition: 'opacity 140ms ease' }}>
                  <circle cx={p.x} cy={p.y} r={p.highlighted ? 4.2 : 3.4} fill="var(--surface-2)" stroke={color} strokeWidth="1.5" />
                  <circle cx={p.x} cy={p.y} r={p.highlighted ? 1.8 : 1.4} fill={color} />
                </g>
              )
            })
          })()}
        </g>
      </svg>
    </div>
  )
}
