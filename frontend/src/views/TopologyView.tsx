import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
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
  effectiveIngressId,
  effectiveMappingHops,
  effectiveServerTunnels,
  endpoint,
  formatBytes,
  hasActiveTextSelection,
  heartbeatOnline,
  isOfflineNode,
  mappingApplyFailed,
  mappingHasHopEdge,
  mappingLinked,
  mappingNodeChain,
  mappingRouteMode,
  mappingUpgradeRequired,
  nodeHasInbound,
  nodeMatchesProtocol,
  nodeName,
  nodeRouteBreakdown,
  presence,
  revisionState,
  serverNowMs,
  tunnelCompactBadges,
  type Tone,
} from '../format'
import { buildTopologyLayout, computeFitTransform } from '../lib/topologyLayout'
import { askNodes, nodeBaseline, nodeChanged, registerPageRefresh, waitForReports } from '../pageRefresh'
import type { Mapping, MappingHopStatus, Node } from '../types'
import {
  TopologyCanvas,
  type TopologyContextMenuRequest,
  type TopologySelection,
  type TopologyZoomCommand,
} from '../components/TopologyCanvas'
import { Alert, Badge, EmptyState, Tooltip } from '../components/ui/Badge'
import { PageHeaderActions, SearchInput, Segmented, Select } from '../components/ui/Controls'
import { DetailModal } from '../components/ui/Overlays'
import { SkeletonTopology } from '../components/ui/Skeleton'

type TopoStatusFilter = 'all' | 'abnormal' | 'ready'

// Reference exports to keep layout helpers statically verified with TopologyView
void buildTopologyLayout
void computeFitTransform

function selectionToInspectId(sel: TopologySelection | null): string {
  if (!sel) return ''
  if (sel.kind === 'node' && sel.nodeId) return sel.nodeId
  if (sel.kind === 'edge' && sel.serverId && sel.clientId) return `edge:${sel.serverId}->${sel.clientId}`
  return ''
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
    inspectId,
    setInspectId,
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
  const [contextMenu, setContextMenu] = useState<TopologyContextMenuRequest | null>(null)
  const [menuPos, setMenuPos] = useState<{ left: number; top: number } | null>(null)
  const menuRef = useRef<HTMLDivElement>(null)
  const [scale, setScale] = useState(1)
  const [zoomCmd, setZoomCmd] = useState<TopologyZoomCommand | null>(null)
  const cmdSeqRef = useRef(0)

  const closeContextMenu = useCallback(() => {
    setContextMenu(null)
    setMenuPos(null)
  }, [])

  const protocolOptions = useMemo(
    () => [
      { value: '', label: dict.topology.allProtocols },
      { value: 'reality', label: 'REALITY' },
      { value: 'hysteria2', label: 'Hysteria2' },
      { value: 'tsubasa', label: 'Tsubasa' },
      { value: 'xhttp', label: 'XHTTP' },
      { value: 'tls', label: 'TLS' },
      { value: 'vless', label: 'VLESS' },
    ],
    [dict.topology.allProtocols],
  )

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

  const isNodeAbnormal = useCallback(
    (node: Node) => {
      if (node.disabled || node.revoked) return false
      if (node.error || attentionReasons(node, renderNow).length > 0) return true
      if (!isOfflineNode(node) && !heartbeatOnline(node, renderNow)) return true
      return false
    },
    [renderNow],
  )

  const trafficByMapping = useMemo(() => new Map(traffic.map((t) => [t.mapping_id, t])), [traffic])

  const filteredData = useMemo(() => {
    const q = query.trim().toLowerCase()
    const activeNodes = nodes.filter((n) => !n.revoked)

    const statusEligible = activeNodes.filter((n) => {
      if (statusFilter === 'abnormal' && !isNodeAbnormal(n)) return false
      if (statusFilter === 'ready' && isNodeAbnormal(n)) return false
      return true
    })
    const statusEligibleIds = new Set(statusEligible.map((n) => n.id))

    let eligibleIds: Set<string>
    if (!protocolFilter) {
      eligibleIds = statusEligibleIds
    } else {
      const protoIds = new Set(
        statusEligible.filter((n) => nodeMatchesProtocol(n, protocolFilter)).map((n) => n.id),
      )
      eligibleIds = new Set(protoIds)
      for (const m of mappings) {
        const chain = mappingNodeChain(m)
        if (chain.some((id) => protoIds.has(id))) {
          for (const id of chain) {
            if (statusEligibleIds.has(id)) eligibleIds.add(id)
          }
        }
      }
    }

    let keepIds: Set<string>
    if (!q) {
      keepIds = eligibleIds
    } else {
      keepIds = new Set<string>()
      for (const n of statusEligible) {
        if (!eligibleIds.has(n.id)) continue
        if ([n.name, n.id, n.address].join(' ').toLowerCase().includes(q)) {
          keepIds.add(n.id)
        }
      }
      const seedIds = new Set(keepIds)
      for (const m of mappings) {
        const chain = mappingNodeChain(m)
        const nameHit = m.name.toLowerCase().includes(q)
        const nodeHit = chain.some((id) => seedIds.has(id))
        if (nameHit || nodeHit) {
          for (const id of chain) {
            if (eligibleIds.has(id)) keepIds.add(id)
          }
        }
      }
    }

    const finalNodes = activeNodes.filter((n) => keepIds.has(n.id))
    const finalMappings = mappings.filter((m) => {
      const chain = mappingNodeChain(m)
      for (let i = 0; i < chain.length - 1; i++) {
        if (keepIds.has(chain[i]) && keepIds.has(chain[i + 1])) return true
      }
      return false
    })
    return { nodes: finalNodes, mappings: finalMappings }
  }, [nodes, mappings, query, statusFilter, protocolFilter, isNodeAbnormal])

  const inspectedSelection = useMemo<TopologySelection | null>(() => {
    const raw = inspectId.trim()
    if (!raw) return null
    if (raw.startsWith('edge:')) {
      const [fromId, toId] = raw.slice(5).split('->')
      if (!fromId || !toId) return null
      const fromNode = nodes.find((n) => !n.revoked && n.id === fromId)
      const toNode = nodes.find((n) => !n.revoked && n.id === toId)
      const hasEdge = mappings.some((m) => mappingHasHopEdge(m, fromId, toId))
      if (!fromNode || !toNode || !hasEdge) return null
      return {
        kind: 'edge',
        serverId: fromId,
        clientId: toId,
        label: `${fromNode.name} → ${toNode.name}`,
      }
    }
    const found = nodes.find((n) => !n.revoked && n.id === raw)
    if (!found) return null
    return { kind: 'node', nodeId: found.id, label: found.name }
  }, [inspectId, nodes, mappings])

  // Keep canvas selection aligned with deep-linked or history-driven ?inspect=...
  useEffect(() => {
    if (!inspectedSelection) return
    setSelection((prev) => {
      if (selectionToInspectId(prev) === selectionToInspectId(inspectedSelection)) return prev
      return inspectedSelection
    })
  }, [inspectedSelection])

  // Clear stale URL ?inspect=... if referenced node/edge no longer exists after load
  useEffect(() => {
    if (loaded && inspectId && !inspectedSelection) {
      setInspectId('')
    }
  }, [loaded, inspectId, inspectedSelection, setInspectId])

  // Clear stale selection when active filters exclude the selected node or edge
  useEffect(() => {
    if (!loaded || !selection) return
    if (selection.kind === 'node') {
      if (!filteredData.nodes.some((n) => n.id === selection.nodeId)) {
        setSelection(null)
      }
    } else if (selection.kind === 'edge' && selection.serverId && selection.clientId) {
      if (!filteredData.mappings.some((m) => mappingHasHopEdge(m, selection.serverId!, selection.clientId!))) {
        setSelection(null)
      }
    }
  }, [loaded, selection, filteredData])

  const openSelectionDetail = useCallback(
    (target: TopologySelection) => {
      closeContextMenu()
      setSelection(target)
      const nextId = selectionToInspectId(target)
      if (nextId) setInspectId(nextId)
    },
    [closeContextMenu, setInspectId],
  )

  const closeDetail = useCallback(() => {
    if (inspectId) setInspectId('')
  }, [inspectId, setInspectId])

  const handleCanvasSelect = useCallback(
    (next: TopologySelection | null) => {
      closeContextMenu()
      setSelection(next)
      if (!next && inspectId) {
        setInspectId('')
      }
    },
    [closeContextMenu, inspectId, setInspectId],
  )

  const handleCanvasContextMenu = useCallback((req: TopologyContextMenuRequest) => {
    setContextMenu(req)
    setMenuPos({ left: req.x, top: req.y })
  }, [])

  // Clamp right-click context menu strictly inside viewport bounds
  useLayoutEffect(() => {
    if (!contextMenu || !menuRef.current) return
    const rect = menuRef.current.getBoundingClientRect()
    const pad = 8
    const left = Math.max(pad, Math.min(contextMenu.x, window.innerWidth - rect.width - pad))
    const top = Math.max(pad, Math.min(contextMenu.y, window.innerHeight - rect.height - pad))
    setMenuPos({ left, top })
  }, [contextMenu])

  // Dismiss right-click context menu on outside click, wheel, resize, or Esc (capture phase)
  useEffect(() => {
    if (!contextMenu) return
    const focusRaf = window.requestAnimationFrame(() => {
      menuRef.current?.querySelector<HTMLButtonElement>('[role="menuitem"]:not(:disabled)')?.focus()
    })
    const onPointerDown = (e: PointerEvent) => {
      if (menuRef.current?.contains(e.target as globalThis.Node)) return
      closeContextMenu()
    }
    const onWheel = () => closeContextMenu()
    const onResize = () => closeContextMenu()
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault()
        e.stopPropagation()
        e.stopImmediatePropagation()
        closeContextMenu()
        return
      }
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        const items = [...(menuRef.current?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not(:disabled)') || [])]
        if (!items.length) return
        e.preventDefault()
        const idx = items.indexOf(document.activeElement as HTMLButtonElement)
        const nextIdx =
          e.key === 'ArrowDown'
            ? (idx + 1 + items.length) % items.length
            : (idx <= 0 ? items.length - 1 : idx - 1)
        items[nextIdx]?.focus()
      }
    }
    window.addEventListener('pointerdown', onPointerDown, true)
    window.addEventListener('wheel', onWheel, { passive: true })
    window.addEventListener('resize', onResize)
    window.addEventListener('keydown', onKey, true)
    return () => {
      window.cancelAnimationFrame(focusRaf)
      window.removeEventListener('pointerdown', onPointerDown, true)
      window.removeEventListener('wheel', onWheel)
      window.removeEventListener('resize', onResize)
      window.removeEventListener('keydown', onKey, true)
    }
  }, [contextMenu, closeContextMenu])

  const activeDetailSelection = inspectedSelection
  const detailOpen = Boolean(activeDetailSelection)

  const contextTarget = contextMenu?.target ?? null
  const contextNode = useMemo(() => {
    if (contextTarget?.kind !== 'node' || !contextTarget.nodeId) return null
    return nodes.find((n) => !n.revoked && n.id === contextTarget.nodeId) || null
  }, [contextTarget, nodes])

  const detailNode = useMemo(() => {
    if (activeDetailSelection?.kind !== 'node' || !activeDetailSelection.nodeId) return null
    return nodes.find((n) => !n.revoked && n.id === activeDetailSelection.nodeId) || null
  }, [activeDetailSelection, nodes])

  const mappingsForSelection = useCallback(
    (target: TopologySelection | null): Mapping[] => {
      if (!target) return []
      if (target.kind === 'edge' && target.serverId && target.clientId) {
        return mappings.filter((m) => mappingHasHopEdge(m, target.serverId!, target.clientId!))
      }
      if (target.kind === 'node' && target.nodeId) {
        return mappings.filter((m) => mappingNodeChain(m).includes(target.nodeId!))
      }
      return []
    },
    [mappings],
  )

  const contextMappings = useMemo(() => mappingsForSelection(contextTarget), [mappingsForSelection, contextTarget])
  const detailMappings = useMemo(() => mappingsForSelection(activeDetailSelection), [mappingsForSelection, activeDetailSelection])

  const hopStatusBadge = useCallback(
    (h: MappingHopStatus): { text: string; tone: Tone } => {
      if (h.reason === 'upgrade_required') return { text: dict.proxies.upgradeRequired, tone: 'bad' }
      if (h.reason === 'apply_failed') return { text: dict.dashboard.mapApplyFailed, tone: 'bad' }
      if (h.linked) return { text: dict.topology.statusLinked, tone: 'good' }
      if (h.reason === 'offline_exported') return { text: dict.common.standalone, tone: 'info' }
      if (h.reason === 'disabled') return { text: dict.common.disabled, tone: 'neutral' }
      return { text: dict.topology.statusPending, tone: 'warn' }
    },
    [dict],
  )

  const routeModeBadge = useCallback(
    (m: Mapping): { text: string; tone: Tone } => {
      const mode = mappingRouteMode(m, nodes)
      if (mode === 'multihop') return { text: dict.proxies.modeMultihop, tone: 'info' }
      if (mode === 'forward') return { text: dict.proxies.modeForward, tone: 'accent' }
      return { text: dict.proxies.modeReverse, tone: 'neutral' }
    },
    [nodes, dict],
  )

  const counts = useMemo(() => {
    const active = nodes.filter((n) => !n.revoked)
    let abnormal = 0
    for (const n of active) {
      if (isNodeAbnormal(n)) abnormal += 1
    }
    return { total: active.length, abnormal, ready: active.length - abnormal }
  }, [nodes, isNodeAbnormal])

  if (!loaded && loading) {
    return <SkeletonTopology />
  }

  if (!loaded) {
    return (
      <div className="panel">
        <EmptyState title={dict.common.sseDisconnected} description={error} />
      </div>
    )
  }

  const detailKicker =
    activeDetailSelection?.kind === 'edge'
      ? dict.topology.edgeDetailKicker
      : detailNode
        ? nodeHasInbound(detailNode)
          ? dict.topology.serverDetailKicker
          : dict.topology.clientDetailKicker
        : ''

  const anyDetailUpgradeRequired = detailMappings.some((m) => m.enabled && mappingUpgradeRequired(mappingStatuses[m.id]))

  return (
    <div className="topology-page">
      <PageHeaderActions>
        {counts.total >= 2 ? (
          <button type="button" className="btn btn-sm btn-soft" onClick={() => navigate('proxies', { create: true })}>
            <ArrowLeftRight size={14} />
            <span>{dict.proxies.newMapping}</span>
          </button>
        ) : (
          <button type="button" className="btn btn-sm domain-switcher-fallback" onClick={() => navigate('proxies')}>
            <ArrowLeftRight size={14} />
            <span>{dict.pages.proxies.title}</span>
          </button>
        )}
        <button type="button" className="btn btn-sm btn-primary" onClick={() => navigate('nodes', { create: true })}>
          <Plus size={14} />
          <span>{dict.nodes.newNode}</span>
        </button>
      </PageHeaderActions>

      {/* Compact single-row filter + zoom toolbar */}
      <div className="topology-toolbar">
        <div className="topology-toolbar-start">
          <Segmented<TopoStatusFilter>
            ariaLabel={dict.pages.topology.title}
            value={statusFilter}
            onChange={setStatusFilter}
            options={[
              { value: 'all', label: `${dict.common.all} (${counts.total})` },
              { value: 'abnormal', label: `${dict.common.attention} (${counts.abnormal})` },
              { value: 'ready', label: `${dict.topology.ready} (${counts.ready})` },
            ]}
          />
          <div style={{ width: 156, flexShrink: 0 }}>
            <Select
              value={protocolFilter}
              onChange={setProtocolFilter}
              options={protocolOptions}
              placeholder={dict.topology.allProtocols}
              ariaLabel={dict.topology.allProtocols}
            />
          </div>
          <SearchInput
            value={query}
            onChange={setQuery}
            placeholder={dict.topology.searchPlaceholder}
            ariaLabel={dict.topology.searchPlaceholder}
            style={{ minWidth: 180, maxWidth: 260, flex: '1 1 180px' }}
          />
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          {selection && (
            <div className="action-group-end">
              <button
                type="button"
                className="btn btn-sm btn-soft"
                onClick={() => openSelectionDetail(selection)}
              >
                <Eye size={13} />
                <span>{dict.topology.viewDetails}</span>
              </button>
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                aria-label={dict.topology.clearSelection}
                onClick={() => {
                  setSelection(null)
                  closeDetail()
                }}
              >
                <X size={13} />
              </button>
            </div>
          )}

          <div className="topology-zoom-group" role="group" aria-label={dict.topology.zoomFit}>
          <Tooltip content={dict.topology.zoomOut}>
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              aria-label={dict.topology.zoomOut}
              onClick={() => dispatchZoom('out')}
            >
              <ZoomOut size={14} />
            </button>
          </Tooltip>
          <span className="topology-zoom-readout tabular ltr-force">{Math.round(scale * 100)}%</span>
          <Tooltip content={dict.topology.zoomIn}>
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              aria-label={dict.topology.zoomIn}
              onClick={() => dispatchZoom('in')}
            >
              <ZoomIn size={14} />
            </button>
          </Tooltip>
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            onClick={() => dispatchZoom('reset')}
          >
            <RotateCcw size={13} />
            <span>100%</span>
          </button>
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            onClick={() => dispatchZoom('fit')}
          >
            <Maximize2 size={13} />
            <span>{dict.topology.zoomFit}</span>
          </button>
          </div>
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
            filterKey={`${statusFilter}:${protocolFilter}:${query.trim()}`}
            selection={selection}
            onSelect={handleCanvasSelect}
            onInspectNode={(node) => openSelectionDetail({ kind: 'node', nodeId: node.id, label: node.name })}
            onInspectSelection={openSelectionDetail}
            onContextMenu={handleCanvasContextMenu}
            onNavigate={navigate}
            zoomCommand={zoomCmd}
            onScaleChange={setScale}
            labels={{
              serversHeader: dict.dashboard.inboundPeersTitle,
              clientsHeader: dict.dashboard.outboundPeersTitle,
              ingressLayerHeader: dict.topology.ingressLayerHeader,
              relayLayerHeader: dict.topology.relayLayerHeader,
              egressLayerHeader: dict.topology.egressLayerHeader,
              pureOutboundBadge: dict.nodes.pureOutboundBadge,
              isolatedSection: dict.topology.isolatedSection,
              healthyGroup: dict.topology.healthyGroup,
              standalone: dict.common.standalone,
              attention: dict.common.attention,
              mappingsUnit: dict.topology.colMapping,
              close: dict.common.close,
              manageNode: dict.topology.manageNode,
            }}
          />
        ) : (
          <EmptyState
            icon={<Network size={20} />}
            title={counts.total === 0 ? dict.topology.emptyTitle : dict.topology.noMatchTitle}
            description={counts.total === 0 ? dict.topology.emptyDesc : dict.topology.noMatchDesc}
            action={
              counts.total === 0 ? (
                <button type="button" className="btn btn-sm btn-primary" onClick={() => navigate('nodes', { create: true })}>
                  {dict.nodes.newNode}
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
      </section>

      {/* Cursor-anchored right-click context menu (NO bottom obstruction bar, NO side drawer!) */}
      {contextMenu &&
        menuPos &&
        createPortal(
          <div
            ref={menuRef}
            className="topology-context-menu"
            role="menu"
            aria-label={contextTarget ? contextTarget.label : dict.pages.topology.title}
            style={{ left: menuPos.left, top: menuPos.top }}
            onContextMenu={(e) => e.preventDefault()}
          >
            {contextTarget ? (
              <>
                <div className="topology-context-head">
                  <div className="topology-context-title">{contextTarget.label}</div>
                  <div className="topology-context-badges">
                    <Badge
                      text={dict.topology.linkedMappingsCount.replace('{n}', String(contextMappings.length))}
                      tone="neutral"
                      className="badge-sm tabular"
                    />
                    {contextNode && (
                      <Badge
                        text={presence(contextNode, renderNow).text}
                        tone={presence(contextNode, renderNow).tone}
                        dot
                        className="badge-sm"
                      />
                    )}
                  </div>
                </div>
                <button
                  type="button"
                  role="menuitem"
                  className="dropdown-item"
                  onClick={() => openSelectionDetail(contextTarget)}
                >
                  <Eye size={14} />
                  <span>{dict.topology.viewDetails}</span>
                </button>
                {contextNode ? (
                  <button
                    type="button"
                    role="menuitem"
                    className="dropdown-item"
                    onClick={() => {
                      const target = contextNode
                      closeContextMenu()
                      navigate('nodes', { inspect: target.id })
                    }}
                  >
                    <ArrowRight size={14} className="rtl-flip" />
                    <span>{dict.topology.manageNode}</span>
                  </button>
                ) : (
                  <button
                    type="button"
                    role="menuitem"
                    className="dropdown-item"
                    onClick={() => {
                      closeContextMenu()
                      navigate('proxies')
                    }}
                  >
                    <ArrowRight size={14} className="rtl-flip" />
                    <span>{dict.topology.manageMappings}</span>
                  </button>
                )}
                <div className="dropdown-sep" role="separator" />
                <button
                  type="button"
                  role="menuitem"
                  className="dropdown-item"
                  onClick={() => {
                    closeContextMenu()
                    setSelection(null)
                    closeDetail()
                  }}
                >
                  <X size={14} />
                  <span>{dict.topology.clearSelection}</span>
                </button>
              </>
            ) : (
              <>
                <button
                  type="button"
                  role="menuitem"
                  className="dropdown-item"
                  onClick={() => {
                    closeContextMenu()
                    dispatchZoom('fit')
                  }}
                >
                  <Maximize2 size={14} />
                  <span>{dict.topology.zoomFit}</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  className="dropdown-item"
                  onClick={() => {
                    closeContextMenu()
                    dispatchZoom('reset')
                  }}
                >
                  <RotateCcw size={14} />
                  <span>{dict.topology.zoomReset}</span>
                </button>
                {selection && (
                  <>
                    <div className="dropdown-sep" role="separator" />
                    <button
                      type="button"
                      role="menuitem"
                      className="dropdown-item"
                      onClick={() => {
                        closeContextMenu()
                        setSelection(null)
                        closeDetail()
                      }}
                    >
                      <X size={14} />
                      <span>{dict.topology.clearSelection}</span>
                    </button>
                  </>
                )}
              </>
            )}
          </div>,
          document.body,
        )}

      {/* Centered DetailModal for selected peer node or directed hop edge */}
      <DetailModal
        open={detailOpen}
        onClose={closeDetail}
        kicker={detailKicker}
        title={activeDetailSelection?.label || ''}
        size="md"
        footer={
          activeDetailSelection ? (
            <>
              <button type="button" className="btn btn-sm" onClick={closeDetail}>
                {dict.common.close}
              </button>
              {detailNode ? (
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={() => {
                    const target = detailNode
                    navigate('nodes', { inspect: target.id })
                  }}
                >
                  <span>{dict.topology.manageNode}</span>
                  <ArrowRight size={14} className="rtl-flip" />
                </button>
              ) : (
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={() => {
                    navigate('proxies')
                  }}
                >
                  <span>{dict.topology.manageMappings}</span>
                  <ArrowRight size={14} className="rtl-flip" />
                </button>
              )}
            </>
          ) : undefined
        }
      >
        {anyDetailUpgradeRequired && (
          <Alert tone="bad">{dict.proxies.upgradeRequired}</Alert>
        )}

        {detailNode && (() => {
          const bd = nodeRouteBreakdown(detailNode.id, mappings)
          return (
            <div className="inspector-card" style={{ padding: 14 }}>
              <div className="kv-list">
                <div className="kv-row">
                  <span className="cell-sub">{dict.topology.labelStatus}</span>
                  <Badge text={presence(detailNode, renderNow).text} tone={presence(detailNode, renderNow).tone} dot />
                </div>
                <div className="kv-row">
                  <span className="cell-sub">{dict.topology.labelRevision}</span>
                  <Badge text={revisionState(detailNode).text} tone={revisionState(detailNode).tone} />
                </div>
                <div className="kv-row">
                  <span className="cell-sub">{dict.nodes.colRoutes}</span>
                  <span className="tabular">
                    {dict.nodes.routeParticipation
                      .replace('{in}', String(bd.ingress))
                      .replace('{relay}', String(bd.relay))
                      .replace('{out}', String(bd.egress))}
                  </span>
                </div>
                {detailNode.address && (
                  <div className="kv-row">
                    <span className="cell-sub">{dict.topology.labelEndpoint}</span>
                    <code className="mono ltr-force">{endpoint(detailNode.address, detailNode.port)}</code>
                  </div>
                )}
                <div className="kv-row">
                  <span className="cell-sub">{dict.topology.labelStack}</span>
                  <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap', justifyContent: 'flex-end' }}>
                    {nodeHasInbound(detailNode) ? (
                      effectiveServerTunnels(detailNode)
                        .filter((e) => e.enabled)
                        .flatMap((e) =>
                          tunnelCompactBadges(e.tunnel).map((b, i) => (
                            <Badge key={`${e.id}-${b.text}-${i}`} text={b.text} tone={b.tone} className="badge-sm" />
                          )),
                        )
                    ) : (
                      <Badge text={dict.nodes.pureOutboundBadge} tone="neutral" className="badge-sm" />
                    )}
                  </div>
                </div>
              </div>
            </div>
          )
        })()}

        <div className="inspector-card" style={{ padding: 14, display: 'flex', flexDirection: 'column', gap: 10 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <strong style={{ fontSize: 'var(--fs-body)' }}>
              {dict.topology.linkedMappingsCount.replace('{n}', String(detailMappings.length))}
            </strong>
          </div>
          {detailMappings.length === 0 ? (
            <p className="cell-sub">{dict.topology.noLinkedMappings}</p>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>{dict.topology.colMapping}</th>
                      <th>{dict.topology.colIngress}</th>
                      <th>{dict.topology.colTarget}</th>
                      <th>{dict.topology.colStatus}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {detailMappings.map((m) => {
                      const st = mappingStatuses[m.id]
                      const chain = mappingNodeChain(m)
                      const modeBadge = routeModeBadge(m)
                      const upgradeReq = m.enabled && mappingUpgradeRequired(st)
                      const applyFail = m.enabled && mappingApplyFailed(st)
                      const anyOffline = chain.some((nid) => {
                        const n = nodes.find((x) => x.id === nid)
                        return Boolean(n && isOfflineNode(n))
                      })
                      const linked =
                        m.enabled &&
                        !upgradeReq &&
                        !applyFail &&
                        (st?.hops?.length
                          ? st.hops.every((h) => h.linked || h.reason === 'offline_exported')
                          : mappingLinked(st) || anyOffline)
                      const tr = trafficByMapping.get(m.id)
                      const total = (tr?.up_bytes || 0) + (tr?.down_bytes || 0)
                      const statusBadge: { text: string; tone: Tone } = !m.enabled
                        ? { text: dict.common.disabled, tone: 'neutral' }
                        : upgradeReq
                          ? { text: dict.proxies.upgradeRequired, tone: 'bad' }
                          : applyFail
                            ? { text: dict.dashboard.mapApplyFailed, tone: 'bad' }
                            : linked
                              ? { text: dict.topology.statusLinked, tone: 'good' }
                              : { text: dict.topology.statusPending, tone: 'warn' }
                      return (
                        <tr
                          key={m.id}
                          className="is-clickable"
                          onClick={() => {
                            if (hasActiveTextSelection()) return
                            navigate('proxies', { inspect: m.id })
                          }}
                        >
                          <td className="cell-nowrap">
                            <div className="cell-inline-nowrap">
                              <span style={{ fontWeight: 'var(--fw-medium)' }}>{m.name}</span>
                              <Badge text={modeBadge.text} tone={modeBadge.tone} className="badge-sm" />
                            </div>
                            <div className="cell-sub">
                              {chain.map((nid) => nodeName(nodes, nid)).join(' → ')}
                            </div>
                          </td>
                          <td className="mono tabular ltr-force cell-nowrap">{`${m.listen_host || '0.0.0.0'}:${m.listen_port}`}</td>
                          <td className="mono tabular ltr-force cell-nowrap">{`${m.target_host}:${m.target_port}`}</td>
                          <td className="cell-nowrap">
                            <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                              {total > 0 && <span className="cell-sub tabular ltr-force">{formatBytes(total)}</span>}
                              <Badge
                                text={statusBadge.text}
                                tone={statusBadge.tone}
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

              {/* Hop-by-hop status breakdown for routes with hop telemetry */}
              {detailMappings.some((m) => (mappingStatuses[m.id]?.hops?.length || effectiveMappingHops(m).length) > 0) && (
                <div className="hop-status-list">
                  {detailMappings.flatMap((m) => {
                    const st = mappingStatuses[m.id]
                    const hops: MappingHopStatus[] =
                      st?.hops && st.hops.length > 0
                        ? st.hops
                        : effectiveMappingHops(m).map((spec, idx, arr) => {
                            const fromId = idx === 0 ? effectiveIngressId(m) : arr[idx - 1].next_node_id
                            return {
                              from_node_id: fromId,
                              to_node_id: spec.next_node_id,
                              binding_id: spec.binding_id || '',
                              direction: spec.resolved_direction || (spec.dial_mode === 'forward' ? 'forward' : 'reverse'),
                              linked: Boolean(m.enabled && mappingLinked(st)),
                              reason: !m.enabled
                                ? 'disabled'
                                : mappingUpgradeRequired(st)
                                  ? 'upgrade_required'
                                  : mappingApplyFailed(st)
                                    ? 'apply_failed'
                                    : mappingLinked(st)
                                      ? 'linked'
                                      : 'unlinked',
                            }
                          })
                    return hops.map((hop, hIdx) => {
                      const hb = hopStatusBadge(hop)
                      const isBad = hop.reason === 'upgrade_required' || hop.reason === 'apply_failed'
                      const dirLabel = hop.direction === 'forward' ? dict.proxies.dialForward : dict.proxies.dialReverse
                      return (
                        <div key={`${m.id}-hop-${hIdx}`} className={`hop-status-item ${isBad ? 'is-bad' : ''}`.trim()}>
                          <div className="route-chain-inline">
                            <strong>{m.name}</strong>
                            <span className="cell-sub">·</span>
                            <span>{nodeName(nodes, hop.from_node_id)}</span>
                            <ArrowRight size={13} className="rtl-flip" style={{ color: 'var(--text-muted)' }} />
                            <span>{nodeName(nodes, hop.to_node_id)}</span>
                            <Badge text={dirLabel} tone="neutral" className="badge-sm" />
                          </div>
                          <Badge text={hb.text} tone={hb.tone} dot className="badge-sm" />
                        </div>
                      )
                    })
                  })}
                </div>
              )}
            </div>
          )}
        </div>
      </DetailModal>
    </div>
  )
}
