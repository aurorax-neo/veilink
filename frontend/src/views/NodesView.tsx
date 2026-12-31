import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Activity,
  Check,
  Copy,
  Download,
  Edit3,
  FileCode2,
  Laptop,
  MoreHorizontal,
  Plus,
  Power,
  QrCode,
  RefreshCw,
  Search,
  Server,
  ShieldOff,
  Trash2,
} from 'lucide-react'
import { api } from '../api'
import { useConsole } from '../context/ConsoleContext'
import {
  attentionReasons,
  byNameAndId,
  copyText,
  effectiveEgressId,
  effectiveIngressId,
  effectiveNodeIps,
  effectiveServerTunnels,
  endpoint,
  formatBytes,
  formatRateBps,
  formatUptimeHuman,
  formatUsagePct,
  hasActiveTextSelection,
  heartbeatOnline,
  isOfflineNode,
  needsAttention,
  nodeHasInbound,
  nodeRouteBreakdown,
  nodeSeenSummary,
  presence,
  revisionState,
  seenText,
  serverNowMs,
  triggerHaptic,
  tunnelCompactBadges,
  tunnelConfigBadges,
  tunnelEntryEndpoints,
  tunnelEntryLabel,
  tunnelSummaryText,
  usageTone,
} from '../format'
import { generateDefaultNodeName } from '../lib/nodePayload'
import { compareNullable, cycleSort, sortRows, type SortState } from '../lib/tableSort'
import { registerPageRefresh } from '../pageRefresh'
import { stream } from '../stream'
import type { Node } from '../types'
import { NodeEditorModal } from '../components/NodeEditorModal'
import { NodeOnboardingModal } from '../components/NodeOnboardingModal'
import { Alert, Badge, EmptyState, Tooltip } from '../components/ui/Badge'
import { Dropdown, PageHeaderActions, SearchInput, Segmented } from '../components/ui/Controls'
import { ActionSheet, AlertDialog, DetailModal, Modal } from '../components/ui/Overlays'
import { Pagination, SortHeaderButton } from '../components/ui/Pagination'
import { SkeletonTable } from '../components/ui/Skeleton'

type NodeFilter = 'all' | 'inbound' | 'outbound' | 'online' | 'offline' | 'attention' | 'disabled'
type NodeSortKey = 'name' | 'status' | 'load' | 'mappings' | 'revision'

const VALID_NODE_FILTERS = new Set<NodeFilter>([
  'all',
  'inbound',
  'outbound',
  'online',
  'offline',
  'attention',
  'disabled',
])

function fmt(tpl: string, vars: Record<string, string | number>): string {
  let out = tpl
  for (const [k, v] of Object.entries(vars)) {
    out = out.replace(`{${k}}`, String(v))
  }
  return out
}

function statusRank(node: Node, nowMs: number): number {
  if (node.revoked) return 0
  if (node.disabled) return 1
  if (node.error && !isOfflineNode(node)) return 2
  if (needsAttention(node, nowMs)) return 3
  if (isOfflineNode(node)) return 4
  if (heartbeatOnline(node, nowMs)) return 5
  return 2
}

export function NodesView() {
  const {
    nodes,
    mappings,
    loaded,
    loading,
    error,
    reload,
    reloadNode,
    upsertNode,
    removeNodeLocal,
    routeTab,
    setRouteTab,
    inspectId,
    setInspectId,
    createRequested,
    consumeCreateRequest,
    toast,
    showSnackbar,
    locale,
    dict,
  } = useConsole()
  const roleLabel = dict.pages.nodes.title

  const [filter, setFilter] = useState<NodeFilter>(() =>
    VALID_NODE_FILTERS.has(routeTab as NodeFilter) ? (routeTab as NodeFilter) : 'all',
  )
  const [query, setQuery] = useState('')
  const [sort, setSort] = useState<SortState<NodeSortKey>>({ key: null, dir: null })
  const [pageIndex, setPageIndex] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [now, setNow] = useState(() => serverNowMs())

  const [editorOpen, setEditorOpen] = useState(false)
  const [editingNode, setEditingNode] = useState<Node | null>(null)
  const [defaultName, setDefaultName] = useState(() => generateDefaultNodeName())
  const [onboardingNode, setOnboardingNode] = useState<Node | null>(null)
  const [configNode, setConfigNode] = useState<Node | null>(null)
  const [mobileSheetNode, setMobileSheetNode] = useState<Node | null>(null)
  const [dangerAction, setDangerAction] = useState<{ node: Node; kind: 'delete' | 'revoke' } | null>(null)

  const [refreshingIds, setRefreshingIds] = useState<Set<string>>(() => new Set())
  const [feedbackMap, setFeedbackMap] = useState<Record<string, { text: string; bad: boolean }>>({})
  const [copiedId, setCopiedId] = useState('')

  const activeRef = useRef(true)
  const nodesRef = useRef(nodes)
  const editorOpenRef = useRef(editorOpen)
  nodesRef.current = nodes
  editorOpenRef.current = editorOpen

  useEffect(() => {
    const next: NodeFilter = VALID_NODE_FILTERS.has(routeTab as NodeFilter) ? (routeTab as NodeFilter) : 'all'
    setFilter((prev) => (prev === next ? prev : next))
  }, [routeTab])

  const handleFilterChange = useCallback(
    (next: NodeFilter) => {
      setFilter(next)
      setRouteTab(next === 'all' ? '' : next)
    },
    [setRouteTab],
  )

  const openCreateEditor = useCallback(() => {
    setDefaultName(generateDefaultNodeName(nodesRef.current.map((n) => n.name)))
    setEditingNode(null)
    setEditorOpen(true)
  }, [])

  useEffect(() => {
    if (!loaded || !createRequested) return
    consumeCreateRequest()
    openCreateEditor()
  }, [loaded, createRequested, consumeCreateRequest, openCreateEditor])

  useEffect(() => {
    setPageIndex(1)
  }, [filter, query, sort.key, sort.dir, pageSize])

  useEffect(() => {
    activeRef.current = true
    const timer = window.setInterval(() => {
      if (!editorOpenRef.current) setNow(serverNowMs())
    }, 2000)
    const off = stream.on('node', (data) => {
      const nid = (data as { node_id?: string } | null)?.node_id
      if (nid) {
        setFeedbackMap((prev) => {
          if (!prev[nid]) return prev
          const copy = { ...prev }
          delete copy[nid]
          return copy
        })
      }
    })
    return () => {
      activeRef.current = false
      window.clearInterval(timer)
      off()
    }
  }, [])

  const refreshSingleNode = useCallback(
    async (
      node: Node,
      options?: { silentToast?: boolean },
    ): Promise<'updated' | 'pending' | 'disconnected' | 'failed' | 'skipped'> => {
      if (node.revoked || isOfflineNode(node)) return 'skipped'
      setRefreshingIds((prev) => new Set(prev).add(node.id))
      try {
        const res = await api<{ connected: boolean; reported?: boolean }>(`/nodes/${encodeURIComponent(node.id)}/refresh`, 'POST', {})
        if (!activeRef.current) return 'skipped'
        if (!options?.silentToast) { await reloadNode(node.id).catch(() => {}) }
        if (!res?.connected) {
          setFeedbackMap((prev) => ({ ...prev, [node.id]: { text: '推送通道未连接，重连后自动同步', bad: false } }))
          if (!options?.silentToast) {
            toast(`节点「${node.name}」当前未建立控制连接。`, false, 'node-refresh')
          }
          return 'disconnected'
        } else if (res.reported) {
          setFeedbackMap((prev) => {
            const next = { ...prev }
            delete next[node.id]
            return next
          })
          if (!options?.silentToast) {
            toast(`节点「${node.name}」状态已同步。`, false, 'node-refresh')
          }
          return 'updated'
        } else {
          setFeedbackMap((prev) => ({ ...prev, [node.id]: { text: '已请求上报，等待节点反馈…', bad: false } }))
          if (!options?.silentToast) {
            toast(`已请求节点「${node.name}」上报状态。`, false, 'node-refresh')
          }
          return 'pending'
        }
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : '请求刷新失败'
        if (activeRef.current) {
          setFeedbackMap((prev) => ({
            ...prev,
            [node.id]: { text: errMsg, bad: true },
          }))
          if (!options?.silentToast) {
            toast(`节点「${node.name}」刷新失败：${errMsg}`, true, 'node-refresh')
          }
        }
        return 'failed'
      } finally {
        if (activeRef.current) {
          setRefreshingIds((prev) => {
            const next = new Set(prev)
            next.delete(node.id)
            return next
          })
        }
      }
    },
    [reloadNode, toast],
  )

  useEffect(() => {
    const unregister = registerPageRefresh(async () => {
      const targets = nodesRef.current.filter((n) => !n.revoked && !isOfflineNode(n))
      if (targets.length === 0) {
        await reload({ silent: true }).catch(() => {})
        if (activeRef.current) toast('已刷新节点列表。', false, 'page-refresh')
        return
      }
      const outcomes = await Promise.all(targets.map((n) => refreshSingleNode(n, { silentToast: true })))
      if (!activeRef.current) return
      await reload({ silent: true }).catch(() => {})
      const updated = outcomes.filter((s) => s === 'updated').length
      const failed = outcomes.filter((s) => s === 'failed').length
      const waiting = outcomes.filter((s) => s === 'pending' || s === 'disconnected').length
      if (failed > 0 && updated === 0) {
        toast(`${failed} 个节点状态刷新失败，请检查网络连接。`, true, 'page-refresh')
      } else if (updated > 0 && waiting === 0 && failed === 0) {
        toast(`已同步 ${updated} 个在线节点状态。`, false, 'page-refresh')
      } else if (updated > 0) {
        toast(`已同步 ${updated} 个节点状态（${waiting + failed} 个待响应或离线）。`, false, 'page-refresh')
      } else {
        toast(`已向 ${targets.length} 个受控节点发送状态同步请求。`, false, 'page-refresh')
      }
    })
    return unregister
  }, [refreshSingleNode, reload, toast])

  const roleNodes = nodes

  const renderNow = Math.max(now, serverNowMs())

  const routeBreakdownByNode = useMemo(() => {
    const map = new Map<string, { total: number; ingress: number; relay: number; egress: number }>()
    for (const n of roleNodes) {
      map.set(n.id, nodeRouteBreakdown(n.id, mappings))
    }
    return map
  }, [roleNodes, mappings])

  const tabCounts = useMemo(() => {
    let inbound = 0
    let outbound = 0
    let online = 0
    let offline = 0
    let attention = 0
    let disabled = 0
    for (const n of roleNodes) {
      if (nodeHasInbound(n)) inbound += 1
      else outbound += 1
      if (!n.disabled && !n.revoked && !isOfflineNode(n) && heartbeatOnline(n, renderNow)) online += 1
      if (isOfflineNode(n)) offline += 1
      if (needsAttention(n, renderNow)) attention += 1
      if (n.disabled || n.revoked) disabled += 1
    }
    return { all: roleNodes.length, inbound, outbound, online, offline, attention, disabled }
  }, [roleNodes, renderNow])

  const filteredRows = useMemo(() => {
    const q = query.trim().toLowerCase()
    const filtered = roleNodes.filter((n) => {
      if (filter === 'inbound' && !nodeHasInbound(n)) return false
      if (filter === 'outbound' && nodeHasInbound(n)) return false
      if (filter === 'online' && (n.disabled || n.revoked || isOfflineNode(n) || !heartbeatOnline(n, renderNow))) return false
      if (filter === 'offline' && !isOfflineNode(n)) return false
      if (filter === 'attention' && !needsAttention(n, renderNow)) return false
      if (filter === 'disabled' && !n.disabled && !n.revoked) return false
      if (!q) return true
      return [
        n.name,
        n.id,
        n.address,
        n.error,
        n.telemetry?.facts?.hostname,
        n.telemetry?.facts?.os,
        n.telemetry?.exit_ipv4,
        n.telemetry?.facts?.ipv4,
        isOfflineNode(n) ? 'offline 脱机' : 'online 在线',
        nodeHasInbound(n) ? 'inbound 入站' : 'outbound 纯出站',
        tunnelSummaryText(n),
      ]
        .join(' ')
        .toLowerCase()
        .includes(q)
    })

    const fallback = (a: Node, b: Node) => Number(needsAttention(b, renderNow)) - Number(needsAttention(a, renderNow)) || byNameAndId(a, b)
    return sortRows(
      filtered,
      sort,
      {
        name: (a, b) => a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' }),
        status: (a, b) => statusRank(a, renderNow) - statusRank(b, renderNow),
        load: (a, b) => {
          const aCpu = !isOfflineNode(a) && heartbeatOnline(a, renderNow) ? (a.telemetry?.metrics?.cpu ?? null) : null
          const bCpu = !isOfflineNode(b) && heartbeatOnline(b, renderNow) ? (b.telemetry?.metrics?.cpu ?? null) : null
          return compareNullable(aCpu, bCpu, (x, y) => x - y)
        },
        mappings: (a, b) => (routeBreakdownByNode.get(a.id)?.total || 0) - (routeBreakdownByNode.get(b.id)?.total || 0),
        revision: (a, b) => (a.desired_revision || 0) - (b.desired_revision || 0),
      },
      fallback,
    )
  }, [roleNodes, filter, query, renderNow, sort, routeBreakdownByNode])

  const totalPages = Math.max(1, Math.ceil(filteredRows.length / pageSize))
  const safePage = Math.min(pageIndex, totalPages)
  const pageRows = useMemo(
    () => filteredRows.slice((safePage - 1) * pageSize, safePage * pageSize),
    [filteredRows, safePage, pageSize],
  )

  // Gracefully ignore unknown ?inspect= IDs (Review Focus #1)
  const selectedNode = useMemo(
    () => (inspectId ? roleNodes.find((n) => n.id === inspectId) || null : null),
    [roleNodes, inspectId],
  )
  const selectedPageIndex = useMemo(
    () => (selectedNode ? pageRows.findIndex((n) => n.id === selectedNode.id) : -1),
    [pageRows, selectedNode],
  )

  const stepInspect = useCallback(
    (delta: -1 | 1) => {
      if (selectedPageIndex < 0) return
      const next = pageRows[selectedPageIndex + delta]
      if (next) setInspectId(next.id)
    },
    [pageRows, selectedPageIndex, setInspectId],
  )

  const nodeMappings = useCallback(
    (id: string) =>
      mappings.filter((m) => {
        const inId = effectiveIngressId(m)
        const outId = effectiveEgressId(m)
        if (inId === id || outId === id) return true
        return Boolean(m.hops?.some((h) => h.next_node_id === id))
      }),
    [mappings],
  )

  const effectiveSources = useCallback(
    (node: Node) => {
      if (node.revoked) return []
      const nodeById = new Map(nodes.map((n) => [n.id, n]))
      const ids = new Set<string>()
      for (const m of mappings) {
        if (m.hops && m.hops.length > 0) {
          let fromId = effectiveIngressId(m)
          for (const hop of m.hops) {
            const toId = hop.next_node_id
            const dir =
              hop.resolved_direction ||
              (hop.dial_mode === 'forward' || hop.dial_mode === 'reverse'
                ? hop.dial_mode
                : nodeHasInbound(nodeById.get(toId))
                  ? 'forward'
                  : 'reverse')
            if (dir === 'forward' && fromId === node.id && toId) {
              ids.add(toId)
            } else if (dir !== 'forward' && toId === node.id && fromId) {
              ids.add(fromId)
            }
            fromId = toId
          }
        } else if (m.client_id === node.id && m.server_id) {
          ids.add(m.server_id)
        }
      }
      return nodes.filter((n) => n.id !== node.id && nodeHasInbound(n) && !n.revoked && ids.has(n.id)).sort(byNameAndId)
    },
    [mappings, nodes],
  )

  const toggleDisabled = async (node: Node) => {
    if (node.revoked) return
    const nextDisabled = !node.disabled
    triggerHaptic(12)
    try {
      const res = await api<{ connected: boolean }>(`/nodes/${encodeURIComponent(node.id)}/disabled`, 'POST', {
        disabled: nextDisabled,
      })
      upsertNode({ ...node, disabled: nextDisabled })
      void reload({ silent: true }).catch(() => {})
      const msg = isOfflineNode(node)
        ? nextDisabled
          ? `已标记停用「${node.name}」（需重导出脱机配置）`
          : `已标记启用「${node.name}」（需重导出脱机配置）`
        : !res?.connected
          ? nextDisabled
            ? `已标记停用「${node.name}」（重连后停止）`
            : `已标记启用「${node.name}」（重连后恢复）`
          : nextDisabled
            ? `已停用${roleLabel}「${node.name}」`
            : `已启用${roleLabel}「${node.name}」`
      showSnackbar(
        msg,
        async () => {
          await api(`/nodes/${encodeURIComponent(node.id)}/disabled`, 'POST', { disabled: !nextDisabled })
          upsertNode({ ...node, disabled: !nextDisabled })
          void reload({ silent: true }).catch(() => {})
          toast(`已撤销对「${node.name}」的状态变更。`)
        },
        dict.common.undo,
      )
    } catch (err) {
      toast(err instanceof Error ? err.message : '操作失败', true)
    }
  }

  const handleCopy = async (text: string, id: string) => {
    try {
      await copyText(text)
      triggerHaptic(10)
      setCopiedId(id)
      toast('已复制到剪贴板。', false, 'copy-ok')
      window.setTimeout(() => setCopiedId((curr) => (curr === id ? '' : curr)), 2500)
    } catch {
      toast('复制失败，请手动复制。', true)
    }
  }

  const commitDanger = async () => {
    if (!dangerAction) return
    const { node, kind } = dangerAction
    const path = `/nodes/${encodeURIComponent(node.id)}`
    if (kind === 'revoke') {
      await api(`${path}/revoke`, 'POST', {})
      upsertNode({ ...node, revoked: true })
      toast(`已吊销「${node.name}」的凭据。`)
    } else {
      await api(path, 'DELETE')
      removeNodeLocal(node.id)
      if (inspectId === node.id) setInspectId('')
      toast(`已永久删除「${node.name}」。`)
    }
    void reload({ silent: true }).catch(() => {})
  }

  const closeEditor = useCallback(() => setEditorOpen(false), [])
  const handleEditorSaved = useCallback(
    async (saved: Node) => {
      upsertNode(saved)
      void reload({ silent: true }).catch(() => {})
      if (isOfflineNode(saved)) {
        toast('脱机节点已保存，请导出最新脱机配置部署到节点。')
        if (!editingNode) setOnboardingNode(saved)
      } else {
        toast('节点已保存，等待节点上报确认同步状态。')
        if (!editingNode && !saved.embedded) setOnboardingNode(saved)
      }
    },
    [editingNode, reload, toast, upsertNode],
  )
  const closeOnboarding = useCallback(() => setOnboardingNode(null), [])
  const liveOnboardingNode = useMemo(
    () => (onboardingNode ? nodes.find((n) => n.id === onboardingNode.id) || onboardingNode : null),
    [nodes, onboardingNode],
  )
  const handleOnboardingExported = useCallback(
    (nid: string) => {
      void reloadNode(nid).catch(() => {})
    },
    [reloadNode],
  )

  if (!loaded && loading) {
    return (
      <div className="panel">
        <SkeletonTable rows={6} cols={7} />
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

  const hasActiveFilter = filter !== 'all' || query.trim().length > 0

  const tablePane = (
    <div>
      {filteredRows.length === 0 ? (
        roleNodes.length > 0 && hasActiveFilter ? (
          <EmptyState
            icon={<Search size={20} />}
            title="未找到匹配的节点"
            description="当前筛选标签或搜索关键字下没有符合条件的节点。"
            action={
              <button
                type="button"
                className="btn btn-sm btn-soft"
                onClick={() => {
                  handleFilterChange('all')
                  setQuery('')
                }}
              >
                <span>清除筛选</span>
              </button>
            }
          />
        ) : (
          <EmptyState
            icon={<Server size={20} />}
            title={dict.nodes.noNodes}
            description={dict.nodes.noNodesHint}
            action={
              <button
                type="button"
                className="btn btn-sm btn-primary"
                onClick={openCreateEditor}
              >
                <Plus size={14} />
                <span>{dict.nodes.newNode}</span>
              </button>
            }
          />
        )
      ) : (
        <>
          <div className="table-scroll desktop-table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>
                    <SortHeaderButton
                      label={dict.nodes.colNode}
                      activeDir={sort.key === 'name' ? sort.dir : null}
                      onClick={() => setSort((s) => cycleSort(s, 'name'))}
                    />
                  </th>
                  <th>
                    <SortHeaderButton
                      label={dict.nodes.colStatus}
                      activeDir={sort.key === 'status' ? sort.dir : null}
                      onClick={() => setSort((s) => cycleSort(s, 'status'))}
                    />
                  </th>
                  <th>{dict.nodes.colInboundStack}</th>
                  <th>
                    <SortHeaderButton
                      label={dict.telemetry.colLoadSpeed}
                      activeDir={sort.key === 'load' ? sort.dir : null}
                      onClick={() => setSort((s) => cycleSort(s, 'load'))}
                    />
                  </th>
                  <th>
                    <SortHeaderButton
                      label={dict.nodes.colRoutes}
                      activeDir={sort.key === 'mappings' ? sort.dir : null}
                      onClick={() => setSort((s) => cycleSort(s, 'mappings'))}
                    />
                  </th>
                  <th>
                    <SortHeaderButton
                      label={dict.nodes.colRevision}
                      activeDir={sort.key === 'revision' ? sort.dir : null}
                      onClick={() => setSort((s) => cycleSort(s, 'revision'))}
                    />
                  </th>
                  <th className="sticky-col-end" style={{ textAlign: 'end' }}>{dict.nodes.colActions}</th>
                </tr>
              </thead>
              <tbody>
                {pageRows.map((node) => {
                  const offline = isOfflineNode(node)
                  const hasInbound = nodeHasInbound(node)
                  const st = presence(node, renderNow)
                  const rev = revisionState(node)
                  const routeStats = routeBreakdownByNode.get(node.id) || { total: 0, ingress: 0, relay: 0, egress: 0 }
                  const fb = feedbackMap[node.id]
                  const isSelected = selectedNode?.id === node.id
                  const isBusyRefresh = refreshingIds.has(node.id)
                  return (
                    <tr
                      key={node.id}
                      className={`is-clickable ${isSelected ? 'is-selected' : ''}`.trim()}
                      onClick={() => {
                        if (hasActiveTextSelection()) return
                        setInspectId(isSelected ? '' : node.id)
                      }}
                    >
                      <td className="cell-nowrap">
                        <div className="node-cell-trigger">
                          <span className="cell-inline-nowrap">
                            <span className="node-name">{node.name}</span>
                            {node.embedded && <Badge text="内置" tone="neutral" className="badge-sm" />}
                            {offline && <Badge text="脱机模式" tone="info" className="badge-sm" />}
                          </span>
                          <span className="cell-sub mono ltr-force tabular cell-nowrap">
                            {offline ? '独立运行' : node.software_version || '未上报版本'} · {node.id.slice(0, 12)}
                          </span>
                        </div>
                      </td>

                      <td className="cell-nowrap">
                        <div className="status-cell">
                          <div className="status-inline-row" onClick={(e) => e.stopPropagation()}>
                            <Tooltip
                              content={
                                offline
                                  ? nodeSeenSummary(node, renderNow, true)
                                  : node.last_seen
                                    ? `最近上报：${seenText(node.last_seen, renderNow, false)}（${seenText(node.last_seen, renderNow, true)}）`
                                    : '尚未上报心跳'
                              }
                            >
                              <Badge text={st.text} tone={st.tone} dot pulse={st.tone === 'good'} />
                            </Tooltip>
                            {!offline && (
                              <Tooltip content="请求节点立即上报心跳与修订">
                                <button
                                  type="button"
                                  className="icon-btn icon-btn-inline"
                                  disabled={node.revoked || isBusyRefresh}
                                  aria-label={`刷新节点 ${node.name}`}
                                  onClick={() => void refreshSingleNode(node)}
                                >
                                  <RefreshCw size={13} className={isBusyRefresh ? 'spin' : ''} />
                                </button>
                              </Tooltip>
                            )}
                          </div>
                          {(fb?.text || (!offline && !node.disabled && !node.revoked && !heartbeatOnline(node, renderNow) && node.last_seen > 0)) && (
                            <div className="status-cell-note tabular" style={{ color: fb?.bad ? 'var(--bad)' : undefined }}>
                              {fb?.text || nodeSeenSummary(node, renderNow, true)}
                            </div>
                          )}
                        </div>
                      </td>

                      <td>
                        {!hasInbound ? (
                          <Badge text={dict.nodes.pureOutboundBadge} tone="neutral" className="badge-sm" />
                        ) : (
                          (() => {
                            const activeEntries = effectiveServerTunnels(node).filter((e) => e.enabled)
                            const shownEntries = activeEntries.length > 4 ? activeEntries.slice(0, 3) : activeEntries
                            const hiddenCount = activeEntries.length - shownEntries.length
                            return (
                              <div className="protocol-stack-list">
                                {shownEntries.map((entry) => {
                                  const ep = tunnelEntryEndpoints(node, entry).find((x) => x.enabled)
                                  const epText = ep
                                    ? endpoint(ep.host, ep.port)
                                    : node.address
                                      ? endpoint(node.address, entry.tunnel?.listen_port || node.port)
                                      : '未配置入口'
                                  const label = entry.name?.trim()
                                  return (
                                    <div key={entry.id} className="protocol-stack-row">
                                      <div className="protocol-stack-main">
                                        {tunnelCompactBadges(entry.tunnel).map((b) => (
                                          <Badge key={b.text} text={b.text} tone={b.tone} className="badge-sm" />
                                        ))}
                                        {label && <span className="protocol-stack-name" title={label}>{label}</span>}
                                      </div>
                                      <span className="protocol-stack-ep mono ltr-force tabular">{epText}</span>
                                    </div>
                                  )
                                })}
                                {hiddenCount > 0 && (
                                  <button
                                    type="button"
                                    className="protocol-stack-more"
                                    onClick={(e) => {
                                      e.stopPropagation()
                                      setInspectId(node.id)
                                    }}
                                  >
                                    +{hiddenCount} 个协议入口 · 点击查看全部
                                  </button>
                                )}
                              </div>
                            )
                          })()
                        )}
                      </td>

                      <td className="cell-nowrap">
                        {(() => {
                          const m = !offline && heartbeatOnline(node, renderNow) ? node.telemetry?.metrics : undefined
                          if (!m) {
                            return <span className="cell-sub tabular">—</span>
                          }
                          const f = node.telemetry?.facts
                          const cpuPct = Math.min(100, Math.max(0, Number.isFinite(m.cpu) ? m.cpu : 0))
                          const memPct = formatUsagePct(m.mem_used, f?.mem_total)
                          const cpuTone = usageTone(cpuPct)
                          const memTone = usageTone(memPct)
                          return (
                            <button
                              type="button"
                              className="telemetry-cell-btn"
                              aria-label={`${dict.telemetry.hostInspector}: ${node.name}`}
                              onClick={(e) => {
                                e.stopPropagation()
                                setInspectId(node.id)
                              }}
                            >
                              <span className="telemetry-inline-row tabular ltr-force">
                                <span className="telemetry-inline-pill">
                                  <span className="telemetry-inline-label">CPU</span>
                                  <span className="mono">{cpuPct.toFixed(1)}%</span>
                                  <span className="telemetry-inline-meter" aria-hidden="true">
                                    <span className={`telemetry-inline-fill tone-${cpuTone}`} style={{ width: `${cpuPct}%` }} />
                                  </span>
                                </span>
                                <span className="cell-sub" aria-hidden="true">·</span>
                                <span className="telemetry-inline-pill">
                                  <span className="telemetry-inline-label">RAM</span>
                                  <span className="mono">{memPct !== null ? `${Math.round(memPct)}%` : formatBytes(m.mem_used)}</span>
                                  {memPct !== null && (
                                    <span className="telemetry-inline-meter" aria-hidden="true">
                                      <span className={`telemetry-inline-fill tone-${memTone}`} style={{ width: `${memPct}%` }} />
                                    </span>
                                  )}
                                </span>
                              </span>
                              <span className="telemetry-rate-row mono tabular ltr-force">
                                <span className="telemetry-rate-up">↑ {formatRateBps(m.net_tx)}</span>
                                <span className="telemetry-rate-down">↓ {formatRateBps(m.net_rx)}</span>
                              </span>
                            </button>
                          )
                        })()}
                      </td>

                      <td className="tabular cell-nowrap">
                        <div>{routeStats.total}</div>
                        {routeStats.total > 0 && (
                          <div className="cell-sub tabular">
                            {fmt(dict.nodes.routeParticipation, {
                              in: routeStats.ingress,
                              relay: routeStats.relay,
                              out: routeStats.egress,
                            })}
                          </div>
                        )}
                      </td>

                      <td className="cell-nowrap">
                        <Tooltip
                          content={
                            offline
                              ? `目标修订 r${node.desired_revision} · 已导出 r${node.exported_revision || 0}（脱机免心跳）`
                              : node.error || `目标修订 r${node.desired_revision} · 已应用 r${node.applied_revision}`
                          }
                        >
                          <Badge text={rev.text} tone={rev.tone} />
                        </Tooltip>
                      </td>

                      <td className="sticky-col-end" onClick={(e) => e.stopPropagation()}>
                        <div className="row-actions">
                          <Tooltip content={dict.telemetry.hostInspector}>
                            <button
                              type="button"
                              className="icon-btn icon-btn-compact"
                              aria-label={`${dict.telemetry.hostInspector}: ${node.name}`}
                              onClick={() => setInspectId(node.id)}
                            >
                              <Activity size={15} />
                            </button>
                          </Tooltip>
                          {!node.embedded && (
                            <button
                              type="button"
                              className="btn btn-sm btn-ghost"
                              disabled={node.revoked}
                              onClick={() => setOnboardingNode(node)}
                            >
                              {offline ? <Download size={13} /> : <QrCode size={13} />}
                              <span>{offline ? '脱机配置' : dict.nodes.onboarding}</span>
                            </button>
                          )}
                          <button
                            type="button"
                            className="btn btn-sm btn-ghost"
                            disabled={node.revoked}
                            onClick={() => {
                              setEditingNode(node)
                              setEditorOpen(true)
                            }}
                          >
                            <Edit3 size={13} />
                            <span>{dict.common.edit}</span>
                          </button>

                          <Dropdown
                            menuLabel={`${node.name} 更多操作`}
                            trigger={(_open, toggle) => (
                              <button
                                type="button"
                                className="icon-btn icon-btn-compact"
                                aria-label={`${node.name} 更多操作`}
                                onClick={() => {
                                  if (window.innerWidth <= 768) setMobileSheetNode(node)
                                  else toggle()
                                }}
                              >
                                <MoreHorizontal size={16} />
                              </button>
                            )}
                            items={[
                              {
                                id: 'inspect',
                                label: dict.telemetry.hostInspector,
                                icon: <Activity size={14} />,
                                onSelect: () => setInspectId(node.id),
                              },
                              ...(effectiveSources(node).length > 0
                                ? [
                                    {
                                      id: 'config',
                                      label: '查看派生隧道配置',
                                      icon: <FileCode2 size={14} />,
                                      disabled: node.revoked || node.disabled,
                                      onSelect: () => setConfigNode(node),
                                    },
                                  ]
                                : []),
                              {
                                id: 'toggle',
                                label: node.disabled ? '立即启用节点' : '停用节点（可撤销）',
                                icon: <Power size={14} />,
                                disabled: node.revoked,
                                onSelect: () => void toggleDisabled(node),
                              },
                              ...(!node.embedded
                                ? [
                                    ...(!offline
                                      ? [
                                          {
                                            id: 'revoke',
                                            label: '吊销节点凭据…',
                                            icon: <ShieldOff size={14} />,
                                            danger: true,
                                            disabled: node.revoked,
                                            separatorBefore: true,
                                            onSelect: () => setDangerAction({ node, kind: 'revoke' }),
                                          },
                                        ]
                                      : []),
                                    {
                                      id: 'delete',
                                      label: '永久删除节点…',
                                      icon: <Trash2 size={14} />,
                                      danger: true,
                                      separatorBefore: offline,
                                      onSelect: () => setDangerAction({ node, kind: 'delete' }),
                                    },
                                  ]
                                : []),
                            ]}
                          />
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>

          {/* Mobile Card List (<= 640px) */}
          <div className="mobile-cards" role="list" aria-label={`${roleLabel}卡片列表`}>
            {pageRows.map((node) => {
              const offline = isOfflineNode(node)
              const hasInbound = nodeHasInbound(node)
              const st = presence(node, renderNow)
              const rev = revisionState(node)
              const routeStats = routeBreakdownByNode.get(node.id) || { total: 0, ingress: 0, relay: 0, egress: 0 }
              const isSelected = selectedNode?.id === node.id
              return (
                <article key={node.id} className={`mobile-card ${isSelected ? 'is-selected' : ''}`} role="listitem">
                  <div className="mobile-card-head">
                    <button
                      type="button"
                      className="node-cell-trigger"
                      onClick={() => setInspectId(isSelected ? '' : node.id)}
                    >
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                        <span className="node-name">{node.name}</span>
                        {node.embedded && <Badge text="内置" tone="neutral" />}
                        {offline && <Badge text="脱机模式" tone="info" />}
                        {!hasInbound && <Badge text={dict.nodes.pureOutboundBadge} tone="neutral" />}
                      </span>
                      <span className="cell-sub mono ltr-force tabular">
                        {offline
                          ? nodeSeenSummary(node, renderNow, true)
                          : `${node.software_version || '未上报版本'} · ${node.last_seen ? seenText(node.last_seen, renderNow, true) : node.id.slice(0, 12)}`}
                      </span>
                    </button>
                    <Badge text={st.text} tone={st.tone} dot pulse={st.tone === 'good'} />
                  </div>

                  <div className="mobile-card-meta">
                    {hasInbound &&
                      (() => {
                        const activeEntries = effectiveServerTunnels(node).filter((e) => e.enabled)
                        return (
                          <div className="protocol-stack-list">
                            {activeEntries.map((entry) => {
                              const ep = tunnelEntryEndpoints(node, entry).find((x) => x.enabled)
                              const epText = ep
                                ? endpoint(ep.host, ep.port)
                                : node.address
                                  ? endpoint(node.address, entry.tunnel?.listen_port || node.port)
                                  : ''
                              const label = entry.name?.trim()
                              return (
                                <div key={entry.id} className="protocol-stack-row">
                                  <div className="protocol-stack-main">
                                    {tunnelCompactBadges(entry.tunnel).map((b) => (
                                      <Badge key={b.text} text={b.text} tone={b.tone} className="badge-sm" />
                                    ))}
                                    {label && <span className="protocol-stack-name">{label}</span>}
                                  </div>
                                  {epText && <code className="protocol-stack-ep ltr-force tabular">{epText}</code>}
                                </div>
                              )
                            })}
                          </div>
                        )
                      })()}
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                      <span className="cell-sub tabular">
                        {routeStats.total > 0
                          ? `${dict.nodes.colRoutes} ${routeStats.total} (${fmt(dict.nodes.routeParticipation, {
                              in: routeStats.ingress,
                              relay: routeStats.relay,
                              out: routeStats.egress,
                            })})`
                          : `${dict.nodes.colRoutes} 0`}
                      </span>
                      <Badge text={rev.text} tone={rev.tone} />
                    </div>
                    {(() => {
                      const m = !offline && heartbeatOnline(node, renderNow) ? node.telemetry?.metrics : undefined
                      if (!m) return null
                      const f = node.telemetry?.facts
                      const cpuPct = Math.min(100, Math.max(0, Number.isFinite(m.cpu) ? m.cpu : 0))
                      const memPct = formatUsagePct(m.mem_used, f?.mem_total)
                      return (
                        <div className="mobile-telemetry-row mono tabular ltr-force">
                          <span className="cell-sub">
                            CPU {cpuPct.toFixed(1)}% · RAM {memPct !== null ? `${Math.round(memPct)}%` : formatBytes(m.mem_used)}
                          </span>
                          <span className="telemetry-rate-row">
                            <span>↑ {formatRateBps(m.net_tx)}</span>
                            <span className="telemetry-rate-down">↓ {formatRateBps(m.net_rx)}</span>
                          </span>
                        </div>
                      )
                    })()}
                  </div>

                  <div className="mobile-card-actions">
                    {!node.embedded && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={node.revoked}
                        onClick={() => setOnboardingNode(node)}
                      >
                        {offline ? <Download size={14} /> : <QrCode size={14} />}
                        <span>{offline ? '脱机配置' : dict.nodes.onboarding}</span>
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={node.revoked}
                      onClick={() => {
                        setEditingNode(node)
                        setEditorOpen(true)
                      }}
                    >
                      <Edit3 size={14} />
                      <span>{dict.common.edit}</span>
                    </button>
                    <button
                      type="button"
                      className="icon-btn"
                      aria-label={`${node.name} 更多操作`}
                      onClick={() => setMobileSheetNode(node)}
                    >
                      <MoreHorizontal size={18} />
                    </button>
                  </div>
                </article>
              )
            })}
          </div>

          <Pagination
            total={filteredRows.length}
            page={safePage}
            pageSize={pageSize}
            onPageChange={setPageIndex}
            onPageSizeChange={setPageSize}
          />
        </>
      )}
    </div>
  )

  const inspectorContent = selectedNode ? (() => {
    const offline = isOfflineNode(selectedNode)
    const telem = selectedNode.telemetry
    const facts = telem?.facts
    const liveMetrics = !offline && heartbeatOnline(selectedNode, renderNow) ? telem?.metrics : undefined
    const cpuPct = liveMetrics ? Math.min(100, Math.max(0, Number.isFinite(liveMetrics.cpu) ? liveMetrics.cpu : 0)) : null
    const memPct = liveMetrics ? formatUsagePct(liveMetrics.mem_used, facts?.mem_total) : null
    const diskPct = liveMetrics ? formatUsagePct(liveMetrics.disk_used, facts?.disk_total) : null
    const effectiveIps = effectiveNodeIps(selectedNode)
    const hasSwap = Boolean(facts?.swap_total && facts.swap_total > 0)
    const ipv4Secondary =
      facts?.ipv4 && effectiveIps.ipv4 && facts.ipv4 !== effectiveIps.ipv4 ? ` (${facts.ipv4})` : ''
    const archVirtText = [facts?.arch, facts?.virt].filter(Boolean).join(' · ') || '—'
    const softwareText = offline
      ? dict.common.standalone
      : selectedNode.software_version
        ? selectedNode.software_commit
          ? `${selectedNode.software_version} · ${selectedNode.software_commit.slice(0, 10)}`
          : selectedNode.software_version
        : '—'
    const revisionText = offline
      ? `r${selectedNode.exported_revision || 0} / r${selectedNode.desired_revision}`
      : selectedNode.last_seen > 0
        ? `r${selectedNode.applied_revision} / r${selectedNode.desired_revision} · ${seenText(selectedNode.last_seen, renderNow, false)}`
        : `r${selectedNode.applied_revision} / r${selectedNode.desired_revision}`

    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
            <Badge text={presence(selectedNode, renderNow).text} tone={presence(selectedNode, renderNow).tone} dot />
            <Badge
              text={nodeHasInbound(selectedNode) ? dict.nodes.filterInbound : dict.nodes.pureOutboundBadge}
              tone="neutral"
            />
            {selectedNode.embedded && <Badge text="内置" tone="accent" />}
            {offline && <Badge text="脱机模式" tone="info" />}
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <code className="cell-sub ltr-force">{selectedNode.id}</code>
            <button
              type="button"
              className={`btn btn-sm btn-ghost ${copiedId === selectedNode.id ? 'copy-bounce' : ''}`}
              style={{ minWidth: 34, minHeight: 34, padding: '0 8px' }}
              aria-label="复制节点 ID"
              onClick={() => void handleCopy(selectedNode.id, selectedNode.id)}
            >
              {copiedId === selectedNode.id ? <Check size={12} style={{ color: 'var(--good)' }} /> : <Copy size={12} />}
            </button>
          </div>
        </div>

        {selectedNode.error && !offline && <Alert tone="bad">{selectedNode.error}</Alert>}
        {attentionReasons(selectedNode, renderNow).length > 0 && (!selectedNode.error || offline) && (
          <Alert tone="warn">待排查项：{attentionReasons(selectedNode, renderNow).join(' · ')}</Alert>
        )}

        {/* Section 1 — Live Resource & Network Load (4 Metric Cards) */}
        <section className="telemetry-section" aria-label={dict.telemetry.liveSectionTitle}>
          <div className="telemetry-section-head">
            <span className="form-section-title">{dict.telemetry.liveSectionTitle}</span>
            <span className="cell-sub tabular">
              {offline ? (
                dict.common.standalone
              ) : telem?.updated_at ? (
                <>
                  {dict.dashboard.updatedAt}{' '}
                  <span className="mono ltr-force">{seenText(telem.updated_at, renderNow, false)}</span>
                </>
              ) : (
                dict.telemetry.noTelemetryYet
              )}
            </span>
          </div>

          <div className="telemetry-modal-grid">
            {/* 1. CPU & System Load */}
            <div className="telemetry-metric-card">
              <div className="telemetry-metric-top">
                <span>{dict.telemetry.cpuCardTitle}</span>
                <span className="mono tabular ltr-force">
                  {facts?.cpu_cores ? fmt(dict.telemetry.coresCount, { n: facts.cpu_cores }) : '—'}
                </span>
              </div>
              <div className="telemetry-metric-value mono tabular ltr-force">
                {cpuPct !== null ? `${cpuPct.toFixed(1)}%` : '—'}
              </div>
              <div className="telemetry-bar-track" aria-hidden="true">
                <div
                  className={`telemetry-bar-fill tone-${usageTone(cpuPct)}`}
                  style={{ width: `${cpuPct ?? 0}%` }}
                />
              </div>
              <div className="telemetry-metric-sub tabular">
                {liveMetrics ? (
                  <span>
                    {dict.telemetry.loadLabel}:{' '}
                    <span className="mono tabular ltr-force">
                      {`${liveMetrics.load[0].toFixed(2)} / ${liveMetrics.load[1].toFixed(2)} / ${liveMetrics.load[2].toFixed(2)}`}
                    </span>
                  </span>
                ) : (
                  <span className="mono ltr-force" style={{ alignSelf: 'flex-start' }}>—</span>
                )}
              </div>
            </div>

            {/* 2. Physical Memory & Swap */}
            <div className="telemetry-metric-card">
              <div className="telemetry-metric-top">
                <span>{dict.telemetry.memCardTitle}</span>
                <span className="mono tabular ltr-force">{facts?.mem_total ? formatBytes(facts.mem_total) : '—'}</span>
              </div>
              <div className="telemetry-metric-value mono tabular ltr-force">
                {liveMetrics ? (memPct !== null ? `${memPct.toFixed(1)}%` : formatBytes(liveMetrics.mem_used)) : '—'}
              </div>
              <div className="telemetry-bar-track" aria-hidden="true">
                <div
                  className={`telemetry-bar-fill tone-${usageTone(memPct)}`}
                  style={{ width: `${memPct ?? 0}%` }}
                />
              </div>
              <div className="telemetry-metric-sub tabular">
                <span className="mono tabular ltr-force" style={{ alignSelf: 'flex-start' }}>
                  {liveMetrics
                    ? `${formatBytes(liveMetrics.mem_used)} / ${facts?.mem_total ? formatBytes(facts.mem_total) : '—'}`
                    : '—'}
                </span>
                <span>
                  {!liveMetrics && !facts ? (
                    <span className="mono ltr-force">—</span>
                  ) : hasSwap ? (
                    <>
                      {dict.telemetry.swapLabel}:{' '}
                      <span className="mono tabular ltr-force">
                        {`${liveMetrics ? formatBytes(liveMetrics.swap_used ?? 0) : '—'} / ${formatBytes(facts!.swap_total)}`}
                      </span>
                    </>
                  ) : (
                    `${dict.telemetry.swapLabel}: ${dict.telemetry.swapDisabled}`
                  )}
                </span>
              </div>
            </div>

            {/* 3. Disk Storage */}
            <div className="telemetry-metric-card">
              <div className="telemetry-metric-top">
                <span>{dict.telemetry.diskCardTitle}</span>
                <span className="mono tabular ltr-force">{facts?.disk_total ? formatBytes(facts.disk_total) : '—'}</span>
              </div>
              <div className="telemetry-metric-value mono tabular ltr-force">
                {liveMetrics ? (diskPct !== null ? `${diskPct.toFixed(1)}%` : formatBytes(liveMetrics.disk_used)) : '—'}
              </div>
              <div className="telemetry-bar-track" aria-hidden="true">
                <div
                  className={`telemetry-bar-fill tone-${usageTone(diskPct)}`}
                  style={{ width: `${diskPct ?? 0}%` }}
                />
              </div>
              <div className="telemetry-metric-sub tabular">
                <span className="mono tabular ltr-force" style={{ alignSelf: 'flex-start' }}>
                  {liveMetrics
                    ? `${formatBytes(liveMetrics.disk_used)} / ${facts?.disk_total ? formatBytes(facts.disk_total) : '—'}`
                    : '—'}
                </span>
              </div>
            </div>

            {/* 4. Physical NIC Throughput */}
            <div className="telemetry-metric-card">
              <div className="telemetry-metric-top">
                <span>{dict.telemetry.netCardTitle}</span>
              </div>
              <div className="telemetry-net-rates mono tabular ltr-force">
                <span>↑ {liveMetrics ? formatRateBps(liveMetrics.net_tx) : '—'}</span>
                <span className="telemetry-rate-down">↓ {liveMetrics ? formatRateBps(liveMetrics.net_rx) : '—'}</span>
              </div>
              <div className="telemetry-metric-sub tabular">
                {liveMetrics ? (
                  <>
                    <span>
                      {dict.telemetry.cumulativeLabel}{' '}
                      <span className="mono tabular ltr-force">
                        {`↑ ${formatBytes(liveMetrics.net_tx_total)} · ↓ ${formatBytes(liveMetrics.net_rx_total)}`}
                      </span>
                    </span>
                    <span>
                      <span className="mono tabular ltr-force">{`TCP ${liveMetrics.tcp} · UDP ${liveMetrics.udp}`}</span>
                      {' · '}
                      {dict.telemetry.procsLabel}{' '}
                      <span className="mono tabular ltr-force">{liveMetrics.procs}</span>
                    </span>
                  </>
                ) : (
                  <span className="mono ltr-force" style={{ alignSelf: 'flex-start' }}>—</span>
                )}
              </div>
            </div>
          </div>
        </section>

        {/* Section 2 — Host Hardware & System Profile (2-Column Key-Value Grid) */}
        <section className="telemetry-section" aria-label={dict.telemetry.factsSectionTitle}>
          <span className="form-section-title">{dict.telemetry.factsSectionTitle}</span>
          <div className="telemetry-facts-grid">
            <div className="telemetry-fact-row">
              <span className="telemetry-fact-label">{dict.telemetry.factHostname}</span>
              <span className="telemetry-fact-val-wrap">
                <span className="telemetry-fact-val mono ltr-force">{facts?.hostname || '—'}</span>
              </span>
            </div>
            <div className="telemetry-fact-row">
              <span className="telemetry-fact-label">{dict.telemetry.factOs}</span>
              <span className="telemetry-fact-val-wrap">
                <span className="telemetry-fact-val ltr-force">{facts?.os || '—'}</span>
              </span>
            </div>
            <div className="telemetry-fact-row">
              <span className="telemetry-fact-label">{dict.telemetry.factKernel}</span>
              <span className="telemetry-fact-val-wrap">
                <span className="telemetry-fact-val mono ltr-force">{facts?.kernel || '—'}</span>
              </span>
            </div>
            <div className="telemetry-fact-row">
              <span className="telemetry-fact-label">{dict.telemetry.factArchVirt}</span>
              <span className="telemetry-fact-val-wrap">
                <span className="telemetry-fact-val mono ltr-force">{archVirtText}</span>
              </span>
            </div>
            <div className="telemetry-fact-row">
              <span className="telemetry-fact-label">{dict.telemetry.factCpu}</span>
              <span className="telemetry-fact-val-wrap">
                <span className="telemetry-fact-val ltr-force">{facts?.cpu_name || '—'}</span>
              </span>
            </div>
            <div className="telemetry-fact-row">
              <span className="telemetry-fact-label">{dict.telemetry.factUptime}</span>
              <span className="telemetry-fact-val-wrap">
                <span className="telemetry-fact-val mono tabular ltr-force">
                  {formatUptimeHuman(liveMetrics?.uptime, locale)}
                </span>
              </span>
            </div>
            <div className="telemetry-fact-row">
              <span className="telemetry-fact-label">{dict.telemetry.factIpv4}</span>
              <span className="telemetry-fact-val-wrap">
                <span className="telemetry-fact-val mono tabular ltr-force">
                  {effectiveIps.ipv4 ? `${effectiveIps.ipv4}${ipv4Secondary}` : '—'}
                </span>
                {effectiveIps.ipv4 && (
                  <button
                    type="button"
                    className={`icon-btn icon-btn-inline ${copiedId === `ipv4-${selectedNode.id}` ? 'copy-bounce' : ''}`}
                    aria-label={`${dict.common.copy} IPv4`}
                    onClick={() => void handleCopy(effectiveIps.ipv4!, `ipv4-${selectedNode.id}`)}
                  >
                    {copiedId === `ipv4-${selectedNode.id}` ? (
                      <Check size={12} style={{ color: 'var(--good)' }} />
                    ) : (
                      <Copy size={12} />
                    )}
                  </button>
                )}
              </span>
            </div>
            <div className="telemetry-fact-row">
              <span className="telemetry-fact-label">{dict.telemetry.factIpv6}</span>
              <span className="telemetry-fact-val-wrap">
                <span className="telemetry-fact-val mono tabular ltr-force">{effectiveIps.ipv6 || '—'}</span>
                {effectiveIps.ipv6 && (
                  <button
                    type="button"
                    className={`icon-btn icon-btn-inline ${copiedId === `ipv6-${selectedNode.id}` ? 'copy-bounce' : ''}`}
                    aria-label={`${dict.common.copy} IPv6`}
                    onClick={() => void handleCopy(effectiveIps.ipv6!, `ipv6-${selectedNode.id}`)}
                  >
                    {copiedId === `ipv6-${selectedNode.id}` ? (
                      <Check size={12} style={{ color: 'var(--good)' }} />
                    ) : (
                      <Copy size={12} />
                    )}
                  </button>
                )}
              </span>
            </div>
            <div className="telemetry-fact-row">
              <span className="telemetry-fact-label">{dict.telemetry.factSoftware}</span>
              <span className="telemetry-fact-val-wrap">
                <span className="telemetry-fact-val mono tabular ltr-force">{softwareText}</span>
              </span>
            </div>
            <div className="telemetry-fact-row">
              <span className="telemetry-fact-label">{dict.telemetry.factRevision}</span>
              <span className="telemetry-fact-val-wrap">
                <span className="telemetry-fact-val mono tabular ltr-force">{revisionText}</span>
              </span>
            </div>
          </div>
        </section>

        {(nodeHasInbound(selectedNode) || Boolean(selectedNode.tunnels?.length)) && (
          <div className="inspector-card" style={{ padding: 14, display: 'grid', gap: 12 }}>
            <span className="form-section-title">入站隧道与连接入口</span>
            {effectiveServerTunnels(selectedNode).map((entry) => {
              const eps = tunnelEntryEndpoints(selectedNode, entry)
              return (
                <div
                  key={entry.id}
                  style={{
                    padding: 10,
                    borderRadius: 'var(--radius-md)',
                    border: '1px solid var(--line-subtle)',
                    background: 'var(--surface-1)',
                    display: 'grid',
                    gap: 6,
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                      <strong style={{ fontSize: 'var(--fs-body)' }}>{tunnelEntryLabel(entry, selectedNode.port)}</strong>
                      {tunnelConfigBadges(entry.tunnel).map((b) => (
                        <Badge key={b.text} text={b.text} tone={b.tone} className="badge-sm" />
                      ))}
                    </div>
                    <Badge text={entry.enabled ? '已启用' : '已停用'} tone={entry.enabled ? 'good' : 'neutral'} className="badge-sm" />
                  </div>
                  <div className="cell-sub mono ltr-force">
                    本地监听：{endpoint(entry.tunnel?.listen_host || '127.0.0.1', entry.tunnel?.listen_port || 0)}
                  </div>
                  {eps.map((ep) => (
                    <div key={ep.id} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: 'var(--fs-caption)' }}>
                      <span>{ep.name}</span>
                      <code className="ltr-force tabular">{endpoint(ep.host, ep.port)}</code>
                    </div>
                  ))}
                </div>
              )
            })}
          </div>
        )}

        {(effectiveSources(selectedNode).length > 0 || !nodeHasInbound(selectedNode)) && (
          <div className="inspector-card" style={{ padding: 14, display: 'grid', gap: 8 }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span className="form-section-title">出站连接对端与派生配置</span>
              <button
                type="button"
                className="btn btn-sm btn-soft"
                disabled={selectedNode.revoked || selectedNode.disabled || !effectiveSources(selectedNode).length}
                onClick={() => {
                  const target = selectedNode
                  setInspectId('')
                  setConfigNode(target)
                }}
              >
                <FileCode2 size={13} />
                <span>查看完整 JSON</span>
              </button>
            </div>
            {effectiveSources(selectedNode).length === 0 ? (
              <span className="cell-sub">当前未通过转发路由主动连接其它入站监听节点。</span>
            ) : (
              effectiveSources(selectedNode).map((srv) => (
                <div key={srv.id} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: 'var(--fs-body)' }}>
                  <span>{srv.name}</span>
                  <code className="cell-sub ltr-force">{endpoint(srv.address, srv.port)}</code>
                </div>
              ))
            )}
          </div>
        )}
      </div>
    )
  })() : null

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      <PageHeaderActions>
        <button
          type="button"
          className="btn btn-sm btn-primary"
          onClick={openCreateEditor}
        >
          <Plus size={15} />
          <span>{dict.nodes.newNode}</span>
        </button>
      </PageHeaderActions>

      <div className="toolbar">
        <Segmented<NodeFilter>
          ariaLabel="节点状态筛选"
          value={filter}
          onChange={handleFilterChange}
          options={[
            { value: 'all', label: `${dict.common.all} (${tabCounts.all})` },
            { value: 'inbound', label: `${dict.nodes.filterInbound} (${tabCounts.inbound})` },
            { value: 'outbound', label: `${dict.nodes.filterOutbound} (${tabCounts.outbound})` },
            { value: 'online', label: `${dict.common.online} (${tabCounts.online})` },
            { value: 'offline', label: `${dict.common.standalone} (${tabCounts.offline})` },
            { value: 'attention', label: `${dict.common.attention} (${tabCounts.attention})` },
            { value: 'disabled', label: `${dict.common.disabled} (${tabCounts.disabled})` },
          ]}
        />

        <SearchInput
          value={query}
          onChange={setQuery}
          ariaLabel={`搜索${roleLabel}`}
          placeholder={dict.nodes.searchPlaceholder}
        />
      </div>

      <div className="panel">{tablePane}</div>

      <DetailModal
        open={!!selectedNode}
        onClose={() => setInspectId('')}
        size="lg"
        kicker={roleLabel}
        title={selectedNode?.name || ''}
        resetScrollKey={selectedNode?.id}
        onStep={selectedPageIndex >= 0 ? stepInspect : undefined}
        canStepPrev={selectedPageIndex > 0}
        canStepNext={selectedPageIndex >= 0 && selectedPageIndex < pageRows.length - 1}
        footer={
          selectedNode ? (
            <>
              {!isOfflineNode(selectedNode) && (
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={selectedNode.revoked || refreshingIds.has(selectedNode.id)}
                  onClick={() => void refreshSingleNode(selectedNode)}
                >
                  <RefreshCw size={14} className={refreshingIds.has(selectedNode.id) ? 'spin' : ''} />
                  <span>{dict.telemetry.refreshNow}</span>
                </button>
              )}
              {!selectedNode.embedded && (
                <button
                  type="button"
                  className="btn btn-sm btn-ghost"
                  disabled={selectedNode.revoked}
                  onClick={() => {
                    const target = selectedNode
                    setInspectId('')
                    setOnboardingNode(target)
                  }}
                >
                  {isOfflineNode(selectedNode) ? <Download size={14} /> : <QrCode size={14} />}
                  <span>{isOfflineNode(selectedNode) ? '脱机配置' : dict.nodes.onboarding}</span>
                </button>
              )}
              <button
                type="button"
                className="btn btn-sm btn-soft"
                disabled={selectedNode.revoked}
                onClick={() => {
                  const target = selectedNode
                  setInspectId('')
                  setEditingNode(target)
                  setEditorOpen(true)
                }}
              >
                <Edit3 size={14} />
                <span>{dict.common.edit}</span>
              </button>
              <button
                type="button"
                className="btn btn-sm btn-primary"
                onClick={() => setInspectId('')}
              >
                <span>{dict.common.close}</span>
              </button>
            </>
          ) : undefined
        }
      >
        {inspectorContent}
      </DetailModal>

      <NodeEditorModal
        open={editorOpen}
        defaultEnableInbound={filter === 'inbound'}
        node={editingNode}
        defaultName={defaultName}
        onClose={closeEditor}
        onSaved={handleEditorSaved}
      />

      <NodeOnboardingModal
        node={liveOnboardingNode}
        onClose={closeOnboarding}
        onExported={handleOnboardingExported}
      />

      <ActionSheet
        open={!!mobileSheetNode}
        title={mobileSheetNode ? `${roleLabel} · ${mobileSheetNode.name}` : undefined}
        onClose={() => setMobileSheetNode(null)}
        options={
          mobileSheetNode
            ? [
                {
                  label: dict.telemetry.hostInspector,
                  icon: <Activity size={16} />,
                  onSelect: () => setInspectId(mobileSheetNode.id),
                },
                {
                  label: '编辑配置',
                  icon: <Edit3 size={16} />,
                  disabled: mobileSheetNode.revoked,
                  onSelect: () => {
                    setEditingNode(mobileSheetNode)
                    setEditorOpen(true)
                  },
                },
                ...(!mobileSheetNode.embedded
                  ? [
                      {
                        label: isOfflineNode(mobileSheetNode) ? '导出脱机配置' : '快捷接入命令',
                        icon: isOfflineNode(mobileSheetNode) ? <Download size={16} /> : <QrCode size={16} />,
                        disabled: mobileSheetNode.revoked,
                        onSelect: () => setOnboardingNode(mobileSheetNode),
                      },
                    ]
                  : []),
                ...(effectiveSources(mobileSheetNode).length > 0
                  ? [
                      {
                        label: '查看派生隧道配置',
                        icon: <FileCode2 size={16} />,
                        disabled: mobileSheetNode.revoked || mobileSheetNode.disabled,
                        onSelect: () => setConfigNode(mobileSheetNode),
                      },
                    ]
                  : []),
                {
                  label: mobileSheetNode.disabled ? '启用节点' : '停用节点（可撤销）',
                  icon: <Power size={16} />,
                  disabled: mobileSheetNode.revoked,
                  onSelect: () => void toggleDisabled(mobileSheetNode),
                },
                ...(!mobileSheetNode.embedded
                  ? [
                      ...(!isOfflineNode(mobileSheetNode)
                        ? [
                            {
                              label: '吊销节点凭据',
                              icon: <ShieldOff size={16} />,
                              danger: true,
                              disabled: mobileSheetNode.revoked,
                              onSelect: () => setDangerAction({ node: mobileSheetNode, kind: 'revoke' }),
                            },
                          ]
                        : []),
                      {
                        label: '永久删除节点',
                        icon: <Trash2 size={16} />,
                        danger: true,
                        onSelect: () => setDangerAction({ node: mobileSheetNode, kind: 'delete' }),
                      },
                    ]
                  : []),
              ]
            : []
        }
      />

      <AlertDialog
        open={!!dangerAction}
        onClose={() => setDangerAction(null)}
        title={dangerAction?.kind === 'revoke' ? `吊销「${dangerAction.node.name}」凭据` : `永久删除「${dangerAction?.node.name || ''}」`}
        lossSummary={
          dangerAction?.kind === 'revoke'
            ? `吊销后「${dangerAction.node.name}」将失去控制面认证权限。`
            : `将删除「${dangerAction?.node.name || ''}」及关联的 ${dangerAction ? nodeMappings(dangerAction.node.id).length : 0} 条映射。`
        }
        confirmLabel={dangerAction?.kind === 'revoke' ? '确认吊销' : '确认删除'}
        onConfirm={commitDanger}
      />

      <Modal
        open={!!configNode}
        onClose={() => setConfigNode(null)}
        size="lg"
        title={`派生配置 · ${configNode?.name || ''}`}
        hideSave
      >
        {configNode &&
          effectiveSources(configNode).map((source) => {
            const entries = effectiveServerTunnels(source).filter((e) => e.enabled)
            const fallbackTid = entries[0]?.id || 'primary'
            const usedIds = new Set<string>()
            for (const m of mappings) {
              if (m.hops && m.hops.length > 0) {
                let fromId = effectiveIngressId(m)
                for (const hop of m.hops) {
                  const toId = hop.next_node_id
                  const dir =
                    hop.resolved_direction ||
                    (hop.dial_mode === 'forward' || hop.dial_mode === 'reverse'
                      ? hop.dial_mode
                      : nodeHasInbound(nodes.find((n) => n.id === toId))
                        ? 'forward'
                        : 'reverse')
                  if (dir === 'forward' && fromId === configNode.id && toId === source.id) {
                    usedIds.add(hop.tunnel_id || m.tunnel_id || fallbackTid)
                  } else if (dir !== 'forward' && toId === configNode.id && fromId === source.id) {
                    usedIds.add(hop.tunnel_id || m.tunnel_id || fallbackTid)
                  }
                  fromId = toId
                }
              } else if (m.client_id === configNode.id && m.server_id === source.id) {
                usedIds.add(m.tunnel_id || fallbackTid)
              }
            }
            const matchedEntries = entries.filter((e) => usedIds.has(e.id))
            const payloadValue =
              source.tunnels?.length && matchedEntries.length > 0
                ? matchedEntries.length === 1
                  ? matchedEntries[0].client_tunnel || source.client_tunnel
                  : matchedEntries.map((e) => ({
                      tunnel_id: e.id,
                      name: tunnelEntryLabel(e, source.port),
                      client_tunnel: e.client_tunnel,
                    }))
                : source.client_tunnel
            const jsonText = payloadValue ? JSON.stringify(payloadValue, null, 2) : '对端节点尚无下发模板'
            return (
              <div key={source.id} className="field">
                <div className="field-label">
                  <span>连接对端：{source.name} · <code className="ltr-force">{endpoint(source.address, source.port)}</code></span>
                  <button
                    type="button"
                    className={`btn btn-sm btn-ghost ${copiedId === `cfg-${source.id}` ? 'copy-bounce' : ''}`}
                    onClick={() => void handleCopy(jsonText, `cfg-${source.id}`)}
                  >
                    {copiedId === `cfg-${source.id}` ? <Check size={13} style={{ color: 'var(--good)' }} /> : <Copy size={13} />}
                    <span>{copiedId === `cfg-${source.id}` ? '已复制' : '复制 JSON'}</span>
                  </button>
                </div>
                <textarea
                  className="mono ltr-force"
                  rows={9}
                  readOnly
                  spellCheck={false}
                  value={jsonText}
                  onClick={(e) => e.currentTarget.select()}
                />
              </div>
            )
          })}
      </Modal>
    </div>
  )
}
