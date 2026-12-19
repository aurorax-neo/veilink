import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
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
  effectiveServerTunnels,
  endpoint,
  heartbeatOnline,
  isOfflineNode,
  needsAttention,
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
} from '../format'
import { cycleSort, sortRows, type SortState } from '../lib/tableSort'
import { registerPageRefresh } from '../pageRefresh'
import { stream } from '../stream'
import type { Node } from '../types'
import { NodeEditorModal } from '../components/NodeEditorModal'
import { NodeOnboardingModal } from '../components/NodeOnboardingModal'
import { Alert, Badge, EmptyState, Tooltip } from '../components/ui/Badge'
import { Dropdown, PageHeaderActions, PageTabBar } from '../components/ui/Controls'
import { ActionSheet, AlertDialog, InspectorDrawer, Modal, Popconfirm } from '../components/ui/Overlays'
import { Pagination, SortHeaderButton } from '../components/ui/Pagination'
import { SkeletonTable } from '../components/ui/Skeleton'

type NodeFilter = 'all' | 'online' | 'offline' | 'attention' | 'disabled'
type NodeSortKey = 'name' | 'status' | 'mappings' | 'revision'

function statusRank(node: Node, nowMs: number): number {
  if (node.revoked) return 0
  if (node.disabled) return 1
  if (node.error && !isOfflineNode(node)) return 2
  if (needsAttention(node, nowMs)) return 3
  if (isOfflineNode(node)) return 4
  if (heartbeatOnline(node, nowMs)) return 5
  return 2
}

export function NodesView({ role }: { role: 'server' | 'client' }) {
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
    inspectId,
    setInspectId,
    toast,
    showSnackbar,
    dict,
  } = useConsole()
  const isServer = role === 'server'
  const roleLabel = isServer ? '公网网关' : '内网节点'

  const [filter, setFilter] = useState<NodeFilter>('all')
  const [query, setQuery] = useState('')
  const [sort, setSort] = useState<SortState<NodeSortKey>>({ key: null, dir: null })
  const [pageIndex, setPageIndex] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [now, setNow] = useState(() => serverNowMs())

  const [editorOpen, setEditorOpen] = useState(false)
  const [editingNode, setEditingNode] = useState<Node | null>(null)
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
    setFilter('all')
    setQuery('')
    setSort({ key: null, dir: null })
    setPageIndex(1)
  }, [role])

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
    async (node: Node) => {
      if (node.revoked || isOfflineNode(node)) return
      setRefreshingIds((prev) => new Set(prev).add(node.id))
      try {
        const res = await api<{ connected: boolean; reported?: boolean }>(`/nodes/${encodeURIComponent(node.id)}/refresh`, 'POST', {})
        if (!activeRef.current) return
        await reloadNode(node.id).catch(() => {})
        if (!res?.connected) {
          setFeedbackMap((prev) => ({ ...prev, [node.id]: { text: '推送通道未连接，重连后自动同步', bad: false } }))
        } else if (res.reported) {
          setFeedbackMap((prev) => {
            const next = { ...prev }
            delete next[node.id]
            return next
          })
          toast(`节点「${node.name}」状态已更新。`)
        } else {
          setFeedbackMap((prev) => ({ ...prev, [node.id]: { text: '已请求上报，等待节点反馈…', bad: false } }))
        }
      } catch (err) {
        if (activeRef.current) {
          setFeedbackMap((prev) => ({
            ...prev,
            [node.id]: { text: err instanceof Error ? err.message : '请求刷新失败', bad: true },
          }))
        }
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
      const targets = nodesRef.current.filter((n) => n.role === role && !n.revoked && !isOfflineNode(n))
      await Promise.all(targets.map((n) => refreshSingleNode(n)))
    })
    return unregister
  }, [role, refreshSingleNode])

  const roleNodes = useMemo(() => nodes.filter((n) => n.role === role), [nodes, role])

  const defaultName = useMemo(() => {
    const used = new Set(roleNodes.map((n) => n.name.trim()))
    let num = 1
    while (used.has(String(num))) num++
    return String(num)
  }, [roleNodes])

  const renderNow = Math.max(now, serverNowMs())

  const mappingCountByNode = useMemo(() => {
    const map = new Map<string, number>()
    for (const m of mappings) {
      const nid = isServer ? m.server_id : m.client_id
      map.set(nid, (map.get(nid) || 0) + 1)
    }
    return map
  }, [mappings, isServer])

  const tabCounts = useMemo(() => {
    let online = 0
    let offline = 0
    let attention = 0
    let disabled = 0
    for (const n of roleNodes) {
      if (!n.disabled && !isOfflineNode(n) && heartbeatOnline(n, renderNow)) online += 1
      if (isOfflineNode(n)) offline += 1
      if (needsAttention(n, renderNow)) attention += 1
      if (n.disabled || n.revoked) disabled += 1
    }
    return { all: roleNodes.length, online, offline, attention, disabled }
  }, [roleNodes, renderNow])

  const filteredRows = useMemo(() => {
    const q = query.trim().toLowerCase()
    const filtered = roleNodes.filter((n) => {
      if (filter === 'online' && (n.disabled || isOfflineNode(n) || !heartbeatOnline(n, renderNow))) return false
      if (filter === 'offline' && !isOfflineNode(n)) return false
      if (filter === 'attention' && !needsAttention(n, renderNow)) return false
      if (filter === 'disabled' && !n.disabled && !n.revoked) return false
      if (!q) return true
      return [n.name, n.id, n.address, n.error, isOfflineNode(n) ? 'offline 脱机' : 'online 在线', tunnelSummaryText(n)]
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
        mappings: (a, b) => (mappingCountByNode.get(a.id) || 0) - (mappingCountByNode.get(b.id) || 0),
        revision: (a, b) => (a.desired_revision || 0) - (b.desired_revision || 0),
      },
      fallback,
    )
  }, [roleNodes, filter, query, renderNow, sort, mappingCountByNode])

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
    (id: string) => mappings.filter((m) => (isServer ? m.server_id === id : m.client_id === id)),
    [mappings, isServer],
  )

  const effectiveSources = useCallback(
    (node: Node) => {
      if (node.revoked) return []
      const ids = new Set(mappings.filter((m) => m.client_id === node.id).map((m) => m.server_id))
      return nodes.filter((n) => n.role === 'server' && !n.revoked && ids.has(n.id)).sort(byNameAndId)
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
  const handleOnboardingExported = useCallback(
    (nid: string) => {
      void reloadNode(nid).catch(() => {})
    },
    [reloadNode],
  )

  if (!loaded && loading) {
    return (
      <div className="panel">
        <SkeletonTable rows={6} cols={isServer ? 6 : 5} />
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

  const tablePane = (
    <div>
      {filteredRows.length === 0 ? (
        <EmptyState
          icon={isServer ? <Server size={20} /> : <Laptop size={20} />}
          title={dict.nodes.noNodes}
          action={
            <button
              type="button"
              className="btn btn-sm btn-primary"
              onClick={() => {
                setEditingNode(null)
                setEditorOpen(true)
              }}
            >
              <Plus size={14} />
              <span>{isServer ? dict.nodes.newServer : dict.nodes.newClient}</span>
            </button>
          }
        />
      ) : (
        <>
          <div className="table-scroll desktop-table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>
                    <SortHeaderButton
                      label={roleLabel}
                      activeDir={sort.key === 'name' ? sort.dir : null}
                      onClick={() => setSort((s) => cycleSort(s, 'name'))}
                    />
                  </th>
                  <th>
                    <SortHeaderButton
                      label="在线状态"
                      activeDir={sort.key === 'status' ? sort.dir : null}
                      onClick={() => setSort((s) => cycleSort(s, 'status'))}
                    />
                  </th>
                  {isServer && <th>隧道协议栈</th>}
                  <th>
                    <SortHeaderButton
                      label="映射"
                      activeDir={sort.key === 'mappings' ? sort.dir : null}
                      onClick={() => setSort((s) => cycleSort(s, 'mappings'))}
                    />
                  </th>
                  <th>
                    <SortHeaderButton
                      label="配置同步"
                      activeDir={sort.key === 'revision' ? sort.dir : null}
                      onClick={() => setSort((s) => cycleSort(s, 'revision'))}
                    />
                  </th>
                  <th className="sticky-col-end" style={{ textAlign: 'end' }}>操作</th>
                </tr>
              </thead>
              <tbody>
                {pageRows.map((node) => {
                  const offline = isOfflineNode(node)
                  const st = presence(node, renderNow)
                  const rev = revisionState(node)
                  const mCount = mappingCountByNode.get(node.id) || 0
                  const fb = feedbackMap[node.id]
                  const isSelected = selectedNode?.id === node.id
                  const isBusyRefresh = refreshingIds.has(node.id)
                  return (
                    <tr
                      key={node.id}
                      className={`is-clickable ${isSelected ? 'is-selected' : ''}`.trim()}
                      onClick={() => setInspectId(isSelected ? '' : node.id)}
                    >
                      <td className="cell-nowrap">
                        <div className="node-cell-trigger">
                          <span className="cell-inline-nowrap">
                            <span className="node-name">{node.name}</span>
                            {node.embedded && <Badge text="内置" tone="accent" className="badge-sm" />}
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
                              <Popconfirm
                                title={`主动向「${node.name}」发送状态上报指令？`}
                                confirmLabel="立即刷新"
                                onConfirm={() => refreshSingleNode(node)}
                              >
                                {(toggle) => (
                                  <Tooltip content="请求节点立即上报心跳与修订">
                                    <button
                                      type="button"
                                      className="icon-btn icon-btn-inline"
                                      disabled={node.revoked || isBusyRefresh}
                                      aria-label={`刷新节点 ${node.name}`}
                                      onClick={toggle}
                                    >
                                      <RefreshCw size={13} className={isBusyRefresh ? 'spin' : ''} />
                                    </button>
                                  </Tooltip>
                                )}
                              </Popconfirm>
                            )}
                          </div>
                          {(fb?.text || (!offline && !node.disabled && !node.revoked && !heartbeatOnline(node, renderNow) && node.last_seen > 0)) && (
                            <div className="status-cell-note tabular" style={{ color: fb?.bad ? 'var(--bad)' : undefined }}>
                              {fb?.text || nodeSeenSummary(node, renderNow, true)}
                            </div>
                          )}
                        </div>
                      </td>

                      {isServer && (
                        <td>
                          {(() => {
                            const activeEntries = effectiveServerTunnels(node).filter((e) => e.enabled)
                            const isMulti = activeEntries.length > 1
                            const shownEntries = activeEntries.length > 4 ? activeEntries.slice(0, 3) : activeEntries
                            const hiddenCount = activeEntries.length - shownEntries.length
                            if (activeEntries.length === 0) {
                              return <span className="cell-sub">未启用协议入口</span>
                            }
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
                                    <div key={entry.id} className={`protocol-stack-row ${isMulti ? 'is-multi' : ''}`}>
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
                          })()}
                        </td>
                      )}

                      <td className="tabular cell-nowrap">{mCount}</td>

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
                          {!node.embedded && (
                            <button
                              type="button"
                              className="btn btn-sm btn-soft"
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
                                label: '查看节点详情',
                                icon: <Server size={14} />,
                                onSelect: () => setInspectId(node.id),
                              },
                              ...(role === 'client'
                                ? [
                                    {
                                      id: 'config',
                                      label: '查看派生隧道配置',
                                      icon: <FileCode2 size={14} />,
                                      disabled: node.revoked || node.disabled || !effectiveSources(node).length,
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
              const st = presence(node, renderNow)
              const rev = revisionState(node)
              const mCount = mappingCountByNode.get(node.id) || 0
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
                        {node.embedded && <Badge text="内置" tone="accent" />}
                        {offline && <Badge text="脱机模式" tone="info" />}
                      </span>
                      <span className="cell-sub mono ltr-force tabular">
                        {offline ? nodeSeenSummary(node, renderNow, true) : `${node.software_version || '未上报'} · ${seenText(node.last_seen, renderNow, true)}`}
                      </span>
                    </button>
                    <Badge text={st.text} tone={st.tone} dot pulse={st.tone === 'good'} />
                  </div>

                  <div className="mobile-card-meta">
                    {isServer && (
                      (() => {
                        const activeEntries = effectiveServerTunnels(node).filter((e) => e.enabled)
                        const isMulti = activeEntries.length > 1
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
                                <div key={entry.id} className={`protocol-stack-row ${isMulti ? 'is-multi' : ''}`}>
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
                      })()
                    )}
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                      <span className="cell-sub tabular">关联映射 {mCount} 条</span>
                      <Badge text={rev.text} tone={rev.tone} />
                    </div>
                  </div>

                  <div className="mobile-card-actions">
                    {!node.embedded && (
                      <button
                        type="button"
                        className="btn btn-sm btn-soft"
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

  const inspectorContent = selectedNode ? (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
          <Badge text={presence(selectedNode, renderNow).text} tone={presence(selectedNode, renderNow).tone} dot />
          {selectedNode.embedded && <Badge text="内置" tone="accent" />}
          {isOfflineNode(selectedNode) && <Badge text="脱机模式" tone="info" />}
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

      {selectedNode.error && !isOfflineNode(selectedNode) && <Alert tone="bad">{selectedNode.error}</Alert>}
      {attentionReasons(selectedNode, renderNow).length > 0 && (!selectedNode.error || isOfflineNode(selectedNode)) && (
        <Alert tone="warn">待排查项：{attentionReasons(selectedNode, renderNow).join(' · ')}</Alert>
      )}

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 10 }}>
        <div className="inspector-card" style={{ padding: 12 }}>
          <div className="cell-sub">{isOfflineNode(selectedNode) ? '运行模式' : '软件版本（节点上报）'}</div>
          <div className="mono tabular ltr-force" style={{ marginBlockStart: 4, fontWeight: 'var(--fw-medium)' }}>
            {isOfflineNode(selectedNode) ? '脱机独立运行' : selectedNode.software_version || '未上报'}
          </div>
          <div className="cell-sub mono ltr-force">
            {isOfflineNode(selectedNode) ? '免控制面连接 · 免心跳' : selectedNode.software_commit ? selectedNode.software_commit.slice(0, 10) : '—'}
          </div>
        </div>
        <div className="inspector-card" style={{ padding: 12 }}>
          <div className="cell-sub">{isOfflineNode(selectedNode) ? '脱机配置导出' : '配置修订同步'}</div>
          <div className="tabular" style={{ marginBlockStart: 4, fontWeight: 'var(--fw-medium)' }}>
            {isOfflineNode(selectedNode)
              ? `已导出 r${selectedNode.exported_revision || 0} / r${selectedNode.desired_revision}`
              : `r${selectedNode.applied_revision} / r${selectedNode.desired_revision}`}
          </div>
          <div className="cell-sub tabular">
            {isOfflineNode(selectedNode) ? '导出文件或命令独立启动' : seenText(selectedNode.last_seen, renderNow, false)}
          </div>
        </div>
      </div>

      {isServer ? (
        <div className="inspector-card" style={{ padding: 14, display: 'grid', gap: 12 }}>
          <span className="form-section-title">隧道与连接入口</span>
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
      ) : (
        <div className="inspector-card" style={{ padding: 14, display: 'grid', gap: 8 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <span className="form-section-title">派生网关来源</span>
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
            <span className="cell-sub">当前未通过端口映射关联可用公网网关。</span>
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
  ) : null

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      <PageHeaderActions>
        <button
          type="button"
          className="btn btn-sm btn-primary"
          onClick={() => {
            setEditingNode(null)
            setEditorOpen(true)
          }}
        >
          <Plus size={15} />
          <span>{isServer ? dict.nodes.newServer : dict.nodes.newClient}</span>
        </button>
      </PageHeaderActions>

      <PageTabBar<NodeFilter>
        ariaLabel="节点状态筛选"
        value={filter}
        onChange={setFilter}
        options={[
          { value: 'all', label: dict.common.all, count: tabCounts.all },
          { value: 'online', label: dict.common.online, count: tabCounts.online },
          { value: 'offline', label: dict.common.standalone, count: tabCounts.offline },
          { value: 'attention', label: dict.common.attention, count: tabCounts.attention },
          { value: 'disabled', label: dict.common.disabled, count: tabCounts.disabled },
        ]}
      />

      <div className="toolbar">
        <div className="toolbar-search">
          <Search size={15} className="toolbar-search-icon" />
          <input
            type="search"
            value={query}
            aria-label={`搜索${roleLabel}`}
            placeholder={dict.nodes.searchPlaceholder}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
      </div>

      <div className="panel">{tablePane}</div>

      <InspectorDrawer
        open={!!selectedNode}
        onClose={() => setInspectId('')}
        kicker={roleLabel}
        title={selectedNode?.name || ''}
        resetScrollKey={selectedNode?.id}
        onStep={selectedPageIndex >= 0 ? stepInspect : undefined}
        canStepPrev={selectedPageIndex > 0}
        canStepNext={selectedPageIndex >= 0 && selectedPageIndex < pageRows.length - 1}
        footer={
          selectedNode ? (
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', width: '100%' }}>
              <button
                type="button"
                className="btn btn-sm btn-primary"
                disabled={selectedNode.revoked}
                onClick={() => {
                  const target = selectedNode
                  setInspectId('')
                  setEditingNode(target)
                  setEditorOpen(true)
                }}
              >
                <Edit3 size={14} />
                <span>编辑配置</span>
              </button>
              {!selectedNode.embedded && (
                <button
                  type="button"
                  className="btn btn-sm btn-soft"
                  disabled={selectedNode.revoked}
                  onClick={() => {
                    const target = selectedNode
                    setInspectId('')
                    setOnboardingNode(target)
                  }}
                >
                  {isOfflineNode(selectedNode) ? <Download size={14} /> : <QrCode size={14} />}
                  <span>{isOfflineNode(selectedNode) ? '导出脱机配置' : '快捷接入'}</span>
                </button>
              )}
              <button
                type="button"
                className="btn btn-sm"
                disabled={selectedNode.revoked}
                onClick={() => void toggleDisabled(selectedNode)}
              >
                <Power size={14} />
                <span>{selectedNode.disabled ? '启用' : '停用'}</span>
              </button>
              {!selectedNode.embedded && !isOfflineNode(selectedNode) && (
                <button
                  type="button"
                  className="btn btn-sm btn-danger-ghost"
                  disabled={selectedNode.revoked}
                  onClick={() => {
                    const target = selectedNode
                    setInspectId('')
                    setDangerAction({ node: target, kind: 'revoke' })
                  }}
                >
                  <ShieldOff size={14} />
                  <span>吊销凭据</span>
                </button>
              )}
            </div>
          ) : undefined
        }
      >
        {inspectorContent}
      </InspectorDrawer>

      <NodeEditorModal
        open={editorOpen}
        role={role}
        node={editingNode}
        defaultName={defaultName}
        onClose={closeEditor}
        onSaved={handleEditorSaved}
      />

      <NodeOnboardingModal
        node={onboardingNode}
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
                  label: '查看详情与遥测',
                  icon: <Server size={16} />,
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
            const usedIds = new Set(
              mappings
                .filter((m) => m.client_id === configNode.id && m.server_id === source.id)
                .map((m) => m.tunnel_id || entries[0]?.id || 'primary'),
            )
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
            const jsonText = payloadValue ? JSON.stringify(payloadValue, null, 2) : '服务端尚无下发模板'
            return (
              <div key={source.id} className="field">
                <div className="field-label">
                  <span>来源网关：{source.name} · <code className="ltr-force">{endpoint(source.address, source.port)}</code></span>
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
