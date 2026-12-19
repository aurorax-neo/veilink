import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { ArrowLeftRight, ArrowRight, Edit3, MoreHorizontal, Plus, Power, Search, Trash2 } from 'lucide-react'
import { api } from '../api'
import { useConsole } from '../context/ConsoleContext'
import {
  byNameAndId,
  effectiveServerTunnels,
  endpoint,
  formatBytes,
  formatTime,
  heartbeatOnline,
  isOfflineNode,
  mappingApplyFailed,
  mappingLinked,
  nodeName,
  serverNowMs,
  stripIpBrackets,
  triggerHaptic,
  tunnelConfigBadges,
  tunnelConfigShortName,
  tunnelEntryEndpoints,
  tunnelEntryLabel,
  validateMapping,
  type Tone,
} from '../format'
import { compareNullable, cycleSort, sortRows, type SortState } from '../lib/tableSort'
import { askNodes, nodeBaseline, nodeChanged, registerPageRefresh, waitForReports } from '../pageRefresh'
import type { Mapping, TrafficRow } from '../types'
import { Alert, Badge, EmptyState, InlineAlert } from '../components/ui/Badge'
import { Checkbox, Dropdown, PageHeaderActions, Segmented, Select, Switch } from '../components/ui/Controls'
import { ActionSheet, AlertDialog, InspectorDrawer, Modal } from '../components/ui/Overlays'
import { Pagination, SortHeaderButton } from '../components/ui/Pagination'
import { SkeletonTable } from '../components/ui/Skeleton'

type FilterState = 'all' | 'on' | 'off'
type MappingSortKey = 'name' | 'status' | 'listen_port' | 'traffic'

const MAPPING_DRAFT_KEY = 'veilink_react_mapping_draft_v1'
const MAPPING_FILTER_KEY = 'veilink_proxies_filter'

interface MappingDraft {
  id: string
  name: string
  serverId: string
  clientId: string
  tunnelId: string
  connectEndpointId: string
  bandwidthLimit: string
  pool: number
  muxType: '' | 'smux' | 'yamux' | 'h2mux'
  listenHost: string
  listenPort: string
  targetHost: string
  targetPort: string
  network: 'tcp' | 'udp'
  enabled: boolean
}

function mappingToDraft(m: Mapping): MappingDraft {
  const limit = m.bandwidth_limit?.match(/^([0-9]+(?:\.[0-9]+)?)(Kbps|Mbps|Gbps)$/)
  const mult = limit ? { Kbps: 0.001, Mbps: 1, Gbps: 1000 }[limit[2]] || 0 : 0
  const bandwidthLimit = limit ? String(Number((Number(limit[1]) * mult).toFixed(6))) : '0'
  const net = (m.network === 'udp' ? 'udp' : 'tcp') as 'tcp' | 'udp'
  const muxType = (net === 'tcp' && m.mux ? m.mux_type || 'smux' : '') as '' | 'smux' | 'yamux' | 'h2mux'
  return {
    id: m.id,
    name: m.name,
    serverId: m.server_id,
    clientId: m.client_id,
    tunnelId: m.tunnel_id || '',
    connectEndpointId: m.connect_endpoint_id || '',
    bandwidthLimit,
    pool: m.pool || 1,
    muxType,
    listenHost: m.listen_host,
    listenPort: String(m.listen_port),
    targetHost: m.target_host,
    targetPort: String(m.target_port),
    network: net,
    enabled: m.enabled,
  }
}

export function ProxiesView() {
  const {
    nodes,
    mappings,
    mappingStatuses,
    traffic,
    trafficLoaded,
    loaded,
    loading,
    error,
    reload,
    upsertMapping,
    removeMappingLocal,
    refreshMappingStatuses,
    inspectId,
    setInspectId,
    toast,
    showSnackbar,
    dict,
  } = useConsole()

  const [filter, setFilter] = useState<FilterState>(() => {
    try {
      const saved = globalThis.sessionStorage?.getItem(MAPPING_FILTER_KEY) || globalThis.localStorage?.getItem(MAPPING_FILTER_KEY)
      if (saved === 'all' || saved === 'on' || saved === 'off') return saved
    } catch { /* ignore */ }
    return 'all'
  })
  const [gatewayFilter, setGatewayFilter] = useState('')
  const [query, setQuery] = useState('')
  const [sort, setSort] = useState<SortState<MappingSortKey>>({ key: null, dir: null })
  const [pageIndex, setPageIndex] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [now, setNow] = useState(() => serverNowMs())

  const [editorOpen, setEditorOpen] = useState(false)
  const [hasSavedDraft, setHasSavedDraft] = useState(false)
  const [deleteTarget, setDeleteTarget] = useState<Mapping | null>(null)
  const [mobileSheet, setMobileSheet] = useState<Mapping | null>(null)

  const servers = useMemo(() => nodes.filter((n) => n.role === 'server' && !n.revoked).sort(byNameAndId), [nodes])
  const clients = useMemo(() => nodes.filter((n) => n.role === 'client' && !n.revoked).sort(byNameAndId), [nodes])

  const [draft, setDraft] = useState<MappingDraft>({
    id: '',
    name: '',
    serverId: '',
    clientId: '',
    tunnelId: '',
    connectEndpointId: '',
    bandwidthLimit: '0',
    pool: 1,
    muxType: '',
    listenHost: '0.0.0.0',
    listenPort: '',
    targetHost: '127.0.0.1',
    targetPort: '',
    network: 'tcp',
    enabled: true,
  })

  const initialDraftRef = useRef('')
  const activeRef = useRef(true)
  const mappingsRef = useRef(mappings)
  const nodesRef = useRef(nodes)
  const editorOpenRef = useRef(editorOpen)
  mappingsRef.current = mappings
  nodesRef.current = nodes
  editorOpenRef.current = editorOpen

  useEffect(() => {
    setPageIndex(1)
  }, [filter, gatewayFilter, query, sort.key, sort.dir, pageSize])

  useEffect(() => {
    activeRef.current = true
    const clock = window.setInterval(() => {
      if (!editorOpenRef.current) setNow(serverNowMs())
    }, 2000)
    const unregister = registerPageRefresh(async () => {
      const ids = [...new Set(mappingsRef.current.flatMap((m) => [m.server_id, m.client_id]))].filter((id) => {
        const n = nodesRef.current.find((x) => x.id === id)
        return !!n && !n.revoked && !isOfflineNode(n)
      })
      const baseline = new Map(ids.map((id) => [id, nodeBaseline(nodesRef.current.find((x) => x.id === id)!)]))
      const connected = await askNodes(ids)
      await waitForReports(
        async () => {
          if (!activeRef.current) return
          await reload({ silent: true })
          await refreshMappingStatuses()
        },
        () => activeRef.current && connected.some((id) => !nodeChanged(nodesRef.current.find((x) => x.id === id), baseline.get(id)!)),
      )
    })
    return () => {
      activeRef.current = false
      window.clearInterval(clock)
      unregister()
    }
  }, [reload, refreshMappingStatuses])

  const changeFilter = (next: FilterState) => {
    setFilter(next)
    try {
      globalThis.sessionStorage?.setItem(MAPPING_FILTER_KEY, next)
      globalThis.localStorage?.setItem(MAPPING_FILTER_KEY, next)
    } catch { /* ignore */ }
  }

  useEffect(() => {
    if (!editorOpen || draft.id) return
    if (!draft.name && !draft.listenPort && !draft.targetPort) return
    try {
      globalThis.sessionStorage?.setItem(MAPPING_DRAFT_KEY, JSON.stringify(draft))
    } catch { /* ignore */ }
  }, [editorOpen, draft])

  const tunnelOptions = useCallback(
    (serverId: string) => {
      const srv = servers.find((n) => n.id === serverId)
      if (!srv) return []
      return effectiveServerTunnels(srv).filter((e) => e.enabled)
    },
    [servers],
  )

  const connectionOptions = useCallback(
    (serverId: string, tunnelId = '') => {
      const srv = servers.find((n) => n.id === serverId)
      if (!srv) return []
      const entries = effectiveServerTunnels(srv)
      const selected = tunnelId
        ? entries.find((e) => e.id === tunnelId && e.enabled)
        : entries.find((e) => e.enabled)
      if (!selected) return []
      return tunnelEntryEndpoints(srv, selected).filter((ep) => ep.enabled)
    },
    [servers],
  )

  const selectedServer = useMemo(() => servers.find((n) => n.id === draft.serverId) || null, [servers, draft.serverId])
  const activeTunnels = useMemo(() => tunnelOptions(draft.serverId), [tunnelOptions, draft.serverId])
  const effectiveDraftTunnelId = draft.tunnelId || activeTunnels[0]?.id || ''
  const missingTunnel = !!draft.tunnelId && !activeTunnels.some((t) => t.id === draft.tunnelId)
  const activeConnections = useMemo(
    () => connectionOptions(draft.serverId, effectiveDraftTunnelId),
    [connectionOptions, draft.serverId, effectiveDraftTunnelId],
  )
  const missingConnection = !!draft.connectEndpointId && !activeConnections.some((c) => c.id === draft.connectEndpointId)

  const openEditor = (mapping?: Mapping) => {
    if (mapping) {
      const next = mappingToDraft(mapping)
      if (!next.tunnelId) {
        const srv = servers.find((n) => n.id === next.serverId)
        if (srv?.tunnels?.length) {
          next.tunnelId = tunnelOptions(next.serverId)[0]?.id || ''
        }
      }
      initialDraftRef.current = JSON.stringify(next)
      setDraft(next)
      setHasSavedDraft(false)
    } else {
      const firstServerObj = servers[0]
      const firstServer = firstServerObj?.id || ''
      const firstTunnel = firstServerObj?.tunnels?.length ? tunnelOptions(firstServer)[0]?.id || '' : ''
      const firstConn = connectionOptions(firstServer, firstTunnel)[0]?.id || ''
      const fresh: MappingDraft = {
        id: '',
        name: '',
        serverId: firstServer,
        clientId: clients[0]?.id || '',
        tunnelId: firstTunnel,
        connectEndpointId: firstConn,
        bandwidthLimit: '0',
        pool: 1,
        muxType: '',
        listenHost: '0.0.0.0',
        listenPort: '',
        targetHost: '127.0.0.1',
        targetPort: '',
        network: 'tcp',
        enabled: true,
      }
      initialDraftRef.current = JSON.stringify(fresh)
      setDraft(fresh)
      try {
        setHasSavedDraft(!!globalThis.sessionStorage?.getItem(MAPPING_DRAFT_KEY))
      } catch {
        setHasSavedDraft(false)
      }
    }
    setEditorOpen(true)
  }

  const isDirty = useMemo(() => {
    if (!editorOpen || !initialDraftRef.current) return false
    return JSON.stringify(draft) !== initialDraftRef.current
  }, [editorOpen, draft])

  const restoreDraft = () => {
    try {
      const raw = globalThis.sessionStorage?.getItem(MAPPING_DRAFT_KEY)
      if (!raw) return
      const parsed = JSON.parse(raw)
      if (parsed && !parsed.id) setDraft((prev) => ({ ...prev, ...parsed }))
      setHasSavedDraft(false)
    } catch { /* ignore */ }
  }

  const discardDraft = () => {
    setHasSavedDraft(false)
    try { globalThis.sessionStorage?.removeItem(MAPPING_DRAFT_KEY) } catch { /* ignore */ }
  }

  const saveMapping = async (): Promise<boolean> => {
    const problem = validateMapping(draft, nodes, mappings, draft.id)
    if (problem) throw new Error(problem)
    const numLimit = Number(draft.bandwidthLimit)
    const formattedLimit =
      numLimit > 0
        ? numLimit === Number(numLimit.toFixed(3))
          ? `${numLimit}Mbps`
          : `${Number((numLimit * 1000).toFixed(3))}Kbps`
        : ''
    const srv = servers.find((n) => n.id === draft.serverId)
    const tunnelIdPayload = srv?.tunnels?.length ? effectiveDraftTunnelId : draft.tunnelId
    const saved = await api<Mapping>(draft.id ? `/mappings/${encodeURIComponent(draft.id)}` : '/mappings', draft.id ? 'PUT' : 'POST', {
      name: draft.name.trim(),
      server_id: draft.serverId,
      client_id: draft.clientId,
      ...(tunnelIdPayload ? { tunnel_id: tunnelIdPayload } : {}),
      pool: draft.pool,
      mux: draft.network === 'tcp' && draft.muxType !== '',
      mux_type: draft.network === 'tcp' ? draft.muxType : '',
      connect_endpoint_id: draft.connectEndpointId,
      bandwidth_limit: formattedLimit,
      listen_host: stripIpBrackets(draft.listenHost),
      listen_port: Number(draft.listenPort),
      target_host: stripIpBrackets(draft.targetHost),
      target_port: Number(draft.targetPort),
      network: draft.network,
      enabled: draft.enabled,
    })
    if (!draft.id) discardDraft()
    upsertMapping(saved)
    void reload({ silent: true }).catch(() => {})
    toast('端口映射已保存。')
    return true
  }

  const toggleMapping = async (mapping: Mapping) => {
    const wasEnabled = mapping.enabled
    if (!wasEnabled) {
      const problem = validateMapping({ ...mappingToDraft(mapping), enabled: true }, nodes, mappings, mapping.id)
      if (problem) {
        toast(problem, true)
        return
      }
    }
    triggerHaptic(12)
    try {
      const saved = await api<Mapping>(`/mappings/${encodeURIComponent(mapping.id)}`, 'PUT', { ...mapping, enabled: !wasEnabled })
      upsertMapping(saved)
      void reload({ silent: true }).catch(() => {})
      showSnackbar(
        wasEnabled ? `已停用映射「${mapping.name}」` : `已启用映射「${mapping.name}」`,
        async () => {
          const reverted = await api<Mapping>(`/mappings/${encodeURIComponent(mapping.id)}`, 'PUT', { ...mapping, enabled: wasEnabled })
          upsertMapping(reverted)
          void reload({ silent: true }).catch(() => {})
          toast(`已撤销「${mapping.name}」的状态变更。`)
        },
        dict.common.undo,
      )
    } catch (err) {
      toast(err instanceof Error ? err.message : '切换失败', true)
    }
  }

  const commitDelete = async () => {
    if (!deleteTarget) return
    await api(`/mappings/${encodeURIComponent(deleteTarget.id)}`, 'DELETE')
    removeMappingLocal(deleteTarget.id)
    if (inspectId === deleteTarget.id) setInspectId('')
    void reload({ silent: true }).catch(() => {})
    toast(`已永久删除映射「${deleteTarget.name}」。`)
  }

  const tunnelState = useCallback(
    (mapping: Mapping): { text: string; tone: Tone; rank: number } => {
      if (!mapping.enabled) return { text: '已停用', tone: 'neutral', rank: 0 }
      const srv = nodes.find((n) => n.id === mapping.server_id)
      const cli = nodes.find((n) => n.id === mapping.client_id)
      if (!srv || !cli || srv.revoked || cli.revoked) return { text: '节点不可用', tone: 'warn', rank: 2 }
      if (srv.disabled || cli.disabled) {
        return { text: srv.disabled && cli.disabled ? '两端已停用' : srv.disabled ? '服务端已停用' : '客户端已停用', tone: 'neutral', rank: 1 }
      }
      const currentNow = Math.max(now, serverNowMs())
      const srvOffline = isOfflineNode(srv)
      const cliOffline = isOfflineNode(cli)
      const st = mappingStatuses[mapping.id]

      if (srvOffline && cliOffline) {
        const srvExported = srv.desired_revision > 0 && (srv.exported_revision || 0) >= srv.desired_revision
        const cliExported = cli.desired_revision > 0 && (cli.exported_revision || 0) >= cli.desired_revision
        return srvExported && cliExported
          ? { text: '脱机就绪', tone: 'info', rank: 4 }
          : { text: '待导出配置', tone: 'warn', rank: 3 }
      }

      if (srvOffline || cliOffline) {
        const onlinePeer = srvOffline ? cli : srv
        const offlinePeer = srvOffline ? srv : cli
        if (!heartbeatOnline(onlinePeer, currentNow)) {
          return { text: srvOffline ? '客户端离线' : '服务端离线', tone: 'warn', rank: 2 }
        }
        if (mappingApplyFailed(st)) return { text: '监听启动失败', tone: 'bad', rank: 1 }
        if (mappingLinked(st)) {
          return { text: '隧道已连通', tone: 'good', rank: 5 }
        }
        if ((offlinePeer.exported_revision || 0) === 0) {
          return { text: '待导出配置', tone: 'warn', rank: 3 }
        }
        return { text: '待建连', tone: 'warn', rank: 3 }
      }

      if (mappingApplyFailed(st)) return { text: '监听启动失败', tone: 'bad', rank: 1 }
      if (mappingLinked(st)) {
        return { text: '隧道已连通', tone: 'good', rank: 5 }
      }
      const sOn = heartbeatOnline(srv, currentNow)
      const cOn = heartbeatOnline(cli, currentNow)
      if (!sOn || !cOn) return { text: !sOn && !cOn ? '两端离线' : !sOn ? '服务端离线' : '客户端离线', tone: 'warn', rank: 2 }
      const sDown = st?.server?.linked !== true
      const cDown = st?.client?.linked !== true
      if (sDown && cDown) return { text: '待建连', tone: 'warn', rank: 3 }
      return { text: sDown ? '服务端未连通' : '客户端未连通', tone: 'warn', rank: 3 }
    },
    [nodes, mappingStatuses, now],
  )

  const trafficMap = useMemo(() => new Map<string, TrafficRow>(traffic.map((r) => [r.mapping_id, r])), [traffic])

  const resolveMappingTunnel = useCallback(
    (m: Mapping) => {
      const srv = nodes.find((n) => n.id === m.server_id)
      if (!srv) return { multi: false, entry: null }
      const entries = effectiveServerTunnels(srv).filter((e) => e.enabled)
      const entry = m.tunnel_id ? entries.find((e) => e.id === m.tunnel_id) || null : entries[0] || null
      return { multi: entries.length > 1, entry }
    },
    [nodes],
  )

  const filteredRows = useMemo(() => {
    const q = query.trim().toLowerCase()
    const base = mappings.filter((m) => {
      if (filter === 'on' && !m.enabled) return false
      if (filter === 'off' && m.enabled) return false
      if (gatewayFilter && m.server_id !== gatewayFilter) return false
      if (!q) return true
      const { entry } = resolveMappingTunnel(m)
      return [
        m.name,
        m.listen_host,
        m.target_host,
        String(m.listen_port),
        String(m.target_port),
        nodeName(nodes, m.server_id),
        nodeName(nodes, m.client_id),
        entry ? `${entry.name || ''} ${tunnelConfigShortName(entry.tunnel)}` : '',
      ]
        .join(' ')
        .toLowerCase()
        .includes(q)
    })

    return sortRows(
      base,
      sort,
      {
        name: (a, b) => a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' }),
        status: (a, b) => tunnelState(a).rank - tunnelState(b).rank,
        listen_port: (a, b) => a.listen_port - b.listen_port,
        traffic: (a, b) => {
          const ta = trafficMap.get(a.id)
          const tb = trafficMap.get(b.id)
          const av = ta?.reported_at ? (ta.up_bytes || 0) + (ta.down_bytes || 0) : null
          const bv = tb?.reported_at ? (tb.up_bytes || 0) + (tb.down_bytes || 0) : null
          return compareNullable(av, bv, (x, y) => x - y)
        },
      },
      byNameAndId,
    )
  }, [mappings, filter, gatewayFilter, query, nodes, resolveMappingTunnel, sort, tunnelState, trafficMap])

  const totalPages = Math.max(1, Math.ceil(filteredRows.length / pageSize))
  const safePage = Math.min(pageIndex, totalPages)
  const pageRows = useMemo(
    () => filteredRows.slice((safePage - 1) * pageSize, safePage * pageSize),
    [filteredRows, safePage, pageSize],
  )

  const inspectedMapping = useMemo(
    () => (inspectId ? mappings.find((m) => m.id === inspectId) || null : null),
    [mappings, inspectId],
  )
  const inspectedIndex = useMemo(
    () => (inspectedMapping ? pageRows.findIndex((m) => m.id === inspectedMapping.id) : -1),
    [pageRows, inspectedMapping],
  )

  const stepInspect = useCallback(
    (delta: -1 | 1) => {
      if (inspectedIndex < 0) return
      const next = pageRows[inspectedIndex + delta]
      if (next) setInspectId(next.id)
    },
    [pageRows, inspectedIndex, setInspectId],
  )

  const poolOptions = useMemo(
    () => Array.from({ length: 32 }, (_, i) => ({ value: String(i + 1), label: `Pool ${i + 1} 条并发隧道` })),
    [],
  )

  if (!loaded && loading) {
    return (
      <div className="panel">
        <SkeletonTable rows={6} cols={7} />
      </div>
    )
  }
  if (!loaded) {
    return <div className="panel"><EmptyState title="加载失败" description={error} /></div>
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      <PageHeaderActions>
        <button type="button" className="btn btn-sm btn-primary" onClick={() => openEditor()}>
          <Plus size={15} />
          <span>{dict.proxies.newMapping}</span>
        </button>
      </PageHeaderActions>

      <div className="toolbar">
        <Segmented<FilterState>
          ariaLabel="映射状态筛选"
          value={filter}
          onChange={changeFilter}
          options={[
            { value: 'all', label: `${dict.common.all} (${mappings.length})` },
            { value: 'on', label: dict.proxies.enabledOnly },
            { value: 'off', label: dict.proxies.disabledOnly },
          ]}
        />

        {servers.length > 0 && (
          <div style={{ minWidth: 180, flex: '0 1 220px' }}>
            <Select
              ariaLabel="按网关筛选"
              value={gatewayFilter}
              onChange={setGatewayFilter}
              options={[{ value: '', label: '全部公网网关' }, ...servers.map((s) => ({ value: s.id, label: s.name }))]}
            />
          </div>
        )}

        <div className="toolbar-search">
          <Search size={15} className="toolbar-search-icon" />
          <input
            type="search"
            value={query}
            aria-label="搜索映射"
            placeholder={dict.proxies.searchPlaceholder}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
      </div>

      <div className="panel">
        {filteredRows.length === 0 ? (
          <EmptyState
            icon={<ArrowLeftRight size={20} />}
            title={dict.proxies.noMappings}
            action={
              <button type="button" className="btn btn-sm btn-primary" onClick={() => openEditor()}>
                <Plus size={14} />
                <span>{dict.proxies.newMapping}</span>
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
                        label="路由名称"
                        activeDir={sort.key === 'name' ? sort.dir : null}
                        onClick={() => setSort((s) => cycleSort(s, 'name'))}
                      />
                    </th>
                    <th>网关 → 客户端</th>
                    <th>
                      <SortHeaderButton
                        label="转发路径"
                        activeDir={sort.key === 'listen_port' ? sort.dir : null}
                        onClick={() => setSort((s) => cycleSort(s, 'listen_port'))}
                      />
                    </th>
                    <th>并发 / 复用</th>
                    <th>
                      <SortHeaderButton
                        label="隧道状态"
                        activeDir={sort.key === 'status' ? sort.dir : null}
                        onClick={() => setSort((s) => cycleSort(s, 'status'))}
                      />
                    </th>
                    <th>
                      <SortHeaderButton
                        label="累计流量（上行 / 下行）"
                        activeDir={sort.key === 'traffic' ? sort.dir : null}
                        onClick={() => setSort((s) => cycleSort(s, 'traffic'))}
                      />
                    </th>
                    <th className="sticky-col-end" style={{ textAlign: 'end' }}>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {pageRows.map((m) => {
                    const st = tunnelState(m)
                    const tRow = trafficMap.get(m.id)
                    const net = (m.network || 'tcp').toUpperCase()
                    const isSelected = inspectedMapping?.id === m.id
                    return (
                      <tr
                        key={m.id}
                        className={`is-clickable ${isSelected ? 'is-selected' : ''}`.trim()}
                        onClick={() => setInspectId(isSelected ? '' : m.id)}
                      >
                        <td className="cell-nowrap">
                          <div className="cell-inline-nowrap">
                            <strong className="cell-primary-truncate" title={m.name}>{m.name}</strong>
                            <Badge text={net} tone="neutral" className="badge-sm" />
                          </div>
                          {m.bandwidth_limit && <div className="cell-sub tabular ltr-force cell-nowrap">限速 {m.bandwidth_limit}</div>}
                        </td>

                        <td className="cell-nowrap">
                          {(() => {
                            const { multi, entry } = resolveMappingTunnel(m)
                            const conns = connectionOptions(m.server_id, m.tunnel_id)
                            const pinned = m.connect_endpoint_id ? conns.find((c) => c.id === m.connect_endpoint_id) : null
                            const fallbackEp = conns[0] || null
                            const epSummary = m.connect_endpoint_id
                              ? pinned
                                ? `${pinned.name} · ${endpoint(pinned.host, pinned.port)}`
                                : '原入口不可用'
                              : fallbackEp
                                ? endpoint(fallbackEp.host, fallbackEp.port)
                                : '默认入口'
                            return (
                              <div className="route-pair-cell">
                                <div className="cell-inline-nowrap">
                                  <span className="cell-primary-truncate" title={nodeName(nodes, m.server_id)}>
                                    {nodeName(nodes, m.server_id)}
                                  </span>
                                  <ArrowRight size={13} className="rtl-flip" style={{ color: 'var(--text-muted)', flexShrink: 0 }} />
                                  <span className="cell-primary-truncate" title={nodeName(nodes, m.client_id)}>
                                    {nodeName(nodes, m.client_id)}
                                  </span>
                                </div>
                                <div className="cell-inline-nowrap" style={{ gap: 6 }}>
                                  {multi && entry && (
                                    <Badge
                                      text={entry.name?.trim() || tunnelConfigShortName(entry.tunnel)}
                                      tone="neutral"
                                      className="badge-sm"
                                    />
                                  )}
                                  <span className="cell-sub mono tabular ltr-force cell-nowrap">{epSummary}</span>
                                </div>
                              </div>
                            )
                          })()}
                        </td>

                        <td className="cell-nowrap">
                          <div className="mono tabular ltr-force cell-nowrap" style={{ fontSize: 'var(--fs-caption)' }}>
                            {endpoint(m.listen_host, m.listen_port)}
                          </div>
                          <div className="cell-sub mono tabular ltr-force cell-nowrap">
                            → {endpoint(m.target_host, m.target_port)}
                          </div>
                        </td>

                        <td className="cell-nowrap">
                          <div className="tabular">Pool {m.pool || 1}</div>
                          <div className="cell-sub cell-nowrap">
                            {m.network === 'udp' ? 'XUDP' : m.mux ? m.mux_type || 'smux' : '直通'}
                          </div>
                        </td>

                        <td className="cell-nowrap">
                          <Badge text={st.text} tone={st.tone} dot pulse={st.tone === 'good'} />
                        </td>

                        <td className="cell-nowrap" style={{ minWidth: 196 }}>
                          {!m.enabled ? (
                            <span className="cell-sub">—</span>
                          ) : !trafficLoaded ? (
                            <span className="cell-sub">读取中…</span>
                          ) : tRow?.reported_at ? (
                            <div style={{ display: 'grid', gap: 2 }}>
                              <div className="tabular ltr-force cell-nowrap" style={{ fontSize: 'var(--fs-caption)' }}>
                                ↑ {formatBytes(tRow.up_bytes)} / ↓ {formatBytes(tRow.down_bytes)}
                              </div>
                              <div className="cell-sub tabular cell-nowrap">{formatTime(tRow.reported_at)}</div>
                            </div>
                          ) : (
                            <span className="cell-sub">尚无流量上报</span>
                          )}
                        </td>

                        <td className="sticky-col-end" onClick={(e) => e.stopPropagation()}>
                          <div className="row-actions">
                            <Switch
                              checked={m.enabled}
                              label=""
                              onChange={() => void toggleMapping(m)}
                            />
                            <button type="button" className="btn btn-sm btn-ghost" onClick={() => openEditor(m)}>
                              <Edit3 size={13} />
                              <span>{dict.common.edit}</span>
                            </button>
                            <Dropdown
                              menuLabel={`${m.name} 操作`}
                              trigger={(_open, toggle) => (
                                <button
                                  type="button"
                                  className="icon-btn icon-btn-compact"
                                  aria-label={`${m.name} 更多操作`}
                                  onClick={() => {
                                    if (window.innerWidth <= 768) setMobileSheet(m)
                                    else toggle()
                                  }}
                                >
                                  <MoreHorizontal size={16} />
                                </button>
                              )}
                              items={[
                                {
                                  id: 'inspect',
                                  label: '查看映射详情',
                                  icon: <ArrowLeftRight size={14} />,
                                  onSelect: () => setInspectId(m.id),
                                },
                                {
                                  id: 'edit',
                                  label: '编辑映射规则',
                                  icon: <Edit3 size={14} />,
                                  onSelect: () => openEditor(m),
                                },
                                {
                                  id: 'toggle',
                                  label: m.enabled ? '停用映射（可撤销）' : '启用映射',
                                  icon: <Power size={14} />,
                                  onSelect: () => void toggleMapping(m),
                                },
                                {
                                  id: 'del',
                                  label: '永久删除映射…',
                                  icon: <Trash2 size={14} />,
                                  danger: true,
                                  separatorBefore: true,
                                  onSelect: () => setDeleteTarget(m),
                                },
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

            {/* Mobile Touch Cards (<= 640px) */}
            <div className="mobile-cards" role="list" aria-label="端口映射卡片列表">
              {pageRows.map((m) => {
                const st = tunnelState(m)
                const tRow = trafficMap.get(m.id)
                const net = (m.network || 'tcp').toUpperCase()
                const isSelected = inspectedMapping?.id === m.id
                return (
                  <article key={m.id} className={`mobile-card ${isSelected ? 'is-selected' : ''}`} role="listitem">
                    <div className="mobile-card-head">
                      <button
                        type="button"
                        className="node-cell-trigger"
                        onClick={() => setInspectId(isSelected ? '' : m.id)}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                          <strong className="node-name">{m.name}</strong>
                          <Badge text={net} tone="neutral" />
                          <Badge text={`Pool ${m.pool || 1}`} />
                        </div>
                      </button>
                      <Badge text={st.text} tone={st.tone} dot pulse={st.tone === 'good'} />
                    </div>

                    <div className="mobile-card-meta">
                      <div style={{ display: 'flex', alignItems: 'center', gap: 5, flexWrap: 'wrap' }}>
                        <span>{nodeName(nodes, m.server_id)}</span>
                        {(() => {
                          const { multi, entry } = resolveMappingTunnel(m)
                          return multi && entry ? (
                            <Badge
                              text={entry.name?.trim() || tunnelConfigShortName(entry.tunnel)}
                              tone="neutral"
                            />
                          ) : null
                        })()}
                        <ArrowRight size={13} className="rtl-flip" style={{ color: 'var(--text-muted)' }} />
                        <span>{nodeName(nodes, m.client_id)}</span>
                      </div>
                      <div className="mono tabular ltr-force" style={{ fontSize: 'var(--fs-caption)' }}>
                        {endpoint(m.listen_host, m.listen_port)} → {endpoint(m.target_host, m.target_port)}
                      </div>
                      {m.enabled && trafficLoaded && tRow?.reported_at && (
                        <span className="cell-sub tabular ltr-force">
                          ↑ {formatBytes(tRow.up_bytes)} / ↓ {formatBytes(tRow.down_bytes)}
                        </span>
                      )}
                    </div>

                    <div className="mobile-card-actions">
                      <button type="button" className="btn btn-sm" onClick={() => void toggleMapping(m)}>
                        <Power size={14} style={{ color: m.enabled ? 'var(--good)' : 'var(--text-muted)' }} />
                        <span>{m.enabled ? dict.common.disable : dict.common.enable}</span>
                      </button>
                      <button type="button" className="btn btn-sm btn-soft" onClick={() => openEditor(m)}>
                        <Edit3 size={14} />
                        <span>{dict.common.edit}</span>
                      </button>
                      <button
                        type="button"
                        className="icon-btn"
                        aria-label={`${m.name} 更多操作`}
                        onClick={() => setMobileSheet(m)}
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

      {/* Symmetric Read-Only Mapping InspectorDrawer / Mobile BottomSheet (?inspect=<id>) */}
      <InspectorDrawer
        open={!!inspectedMapping}
        onClose={() => setInspectId('')}
        kicker="端口映射"
        title={inspectedMapping?.name || ''}
        resetScrollKey={inspectedMapping?.id}
        onStep={inspectedIndex >= 0 ? stepInspect : undefined}
        canStepPrev={inspectedIndex > 0}
        canStepNext={inspectedIndex >= 0 && inspectedIndex < pageRows.length - 1}
        footer={
          inspectedMapping ? (
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', width: '100%' }}>
              <button
                type="button"
                className="btn btn-sm btn-primary"
                onClick={() => {
                  const target = inspectedMapping
                  setInspectId('')
                  openEditor(target)
                }}
              >
                <Edit3 size={14} />
                <span>编辑映射</span>
              </button>
              <button type="button" className="btn btn-sm" onClick={() => void toggleMapping(inspectedMapping)}>
                <Power size={14} />
                <span>{inspectedMapping.enabled ? '停用' : '启用'}</span>
              </button>
              <button
                type="button"
                className="btn btn-sm btn-danger-ghost"
                onClick={() => {
                  const target = inspectedMapping
                  setInspectId('')
                  setDeleteTarget(target)
                }}
              >
                <Trash2 size={14} />
                <span>删除</span>
              </button>
            </div>
          ) : undefined
        }
      >
        {inspectedMapping && (() => {
          const st = tunnelState(inspectedMapping)
          const rawSt = mappingStatuses[inspectedMapping.id]
          const tRow = trafficMap.get(inspectedMapping.id)
          const { entry } = resolveMappingTunnel(inspectedMapping)
          const conns = connectionOptions(inspectedMapping.server_id, inspectedMapping.tunnel_id)
          const pinned = inspectedMapping.connect_endpoint_id
            ? conns.find((c) => c.id === inspectedMapping.connect_endpoint_id)
            : conns[0] || null
          return (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                  <Badge text={st.text} tone={st.tone} dot pulse={st.tone === 'good'} />
                  <Badge text={(inspectedMapping.network || 'tcp').toUpperCase()} tone="neutral" />
                  <Badge text={`Pool ${inspectedMapping.pool || 1}`} tone="neutral" />
                </div>
                <code className="cell-sub ltr-force">{inspectedMapping.id}</code>
              </div>

              <div className="inspector-card" style={{ padding: 14 }}>
                <div className="kv-list">
                  <div className="kv-row">
                    <span className="cell-sub">公网网关</span>
                    <span>{nodeName(nodes, inspectedMapping.server_id)}</span>
                  </div>
                  <div className="kv-row">
                    <span className="cell-sub">内网节点</span>
                    <span>{nodeName(nodes, inspectedMapping.client_id)}</span>
                  </div>
                  <div className="kv-row">
                    <span className="cell-sub">公网监听入口</span>
                    <code className="ltr-force tabular">{endpoint(inspectedMapping.listen_host, inspectedMapping.listen_port)}</code>
                  </div>
                  <div className="kv-row">
                    <span className="cell-sub">内网转发目标</span>
                    <code className="ltr-force tabular">{endpoint(inspectedMapping.target_host, inspectedMapping.target_port)}</code>
                  </div>
                  <div className="kv-row">
                    <span className="cell-sub">连接入口</span>
                    <code className="ltr-force tabular">{pinned ? `${pinned.name} · ${endpoint(pinned.host, pinned.port)}` : '默认入口'}</code>
                  </div>
                  <div className="kv-row">
                    <span className="cell-sub">并发 / 多路复用</span>
                    <span className="tabular">
                      Pool {inspectedMapping.pool || 1} · {inspectedMapping.network === 'udp' ? 'XUDP' : inspectedMapping.mux ? inspectedMapping.mux_type || 'smux' : '直通'}
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="cell-sub">带宽上限</span>
                    <span className="tabular ltr-force">{inspectedMapping.bandwidth_limit || '不限速'}</span>
                  </div>
                </div>
              </div>

              {entry && (
                <div className="inspector-card" style={{ padding: 14, display: 'flex', flexDirection: 'column', gap: 8 }}>
                  <span className="form-section-title">隧道协议栈</span>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                    {tunnelConfigBadges(entry.tunnel).map((b) => (
                      <Badge key={b.text} text={b.text} tone={b.tone} />
                    ))}
                  </div>
                </div>
              )}

              <div className="inspector-card" style={{ padding: 14 }}>
                <div className="kv-list">
                  <div className="kv-row">
                    <span className="cell-sub">服务端确认状态</span>
                    <span className="cell-sub mono ltr-force">{rawSt?.server?.reason || '—'}</span>
                  </div>
                  <div className="kv-row">
                    <span className="cell-sub">客户端确认状态</span>
                    <span className="cell-sub mono ltr-force">{rawSt?.client?.reason || '—'}</span>
                  </div>
                  <div className="kv-row">
                    <span className="cell-sub">累计吞吐</span>
                    <span className="tabular ltr-force">
                      {tRow?.reported_at ? `↑ ${formatBytes(tRow.up_bytes)} / ↓ ${formatBytes(tRow.down_bytes)}` : '尚无上报'}
                    </span>
                  </div>
                  {tRow?.reported_at && (
                    <div className="kv-row">
                      <span className="cell-sub">最近上报</span>
                      <span className="cell-sub tabular ltr-force">{formatTime(tRow.reported_at)}</span>
                    </div>
                  )}
                </div>
              </div>
            </div>
          )
        })()}
      </InspectorDrawer>

      {/* Mapping Editor Centered Modal (md: 680px, Checkbox instead of Switch, numeric/decimal inputMode) */}
      <Modal
        open={editorOpen}
        onClose={() => setEditorOpen(false)}
        isForm
        dirty={isDirty}
        size="md"
        title={draft.id ? `编辑映射 · ${draft.name}` : '新建端口映射'}
        saveLabel={draft.id ? '保存' : '创建'}
        disabled={!servers.length || !clients.length}
        onSubmit={saveMapping}
      >
        {hasSavedDraft && !draft.id && (
          <div className="draft-banner" role="status">
            <span>检测到上次未提交的映射草稿</span>
            <div style={{ display: 'flex', gap: 6 }}>
              <button type="button" className="btn btn-sm btn-primary" onClick={restoreDraft}>恢复草稿</button>
              <button type="button" className="btn btn-sm btn-ghost" onClick={discardDraft}>忽略</button>
            </div>
          </div>
        )}

        {(!servers.length || !clients.length) && (
          <Alert tone="warn">请先至少创建一个可用的公网网关（Server）与一个内网节点（Client）。</Alert>
        )}

        <div className="field">
          <label className="field-label" htmlFor="map-name">映射名称</label>
          <input id="map-name" type="text" maxLength={128} required value={draft.name} placeholder="例如：办公内网 SSH" onChange={(e) => setDraft((p) => ({ ...p, name: e.target.value }))} />
        </div>

        <div className="form-grid-2">
          <div className="field">
            <span className="field-label">公网网关（Server）</span>
            <Select
              ariaLabel="选择公网网关"
              value={draft.serverId}
              disabled={!servers.length}
              options={servers.map((n) => ({ value: n.id, label: n.name }))}
              onChange={(serverId) => {
                const srvObj = servers.find((n) => n.id === serverId)
                const nextTunnels = tunnelOptions(serverId)
                const nextTunnelId = srvObj?.tunnels?.length ? nextTunnels[0]?.id || '' : ''
                const nextConns = connectionOptions(serverId, nextTunnelId)
                setDraft((p) => ({
                  ...p,
                  serverId,
                  tunnelId: nextTunnelId,
                  connectEndpointId: nextConns[0]?.id || '',
                }))
              }}
            />
          </div>
          <div className="field">
            <span className="field-label">内网节点（Client）</span>
            <Select
              ariaLabel="选择内网节点"
              value={draft.clientId}
              disabled={!clients.length}
              options={clients.map((n) => ({ value: n.id, label: n.name }))}
              onChange={(clientId) => setDraft((p) => ({ ...p, clientId }))}
            />
          </div>
        </div>

        {(activeTunnels.length > 1 || missingTunnel) ? (
          <div className="field">
            <span className="field-label">转发协议入口</span>
            <Select
              ariaLabel="选择转发协议入口"
              value={effectiveDraftTunnelId}
              disabled={!activeTunnels.length}
              options={activeTunnels.map((entry) => ({
                value: entry.id,
                label: tunnelEntryLabel(entry, selectedServer?.port),
              }))}
              onChange={(tunnelId) => {
                const nextConns = connectionOptions(draft.serverId, tunnelId)
                setDraft((p) => ({
                  ...p,
                  tunnelId,
                  connectEndpointId: nextConns[0]?.id || '',
                }))
              }}
            />
            {missingTunnel && <InlineAlert message="原转发协议入口已停用或移除，请重新选择后保存。" />}
          </div>
        ) : activeTunnels.length === 1 ? (
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
            <span className="field-help">当前网关转发协议</span>
            <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
              {tunnelConfigBadges(activeTunnels[0].tunnel).map((b) => (
                <Badge key={b.text} text={b.text} tone={b.tone} />
              ))}
            </div>
          </div>
        ) : null}

        <div className="field">
          <span className="field-label">连接入口</span>
          <Select
            ariaLabel="连接入口"
            value={draft.connectEndpointId}
            disabled={!activeConnections.length}
            options={[
              { value: '', label: '自动' },
              ...activeConnections.map((c) => ({ value: c.id, label: `${c.name} · ${endpoint(c.host, c.port)}` })),
            ]}
            onChange={(connectEndpointId) => setDraft((p) => ({ ...p, connectEndpointId }))}
          />
          {!activeConnections.length && <InlineAlert message="所选服务端没有启用的连接地址，请先编辑服务端。" />}
          {missingConnection && <InlineAlert message="原连接地址已停用或删除，请重新选择后保存。" />}
        </div>

        <div className="form-grid-2">
          <div className="field">
            <span className="field-label">网络协议</span>
            <Segmented<'tcp' | 'udp'>
              ariaLabel="网络协议"
              value={draft.network}
              onChange={(network) => setDraft((p) => ({ ...p, network, muxType: network === 'tcp' ? p.muxType : '' }))}
              options={[
                { value: 'tcp', label: 'TCP' },
                { value: 'udp', label: 'UDP (XUDP)' },
              ]}
            />
          </div>

          <div className="field">
            <span className="field-label">隧道连接池（Pool 1–32）</span>
            <Select
              ariaLabel="Pool 并发数"
              value={String(draft.pool)}
              searchable
              searchPlaceholder="输入并发连接数 1-32…"
              options={poolOptions}
              onChange={(val) => setDraft((p) => ({ ...p, pool: Number(val) }))}
            />
          </div>
        </div>

        <div className="field">
          <span className="field-label">TCP 多路复用（默认关闭）</span>
          <Segmented<'' | 'smux' | 'yamux' | 'h2mux'>
            ariaLabel="TCP mux"
            value={draft.muxType}
            disabled={draft.network !== 'tcp'}
            onChange={(muxType) => setDraft((p) => ({ ...p, muxType }))}
            options={[
              { value: '', label: '关闭' },
              { value: 'smux', label: 'smux' },
              { value: 'yamux', label: 'yamux' },
              { value: 'h2mux', label: 'h2mux' },
            ]}
          />
        </div>

        <div className="field">
          <label className="field-label" htmlFor="map-bw">带宽上限 (Mbps)</label>
          <input
            id="map-bw"
            className="tabular ltr-force"
            type="text"
            inputMode="decimal"
            placeholder="0 不限速"
            value={draft.bandwidthLimit}
            onChange={(e) => setDraft((p) => ({ ...p, bandwidthLimit: e.target.value.replace(/[^0-9.]/g, '') }))}
          />
        </div>

        <div className="form-grid-2">
          <div className="field">
            <label className="field-label" htmlFor="map-lhost">公网监听 IP</label>
            <input id="map-lhost" className="mono ltr-force" type="text" required placeholder="0.0.0.0 或 ::" value={draft.listenHost} onChange={(e) => setDraft((p) => ({ ...p, listenHost: e.target.value }))} />
          </div>
          <div className="field">
            <label className="field-label" htmlFor="map-lport">公网监听端口</label>
            <input
              id="map-lport"
              className="mono tabular ltr-force"
              type="text"
              inputMode="numeric"
              pattern="[0-9]*"
              required
              value={draft.listenPort}
              onChange={(e) => setDraft((p) => ({ ...p, listenPort: e.target.value.replace(/[^\d]/g, '') }))}
            />
          </div>
          <div className="field">
            <label className="field-label" htmlFor="map-thost">内网目标地址</label>
            <input id="map-thost" className="mono ltr-force" type="text" required value={draft.targetHost} onChange={(e) => setDraft((p) => ({ ...p, targetHost: e.target.value }))} />
          </div>
          <div className="field">
            <label className="field-label" htmlFor="map-tport">内网目标端口</label>
            <input
              id="map-tport"
              className="mono tabular ltr-force"
              type="text"
              inputMode="numeric"
              pattern="[0-9]*"
              required
              value={draft.targetPort}
              onChange={(e) => setDraft((p) => ({ ...p, targetPort: e.target.value.replace(/[^\d]/g, '') }))}
            />
          </div>
        </div>

        <Checkbox checked={draft.enabled} label="保存后立即启用此映射" onChange={(enabled) => setDraft((p) => ({ ...p, enabled }))} />
      </Modal>

      <ActionSheet
        open={!!mobileSheet}
        title={mobileSheet ? `端口映射 · ${mobileSheet.name}` : undefined}
        onClose={() => setMobileSheet(null)}
        options={
          mobileSheet
            ? [
                { label: '查看映射详情', icon: <ArrowLeftRight size={16} />, onSelect: () => setInspectId(mobileSheet.id) },
                { label: '编辑映射规则', icon: <Edit3 size={16} />, onSelect: () => openEditor(mobileSheet) },
                { label: mobileSheet.enabled ? '停用映射（可撤销）' : '启用映射', icon: <Power size={16} />, onSelect: () => void toggleMapping(mobileSheet) },
                { label: '永久删除映射', icon: <Trash2 size={16} />, danger: true, onSelect: () => setDeleteTarget(mobileSheet) },
              ]
            : []
        }
      />

      <AlertDialog
        open={!!deleteTarget}
        onClose={() => setDeleteTarget(null)}
        title={`删除映射「${deleteTarget?.name || ''}」`}
        lossSummary={
          deleteTarget
            ? `将移除 ${endpoint(deleteTarget.listen_host, deleteTarget.listen_port)} → ${endpoint(deleteTarget.target_host, deleteTarget.target_port)} 转发规则。`
            : ''
        }
        confirmLabel="确认删除"
        onConfirm={commitDelete}
      />
    </div>
  )
}
