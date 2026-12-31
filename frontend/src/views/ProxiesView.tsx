import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  ArrowDown,
  ArrowLeftRight,
  ArrowRight,
  ArrowUp,
  ChevronDown,
  ChevronRight,
  Edit3,
  MoreHorizontal,
  Plus,
  Power,
  Search,
  Trash2,
  X,
} from 'lucide-react'
import { api } from '../api'
import { useConsole } from '../context/ConsoleContext'
import {
  MAX_ROUTE_HOPS,
  byNameAndId,
  effectiveEgressId,
  effectiveIngressId,
  effectiveMappingHops,
  effectiveServerTunnels,
  endpoint,
  formatBytes,
  formatTime,
  hasActiveTextSelection,
  heartbeatOnline,
  isOfflineNode,
  mappingApplyFailed,
  mappingLinked,
  mappingNodeChain,
  mappingRouteMode,
  mappingUpgradeRequired,
  nodeHasInbound,
  nodeName,
  resolveHopDirection,
  serverNowMs,
  stripIpBrackets,
  triggerHaptic,
  tunnelCompactBadges,
  tunnelConfigBadges,
  tunnelConfigShortName,
  tunnelEntryEndpoints,
  tunnelEntryLabel,
  validatePeerMapping,
  type PeerHopDraftInput,
  type Tone,
} from '../format'
import { compareNullable, cycleSort, sortRows, type SortState } from '../lib/tableSort'
import { askNodes, nodeBaseline, nodeChanged, registerPageRefresh, waitForReports } from '../pageRefresh'
import type { Mapping, MappingHopStatus, Node, RouteHopSpec, TrafficRow } from '../types'
import { Alert, Badge, EmptyState, InlineAlert } from '../components/ui/Badge'
import { Checkbox, Dropdown, PageHeaderActions, SearchInput, Segmented, Select, Switch } from '../components/ui/Controls'
import { ActionSheet, AlertDialog, ConfirmModal, DetailModal, Modal } from '../components/ui/Overlays'
import { Pagination, SortHeaderButton } from '../components/ui/Pagination'
import { SkeletonTable } from '../components/ui/Skeleton'

type FilterState = 'all' | 'on' | 'off'
type MappingSortKey = 'name' | 'status' | 'listen_port' | 'traffic'
type HopDialMode = 'auto' | 'forward' | 'reverse'

const MAPPING_DRAFT_KEY = 'veilink_react_mapping_draft_v1'
const MAPPING_FILTER_KEY = 'veilink_proxies_filter'
const MAX_INTERMEDIATE_RELAYS = MAX_ROUTE_HOPS - 1 // 3 relays => 4 hops

interface HopLinkDraft {
  dialMode: HopDialMode
  tunnelId: string
  connectEndpointId: string
}

interface MappingDraft {
  id: string
  name: string
  ingressNodeId: string
  relays: string[]
  egressNodeId: string
  hopLinks: HopLinkDraft[]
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

function emptyHopLink(): HopLinkDraft {
  return { dialMode: 'auto', tunnelId: '', connectEndpointId: '' }
}

function normalizeDialMode(raw?: string): HopDialMode {
  if (raw === 'forward' || raw === 'reverse') return raw
  return 'auto'
}

function mappingToDraft(m: Mapping): MappingDraft {
  const limit = m.bandwidth_limit?.match(/^([0-9]+(?:\.[0-9]+)?)(Kbps|Mbps|Gbps)$/)
  const mult = limit ? { Kbps: 0.001, Mbps: 1, Gbps: 1000 }[limit[2]] || 0 : 0
  const bandwidthLimit = limit ? String(Number((Number(limit[1]) * mult).toFixed(6))) : '0'
  const net = (m.network === 'udp' ? 'udp' : 'tcp') as 'tcp' | 'udp'
  const muxType = (net === 'tcp' && m.mux ? m.mux_type || 'smux' : '') as '' | 'smux' | 'yamux' | 'h2mux'

  const ingressNodeId = effectiveIngressId(m)
  const effHops = effectiveMappingHops(m)
  const egressNodeId = effectiveEgressId(m)
  const relays = effHops.length > 1 ? effHops.slice(0, -1).map((h) => h.next_node_id) : []
  const hopLinks: HopLinkDraft[] = effHops.map((h) => ({
    dialMode: normalizeDialMode(h.dial_mode),
    tunnelId: h.tunnel_id || '',
    connectEndpointId: h.connect_endpoint_id || '',
  }))

  return {
    id: m.id,
    name: m.name,
    ingressNodeId,
    relays,
    egressNodeId,
    hopLinks: hopLinks.length === relays.length + 1 ? hopLinks : Array.from({ length: relays.length + 1 }, emptyHopLink),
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

function draftToHopInputs(draft: MappingDraft): PeerHopDraftInput[] {
  const nextTargets = [...draft.relays, draft.egressNodeId]
  return nextTargets.map((nextNodeId, idx) => {
    const link = draft.hopLinks[idx] || emptyHopLink()
    return {
      nextNodeId,
      dialMode: link.dialMode,
      tunnelId: link.tunnelId,
      connectEndpointId: link.connectEndpointId,
    }
  })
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
    createRequested,
    consumeCreateRequest,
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
  const [peerFilter, setPeerFilter] = useState('')
  const [query, setQuery] = useState('')
  const [sort, setSort] = useState<SortState<MappingSortKey>>({ key: null, dir: null })
  const [pageIndex, setPageIndex] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [now, setNow] = useState(() => serverNowMs())

  const [editorOpen, setEditorOpen] = useState(false)
  const [expandedHops, setExpandedHops] = useState<Record<number, boolean>>({})
  const [hasSavedDraft, setHasSavedDraft] = useState(false)
  const [deleteTarget, setDeleteTarget] = useState<Mapping | null>(null)
  const [mobileSheet, setMobileSheet] = useState<Mapping | null>(null)
  const [togglingIds, setTogglingIds] = useState<Set<string>>(() => new Set())

  const activePeers = useMemo(() => nodes.filter((n) => !n.revoked).sort(byNameAndId), [nodes])
  const inboundPeers = useMemo(() => activePeers.filter((n) => nodeHasInbound(n)), [activePeers])

  const [draft, setDraft] = useState<MappingDraft>({
    id: '',
    name: '',
    ingressNodeId: '',
    relays: [],
    egressNodeId: '',
    hopLinks: [emptyHopLink()],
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
  }, [filter, peerFilter, query, sort.key, sort.dir, pageSize])

  useEffect(() => {
    activeRef.current = true
    const clock = window.setInterval(() => {
      if (!editorOpenRef.current) setNow(serverNowMs())
    }, 2000)
    const unregister = registerPageRefresh(async () => {
      const ids = [...new Set(mappingsRef.current.flatMap((m) => mappingNodeChain(m)))].filter((id) => {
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

  const isDirty = useMemo(() => {
    if (!editorOpen || !initialDraftRef.current) return false
    return JSON.stringify(draft) !== initialDraftRef.current
  }, [editorOpen, draft])

  useEffect(() => {
    if (!editorOpen || draft.id || !isDirty) return
    try {
      globalThis.sessionStorage?.setItem(MAPPING_DRAFT_KEY, JSON.stringify(draft))
    } catch { /* ignore */ }
  }, [editorOpen, isDirty, draft])

  const peerMap = useMemo(() => new Map(activePeers.map((n) => [n.id, n])), [activePeers])

  const tunnelOptionsForNode = useCallback(
    (nodeId: string) => {
      const peer = peerMap.get(nodeId)
      if (!peer || !nodeHasInbound(peer)) return []
      return effectiveServerTunnels(peer).filter((e) => e.enabled)
    },
    [peerMap],
  )

  const connectionOptionsForNode = useCallback(
    (nodeId: string, tunnelId = '') => {
      const peer = peerMap.get(nodeId)
      if (!peer || !nodeHasInbound(peer)) return []
      const entries = effectiveServerTunnels(peer)
      const selected = tunnelId
        ? entries.find((e) => e.id === tunnelId && e.enabled)
        : entries.find((e) => e.enabled)
      if (!selected) return []
      return tunnelEntryEndpoints(peer, selected).filter((ep) => ep.enabled)
    },
    [peerMap],
  )

  const chainIdsList = useMemo(
    () => [draft.ingressNodeId, ...draft.relays, draft.egressNodeId].filter(Boolean),
    [draft.ingressNodeId, draft.relays, draft.egressNodeId],
  )

  const cycleDuplicateNames = useMemo(() => {
    const counts = new Map<string, number>()
    for (const id of chainIdsList) counts.set(id, (counts.get(id) || 0) + 1)
    return [...counts.entries()]
      .filter(([, count]) => count > 1)
      .map(([id]) => nodeName(nodes, id))
  }, [chainIdsList, nodes])

  const optionsForChainSlot = useCallback(
    (currentSlotId: string) => {
      const usedElsewhere = new Set<string>()
      let skippedCurrent = false
      for (const id of chainIdsList) {
        if (id === currentSlotId && !skippedCurrent) {
          skippedCurrent = true
          continue
        }
        usedElsewhere.add(id)
      }
      return activePeers.map((p) => {
        const cap = nodeHasInbound(p) ? dict.nodes.filterInbound : dict.nodes.pureOutboundBadge
        const disabledTag = p.disabled ? ' · 已停用' : ''
        const usedTag = usedElsewhere.has(p.id) ? ' · 已在链路中' : ''
        return {
          value: p.id,
          label: `${p.name} · ${cap}${disabledTag}${usedTag}`,
        }
      })
    },
    [activePeers, chainIdsList, dict.nodes.filterInbound, dict.nodes.pureOutboundBadge],
  )

  const openEditor = (mapping?: Mapping) => {
    setExpandedHops({})
    if (mapping) {
      const next = mappingToDraft(mapping)
      initialDraftRef.current = JSON.stringify(next)
      setDraft(next)
      setHasSavedDraft(false)
    } else {
      const firstIngress = inboundPeers[0]?.id || activePeers[0]?.id || ''
      const firstEgress =
        activePeers.find((n) => n.id !== firstIngress && !nodeHasInbound(n))?.id ||
        activePeers.find((n) => n.id !== firstIngress)?.id ||
        activePeers[0]?.id ||
        ''
      const fresh: MappingDraft = {
        id: '',
        name: '',
        ingressNodeId: firstIngress,
        relays: [],
        egressNodeId: firstEgress,
        hopLinks: [emptyHopLink()],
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
  const openCreateRef = useRef<() => void>(() => {})
  openCreateRef.current = () => openEditor()

  useEffect(() => {
    if (!loaded || !createRequested) return
    consumeCreateRequest()
    openCreateRef.current()
  }, [loaded, createRequested, consumeCreateRequest])

  const restoreDraft = () => {
    try {
      const raw = globalThis.sessionStorage?.getItem(MAPPING_DRAFT_KEY)
      if (!raw) return
      const parsed = JSON.parse(raw)
      if (parsed && !parsed.id) {
        setDraft((prev) => {
          const ingressNodeId = parsed.ingressNodeId || parsed.serverId || prev.ingressNodeId
          const egressNodeId = parsed.egressNodeId || parsed.clientId || prev.egressNodeId
          const relays = Array.isArray(parsed.relays) ? parsed.relays.slice(0, MAX_INTERMEDIATE_RELAYS) : []
          const hopLinks: HopLinkDraft[] =
            Array.isArray(parsed.hopLinks) && parsed.hopLinks.length === relays.length + 1
              ? parsed.hopLinks
              : [
                  {
                    dialMode: 'auto',
                    tunnelId: parsed.tunnelId || '',
                    connectEndpointId: parsed.connectEndpointId || '',
                  },
                  ...Array.from({ length: relays.length }, emptyHopLink),
                ].slice(0, relays.length + 1)
          return {
            ...prev,
            ...parsed,
            ingressNodeId,
            egressNodeId,
            relays,
            hopLinks,
          }
        })
      }
    } catch {
      try { globalThis.sessionStorage?.removeItem(MAPPING_DRAFT_KEY) } catch { /* ignore */ }
    } finally { setHasSavedDraft(false) }
  }

  const discardDraft = () => {
    setHasSavedDraft(false)
    try { globalThis.sessionStorage?.removeItem(MAPPING_DRAFT_KEY) } catch { /* ignore */ }
  }

  // Mutators for node chain & per-hop overrides
  const updateIngressNode = (ingressNodeId: string) => {
    setDraft((prev) => {
      const nextLinks = [...prev.hopLinks]
      nextLinks[0] = emptyHopLink()
      return { ...prev, ingressNodeId, hopLinks: nextLinks }
    })
  }

  const updateEgressNode = (egressNodeId: string) => {
    setDraft((prev) => {
      const nextLinks = [...prev.hopLinks]
      const lastIdx = nextLinks.length - 1
      if (lastIdx >= 0) nextLinks[lastIdx] = emptyHopLink()
      return { ...prev, egressNodeId, hopLinks: nextLinks }
    })
  }

  const insertRelayAtHop = (hopIdx: number) => {
    setExpandedHops({})
    setDraft((prev) => {
      if (prev.relays.length >= MAX_INTERMEDIATE_RELAYS) return prev
      const used = new Set([prev.ingressNodeId, ...prev.relays, prev.egressNodeId])
      const candidate =
        inboundPeers.find((n) => !used.has(n.id) && !n.disabled)?.id ||
        inboundPeers.find((n) => !used.has(n.id))?.id ||
        inboundPeers[0]?.id ||
        ''
      if (!candidate) return prev
      const nextRelays = [...prev.relays]
      nextRelays.splice(hopIdx, 0, candidate)
      const nextLinks = [...prev.hopLinks]
      nextLinks.splice(hopIdx, 1, emptyHopLink(), emptyHopLink())
      return { ...prev, relays: nextRelays, hopLinks: nextLinks }
    })
  }

  const reverseRouteDirection = () => {
    setExpandedHops({})
    setDraft((prev) => {
      const flippedLinks = [...prev.hopLinks].reverse().map((link) => {
        const isAuto = link.dialMode === 'auto'
        return {
          dialMode: (link.dialMode === 'forward' ? 'reverse' : link.dialMode === 'reverse' ? 'forward' : 'auto') as HopDialMode,
          tunnelId: isAuto ? '' : link.tunnelId,
          connectEndpointId: isAuto ? '' : link.connectEndpointId,
        }
      })
      return {
        ...prev,
        ingressNodeId: prev.egressNodeId,
        egressNodeId: prev.ingressNodeId,
        relays: [...prev.relays].reverse(),
        hopLinks:
          flippedLinks.length === prev.relays.length + 1
            ? flippedLinks
            : Array.from({ length: prev.relays.length + 1 }, emptyHopLink),
      }
    })
  }

  const addRelayHop = () => {
    setDraft((prev) => {
      if (prev.relays.length >= MAX_INTERMEDIATE_RELAYS) return prev
      const used = new Set([prev.ingressNodeId, ...prev.relays, prev.egressNodeId])
      const candidate =
        inboundPeers.find((n) => !used.has(n.id))?.id ||
        activePeers.find((n) => !used.has(n.id))?.id ||
        inboundPeers[0]?.id ||
        activePeers[0]?.id ||
        ''
      const nextRelays = [...prev.relays, candidate]
      // Insert a fresh hop link before the final egress hop and reset adjacent links cleanly
      const beforeLast = prev.hopLinks.slice(0, -1)
      const nextLinks = [...beforeLast, emptyHopLink(), emptyHopLink()]
      if (nextLinks.length >= 2) {
        nextLinks[nextLinks.length - 2] = emptyHopLink()
      }
      return { ...prev, relays: nextRelays, hopLinks: nextLinks }
    })
  }

  const updateRelayNode = (relayIdx: number, nodeId: string) => {
    setDraft((prev) => {
      const nextRelays = [...prev.relays]
      nextRelays[relayIdx] = nodeId
      const nextLinks = [...prev.hopLinks]
      nextLinks[relayIdx] = emptyHopLink()
      if (relayIdx + 1 < nextLinks.length) nextLinks[relayIdx + 1] = emptyHopLink()
      return { ...prev, relays: nextRelays, hopLinks: nextLinks }
    })
  }

  const removeRelayHop = (relayIdx: number) => {
    setExpandedHops({})
    setDraft((prev) => {
      const nextRelays = prev.relays.filter((_, idx) => idx !== relayIdx)
      const nextLinks = prev.hopLinks.filter((_, idx) => idx !== relayIdx + 1)
      if (relayIdx < nextLinks.length) nextLinks[relayIdx] = emptyHopLink()
      return { ...prev, relays: nextRelays, hopLinks: nextLinks }
    })
  }

  const moveRelayHop = (relayIdx: number, delta: -1 | 1) => {
    setExpandedHops({})
    setDraft((prev) => {
      const targetIdx = relayIdx + delta
      if (targetIdx < 0 || targetIdx >= prev.relays.length) return prev
      const nextRelays = [...prev.relays]
      const tmp = nextRelays[relayIdx]
      nextRelays[relayIdx] = nextRelays[targetIdx]
      nextRelays[targetIdx] = tmp
      const minLink = Math.min(relayIdx, targetIdx)
      const maxLink = Math.max(relayIdx, targetIdx) + 1
      const nextLinks = prev.hopLinks.map((link, lIdx) => (lIdx >= minLink && lIdx <= maxLink ? emptyHopLink() : link))
      return { ...prev, relays: nextRelays, hopLinks: nextLinks }
    })
  }

  const updateHopLink = (hopIdx: number, patch: Partial<HopLinkDraft>) => {
    setDraft((prev) => {
      const nextLinks = [...prev.hopLinks]
      const cur = nextLinks[hopIdx] || emptyHopLink()
      nextLinks[hopIdx] = { ...cur, ...patch }
      return { ...prev, hopLinks: nextLinks }
    })
  }

  const saveMapping = async (): Promise<boolean> => {
    const hopInputs = draftToHopInputs(draft)
    const problem = validatePeerMapping(
      {
        name: draft.name,
        ingressNodeId: draft.ingressNodeId,
        egressNodeId: draft.egressNodeId,
        hops: hopInputs,
        bandwidthLimit: draft.bandwidthLimit,
        pool: draft.pool,
        listenHost: draft.listenHost,
        listenPort: draft.listenPort,
        targetHost: draft.targetHost,
        targetPort: draft.targetPort,
        network: draft.network,
        enabled: draft.enabled,
      },
      nodes,
      mappings,
      draft.id,
    )
    if (problem) throw new Error(problem)

    const numLimit = Number(draft.bandwidthLimit)
    const formattedLimit =
      numLimit > 0
        ? numLimit === Number(numLimit.toFixed(3))
          ? `${numLimit}Mbps`
          : `${Number((numLimit * 1000).toFixed(3))}Kbps`
        : ''

    const chainIds = [draft.ingressNodeId, ...draft.relays, draft.egressNodeId]
    const hopsPayload: RouteHopSpec[] = hopInputs.map((h, idx) => {
      const fromNode = peerMap.get(chainIds[idx])
      const toNode = peerMap.get(chainIds[idx + 1])
      const resolved = resolveHopDirection(fromNode, toNode, h)
      const listener = resolved.ok ? resolved.listenerNode : null
      const tunnelIdVal =
        listener?.tunnels?.length && resolved.ok
          ? (h.tunnelId || resolved.tunnelEntry.id || '').trim()
          : (h.tunnelId || '').trim()
      return {
        next_node_id: (h.nextNodeId || '').trim(),
        dial_mode: (h.dialMode || 'auto') as RouteHopSpec['dial_mode'],
        ...(tunnelIdVal ? { tunnel_id: tunnelIdVal } : {}),
        ...(h.connectEndpointId ? { connect_endpoint_id: h.connectEndpointId } : {}),
      }
    })

    const singleHop = hopsPayload.length === 1 ? hopsPayload[0] : null
    const saved = await api<Mapping>(
      draft.id ? `/mappings/${encodeURIComponent(draft.id)}` : '/mappings',
      draft.id ? 'PUT' : 'POST',
      {
        name: draft.name.trim(),
        server_id: draft.ingressNodeId,
        client_id: draft.egressNodeId,
        ingress_node_id: draft.ingressNodeId,
        egress_node_id: draft.egressNodeId,
        hops: hopsPayload,
        ...(singleHop?.tunnel_id ? { tunnel_id: singleHop.tunnel_id } : {}),
        connect_endpoint_id: singleHop?.connect_endpoint_id || '',
        pool: draft.pool,
        mux: draft.network === 'tcp' && draft.muxType !== '',
        mux_type: draft.network === 'tcp' ? draft.muxType : '',
        bandwidth_limit: formattedLimit,
        listen_host: stripIpBrackets(draft.listenHost),
        listen_port: Number(draft.listenPort),
        target_host: stripIpBrackets(draft.targetHost),
        target_port: Number(draft.targetPort),
        network: draft.network,
        enabled: draft.enabled,
      },
    )
    if (!draft.id) discardDraft()
    upsertMapping(saved)
    void reload({ silent: true }).catch(() => {})
    toast('转发路由已保存。')
    return true
  }

  const toggleMapping = async (mapping: Mapping) => {
    if (togglingIds.has(mapping.id)) return
    const wasEnabled = mapping.enabled
    if (!wasEnabled) {
      const nextDraft = { ...mappingToDraft(mapping), enabled: true }
      const problem = validatePeerMapping(
        {
          name: nextDraft.name,
          ingressNodeId: nextDraft.ingressNodeId,
          egressNodeId: nextDraft.egressNodeId,
          hops: draftToHopInputs(nextDraft),
          bandwidthLimit: nextDraft.bandwidthLimit,
          pool: nextDraft.pool,
          listenHost: nextDraft.listenHost,
          listenPort: nextDraft.listenPort,
          targetHost: nextDraft.targetHost,
          targetPort: nextDraft.targetPort,
          network: nextDraft.network,
          enabled: true,
        },
        nodes,
        mappings,
        mapping.id,
      )
      if (problem) {
        toast(problem, true)
        return
      }
    }
    triggerHaptic(12)
    setTogglingIds((prev) => new Set(prev).add(mapping.id))
    try {
      const saved = await api<Mapping>(`/mappings/${encodeURIComponent(mapping.id)}`, 'PUT', {
        ...mapping,
        server_id: effectiveIngressId(mapping),
        client_id: effectiveEgressId(mapping),
        ingress_node_id: effectiveIngressId(mapping),
        egress_node_id: effectiveEgressId(mapping),
        enabled: !wasEnabled,
      })
      upsertMapping(saved)
      void reload({ silent: true }).catch(() => {})
      showSnackbar(
        wasEnabled ? `已停用路由「${mapping.name}」` : `已启用路由「${mapping.name}」`,
        async () => {
          const reverted = await api<Mapping>(`/mappings/${encodeURIComponent(mapping.id)}`, 'PUT', {
            ...mapping,
            server_id: effectiveIngressId(mapping),
            client_id: effectiveEgressId(mapping),
            ingress_node_id: effectiveIngressId(mapping),
            egress_node_id: effectiveEgressId(mapping),
            enabled: wasEnabled,
          })
          upsertMapping(reverted)
          void reload({ silent: true }).catch(() => {})
          toast(`已撤销「${mapping.name}」的状态变更。`)
        },
        dict.common.undo,
      )
    } catch (err) {
      toast(err instanceof Error ? err.message : '切换失败', true)
    } finally {
      if (activeRef.current) {
        setTogglingIds((prev) => {
          const next = new Set(prev)
          next.delete(mapping.id)
          return next
        })
      }
    }
  }

  const commitDelete = async () => {
    if (!deleteTarget) return
    await api(`/mappings/${encodeURIComponent(deleteTarget.id)}`, 'DELETE')
    removeMappingLocal(deleteTarget.id)
    if (inspectId === deleteTarget.id) setInspectId('')
    void reload({ silent: true }).catch(() => {})
    toast(`已永久删除路由「${deleteTarget.name}」。`)
  }

  const routeModeInfo = useCallback(
    (m: Mapping): { mode: 'forward' | 'multihop' | 'reverse'; text: string; tone: Tone } => {
      const mode = mappingRouteMode(m, nodes)
      if (mode === 'multihop') return { mode, text: dict.proxies.modeMultihop, tone: 'info' }
      if (mode === 'forward') return { mode, text: dict.proxies.modeForward, tone: 'accent' }
      return { mode, text: dict.proxies.modeReverse, tone: 'neutral' }
    },
    [nodes, dict.proxies.modeForward, dict.proxies.modeMultihop, dict.proxies.modeReverse],
  )

  const hopStatusBadge = useCallback(
    (hop: MappingHopStatus): { text: string; shortText: string; tone: Tone } => {
      if (hop.reason === 'upgrade_required') {
        return { text: dict.proxies.upgradeRequired, shortText: dict.proxies.upgradeRequired, tone: 'bad' }
      }
      if (hop.reason === 'apply_failed') {
        return { text: '监听启动失败', shortText: '应用失败', tone: 'bad' }
      }
      if (hop.linked) {
        return { text: '已连通', shortText: '已连通', tone: 'good' }
      }
      if (hop.reason === 'offline_exported') {
        return { text: '脱机已导出', shortText: '脱机就绪', tone: 'info' }
      }
      if (hop.reason === 'offline_export_pending') {
        return { text: '待导出配置', shortText: '待导出', tone: 'warn' }
      }
      if (hop.reason === 'disabled') {
        return { text: '已停用', shortText: '已停用', tone: 'neutral' }
      }
      if (hop.reason === 'node_unavailable') {
        return { text: '节点不可用', shortText: '不可用', tone: 'bad' }
      }
      return { text: '待建连', shortText: '待建连', tone: 'warn' }
    },
    [dict.proxies.upgradeRequired],
  )

  const tunnelState = useCallback(
    (mapping: Mapping): { text: string; tone: Tone; rank: number } => {
      if (!mapping.enabled) return { text: '已停用', tone: 'neutral', rank: 0 }
      const chainIds = mappingNodeChain(mapping)
      const chainNodes = chainIds.map((id) => nodes.find((n) => n.id === id))
      if (chainNodes.length < 2 || chainNodes.some((n) => !n || n.revoked)) {
        return { text: '节点不可用', tone: 'warn', rank: 2 }
      }
      const validNodes = chainNodes as Node[]
      if (validNodes.some((n) => n.disabled)) {
        return { text: '节点已停用', tone: 'neutral', rank: 1 }
      }

      const st = mappingStatuses[mapping.id]
      if (mappingUpgradeRequired(st)) {
        return { text: dict.proxies.upgradeRequired, tone: 'bad', rank: 1 }
      }
      if (mappingApplyFailed(st)) {
        return { text: '监听启动失败', tone: 'bad', rank: 1 }
      }
      if (mappingLinked(st)) {
        return { text: '隧道已连通', tone: 'good', rank: 5 }
      }

      const currentNow = Math.max(now, serverNowMs())
      const offlineNodes = validNodes.filter((n) => isOfflineNode(n))
      const onlineNodes = validNodes.filter((n) => !isOfflineNode(n))

      if (onlineNodes.length === 0) {
        const allExported = offlineNodes.every(
          (n) => n.desired_revision > 0 && (n.exported_revision || 0) >= n.desired_revision,
        )
        return allExported
          ? { text: '脱机就绪', tone: 'info', rank: 4 }
          : { text: '待导出配置', tone: 'warn', rank: 3 }
      }

      const deadOnline = onlineNodes.filter((n) => !heartbeatOnline(n, currentNow))
      if (deadOnline.length > 0) {
        return {
          text: deadOnline.length === onlineNodes.length && offlineNodes.length === 0 ? '两端离线' : '节点离线',
          tone: 'warn',
          rank: 2,
        }
      }

      if (
        offlineNodes.some((n) => n.desired_revision <= 0 || (n.exported_revision || 0) < n.desired_revision) ||
        st?.hops?.some((h) => h.reason === 'offline_export_pending')
      ) {
        return { text: '待导出配置', tone: 'warn', rank: 3 }
      }

      if (st?.hops && st.hops.length > 0) {
        if (st.hops.every((h) => h.linked || h.reason === 'offline_exported')) {
          return offlineNodes.length > 0
            ? { text: '脱机就绪', tone: 'info', rank: 4 }
            : { text: '隧道已连通', tone: 'good', rank: 5 }
        }
        const readyCount = st.hops.filter((h) => h.linked || h.reason === 'offline_exported').length
        if (st.hops.length > 1 && readyCount > 0) {
          return { text: `部分连通 (${readyCount}/${st.hops.length} 跳)`, tone: 'warn', rank: 3 }
        }
      }

      return { text: '待建连', tone: 'warn', rank: 3 }
    },
    [nodes, mappingStatuses, now, dict.proxies.upgradeRequired],
  )

  const trafficMap = useMemo(() => new Map<string, TrafficRow>(traffic.map((r) => [r.mapping_id, r])), [traffic])

  const buildMappingHopStatuses = useCallback(
    (m: Mapping): MappingHopStatus[] => {
      const st = mappingStatuses[m.id]
      if (st?.hops && st.hops.length > 0) return st.hops
      const effHops = effectiveMappingHops(m)
      const inId = effectiveIngressId(m)
      return effHops.map((spec, idx) => {
        const fromId = idx === 0 ? inId : effHops[idx - 1].next_node_id
        const toId = spec.next_node_id
        const resolved = resolveHopDirection(peerMap.get(fromId), peerMap.get(toId), spec)
        const dir = spec.resolved_direction || (resolved.ok ? resolved.direction : spec.dial_mode === 'forward' ? 'forward' : 'reverse')
        return {
          from_node_id: fromId,
          to_node_id: toId,
          binding_id: spec.binding_id || '',
          direction: dir,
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
    },
    [mappingStatuses, peerMap],
  )

  const filteredRows = useMemo(() => {
    const q = query.trim().toLowerCase()
    const base = mappings.filter((m) => {
      if (filter === 'on' && !m.enabled) return false
      if (filter === 'off' && m.enabled) return false
      const chain = mappingNodeChain(m)
      if (peerFilter && !chain.includes(peerFilter)) return false
      if (!q) return true
      const modeInfo = routeModeInfo(m)
      return [
        m.name,
        modeInfo.text,
        m.listen_host,
        m.target_host,
        String(m.listen_port),
        String(m.target_port),
        ...chain.map((nid) => nodeName(nodes, nid)),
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
  }, [mappings, filter, peerFilter, query, nodes, routeModeInfo, sort, tunnelState, trafficMap])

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

  const renderHopConnector = (hopIdx: number, fromId: string, toId: string) => {
    const link = draft.hopLinks[hopIdx] || emptyHopLink()
    const fromNode = peerMap.get(fromId) || null
    const toNode = peerMap.get(toId) || null
    const samePeer = Boolean(fromId && toId && fromId === toId)
    const resolved = samePeer
      ? { ok: false as const, error: `跳段起止节点不能相同（${nodeName(nodes, fromId)}）。` }
      : resolveHopDirection(fromNode, toNode, link)

    const listenerForControls =
      resolved.ok
        ? resolved.listenerNode
        : link.dialMode === 'forward'
          ? toNode
          : link.dialMode === 'reverse'
            ? fromNode
            : toNode && nodeHasInbound(toNode)
              ? toNode
              : fromNode && nodeHasInbound(fromNode)
                ? fromNode
                : null

    const listenerTunnels = listenerForControls ? tunnelOptionsForNode(listenerForControls.id) : []
    const effectiveTunnelId = link.tunnelId || listenerTunnels[0]?.id || ''
    const missingTunnel = Boolean(link.tunnelId && listenerForControls && !listenerTunnels.some((t) => t.id === link.tunnelId))
    const listenerConns = listenerForControls
      ? connectionOptionsForNode(listenerForControls.id, effectiveTunnelId)
      : []
    const missingConn = Boolean(
      link.connectEndpointId && listenerForControls && !listenerConns.some((c) => c.id === link.connectEndpointId),
    )
    const isExpanded = Boolean(expandedHops[hopIdx] || missingTunnel || missingConn)

    const dialModeLabel =
      link.dialMode === 'forward'
        ? dict.proxies.dialForward
        : link.dialMode === 'reverse'
          ? dict.proxies.dialReverse
          : dict.proxies.dialAuto
    const canInsertInboundRelay =
      !resolved.ok &&
      !samePeer &&
      Boolean(fromNode && toNode && !nodeHasInbound(fromNode) && !nodeHasInbound(toNode)) &&
      inboundPeers.length > 0 &&
      draft.relays.length < MAX_INTERMEDIATE_RELAYS

    return (
      <div key={`hop-connector-${hopIdx}`} className={`route-hop-card ${!resolved.ok ? 'is-error' : ''}`.trim()}>
        <div className="route-hop-bar">
          <div className="route-hop-summary">
            {resolved.ok ? (
              <>
                <Badge
                  text={resolved.direction === 'forward' ? dict.proxies.dialForward : dict.proxies.dialReverse}
                  tone={resolved.direction === 'forward' ? 'accent' : 'info'}
                  className="badge-sm"
                />
                <span>
                  {resolved.direction === 'forward'
                    ? `${fromNode?.name || fromId} 主动拨号 → ${toNode?.name || toId}`
                    : `${toNode?.name || toId} 反向回连 → ${fromNode?.name || fromId}`}
                </span>
                {tunnelCompactBadges(resolved.tunnelEntry.tunnel).map((b, i) => (
                  <Badge key={`${b.text}-${i}`} text={b.text} tone={b.tone} className="badge-sm" />
                ))}
              </>
            ) : (
              <span style={{ color: 'var(--bad)' }}>{resolved.error}</span>
            )}
          </div>

          <div className="action-group-end">
            {canInsertInboundRelay && (
              <button
                type="button"
                className="btn btn-sm btn-soft"
                onClick={() => insertRelayAtHop(hopIdx)}
              >
                <Plus size={13} />
                <span>插入入站中转节点</span>
              </button>
            )}
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              aria-expanded={isExpanded}
              onClick={() => setExpandedHops((prev) => ({ ...prev, [hopIdx]: !isExpanded }))}
            >
              <span>{dialModeLabel}</span>
              {isExpanded ? <ChevronDown size={13} /> : <ChevronRight size={13} className="rtl-flip" />}
            </button>
          </div>
        </div>

        {isExpanded && (
          <div className="route-hop-expand">
            <div className="field">
              <span className="field-label">建连方向</span>
              <Segmented<HopDialMode>
                ariaLabel={`第 ${hopIdx + 1} 跳建连方向`}
                value={link.dialMode}
                onChange={(dialMode) => updateHopLink(hopIdx, { dialMode, tunnelId: '', connectEndpointId: '' })}
                options={[
                  { value: 'auto', label: dict.proxies.dialAuto },
                  { value: 'forward', label: dict.proxies.dialForward },
                  { value: 'reverse', label: dict.proxies.dialReverse },
                ]}
              />
            </div>

            {listenerForControls && nodeHasInbound(listenerForControls) && (
              <div className="form-grid-2">
                <div className="field">
                  <span className="field-label">{`协议入口（${listenerForControls.name}）`}</span>
                  <Select
                    ariaLabel={`第 ${hopIdx + 1} 跳协议入口`}
                    value={effectiveTunnelId}
                    disabled={!listenerTunnels.length}
                    options={listenerTunnels.map((entry) => ({
                      value: entry.id,
                      label: tunnelEntryLabel(entry, listenerForControls.port),
                    }))}
                    onChange={(tunnelId) => updateHopLink(hopIdx, { tunnelId, connectEndpointId: '' })}
                  />
                  {missingTunnel && <InlineAlert message="原转发协议入口已停用或移除，请重新选择。" />}
                </div>

                <div className="field">
                  <span className="field-label">连接地址</span>
                  <Select
                    ariaLabel={`第 ${hopIdx + 1} 跳连接地址`}
                    value={link.connectEndpointId}
                    disabled={!listenerConns.length}
                    options={[
                      { value: '', label: '自动' },
                      ...listenerConns.map((c) => ({ value: c.id, label: `${c.name} · ${endpoint(c.host, c.port)}` })),
                    ]}
                    onChange={(connectEndpointId) => updateHopLink(hopIdx, { connectEndpointId })}
                  />
                  {missingConn && <InlineAlert message="原连接地址已停用或删除，请重新选择。" />}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    )
  }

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

  const canCreateRoute = activePeers.length >= 2 && inboundPeers.length >= 1
  const enabledRouteCount = useMemo(() => mappings.filter((m) => m.enabled).length, [mappings])
  const disabledRouteCount = mappings.length - enabledRouteCount
  const hasActiveRouteFilter = filter !== 'all' || peerFilter !== '' || query.trim().length > 0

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
          ariaLabel="路由状态筛选"
          value={filter}
          onChange={changeFilter}
          options={[
            { value: 'all', label: `${dict.common.all} (${mappings.length})` },
            { value: 'on', label: `${dict.proxies.enabledOnly} (${enabledRouteCount})` },
            { value: 'off', label: `${dict.proxies.disabledOnly} (${disabledRouteCount})` },
          ]}
        />

        {activePeers.length > 0 && (
          <div style={{ minWidth: 180, flex: '0 1 220px' }}>
            <Select
              ariaLabel="按参与节点筛选"
              value={peerFilter}
              onChange={setPeerFilter}
              options={[{ value: '', label: '全部参与节点' }, ...activePeers.map((s) => ({ value: s.id, label: s.name }))]}
            />
          </div>
        )}

        <SearchInput
          value={query}
          onChange={setQuery}
          ariaLabel="搜索转发路由"
          placeholder={dict.proxies.searchPlaceholder}
        />
      </div>

      <div className="panel">
        {filteredRows.length === 0 ? (
          mappings.length > 0 && hasActiveRouteFilter ? (
            <EmptyState
              icon={<Search size={20} />}
              title="未找到匹配的转发路由"
              description="当前筛选状态、参与节点或搜索关键字下没有符合条件的路由。"
              action={
                <button
                  type="button"
                  className="btn btn-sm btn-soft"
                  onClick={() => {
                    changeFilter('all')
                    setPeerFilter('')
                    setQuery('')
                  }}
                >
                  <span>清除筛选</span>
                </button>
              }
            />
          ) : (
            <EmptyState
              icon={<ArrowLeftRight size={20} />}
              title={dict.proxies.noMappings}
              description={dict.proxies.noMappingsHint}
              action={
                <button type="button" className="btn btn-sm btn-primary" onClick={() => openEditor()}>
                  <Plus size={14} />
                  <span>{dict.proxies.newMapping}</span>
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
                        label="路由名称"
                        activeDir={sort.key === 'name' ? sort.dir : null}
                        onClick={() => setSort((s) => cycleSort(s, 'name'))}
                      />
                    </th>
                    <th>对等转发链路</th>
                    <th>
                      <SortHeaderButton
                        label="入口 → 目标"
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
                    const modeInfo = routeModeInfo(m)
                    const chain = mappingNodeChain(m)
                    const hopStatuses = buildMappingHopStatuses(m)
                    const tRow = trafficMap.get(m.id)
                    const net = (m.network || 'tcp').toUpperCase()
                    const isSelected = inspectedMapping?.id === m.id
                    return (
                      <tr
                        key={m.id}
                        className={`is-clickable ${isSelected ? 'is-selected' : ''}`.trim()}
                        onClick={() => {
                          if (hasActiveTextSelection()) return
                          setInspectId(isSelected ? '' : m.id)
                        }}
                      >
                        <td className="cell-nowrap">
                          <div className="cell-inline-nowrap">
                            <strong className="cell-primary-truncate" title={m.name}>{m.name}</strong>
                            <Badge text={net} tone="neutral" className="badge-sm" />
                            <Badge text={modeInfo.text} tone={modeInfo.tone} className="badge-sm" />
                          </div>
                          {m.bandwidth_limit && <div className="cell-sub tabular ltr-force cell-nowrap">限速 {m.bandwidth_limit}</div>}
                        </td>

                        <td className="cell-nowrap">
                          <div className="route-pair-cell">
                            <div className="cell-inline-nowrap">
                              {chain.map((nid, cIdx) => (
                                <span key={`${nid}-${cIdx}`} className="cell-inline-nowrap">
                                  {cIdx > 0 && (
                                    <ArrowRight size={13} className="rtl-flip" style={{ color: 'var(--text-muted)', flexShrink: 0 }} />
                                  )}
                                  <span className="cell-primary-truncate" title={nodeName(nodes, nid)}>
                                    {nodeName(nodes, nid)}
                                  </span>
                                </span>
                              ))}
                            </div>
                            <div className="cell-inline-nowrap" style={{ gap: 5 }}>
                              {hopStatuses.map((hs, hIdx) => {
                                const hb = hopStatusBadge(hs)
                                const dirText = hs.direction === 'forward' ? '正向' : '反向'
                                return (
                                  <Badge
                                    key={`${hs.from_node_id}-${hs.to_node_id}-${hIdx}`}
                                    text={hopStatuses.length > 1 ? `H${hIdx + 1} ${dirText} · ${hb.shortText}` : `${dirText} · ${hb.shortText}`}
                                    tone={hs.reason === 'upgrade_required' || hs.reason === 'apply_failed' ? 'bad' : 'neutral'}
                                    className="badge-sm"
                                  />
                                )
                              })}
                            </div>
                          </div>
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
                            <span style={{ display: 'inline-flex', marginInlineEnd: 6 }}>
                              <Switch
                                checked={m.enabled}
                                disabled={togglingIds.has(m.id)}
                                ariaLabel={`${m.enabled ? '停用' : '启用'}路由 ${m.name}`}
                                label=""
                                onChange={() => void toggleMapping(m)}
                              />
                            </span>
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
                                  label: '查看路由详情',
                                  icon: <ArrowLeftRight size={14} />,
                                  onSelect: () => setInspectId(m.id),
                                },
                                {
                                  id: 'edit',
                                  label: '编辑转发路由',
                                  icon: <Edit3 size={14} />,
                                  onSelect: () => openEditor(m),
                                },
                                {
                                  id: 'toggle',
                                  label: m.enabled ? '停用路由（可撤销）' : '启用路由',
                                  icon: <Power size={14} />,
                                  onSelect: () => void toggleMapping(m),
                                },
                                {
                                  id: 'del',
                                  label: '永久删除路由…',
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
            <div className="mobile-cards" role="list" aria-label="转发路由卡片列表">
              {pageRows.map((m) => {
                const st = tunnelState(m)
                const modeInfo = routeModeInfo(m)
                const chain = mappingNodeChain(m)
                const hopStatuses = buildMappingHopStatuses(m)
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
                          <Badge text={modeInfo.text} tone={modeInfo.tone} />
                          <Badge text={`Pool ${m.pool || 1}`} />
                        </div>
                      </button>
                      <Badge text={st.text} tone={st.tone} dot pulse={st.tone === 'good'} />
                    </div>

                    <div className="mobile-card-meta">
                      <div className="route-chain-inline">
                        {chain.map((nid, cIdx) => (
                          <span key={`${nid}-${cIdx}`} className="route-chain-inline">
                            {cIdx > 0 && <ArrowRight size={13} className="rtl-flip" style={{ color: 'var(--text-muted)' }} />}
                            <span>{nodeName(nodes, nid)}</span>
                          </span>
                        ))}
                      </div>
                      {hopStatuses.length > 1 && (
                        <div style={{ display: 'flex', alignItems: 'center', gap: 4, flexWrap: 'wrap' }}>
                          {hopStatuses.map((hs, hIdx) => {
                            const hb = hopStatusBadge(hs)
                            return (
                              <Badge
                                key={`${hs.from_node_id}-${hs.to_node_id}-${hIdx}`}
                                text={`H${hIdx + 1}: ${hb.shortText}`}
                                tone={hb.tone}
                                className="badge-sm"
                              />
                            )
                          })}
                        </div>
                      )}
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
                      <button type="button" className="btn btn-sm" onClick={() => openEditor(m)}>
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

      {/* Centered Read-Only Mapping DetailModal (?inspect=<id>) */}
      <DetailModal
        open={!!inspectedMapping}
        onClose={() => setInspectId('')}
        kicker={dict.pages.proxies.title}
        title={inspectedMapping?.name || ''}
        resetScrollKey={inspectedMapping?.id}
        onStep={inspectedIndex >= 0 ? stepInspect : undefined}
        canStepPrev={inspectedIndex > 0}
        canStepNext={inspectedIndex >= 0 && inspectedIndex < pageRows.length - 1}
        footer={
          inspectedMapping ? (
            <>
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
                <span>{dict.common.delete}</span>
              </button>
              <button type="button" className="btn btn-sm" onClick={() => void toggleMapping(inspectedMapping)}>
                <Power size={14} />
                <span>{inspectedMapping.enabled ? dict.common.disable : dict.common.enable}</span>
              </button>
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
                <span>{dict.common.edit}</span>
              </button>
            </>
          ) : undefined
        }
      >
        {inspectedMapping && (() => {
          const st = tunnelState(inspectedMapping)
          const rawSt = mappingStatuses[inspectedMapping.id]
          const modeInfo = routeModeInfo(inspectedMapping)
          const chain = mappingNodeChain(inspectedMapping)
          const hopSpecs = effectiveMappingHops(inspectedMapping)
          const hopStatuses = buildMappingHopStatuses(inspectedMapping)
          const tRow = trafficMap.get(inspectedMapping.id)
          const needsUpgrade = inspectedMapping.enabled && mappingUpgradeRequired(rawSt)
          return (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              {needsUpgrade && (
                <Alert tone="bad">{dict.proxies.upgradeRequired}</Alert>
              )}

              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                  <Badge text={st.text} tone={st.tone} dot pulse={st.tone === 'good'} />
                  <Badge text={modeInfo.text} tone={modeInfo.tone} />
                  <Badge text={(inspectedMapping.network || 'tcp').toUpperCase()} tone="neutral" />
                  <Badge text={`Pool ${inspectedMapping.pool || 1}`} tone="neutral" />
                </div>
                <code className="cell-sub ltr-force">{inspectedMapping.id}</code>
              </div>

              <div className="inspector-card" style={{ padding: 14 }}>
                <div className="kv-list">
                  <div className="kv-row">
                    <span className="cell-sub">转发节点链</span>
                    <span className="route-chain-inline">
                      {chain.map((nid, idx) => (
                        <span key={`${nid}-${idx}`} className="route-chain-inline">
                          {idx > 0 && <ArrowRight size={13} className="rtl-flip" style={{ color: 'var(--text-muted)' }} />}
                          <span>{nodeName(nodes, nid)}</span>
                        </span>
                      ))}
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="cell-sub">{dict.proxies.ingressNode}</span>
                    <span>{nodeName(nodes, effectiveIngressId(inspectedMapping))}</span>
                  </div>
                  <div className="kv-row">
                    <span className="cell-sub">{dict.proxies.egressNode}</span>
                    <span>{nodeName(nodes, effectiveEgressId(inspectedMapping))}</span>
                  </div>
                  <div className="kv-row">
                    <span className="cell-sub">入口监听地址</span>
                    <code className="ltr-force tabular">{endpoint(inspectedMapping.listen_host, inspectedMapping.listen_port)}</code>
                  </div>
                  <div className="kv-row">
                    <span className="cell-sub">出口转发目标</span>
                    <code className="ltr-force tabular">{endpoint(inspectedMapping.target_host, inspectedMapping.target_port)}</code>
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

              <div className="inspector-card" style={{ padding: 14, display: 'flex', flexDirection: 'column', gap: 10 }}>
                <span className="form-section-title">{`逐跳隧道健康状态 (${hopStatuses.length} 跳)`}</span>
                <div className="hop-status-list">
                  {hopStatuses.map((hs, idx) => {
                    const hb = hopStatusBadge(hs)
                    const spec = hopSpecs[idx]
                    const resolved = resolveHopDirection(peerMap.get(hs.from_node_id), peerMap.get(hs.to_node_id), spec)
                    const isBad = hs.reason === 'upgrade_required' || hs.reason === 'apply_failed'
                    const dirText = hs.direction === 'forward' ? dict.proxies.dialForward : dict.proxies.dialReverse
                    return (
                      <div key={`${hs.from_node_id}-${hs.to_node_id}-${idx}`} className={`hop-status-item ${isBad ? 'is-bad' : ''}`.trim()}>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 4, minWidth: 0 }}>
                          <div className="route-chain-inline">
                            <span className="tabular" style={{ fontWeight: 'var(--fw-semibold)' }}>{`#${idx + 1}`}</span>
                            <span>{nodeName(nodes, hs.from_node_id)}</span>
                            <ArrowRight size={13} className="rtl-flip" style={{ color: 'var(--text-muted)' }} />
                            <span>{nodeName(nodes, hs.to_node_id)}</span>
                            <Badge text={dirText} tone="neutral" className="badge-sm" />
                          </div>
                          {resolved.ok && (
                            <div style={{ display: 'flex', alignItems: 'center', gap: 4, flexWrap: 'wrap' }}>
                              {tunnelConfigBadges(resolved.tunnelEntry.tunnel).map((b, bIdx) => (
                                <Badge key={`${b.text}-${bIdx}`} text={b.text} tone={b.tone} className="badge-sm" />
                              ))}
                              <span className="cell-sub">{tunnelConfigShortName(resolved.tunnelEntry.tunnel)}</span>
                            </div>
                          )}
                        </div>
                        <Badge text={hb.text} tone={hb.tone} dot />
                      </div>
                    )
                  })}
                </div>
              </div>

              <div className="inspector-card" style={{ padding: 14 }}>
                <div className="kv-list">
                  <div className="kv-row">
                    <span className="cell-sub">入口节点确认状态</span>
                    <span className="cell-sub mono ltr-force">{rawSt?.server?.reason || '—'}</span>
                  </div>
                  <div className="kv-row">
                    <span className="cell-sub">出口节点确认状态</span>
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
      </DetailModal>

      {/* Route Builder Centered Modal (md: 680px, Checkbox instead of Switch, numeric/decimal inputMode) */}
      <Modal
        open={editorOpen}
        onClose={() => setEditorOpen(false)}
        isForm
        dirty={isDirty}
        size="md"
        title={draft.id ? `编辑路由 · ${draft.name}` : dict.proxies.newMapping}
        saveLabel={draft.id ? dict.common.save : '创建'}
        disabled={!canCreateRoute}
        onError={(msg) => toast(msg, true, 'modal-err')}
        onSubmit={saveMapping}
      >
        {!canCreateRoute && (
          <Alert tone="warn">请先创建至少两个可用的对等节点，且其中至少一个节点开启入站加密隧道监听。</Alert>
        )}

        <div className="field">
          <label className="field-label" htmlFor="map-name">路由名称</label>
          <input
            id="map-name"
            type="text"
            maxLength={128}
            required
            value={draft.name}
            placeholder="例如：分支办公网 → 东京中转 → 总部 NAS"
            onChange={(e) => setDraft((p) => ({ ...p, name: e.target.value }))}
          />
        </div>

        {/* Multi-Hop Peer Route Chain Builder */}
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
          <span className="form-section-title">对等转发链路</span>
          <div className="action-group-end">
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              disabled={!draft.ingressNodeId && !draft.egressNodeId}
              onClick={reverseRouteDirection}
            >
              <ArrowLeftRight size={13} />
              <span>反转链路方向</span>
            </button>
          </div>
        </div>
        <div className="route-builder-chain">
          {/* Step 1: Ingress Node + Listen IP/Port */}
          <div className="route-node-card">
            <div className="route-node-head">
              <span className="route-step-pill">
                <span className="route-step-num tabular">1</span>
                <span>{dict.proxies.ingressNode}</span>
              </span>
              {draft.ingressNodeId && (
                <Badge
                  text={nodeHasInbound(peerMap.get(draft.ingressNodeId)) ? dict.nodes.filterInbound : dict.nodes.pureOutboundBadge}
                  tone="neutral"
                  className="badge-sm"
                />
              )}
            </div>

            <div className="field">
              <Select
                ariaLabel={dict.proxies.ingressNode}
                value={draft.ingressNodeId}
                disabled={!activePeers.length}
                options={optionsForChainSlot(draft.ingressNodeId)}
                onChange={updateIngressNode}
              />
            </div>

            <div className="form-grid-2">
              <div className="field">
                <label className="field-label" htmlFor="map-lhost">入口监听 IP</label>
                <input
                  id="map-lhost"
                  className="mono ltr-force"
                  type="text"
                  required
                  placeholder="0.0.0.0 或 ::"
                  value={draft.listenHost}
                  onChange={(e) => setDraft((p) => ({ ...p, listenHost: e.target.value }))}
                />
              </div>
              <div className="field">
                <label className="field-label" htmlFor="map-lport">入口监听端口</label>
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
            </div>
          </div>

          {/* Hop 0 Connector: Ingress -> Relay[0] (or Egress if 0 relays) */}
          {renderHopConnector(0, draft.ingressNodeId, draft.relays.length > 0 ? draft.relays[0] : draft.egressNodeId)}

          {/* Intermediate Relay Hops (0..3) */}
          {draft.relays.map((relayId, rIdx) => {
            const nextTargetId = rIdx + 1 < draft.relays.length ? draft.relays[rIdx + 1] : draft.egressNodeId
            return (
              <div key={`relay-block-${rIdx}`} style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <div className="route-node-card is-relay">
                  <div className="route-node-head">
                    <span className="route-step-pill">
                      <span className="route-step-num tabular">{rIdx + 2}</span>
                      <span>{`${dict.proxies.relayHopLabel} #${rIdx + 1}`}</span>
                    </span>
                    <div className="action-group-end">
                      <button
                        type="button"
                        className="btn btn-sm btn-ghost"
                        aria-label={`上移中转节点 ${rIdx + 1}`}
                        disabled={rIdx === 0}
                        onClick={() => moveRelayHop(rIdx, -1)}
                      >
                        <ArrowUp size={13} />
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm btn-ghost"
                        aria-label={`下移中转节点 ${rIdx + 1}`}
                        disabled={rIdx === draft.relays.length - 1}
                        onClick={() => moveRelayHop(rIdx, 1)}
                      >
                        <ArrowDown size={13} />
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm btn-danger-ghost"
                        aria-label={`移除中转节点 ${rIdx + 1}`}
                        onClick={() => removeRelayHop(rIdx)}
                      >
                        <X size={13} />
                      </button>
                    </div>
                  </div>

                  <div className="field">
                    <Select
                      ariaLabel={`${dict.proxies.relayHopLabel} #${rIdx + 1}`}
                      value={relayId}
                      disabled={!activePeers.length}
                      options={optionsForChainSlot(relayId)}
                      onChange={(val) => updateRelayNode(rIdx, val)}
                    />
                  </div>
                </div>

                {renderHopConnector(rIdx + 1, relayId, nextTargetId)}
              </div>
            )
          })}

          {/* + Add Relay Hop Button (up to 3 intermediate hops) */}
          {draft.relays.length < MAX_INTERMEDIATE_RELAYS && (
            <div className="route-add-relay-bar">
              <button
                type="button"
                className="btn btn-sm btn-soft"
                disabled={activePeers.length < draft.relays.length + 3}
                onClick={addRelayHop}
              >
                <Plus size={14} />
                <span>{`${dict.proxies.addRelayHop} (${draft.relays.length}/${MAX_INTERMEDIATE_RELAYS})`}</span>
              </button>
            </div>
          )}

          {/* Final Step: Egress Node + Target Host/Port */}
          <div className="route-node-card">
            <div className="route-node-head">
              <span className="route-step-pill">
                <span className="route-step-num tabular">{draft.relays.length + 2}</span>
                <span>{dict.proxies.egressNode}</span>
              </span>
              {draft.egressNodeId && (
                <Badge
                  text={nodeHasInbound(peerMap.get(draft.egressNodeId)) ? dict.nodes.filterInbound : dict.nodes.pureOutboundBadge}
                  tone="neutral"
                  className="badge-sm"
                />
              )}
            </div>

            <div className="field">
              <Select
                ariaLabel={dict.proxies.egressNode}
                value={draft.egressNodeId}
                disabled={!activePeers.length}
                options={optionsForChainSlot(draft.egressNodeId)}
                onChange={updateEgressNode}
              />
            </div>

            <div className="form-grid-2">
              <div className="field">
                <label className="field-label" htmlFor="map-thost">出口转发目标地址</label>
                <input
                  id="map-thost"
                  className="mono ltr-force"
                  type="text"
                  required
                  value={draft.targetHost}
                  onChange={(e) => setDraft((p) => ({ ...p, targetHost: e.target.value }))}
                />
              </div>
              <div className="field">
                <label className="field-label" htmlFor="map-tport">出口转发目标端口</label>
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
          </div>

          {cycleDuplicateNames.length > 0 && (
            <InlineAlert
              message={`转发链路包含重复节点（${cycleDuplicateNames.join('、')}），请为每一跳选择不同节点以避免环路。`}
            />
          )}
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

        <Checkbox checked={draft.enabled} label="保存后立即启用此路由" onChange={(enabled) => setDraft((p) => ({ ...p, enabled }))} />
      </Modal>

      <ConfirmModal
        open={editorOpen && hasSavedDraft && !draft.id}
        onClose={() => setHasSavedDraft(false)}
        onCancel={discardDraft}
        title="恢复未提交的路由草稿？"
        description="检测到上次尚未保存的转发路由草稿，是否载入并继续编辑？"
        cancelLabel="丢弃草稿"
        confirmLabel="恢复草稿"
        onConfirm={restoreDraft}
      />

      <ActionSheet
        open={!!mobileSheet}
        title={mobileSheet ? `${dict.pages.proxies.title} · ${mobileSheet.name}` : undefined}
        onClose={() => setMobileSheet(null)}
        options={
          mobileSheet
            ? [
                { label: '查看路由详情', icon: <ArrowLeftRight size={16} />, onSelect: () => setInspectId(mobileSheet.id) },
                { label: '编辑转发路由', icon: <Edit3 size={16} />, onSelect: () => openEditor(mobileSheet) },
                { label: mobileSheet.enabled ? '停用路由（可撤销）' : '启用路由', icon: <Power size={16} />, onSelect: () => void toggleMapping(mobileSheet) },
                { label: '永久删除路由', icon: <Trash2 size={16} />, danger: true, onSelect: () => setDeleteTarget(mobileSheet) },
              ]
            : []
        }
      />

      <AlertDialog
        open={!!deleteTarget}
        onClose={() => setDeleteTarget(null)}
        title={`删除路由「${deleteTarget?.name || ''}」`}
        lossSummary={
          deleteTarget
            ? `将移除 ${endpoint(deleteTarget.listen_host, deleteTarget.listen_port)} → ${endpoint(deleteTarget.target_host, deleteTarget.target_port)} 转发路由。`
            : ''
        }
        confirmLabel="确认删除"
        onConfirm={commitDelete}
      />
    </div>
  )
}
