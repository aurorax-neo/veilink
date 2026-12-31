import { memo, useEffect, useMemo, useRef, useState, type ChangeEvent } from 'react'
import { Plus, RefreshCw, Sparkles, Trash2, Upload, X } from 'lucide-react'
import { api } from '../api'
import { useConsole } from '../context/ConsoleContext'
import { endpoint as formatEndpoint, isLoopbackHost, listenOverlap, PEM_MAX_BYTES, truncateFileName, validatePEM } from '../format'
import {
  backfillTunnelDraftEntries,
  buildMultiNodeSavePayload,
  buildPeerNodeSavePayload,
  createNewTunnelDraftEntry,
  effectiveXhttpMode,
  generateDefaultNodeName,
  isFlowAllowed,
  MAX_SERVER_TUNNELS,
  nodeToMultiDraft,
  parseXHTTPHeaders,
  tunnelDraftNet,
  tunnelDraftPortRange,
  tunnelDraftTabLabel,
  type MetaPlacement,
  type NodeDraft,
  type NodeGenOptions,
  type NodeMetaDraft,
  type PaddingPlacement,
  type TunnelDraftEntry,
  type XhttpMode,
} from '../lib/nodePayload'
import type { ConnectEndpoint, Node, NodeRole } from '../types'
import { Alert, Badge, InlineAlert } from './ui/Badge'
import { Checkbox, Collapsible, SecretField, Segmented, Select } from './ui/Controls'
import { ConfirmModal, Modal } from './ui/Overlays'

type PEMField = 'cert' | 'key' | 'ca'
type GenerateKind = 'reality' | 'short_id' | 'mldsa65' | 'vless' | 'hysteria2' | 'tsubasa' | 'certificate'
type UploadStateMap = Record<PEMField, { busy: boolean; error: string; status: string; fileName: string }>

function entryPemFields(isServer: boolean, cfg: NodeDraft): PEMField[] {
  if (!isServer || cfg.protocol === 'tsubasa') return []
  if (cfg.protocol === 'hysteria2' || cfg.security === 'tls') return ['cert', 'key', 'ca']
  if (cfg.transport === 'xhttp' && cfg.xhttpTLS) return ['ca']
  return []
}

function formatPortRange(start: number, end: number): string {
  return start === end ? `:${start}` : `:${start}–${end}`
}

const NODE_DRAFT_KEY = 'veilink_react_node_draft_v2'
const DEFAULT_LOCAL_LISTEN = '127.0.0.1'

function emptyUploadState(): UploadStateMap {
  return {
    cert: { busy: false, error: '', status: '', fileName: '' },
    key: { busy: false, error: '', status: '', fileName: '' },
    ca: { busy: false, error: '', status: '', fileName: '' },
  }
}

export const NodeEditorModal = memo(function NodeEditorModal({
  open,
  role = 'peer',
  defaultEnableInbound = false,
  node,
  defaultName,
  onClose,
  onSaved,
}: {
  open: boolean
  role?: NodeRole
  defaultEnableInbound?: boolean
  node: Node | null
  defaultName: string
  onClose: () => void
  onSaved: (saved: Node) => Promise<void>
}) {
  const { toast } = useConsole()
  const isServer = role !== 'client'
  const nameInputRef = useRef<HTMLInputElement | null>(null)
  const init = useMemo(() => nodeToMultiDraft(node || undefined, defaultName), [node, defaultName])

  const [meta, setMeta] = useState<NodeMetaDraft>(init.meta)
  const [enableInbound, setEnableInbound] = useState<boolean>(
    node ? init.enableInbound : Boolean(defaultEnableInbound),
  )
  const [sharedEndpoints, setSharedEndpoints] = useState<ConnectEndpoint[]>(init.sharedEndpoints)
  const [tunnels, setTunnels] = useState<TunnelDraftEntry[]>(init.tunnels)
  const [activeIdx, setActiveIdx] = useState(0)

  const [hasSavedDraft, setHasSavedDraft] = useState(false)
  const [genBusy, setGenBusy] = useState<GenerateKind | ''>('')
  const [genStatus, setGenStatus] = useState('')
  const [genError, setGenError] = useState('')
  const [headersError, setHeadersError] = useState('')
  const [uploadsById, setUploadsById] = useState<Record<string, UploadStateMap>>({})

  const genRevRef = useRef(0)
  const initialSnapshotRef = useRef('')
  const snapshotSessionRef = useRef('')
  const nodeRef = useRef(node)
  nodeRef.current = node
  const defaultNameRef = useRef(defaultName)
  defaultNameRef.current = defaultName
  const defaultEnableInboundRef = useRef(defaultEnableInbound)
  defaultEnableInboundRef.current = defaultEnableInbound
  const sessionKey = open ? `${role}:${node?.id || '__new__'}` : ''

  useEffect(() => {
    if (!sessionKey) {
      snapshotSessionRef.current = ''
      setHasSavedDraft(false)
      return
    }
    const targetNode = nodeRef.current
    const fresh = nodeToMultiDraft(targetNode || undefined, defaultNameRef.current)
    const initialInbound = targetNode ? fresh.enableInbound : Boolean(defaultEnableInboundRef.current)
    initialSnapshotRef.current = JSON.stringify({
      meta: fresh.meta,
      enableInbound: initialInbound,
      sharedEndpoints: fresh.sharedEndpoints,
      tunnels: fresh.tunnels,
    })
    snapshotSessionRef.current = sessionKey
    setMeta(fresh.meta)
    setEnableInbound(initialInbound)
    setSharedEndpoints(fresh.sharedEndpoints)
    setTunnels(fresh.tunnels)
    setActiveIdx(0)
    setGenBusy('')
    setGenStatus('')
    setGenError('')
    setHeadersError('')
    setUploadsById({})
    if (!targetNode && isServer) {
      try {
        setHasSavedDraft(!!globalThis.sessionStorage?.getItem(NODE_DRAFT_KEY))
      } catch {
        setHasSavedDraft(false)
      }
    } else {
      setHasSavedDraft(false)
    }
  }, [sessionKey, isServer])

  const isDirty = useMemo(() => {
    if (!open || !sessionKey || snapshotSessionRef.current !== sessionKey || !initialSnapshotRef.current) return false
    return JSON.stringify({ meta, enableInbound, sharedEndpoints, tunnels }) !== initialSnapshotRef.current
  }, [open, sessionKey, meta, enableInbound, sharedEndpoints, tunnels])

  // Spec 2.5: Auto-save draft only after user actually edits a new Peer/Server node (never clobber an existing draft on open!)
  useEffect(() => {
    if (!open || node || !isServer || !isDirty) return
    try {
      globalThis.sessionStorage?.setItem(NODE_DRAFT_KEY, JSON.stringify({ meta, enableInbound, sharedEndpoints, tunnels }))
    } catch { /* ignore */ }
  }, [open, node, isServer, isDirty, meta, enableInbound, sharedEndpoints, tunnels])

  const restoreDraft = () => {
    try {
      const raw = globalThis.sessionStorage?.getItem(NODE_DRAFT_KEY)
      if (!raw) return
      const parsed = JSON.parse(raw)
      if (parsed?.meta) setMeta(parsed.meta)
      if (typeof parsed?.enableInbound === 'boolean') setEnableInbound(parsed.enableInbound)
      if (Array.isArray(parsed?.sharedEndpoints) && parsed.sharedEndpoints.length) setSharedEndpoints(parsed.sharedEndpoints)
      if (Array.isArray(parsed?.tunnels) && parsed.tunnels.length) {
        setTunnels(backfillTunnelDraftEntries(parsed.tunnels))
        setActiveIdx(0)
      }
    } catch {
      try { globalThis.sessionStorage?.removeItem(NODE_DRAFT_KEY) } catch { /* ignore */ }
    } finally { setHasSavedDraft(false) }
  }

  const discardDraft = () => {
    setHasSavedDraft(false)
    try { globalThis.sessionStorage?.removeItem(NODE_DRAFT_KEY) } catch { /* ignore */ }
  }

  const safeIdx = Math.min(activeIdx, Math.max(0, tunnels.length - 1))
  const activeEntry = tunnels[safeIdx] || tunnels[0]
  const draft = activeEntry.config
  const options = activeEntry.options
  const uploads = uploadsById[activeEntry.id] || emptyUploadState()

  const updateActiveEntry = (updater: (prev: TunnelDraftEntry) => TunnelDraftEntry) => {
    const targetId = activeEntry.id
    setTunnels((prev) => prev.map((item) => (item.id === targetId ? updater(item) : item)))
  }

  const updateDraft = <K extends keyof NodeDraft>(key: K, value: NodeDraft[K]) => {
    updateActiveEntry((entry) => {
      const next = { ...entry.config, [key]: value }
      if (key === 'protocol') {
        if (value === 'tsubasa') {
          next.transport = 'quic'
          next.flow = ''
          if (next.tsubasaPassword === undefined) next.tsubasaPassword = ''
        } else if (value === 'hysteria2') {
          next.transport = 'quic'
          next.security = 'tls'
        } else if (next.transport === 'quic') {
          next.transport = 'tcp'
        }
      }
      if (key === 'security' && value === 'reality' && next.transport === 'xhttp') {
        next.xhttpTLS = false
      }
      if (key === 'transport' && value === 'xhttp' && next.security === 'reality') {
        next.xhttpTLS = false
      }
      if (!isFlowAllowed(next)) next.flow = ''
      return { ...entry, config: next }
    })
  }

  const updateOptions = (updater: (prev: NodeGenOptions) => NodeGenOptions) => {
    updateActiveEntry((entry) => ({ ...entry, options: updater(entry.options) }))
  }

  const setActiveUpload = (field: PEMField, val: { busy: boolean; error: string; status: string; fileName: string }) => {
    const tid = activeEntry.id
    setUploadsById((prev) => ({
      ...prev,
      [tid]: {
        ...(prev[tid] || emptyUploadState()),
        [field]: val,
      },
    }))
  }

  const addProtocolTab = () => {
    if (tunnels.length >= MAX_SERVER_TUNNELS) return
    const created = createNewTunnelDraftEntry(tunnels, sharedEndpoints)
    setTunnels((prev) => [...prev, created])
    setActiveIdx(tunnels.length)
    setGenStatus('')
    setGenError('')
    setHeadersError('')
  }

  const removeProtocolTab = (idx: number) => {
    if (tunnels.length <= 1) return
    const removedId = tunnels[idx]?.id
    setTunnels((prev) => prev.filter((_, i) => i !== idx))
    setActiveIdx((prev) => (prev >= idx ? Math.max(0, prev - 1) : prev))
    if (removedId) {
      setUploadsById((prev) => {
        const copy = { ...prev }
        delete copy[removedId]
        return copy
      })
    }
  }

  const effXhttpMode = effectiveXhttpMode(draft)
  const flowAllowed = isFlowAllowed(draft)
  const pemFields = entryPemFields(enableInbound, draft)

  const readingPem = Object.values(uploadsById).some((map) => Object.values(map).some((u) => u.busy))
  const uploadErr = enableInbound ? pemFields.map((f) => uploads[f].error).find(Boolean) : undefined

  // Live same-gateway port conflict / coexistence feedback for the active tab
  const portConflictHint = useMemo(() => {
    if (!enableInbound || !activeEntry.enabled || tunnels.length <= 1) return { conflict: '', coexist: '' }
    const [start, end] = tunnelDraftPortRange(draft)
    if (start < 1 || start > 65535) return { conflict: '', coexist: '' }
    const net = tunnelDraftNet(draft)
    const host = draft.listen.trim() || DEFAULT_LOCAL_LISTEN
    let coexistMsg = ''
    for (let i = 0; i < tunnels.length; i++) {
      if (i === safeIdx || !tunnels[i].enabled) continue
      const other = tunnels[i]
      const [otherStart, otherEnd] = tunnelDraftPortRange(other.config)
      if (otherStart < 1 || otherStart > 65535) continue
      if (start > otherEnd || otherStart > end) continue
      const otherNet = tunnelDraftNet(other.config)
      const otherHost = other.config.listen.trim() || DEFAULT_LOCAL_LISTEN
      if (otherNet === net && listenOverlap(host, otherHost)) {
        const overlapStart = Math.max(start, otherStart)
        const overlapEnd = Math.min(end, otherEnd)
        return {
          conflict: `与协议「${tunnelDraftTabLabel(other, i)}」在 ${net.toUpperCase()} ${formatPortRange(overlapStart, overlapEnd)} 上监听重叠，请修改端口或改为 TCP + UDP 组合。`,
          coexist: '',
        }
      }
      if (otherNet !== net && !coexistMsg) {
        coexistMsg = `与「${tunnelDraftTabLabel(other, i)}」端口重叠（${net.toUpperCase()} ${formatPortRange(start, end)} 与 ${otherNet.toUpperCase()} ${formatPortRange(otherStart, otherEnd)} 互不冲突，可同时监听）。`
      }
    }
    return { conflict: '', coexist: coexistMsg }
  }, [enableInbound, activeEntry.enabled, tunnels, draft, safeIdx])

  const activeEffectiveEndpoints = useMemo(() => {
    if (activeEntry.endpointMode === 'custom') {
      return activeEntry.customEndpoints
    }
    const p = Number(draft.listenPort) || 443
    return sharedEndpoints.map((ep) => ({ ...ep, port: p }))
  }, [activeEntry.endpointMode, activeEntry.customEndpoints, sharedEndpoints, draft.listenPort])

  const enabledDownloadEndpoints = activeEffectiveEndpoints.filter((ep) => ep.enabled)
  const sessionTableKind = ['', 'hex', 'base62'].includes(draft.xhttpSessionTable) ? draft.xhttpSessionTable : 'custom'

  const handleUploadPem = async (e: ChangeEvent<HTMLInputElement>, field: PEMField) => {
    const file = e.target.files?.[0]
    e.target.value = ''
    if (!file) return
    if (file.size > PEM_MAX_BYTES) {
      setActiveUpload(field, { busy: false, error: '文件不能超过 64 KiB。', status: '', fileName: '' })
      return
    }
    setActiveUpload(field, { busy: true, error: '', status: '', fileName: '' })
    try {
      const text = await file.text()
      const problem = validatePEM(text, field) || (!text.trim() ? '文件为空，请选择 PEM 文件。' : '')
      if (problem) {
        setActiveUpload(field, { busy: false, error: problem, status: '', fileName: '' })
        return
      }
      updateDraft(field, text.trim())
      setActiveUpload(field, {
        busy: false,
        error: '',
        status: '已载入，保存后生效。',
        fileName: truncateFileName(file.name, 16),
      })
    } catch {
      setActiveUpload(field, { busy: false, error: '读取失败，请重试或粘贴 PEM。', status: '', fileName: '' })
    }
  }

  const handleGenerate = async (kind: GenerateKind) => {
    if (!enableInbound || genBusy || readingPem) return
    if (kind === 'certificate' && (!Number.isInteger(Number(options.ttl)) || Number(options.ttl) < 1 || Number(options.ttl) > 365)) {
      setGenError('证书有效期须为 1 到 365 天的整数。')
      return
    }
    const primary = activeEffectiveEndpoints.find((ep) => ep.enabled) || activeEffectiveEndpoints[0]
    const targetTunnelId = activeEntry.id
    const rev = ++genRevRef.current
    setGenBusy(kind)
    setGenError('')
    setGenStatus('')
    try {
      const res = await api<Record<string, string>>('/nodes/generate', 'POST', {
        role: 'peer',
        kind,
        ...(kind === 'certificate' ? { host: primary?.host.trim() || '', ttl_days: Number(options.ttl) } : {}),
        ...(kind === 'vless' ? { mode: options.mode, authentication: options.authentication } : {}),
      })
      if (rev !== genRevRef.current) return
      setTunnels((prev) =>
        prev.map((entry) => {
          if (entry.id !== targetTunnelId) return entry
          const cfg = { ...entry.config }
          if (kind === 'reality') {
            cfg.privateKey = res.private_key || ''
            cfg.shortIDs = res.short_id || ''
          } else if (kind === 'short_id') {
            cfg.shortIDs = res.short_id || ''
          } else if (kind === 'mldsa65') {
            cfg.mldsa65Verify = res.public_key || ''
            cfg.mldsa65Seed = res.private_key || ''
          } else if (kind === 'vless') {
            cfg.enc = res.decryption || ''
          } else if (kind === 'tsubasa') {
            cfg.tsubasaPassword = res.password || ''
          } else if (kind === 'hysteria2') {
            cfg.password = res.password || ''
          } else if (kind === 'certificate') {
            cfg.cert = res.cert_pem || ''
            cfg.key = res.key_pem || ''
            cfg.ca = res.ca_pem || ''
          }
          return { ...entry, config: cfg }
        }),
      )
      if (kind === 'certificate') {
        setUploadsById((prev) => ({ ...prev, [targetTunnelId]: emptyUploadState() }))
      }
      setGenStatus('已生成当前协议的服务端参数，保存后自动派生客户端配置。')
    } catch {
      if (rev === genRevRef.current) setGenError('生成失败，请检查登录状态及生成接口后重试。')
    } finally {
      if (rev === genRevRef.current) setGenBusy('')
    }
  }

  const handleSave = async (): Promise<boolean> => {
    if (readingPem) throw new Error('请等待 PEM 文件读取完成。')
    if (genBusy) throw new Error('请等待密钥生成完成。')
    if (enableInbound) {
      for (let i = 0; i < tunnels.length; i++) {
        const entry = tunnels[i]
        const uMap = uploadsById[entry.id]
        const activePemFields = entryPemFields(true, entry.config)
        if (uMap && activePemFields.length > 0) {
          const pErr = activePemFields.map((f) => uMap[f]?.error).find(Boolean)
          if (pErr) {
            setActiveIdx(i)
            throw new Error(pErr)
          }
        }
        if (entry.config.protocol === 'vless' && entry.config.transport === 'xhttp' && entry.config.xhttpHeaders.trim()) {
          try {
            parseXHTTPHeaders(entry.config.xhttpHeaders)
            if (i === safeIdx) setHeadersError('')
          } catch (e) {
            setActiveIdx(i)
            const msg = e instanceof Error ? e.message : '请求头格式错误'
            setHeadersError(msg)
            throw e
          }
        }
      }
    }
    const effectiveMeta = node?.embedded ? { ...meta, mode: 'online' as const } : meta
    let payload: Record<string, unknown>
    try {
      payload =
        role === 'client'
          ? buildMultiNodeSavePayload('client', effectiveMeta, sharedEndpoints, tunnels)
          : buildPeerNodeSavePayload(effectiveMeta, enableInbound, sharedEndpoints, tunnels)
    } catch (err) {
      if (err && typeof err === 'object' && typeof (err as { tunnelIndex?: unknown }).tunnelIndex === 'number') {
        setActiveIdx((err as { tunnelIndex: number }).tunnelIndex)
      }
      throw err
    }
    const saved = await api<Node>(meta.id ? `/nodes/${encodeURIComponent(meta.id)}` : '/nodes', meta.id ? 'PUT' : 'POST', payload)
    if (!node && isServer) discardDraft()
    await onSaved(saved)
    return true
  }

  const enabledTunnelCount = tunnels.filter((t) => t.enabled).length
  const hasSharedLoopback = enableInbound && sharedEndpoints.some((ep) => ep.enabled && isLoopbackHost(ep.host))
  const hasCustomLoopback =
    enableInbound &&
    activeEntry.endpointMode === 'custom' &&
    activeEntry.customEndpoints.some((ep) => ep.enabled && isLoopbackHost(ep.host))

  return (
    <>
    <Modal
      open={open}
      onClose={onClose}
      isForm
      dirty={isDirty}
      size={enableInbound ? 'lg' : 'md'}
      title={`${meta.id ? '编辑' : '新建'}节点`}
      saveLabel={meta.id ? '保存' : '创建'}
      disabled={readingPem || !!uploadErr || !!genBusy}
      onError={(msg) => toast(msg, true, 'modal-err')}
      onSubmit={handleSave}
    >
      {/* Section 1: Basic Identity & Node Operating Mode */}
      <div className="form-section">
        <div className="field">
          <div className="field-label">
            <label htmlFor="node-name">节点名称</label>
            {!meta.id && (
              <div className="action-group-end">
                {meta.name && (
                  <button
                    type="button"
                    className="btn btn-sm btn-ghost"
                    onClick={() => {
                      setMeta((p) => ({ ...p, name: '' }))
                      nameInputRef.current?.focus()
                    }}
                  >
                    <X size={13} />
                    <span>清空</span>
                  </button>
                )}
                <button
                  type="button"
                  className="btn btn-sm btn-ghost"
                  onClick={() => setMeta((p) => ({ ...p, name: generateDefaultNodeName() }))}
                >
                  <RefreshCw size={13} />
                  <span>随机 UUID</span>
                </button>
              </div>
            )}
          </div>
          <input
            ref={nameInputRef}
            id="node-name"
            type="text"
            maxLength={128}
            required
            placeholder="例如 hk-edge-01 或保留随机 UUID"
            value={meta.name}
            onFocus={(e) => {
              if (!meta.id && meta.name === defaultName) {
                e.currentTarget.select()
              }
            }}
            onChange={(e) => setMeta((p) => ({ ...p, name: e.target.value }))}
          />
        </div>

        <div className="field">
          <div className="field-label">
            <span>节点模式</span>
            {node?.embedded && <Badge text="内置节点固定在线" tone="accent" />}
          </div>
          {node?.embedded ? (
            <Segmented<'online'>
              ariaLabel="节点模式"
              value="online"
              disabled
              onChange={() => {}}
              options={[{ value: 'online', label: '在线受控' }]}
            />
          ) : (
            <Segmented<'online' | 'offline'>
              ariaLabel="节点模式"
              value={meta.mode}
              onChange={(mode) => setMeta((p) => ({ ...p, mode }))}
              options={[
                { value: 'online', label: '在线受控' },
                { value: 'offline', label: '脱机独立' },
              ]}
            />
          )}
          <span className="field-help">
            {meta.mode === 'offline' && !node?.embedded
              ? '脱机独立：节点不连接 Hub 控制面、不轮询心跳；保存后导出脱机配置直接启动。'
              : '在线受控：节点通过接入令牌连接 Hub，实时同步修订并上报心跳与链路状态。'}
          </span>
        </div>

        {role !== 'client' && (
          <div className="subpanel-card" style={{ padding: 12, display: 'grid', gap: 6 }}>
            <Checkbox
              checked={enableInbound}
              label="开启入站加密隧道监听（允许其它节点主动连入本节点）"
              onChange={setEnableInbound}
            />
            <span className="field-help">
              {enableInbound
                ? '已开启入站监听：可配置公网可达地址与 1–8 套加密隧道协议栈，允许其它节点主动连接本节点，同时保留主动出站与多跳中转能力。'
                : '纯出站模式：无需公网 IP、端口或证书密钥即可一键创建节点，适合内网机器、家宽 NAS 或主动拨号发起端。'}
            </span>
          </div>
        )}
      </div>

      {enableInbound && (
        <>
          {/* Section 2: Gateway Shared Public Host(s) */}
          <div className="form-section">
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
              <span className="form-section-title">网关默认公网地址</span>
              <button
                type="button"
                className="btn btn-sm btn-soft"
                onClick={() =>
                  setSharedEndpoints((prev) => [
                    ...prev,
                    {
                      id: `endpoint-${Date.now()}-${prev.length}`,
                      name: prev.length ? `备用地址 ${prev.length}` : '首选地址',
                      host: prev[0]?.host || '',
                      port: Number(tunnels[0]?.config.listenPort) || 443,
                      enabled: true,
                    },
                  ])
                }
              >
                <Plus size={14} />
                <span>添加公网主机</span>
              </button>
            </div>
            <span className="field-help" style={{ marginTop: -4 }}>
              各协议栈默认共享此公网 IP / 域名并自动匹配各自的监听端口；如需套用 CDN 域名或独立端口映射，可在下方具体协议内切换为「自定义接入地址」。
            </span>

            {hasSharedLoopback && (
              <Alert tone="warn">
                检测到回环地址（127.0.0.1 / ::1 / localhost）：远端节点拨号时将连接其自身本机而非当前节点，仅限单机本地联调使用。
              </Alert>
            )}

            {sharedEndpoints.map((ep, idx) => (
              <div
                key={ep.id}
                className="subpanel-card"
                style={{ padding: 12, display: 'grid', gap: 10 }}
              >
                <div className="form-grid-2">
                  <div className="field">
                    <label className="field-label">地址名称</label>
                    <input
                      type="text"
                      value={ep.name}
                      onChange={(e) =>
                        setSharedEndpoints((prev) => prev.map((item, i) => (i === idx ? { ...item, name: e.target.value } : item)))
                      }
                    />
                  </div>
                  <div className="field">
                    <label className="field-label">公网可达 IP / 域名</label>
                    <input
                      className="mono ltr-force"
                      type="text"
                      value={ep.host}
                      placeholder="gateway.example.com 或 203.0.113.10"
                      onChange={(e) =>
                        setSharedEndpoints((prev) => prev.map((item, i) => (i === idx ? { ...item, host: e.target.value } : item)))
                      }
                    />
                  </div>
                </div>
                {sharedEndpoints.length > 1 && (
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                    <Checkbox
                      checked={ep.enabled}
                      label="启用此公网地址"
                      onChange={(checked) =>
                        setSharedEndpoints((prev) => prev.map((item, i) => (i === idx ? { ...item, enabled: checked } : item)))
                      }
                    />
                    <button
                      type="button"
                      className="btn btn-sm btn-danger-ghost"
                      onClick={() => setSharedEndpoints((prev) => prev.filter((_, i) => i !== idx))}
                    >
                      <Trash2 size={14} />
                      <span>移除</span>
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>

          {/* Section 3: Multi-Protocol Listener Stack */}
          <div className="form-section">
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span className="form-section-title">隧道协议监听栈</span>
                <Badge
                  text={tunnels.length > 1 ? `${enabledTunnelCount}/${tunnels.length} 协议启用` : '单协议（可扩展多协议）'}
                  tone={tunnels.length > 1 ? 'accent' : 'neutral'}
                />
              </div>
              <button
                type="button"
                className="btn btn-sm btn-soft"
                disabled={tunnels.length >= MAX_SERVER_TUNNELS}
                onClick={addProtocolTab}
              >
                <Plus size={14} />
                <span>添加协议入口</span>
              </button>
            </div>

            {tunnels.length > 1 && (
              <div className="protocol-tabs" role="tablist" aria-label="网关协议栈列表">
                {tunnels.map((entry, idx) => {
                  const l4 = tunnelDraftNet(entry.config).toUpperCase()
                  const uMap = uploadsById[entry.id]
                  const tabPemErr = uMap ? entryPemFields(true, entry.config).some((f) => Boolean(uMap[f]?.error)) : false
                  const [eStart, eEnd] = tunnelDraftPortRange(entry.config)
                  const eHost = entry.config.listen.trim() || DEFAULT_LOCAL_LISTEN
                  const tabPortConflict =
                    entry.enabled &&
                    eStart >= 1 &&
                    eStart <= 65535 &&
                    tunnels.some((other, j) => {
                      if (j === idx || !other.enabled) return false
                      const [oStart, oEnd] = tunnelDraftPortRange(other.config)
                      if (oStart < 1 || oStart > 65535 || eStart > oEnd || oStart > eEnd) return false
                      return (
                        tunnelDraftNet(other.config) === tunnelDraftNet(entry.config) &&
                        listenOverlap(eHost, other.config.listen.trim() || DEFAULT_LOCAL_LISTEN)
                      )
                    })
                  const tabHasIssue = tabPemErr || tabPortConflict
                  return (
                    <button
                      key={entry.id}
                      type="button"
                      role="tab"
                      aria-selected={idx === safeIdx}
                      className="protocol-tab"
                      onClick={() => {
                        setActiveIdx(idx)
                        setGenStatus('')
                        setGenError('')
                        setHeadersError('')
                      }}
                    >
                      <span
                        className={`protocol-tab-dot${entry.enabled ? '' : ' off'}`}
                        style={tabHasIssue ? { background: 'var(--bad)' } : undefined}
                      />
                      <span>{tunnelDraftTabLabel(entry, idx)}</span>
                      <span className="protocol-tab-l4">{l4}</span>
                    </button>
                  )
                })}
              </div>
            )}

            {/* Active Protocol Identity & Enable Controls */}
            <div className="subpanel-card" style={{ padding: 12, display: 'grid', gap: 12 }}>
              {(tunnels.length > 1 || !!activeEntry.name) && (
                <div style={{ display: 'flex', alignItems: 'flex-end', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
                  <div className="field" style={{ flex: '1 1 220px' }}>
                    <label className="field-label" htmlFor="proto-alias">协议备注名称（可选）</label>
                    <input
                      id="proto-alias"
                      type="text"
                      maxLength={128}
                      placeholder="例如：REALITY 直连 / Hysteria2 高速 / Tsubasa 抗丢包"
                      value={activeEntry.name}
                      onChange={(e) => updateActiveEntry((item) => ({ ...item, name: e.target.value }))}
                    />
                  </div>
                  {tunnels.length > 1 && (
                    <div style={{ display: 'flex', alignItems: 'center', gap: 12, paddingBottom: 4 }}>
                      <Checkbox
                        checked={activeEntry.enabled}
                        disabled={activeEntry.enabled && enabledTunnelCount <= 1}
                        label="启用此协议"
                        onChange={(checked) => updateActiveEntry((item) => ({ ...item, enabled: checked }))}
                      />
                      <button
                        type="button"
                        className="btn btn-sm btn-danger-ghost"
                        onClick={() => removeProtocolTab(safeIdx)}
                      >
                        <Trash2 size={14} />
                        <span>删除协议</span>
                      </button>
                    </div>
                  )}
                </div>
              )}

              <div className="form-grid-2">
                <div className="field">
                  <label className="field-label" htmlFor="node-listen-host">本地监听 IP</label>
                  <input
                    id="node-listen-host"
                    className="mono ltr-force"
                    type="text"
                    value={draft.listen}
                    placeholder="0.0.0.0 或 ::"
                    onChange={(e) => updateDraft('listen', e.target.value)}
                  />
                </div>
                <div className="field">
                  <label className="field-label" htmlFor="node-listen-port">
                    <span>本地监听端口</span>
                    <span className="mono" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)' }}>{tunnelDraftNet(draft).toUpperCase()}</span>
                  </label>
                  <input
                    id="node-listen-port"
                    className="mono tabular ltr-force"
                    type="text"
                    inputMode="numeric"
                    pattern="[0-9]*"
                    required
                    value={draft.listenPort}
                    onChange={(e) => updateDraft('listenPort', e.target.value.replace(/[^\d]/g, ''))}
                  />
                </div>
              </div>

              <InlineAlert message={portConflictHint.conflict} />
              {portConflictHint.coexist && (
                <span className="field-help" style={{ color: 'var(--good)' }}>{portConflictHint.coexist}</span>
              )}

              <div className="field">
                <span className="field-label">当前协议客户端接入地址</span>
                <Segmented<'inherit' | 'custom'>
                  ariaLabel="当前协议客户端接入地址模式"
                  value={activeEntry.endpointMode}
                  onChange={(mode) =>
                    updateActiveEntry((item) => {
                      if (mode === 'custom' && !item.customEndpoints.length) {
                        const p = Number(item.config.listenPort) || 443
                        return {
                          ...item,
                          endpointMode: 'custom',
                          customEndpoints: sharedEndpoints.map((ep, i) => ({
                            ...ep,
                            id: ep.id || `${item.id}-ep-${i}`,
                            port: p,
                          })),
                        }
                      }
                      return { ...item, endpointMode: mode }
                    })
                  }
                  options={[
                    { value: 'inherit', label: '复用网关默认地址' },
                    { value: 'custom', label: '自定义独立地址（CDN / 端口映射）' },
                  ]}
                />
                {activeEntry.endpointMode === 'inherit' && (
                  <span className="field-help mono ltr-force">
                    客户端将连接：
                    {activeEffectiveEndpoints
                      .filter((ep) => ep.enabled)
                      .map((ep) => formatEndpoint(ep.host, ep.port))
                      .join(' , ') || '请先填写网关默认公网地址'}
                  </span>
                )}
              </div>

              {activeEntry.endpointMode === 'custom' && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                  <div className="field-label">
                    <span>协议专属接入地址</span>
                    <button
                      type="button"
                      className="btn btn-sm btn-soft"
                      onClick={() =>
                        updateActiveEntry((item) => ({
                          ...item,
                          customEndpoints: [
                            ...item.customEndpoints,
                            {
                              id: `${item.id}-ep-${Date.now()}-${item.customEndpoints.length}`,
                              name: item.customEndpoints.length ? `备用入口 ${item.customEndpoints.length}` : '首选入口',
                              host: sharedEndpoints[0]?.host || '',
                              port: Number(item.config.listenPort) || 443,
                              enabled: true,
                            },
                          ],
                        }))
                      }
                    >
                      <Plus size={14} />
                      <span>添加专属入口</span>
                    </button>
                  </div>
                  {hasCustomLoopback && (
                    <Alert tone="warn">
                      检测到回环地址（127.0.0.1 / ::1 / localhost）：远端节点拨号时将连接其自身本机而非当前节点，仅限单机本地联调使用。
                    </Alert>
                  )}
                  {activeEntry.customEndpoints.map((ep, idx) => (
                    <div
                      key={ep.id}
                      style={{
                        padding: 10,
                        borderRadius: 'var(--radius-md)',
                        border: '1px solid var(--line-subtle)',
                        background: 'var(--surface-1)',
                        display: 'grid',
                        gap: 10,
                      }}
                    >
                      <div className="form-grid-2">
                        <div className="field">
                          <label className="field-label">入口名称</label>
                          <input
                            type="text"
                            value={ep.name}
                            onChange={(e) =>
                              updateActiveEntry((item) => ({
                                ...item,
                                customEndpoints: item.customEndpoints.map((ce, i) => (i === idx ? { ...ce, name: e.target.value } : ce)),
                              }))
                            }
                          />
                        </div>
                        <div className="field">
                          <label className="field-label">外部连接端口</label>
                          <input
                            className="mono tabular ltr-force"
                            type="text"
                            inputMode="numeric"
                            pattern="[0-9]*"
                            value={ep.port || ''}
                            onChange={(e) => {
                              const digits = e.target.value.replace(/[^\d]/g, '')
                              const nextPort = digits ? Number(digits) : 0
                              updateActiveEntry((item) => ({
                                ...item,
                                customEndpoints: item.customEndpoints.map((ce, i) => (i === idx ? { ...ce, port: nextPort } : ce)),
                              }))
                            }}
                          />
                        </div>
                      </div>
                      <div className="field">
                        <label className="field-label">可达主机 / CDN 域名</label>
                        <input
                          className="mono ltr-force"
                          type="text"
                          value={ep.host}
                          placeholder="cdn.example.com"
                          onChange={(e) =>
                            updateActiveEntry((item) => ({
                              ...item,
                              customEndpoints: item.customEndpoints.map((ce, i) => (i === idx ? { ...ce, host: e.target.value } : ce)),
                            }))
                          }
                        />
                      </div>
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                        <Checkbox
                          checked={ep.enabled}
                          label="启用此入口"
                          onChange={(checked) =>
                            updateActiveEntry((item) => ({
                              ...item,
                              customEndpoints: item.customEndpoints.map((ce, i) => (i === idx ? { ...ce, enabled: checked } : ce)),
                            }))
                          }
                        />
                        <button
                          type="button"
                          className="btn btn-sm btn-danger-ghost"
                          disabled={activeEntry.customEndpoints.length === 1}
                          onClick={() =>
                            updateActiveEntry((item) => ({
                              ...item,
                              customEndpoints: item.customEndpoints.filter((_, i) => i !== idx),
                            }))
                          }
                        >
                          <Trash2 size={14} />
                          <span>移除</span>
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Protocol & Security Configurator (scoped to activeEntry) */}
            <div className="protocol-cards" role="group" aria-label="隧道协议">
              <button
                type="button"
                className="protocol-card"
                aria-pressed={draft.protocol === 'vless'}
                onClick={() => updateDraft('protocol', 'vless')}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                  <strong>VLESS</strong>
                  <Badge text="TCP / XHTTP" tone="neutral" />
                </div>
              </button>
              <button
                type="button"
                className="protocol-card"
                aria-pressed={draft.protocol === 'hysteria2'}
                onClick={() => updateDraft('protocol', 'hysteria2')}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                  <strong>Hysteria2</strong>
                  <Badge text="UDP / QUIC" tone="neutral" />
                </div>
              </button>
              <button
                type="button"
                className="protocol-card"
                aria-pressed={draft.protocol === 'tsubasa'}
                onClick={() => updateDraft('protocol', 'tsubasa')}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                  <strong>Tsubasa</strong>
                  <Badge text="UDP / FEC" tone="neutral" />
                </div>
              </button>
            </div>

            <div className="form-grid-2">
              <div className="field">
                <span className="field-label">传输层</span>
                {draft.protocol === 'vless' ? (
                  <Segmented<'tcp' | 'xhttp'>
                    ariaLabel="传输层"
                    value={draft.transport === 'xhttp' ? 'xhttp' : 'tcp'}
                    onChange={(v) => updateDraft('transport', v)}
                    options={[
                      { value: 'tcp', label: 'TCP' },
                      { value: 'xhttp', label: 'XHTTP' },
                    ]}
                  />
                ) : draft.protocol === 'tsubasa' ? (
                  <Segmented<'udp'> ariaLabel="传输层" value="udp" disabled onChange={() => {}} options={[{ value: 'udp', label: 'UDP 多路径' }]} />
                ) : (
                  <Segmented<'quic'> ariaLabel="传输层" value="quic" disabled onChange={() => {}} options={[{ value: 'quic', label: 'QUIC (UDP)' }]} />
                )}
              </div>

              <div className="field">
                <span className="field-label">
                  {draft.protocol === 'vless' && draft.transport === 'xhttp' ? '回源监听安全' : '外层安全模式'}
                </span>
                {draft.protocol === 'vless' ? (
                  <Segmented<'tls' | 'reality' | 'encryption'>
                    ariaLabel="安全模式"
                    value={draft.security}
                    onChange={(v) => updateDraft('security', v)}
                    options={[
                      { value: 'tls', label: 'TLS' },
                      { value: 'reality', label: 'REALITY' },
                      { value: 'encryption', label: 'Encryption' },
                    ]}
                  />
                ) : draft.protocol === 'tsubasa' ? (
                  <Segmented<'pq'> ariaLabel="安全模式" value="pq" disabled onChange={() => {}} options={[{ value: 'pq', label: '1-RTT 混合后量子' }]} />
                ) : (
                  <Segmented<'tls'> ariaLabel="安全模式" value="tls" disabled onChange={() => {}} options={[{ value: 'tls', label: 'TLS 1.3' }]} />
                )}
              </div>
            </div>

            {genStatus && <span className="field-help" style={{ color: 'var(--good)' }} role="status">{genStatus}</span>}
            <InlineAlert message={genError} />

            {/* Tsubasa Configuration */}
            {draft.protocol === 'tsubasa' && (
              <div className="subpanel-card" style={{ display: 'flex', flexDirection: 'column', gap: 12, padding: 14 }}>
                <SecretField
                  label="Tsubasa 鉴权密码"
                  value={draft.tsubasaPassword ?? draft.password}
                  required
                  onChange={(v) => updateDraft('tsubasaPassword', v)}
                  actions={
                    <button type="button" className="btn btn-sm btn-soft" disabled={!!genBusy} onClick={() => void handleGenerate('tsubasa')}>
                      <Sparkles size={13} />
                      <span>生成密码</span>
                    </button>
                  }
                />

                <div className="form-grid-2">
                  <div className="field">
                    <span className="field-label">报文封装模式</span>
                    <Segmented<'quic' | 'obfs'>
                      ariaLabel="Tsubasa 报文封装模式"
                      value={draft.tsubasaLook}
                      onChange={(v) => updateDraft('tsubasaLook', v)}
                      options={[
                        { value: 'quic', label: 'QUIC' },
                        { value: 'obfs', label: 'Obfs' },
                      ]}
                    />
                  </div>
                  {draft.tsubasaLook === 'obfs' ? (
                    <div className="field">
                      <span className="field-label">首包前缀格式</span>
                      <Segmented<'plain' | 'tls'>
                        ariaLabel="Tsubasa 首包前缀格式"
                        value={draft.tsubasaObfsPrefix}
                        onChange={(v) => updateDraft('tsubasaObfsPrefix', v)}
                        options={[
                          { value: 'plain', label: 'plain' },
                          { value: 'tls', label: 'tls' },
                        ]}
                      />
                    </div>
                  ) : (
                    <div className="field">
                      <label className="field-label" htmlFor="tsubasa-look-domain">握手域名（look_domain）</label>
                      <input
                        id="tsubasa-look-domain"
                        className="mono ltr-force"
                        type="text"
                        maxLength={253}
                        required
                        placeholder="cloudflare.com"
                        value={draft.tsubasaLookDomain}
                        onChange={(e) => updateDraft('tsubasaLookDomain', e.target.value)}
                      />
                    </div>
                  )}
                </div>

                {draft.tsubasaLook === 'quic' && (
                  <div className="field">
                    <label className="field-label" htmlFor="tsubasa-fallback-site">回落站点（fallback_site，可选）</label>
                    <input
                      id="tsubasa-fallback-site"
                      className="mono ltr-force"
                      type="text"
                      placeholder="留空默认域名:443；填 none 关闭；支持 [ipv6]:port"
                      value={draft.tsubasaFallbackSite}
                      onChange={(e) => updateDraft('tsubasaFallbackSite', e.target.value)}
                    />
                  </div>
                )}

                <div className="form-grid-2">
                  <div className="field">
                    <label className="field-label" htmlFor="tsubasa-port-count">
                      <span>连续监听端口数（1–16）</span>
                      {(() => {
                        const [s, e] = tunnelDraftPortRange(draft)
                        if (s <= 0) return null
                        if (e > 65535) {
                          return (
                            <span className="mono tabular ltr-force" style={{ fontSize: 'var(--fs-caption)', color: 'var(--bad)' }}>
                              {formatPortRange(s, e)} 超出 65535
                            </span>
                          )
                        }
                        return e > s ? (
                          <span className="mono tabular ltr-force" style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)' }}>
                            {formatPortRange(s, e)}
                          </span>
                        ) : null
                      })()}
                    </label>
                    <input
                      id="tsubasa-port-count"
                      className="tabular ltr-force"
                      type="number"
                      min={1}
                      max={16}
                      value={draft.tsubasaPortCount || ''}
                      onChange={(e) => updateDraft('tsubasaPortCount', e.target.value === '' ? 0 : Number(e.target.value))}
                      onBlur={() => {
                        if (!Number.isInteger(draft.tsubasaPortCount) || draft.tsubasaPortCount < 1) {
                          updateDraft('tsubasaPortCount', 1)
                        } else if (draft.tsubasaPortCount > 16) {
                          updateDraft('tsubasaPortCount', 16)
                        }
                      }}
                    />
                  </div>
                  <div className="field">
                    <label className="field-label" htmlFor="tsubasa-paths">并发路径数（0=自动，1–16）</label>
                    <input
                      id="tsubasa-paths"
                      className="tabular ltr-force"
                      type="number"
                      min={0}
                      max={16}
                      value={draft.tsubasaPaths}
                      onChange={(e) => updateDraft('tsubasaPaths', Number(e.target.value))}
                    />
                  </div>
                </div>

                <div className="form-grid-2">
                  <div className="field">
                    <label className="field-label" htmlFor="tsubasa-max-rate">最大速率上限（可选）</label>
                    <input
                      id="tsubasa-max-rate"
                      className="mono ltr-force"
                      type="text"
                      placeholder="例如 200Mbps、1.5Gbps"
                      value={draft.tsubasaMaxRate}
                      onChange={(e) => updateDraft('tsubasaMaxRate', e.target.value)}
                    />
                  </div>
                  <div className="field" style={{ justifyContent: 'flex-end', paddingBlockEnd: 6 }}>
                    <Checkbox
                      checked={draft.tsubasaFec}
                      label="启用 GF(256) FEC 前向纠错"
                      onChange={(v) => updateDraft('tsubasaFec', v)}
                    />
                  </div>
                </div>
              </div>
            )}

            {/* Hysteria2 Auth */}
            {draft.protocol === 'hysteria2' && (
              <SecretField
                label="Hysteria2 鉴权密码"
                value={draft.password}
                required
                onChange={(v) => updateDraft('password', v)}
                actions={
                  <button type="button" className="btn btn-sm btn-soft" disabled={!!genBusy} onClick={() => void handleGenerate('hysteria2')}>
                    <Sparkles size={13} />
                    <span>生成密码</span>
                  </button>
                }
              />
            )}

            {/* TLS / CA PEM Uploads */}
            {pemFields.length > 0 && (
              <div className="subpanel-card" style={{ display: 'flex', flexDirection: 'column', gap: 12, padding: 14 }}>
                {pemFields.includes('cert') && (
                  <div style={{ display: 'flex', alignItems: 'flex-end', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
                    <div className="field" style={{ flex: '1 1 180px' }}>
                      <label className="field-label" htmlFor="cert-ttl">自签有效天数</label>
                      <input
                        id="cert-ttl"
                        className="tabular"
                        type="number"
                        min={1}
                        max={365}
                        value={options.ttl}
                        onChange={(e) => updateOptions((p) => ({ ...p, ttl: Number(e.target.value) }))}
                      />
                    </div>
                    <button type="button" className="btn btn-soft" disabled={!!genBusy || readingPem} onClick={() => void handleGenerate('certificate')}>
                      <Sparkles size={14} />
                      <span>{genBusy === 'certificate' ? '正在签发…' : '一键生成自签证书 + CA'}</span>
                    </button>
                  </div>
                )}

                {pemFields.map((field) => {
                  const title = { cert: '证书 PEM', key: '私钥 PEM', ca: 'CA 证书 PEM（可选）' }[field]
                  const uState = uploads[field]
                  return (
                    <div key={field} className="field">
                      {field === 'key' ? (
                        <SecretField
                          label={title}
                          value={draft.key}
                          multiline
                          required
                          onChange={(v) => updateDraft('key', v)}
                          actions={
                            <label className="btn btn-sm btn-ghost" style={{ cursor: 'pointer' }}>
                              <Upload size={13} />
                              <span>{uState.fileName || '上传文件'}</span>
                              <input type="file" className="sr-only" accept=".pem,.crt,.key" onChange={(e) => void handleUploadPem(e, 'key')} />
                            </label>
                          }
                        />
                      ) : (
                        <>
                          <div className="field-label">
                            <label htmlFor={`pem-${field}`}>{title}</label>
                            <label className="btn btn-sm btn-ghost" style={{ cursor: 'pointer' }}>
                              <Upload size={13} />
                              <span>{uState.fileName || '上传 PEM 文件'}</span>
                              <input type="file" className="sr-only" accept=".pem,.crt,.key" onChange={(e) => void handleUploadPem(e, field)} />
                            </label>
                          </div>
                          <textarea
                            id={`pem-${field}`}
                            className="mono ltr-force"
                            rows={3}
                            required={field === 'cert'}
                            spellCheck={false}
                            value={draft[field]}
                            onChange={(e) => updateDraft(field, e.target.value)}
                          />
                        </>
                      )}
                      <InlineAlert message={uState.error} />
                      {uState.status && <span className="field-help" style={{ color: 'var(--good)' }}>{uState.status}</span>}
                    </div>
                  )
                })}
              </div>
            )}

            {/* REALITY Parameters */}
            {draft.protocol === 'vless' && draft.security === 'reality' && (
              <div className="subpanel-card" style={{ display: 'flex', flexDirection: 'column', gap: 12, padding: 14 }}>
                <div className="form-grid-2">
                  <div className="field">
                    <label className="field-label" htmlFor="reality-dest">回落目标（Dest）</label>
                    <input
                      id="reality-dest"
                      className="mono ltr-force"
                      type="text"
                      placeholder="www.microsoft.com:443"
                      value={draft.dest}
                      onChange={(e) => updateDraft('dest', e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label className="field-label" htmlFor="reality-sni">SNI 域名（Server Names）</label>
                    <input
                      id="reality-sni"
                      className="mono ltr-force"
                      type="text"
                      placeholder="逗号分隔"
                      value={draft.names}
                      onChange={(e) => updateDraft('names', e.target.value)}
                    />
                  </div>
                </div>

                <SecretField
                  label="REALITY X25519 私钥"
                  value={draft.privateKey}
                  onChange={(v) => updateDraft('privateKey', v)}
                  actions={
                    <button type="button" className="btn btn-sm btn-soft" disabled={!!genBusy} onClick={() => void handleGenerate('reality')}>
                      <Sparkles size={13} />
                      <span>生成密钥对</span>
                    </button>
                  }
                />

                <div className="field">
                  <div className="field-label">
                    <label htmlFor="reality-short">Short IDs</label>
                    <button type="button" className="btn btn-sm btn-ghost" disabled={!!genBusy} onClick={() => void handleGenerate('short_id')}>
                      <Sparkles size={13} />
                      <span>随机生成</span>
                    </button>
                  </div>
                  <input
                    id="reality-short"
                    className="mono ltr-force"
                    type="text"
                    placeholder="逗号分隔十六进制"
                    value={draft.shortIDs}
                    onChange={(e) => updateDraft('shortIDs', e.target.value)}
                  />
                </div>

                <Collapsible title="REALITY 后量子签名（ML-DSA-65）与扩展参数">
                  <div className="form-grid-2">
                    <div className="field">
                      <label className="field-label">SpiderX 起点</label>
                      <input className="mono ltr-force" type="text" placeholder="留空随机" value={draft.spiderX} onChange={(e) => updateDraft('spiderX', e.target.value)} />
                    </div>
                    <div className="field">
                      <label className="field-label">SpiderY 参数</label>
                      <input className="mono ltr-force" type="text" placeholder="10 个逗号分隔整数" value={draft.spiderY} onChange={(e) => updateDraft('spiderY', e.target.value)} />
                    </div>
                  </div>
                  <div className="field">
                    <div className="field-label">
                      <label>ML-DSA-65 验证公钥</label>
                      <div className="action-group-end">
                        {(draft.mldsa65Seed || draft.mldsa65Verify) && (
                          <button
                            type="button"
                            className="btn btn-sm btn-ghost"
                            onClick={() => updateActiveEntry((item) => ({ ...item, config: { ...item.config, mldsa65Seed: '', mldsa65Verify: '' } }))}
                          >
                            关闭
                          </button>
                        )}
                        <button type="button" className="btn btn-sm btn-soft" disabled={!!genBusy} onClick={() => void handleGenerate('mldsa65')}>
                          <Sparkles size={13} />
                          <span>生成 ML-DSA-65</span>
                        </button>
                      </div>
                    </div>
                    <input className="mono ltr-force" type="text" placeholder="可选后量子额外验证" value={draft.mldsa65Verify} onChange={(e) => updateDraft('mldsa65Verify', e.target.value)} />
                  </div>
                  <SecretField label="ML-DSA-65 服务端种子" value={draft.mldsa65Seed} onChange={(v) => updateDraft('mldsa65Seed', v)} />
                </Collapsible>
              </div>
            )}

            {/* VLESS Encryption & Vision Flow */}
            {draft.protocol === 'vless' && (
              <Collapsible
                title="VLESS Encryption 与 Flow 控制（Vision）"
                badge={
                  draft.enc ? <Badge text="已启用 Encryption" tone="neutral" /> : draft.flow ? <Badge text="Vision" tone="neutral" /> : undefined
                }
                defaultOpen={draft.security === 'encryption' || !!draft.enc || !!draft.flow}
              >
                <div className="form-grid-2">
                  <div className="field">
                    <span className="field-label">生成模式</span>
                    <Segmented<'xorpub' | 'random'>
                      ariaLabel="生成模式"
                      value={options.mode}
                      onChange={(mode) => updateOptions((p) => ({ ...p, mode }))}
                      options={[
                        { value: 'random', label: 'random' },
                        { value: 'xorpub', label: 'xorpub' },
                      ]}
                    />
                  </div>
                  <div className="field">
                    <span className="field-label">密钥交换算法</span>
                    <Segmented<'x25519' | 'mlkem768'>
                      ariaLabel="认证算法"
                      value={options.authentication}
                      onChange={(authentication) => updateOptions((p) => ({ ...p, authentication }))}
                      options={[
                        { value: 'x25519', label: 'X25519' },
                        { value: 'mlkem768', label: 'ML-KEM-768' },
                      ]}
                    />
                  </div>
                </div>

                <SecretField
                  label="VLESS Decryption（服务端配置）"
                  value={draft.enc}
                  required={draft.security === 'encryption' || (draft.transport === 'xhttp' && !draft.xhttpTLS && draft.security !== 'reality')}
                  onChange={(v) => updateDraft('enc', v)}
                  actions={
                    <>
                      {draft.enc && draft.security !== 'encryption' && (
                        <button type="button" className="btn btn-sm btn-ghost" onClick={() => updateDraft('enc', '')}>
                          关闭
                        </button>
                      )}
                      <button type="button" className="btn btn-sm btn-soft" disabled={!!genBusy} onClick={() => void handleGenerate('vless')}>
                        <Sparkles size={13} />
                        <span>生成配对配置</span>
                      </button>
                    </>
                  }
                />

                {flowAllowed && (
                  <div className="field">
                    <span className="field-label">XTLS Flow</span>
                    <Segmented<'' | 'xtls-rprx-vision'>
                      ariaLabel="Flow"
                      value={draft.flow === 'xtls-rprx-vision' ? 'xtls-rprx-vision' : ''}
                      onChange={(v) => updateDraft('flow', v)}
                      options={[
                        { value: '', label: '关闭' },
                        { value: 'xtls-rprx-vision', label: 'xtls-rprx-vision' },
                      ]}
                    />
                  </div>
                )}
              </Collapsible>
            )}

            {/* XHTTP Full Configuration (Progressive Disclosure) */}
            {draft.protocol === 'vless' && draft.transport === 'xhttp' && (
              <div className="subpanel-card" style={{ display: 'flex', flexDirection: 'column', gap: 12, padding: 14 }}>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
                  <span className="form-section-title">XHTTP 传输配置</span>
                  <Badge text={`有效模式: ${effXhttpMode}`} tone="accent" />
                </div>

                <div className="field">
                  <span className="field-label">XHTTP 模式</span>
                  <Segmented<XhttpMode>
                    ariaLabel="XHTTP 模式"
                    value={draft.xhttpMode}
                    onChange={(v) => updateDraft('xhttpMode', v)}
                    options={[
                      { value: 'packet-up', label: 'packet-up' },
                      { value: 'stream-up', label: 'stream-up' },
                      { value: 'stream-one', label: 'stream-one' },
                      { value: 'auto', label: 'auto' },
                    ]}
                  />
                </div>

                <div className="form-grid-2">
                  <div className="field">
                    <label className="field-label">XHTTP 路径</label>
                    <input className="mono ltr-force" type="text" maxLength={256} required value={draft.xhttpPath} onChange={(e) => updateDraft('xhttpPath', e.target.value)} />
                  </div>
                  <div className="field">
                    <label className="field-label">HTTP Host 覆写（可选）</label>
                    <input className="mono ltr-force" type="text" maxLength={253} placeholder="edge.example.com" value={draft.xhttpHost} onChange={(e) => updateDraft('xhttpHost', e.target.value)} />
                  </div>
                </div>

                <div className="form-grid-2">
                  <div className="field">
                    <span className="field-label">HTTP 版本</span>
                    <Segmented<'' | '1.1' | '2' | '3'>
                      ariaLabel="HTTP 版本"
                      value={draft.xhttpVersion}
                      onChange={(v) => updateDraft('xhttpVersion', v)}
                      options={[
                        { value: '', label: '自动' },
                        ...(effXhttpMode === 'packet-up' ? [{ value: '1.1' as const, label: 'H1.1' }] : []),
                        { value: '2', label: 'H2' },
                        { value: '3', label: 'H3' },
                      ]}
                    />
                  </div>
                  <div className="field">
                    <span className="field-label">上行 HTTP 方法</span>
                    <Segmented<'POST' | 'PUT' | 'OPTIONS'>
                      ariaLabel="上行 HTTP 方法"
                      value={draft.xhttpUplinkMethod}
                      onChange={(v) => updateDraft('xhttpUplinkMethod', v)}
                      options={[
                        { value: 'POST', label: 'POST' },
                        { value: 'PUT', label: 'PUT' },
                        { value: 'OPTIONS', label: 'OPTIONS' },
                      ]}
                    />
                  </div>
                </div>

                <Checkbox
                  checked={draft.xhttpTLS}
                  disabled={draft.security === 'reality'}
                  label="Client 连接地址使用 HTTPS"
                  onChange={(v) => updateDraft('xhttpTLS', v)}
                />

                {draft.xhttpMode !== 'stream-one' && (
                  <div className="field">
                    <span className="field-label">分离下行入口（可选）</span>
                    <Select
                      ariaLabel="分离下行入口"
                      value={draft.xhttpDownloadEndpoint}
                      onChange={(v) => updateDraft('xhttpDownloadEndpoint', v)}
                      options={[
                        { value: '', label: '与上行相同' },
                        ...enabledDownloadEndpoints.map((ep) => ({ value: ep.id, label: `${ep.name} · ${formatEndpoint(ep.host, ep.port)}` })),
                      ]}
                    />
                  </div>
                )}

                <Collapsible title="XHTTP 高级传输、自定义请求头与 xmux 调优">
                  <div className="field">
                    <label className="field-label">自定义请求头（JSON 对象）</label>
                    <textarea
                      className="mono ltr-force"
                      rows={3}
                      spellCheck={false}
                      value={draft.xhttpHeaders}
                      placeholder='{"User-Agent":"Mozilla/5.0 ...","X-Custom-Route":"east"}'
                      onChange={(e) => {
                        updateDraft('xhttpHeaders', e.target.value)
                        if (headersError) setHeadersError('')
                      }}
                    />
                    <InlineAlert message={headersError} />
                  </div>

                  <div className="form-grid-2">
                    <div className="field">
                      <label className="field-label">请求超时（秒，5–60）</label>
                      <input className="tabular" type="number" min={5} max={60} value={draft.xhttpTimeout} onChange={(e) => updateDraft('xhttpTimeout', Number(e.target.value))} />
                    </div>
                    <div className="field">
                      <label className="field-label">服务端请求头上限（字节）</label>
                      <input className="tabular" type="number" min={8192} max={32768} value={draft.xhttpMaxHeaderBytes} onChange={(e) => updateDraft('xhttpMaxHeaderBytes', Number(e.target.value))} />
                    </div>
                    <div className="field">
                      <label className="field-label">填充最小字节（1–1000）</label>
                      <input className="tabular" type="number" min={1} max={1000} value={draft.xhttpPadding} onChange={(e) => updateDraft('xhttpPadding', Number(e.target.value))} />
                    </div>
                    <div className="field">
                      <label className="field-label">填充最大字节（1–1000）</label>
                      <input className="tabular" type="number" min={1} max={1000} value={draft.xhttpPaddingMax} onChange={(e) => updateDraft('xhttpPaddingMax', Number(e.target.value))} />
                    </div>
                  </div>

                  <Checkbox checked={draft.xhttpPaddingObfs} label="自定义填充位置与方法" onChange={(v) => updateDraft('xhttpPaddingObfs', v)} />
                  {draft.xhttpPaddingObfs && (
                    <div className="form-grid-2">
                      <div className="field">
                        <span className="field-label">填充位置</span>
                        <Select<PaddingPlacement>
                          ariaLabel="填充位置"
                          value={draft.xhttpPaddingPlacement}
                          onChange={(p) =>
                            updateActiveEntry((item) => ({
                              ...item,
                              config: {
                                ...item.config,
                                xhttpPaddingPlacement: p,
                                xhttpPaddingKey: 'x_padding',
                                xhttpPaddingHeader: p === 'query_in_header' ? 'Referer' : 'X-Padding',
                              },
                            }))
                          }
                          options={[
                            { value: 'query_in_header', label: '请求头内查询参数' },
                            { value: 'query', label: '查询参数' },
                            { value: 'header', label: '请求头' },
                            { value: 'cookie', label: 'Cookie' },
                          ]}
                        />
                      </div>
                      <div className="field">
                        <span className="field-label">填充方法</span>
                        <Segmented<'repeat-x' | 'tokenish'>
                          ariaLabel="填充方法"
                          value={draft.xhttpPaddingMethod}
                          onChange={(v) => updateDraft('xhttpPaddingMethod', v)}
                          options={[
                            { value: 'repeat-x', label: '重复 X' },
                            { value: 'tokenish', label: '随机 Token' },
                          ]}
                        />
                      </div>
                      {draft.xhttpPaddingPlacement !== 'header' && (
                        <div className="field">
                          <label className="field-label">填充键名</label>
                          <input className="mono ltr-force" type="text" maxLength={40} value={draft.xhttpPaddingKey} onChange={(e) => updateDraft('xhttpPaddingKey', e.target.value)} />
                        </div>
                      )}
                      {(draft.xhttpPaddingPlacement === 'header' || draft.xhttpPaddingPlacement === 'query_in_header') && (
                        <div className="field">
                          <label className="field-label">填充请求头</label>
                          <input className="mono ltr-force" type="text" maxLength={48} value={draft.xhttpPaddingHeader} onChange={(e) => updateDraft('xhttpPaddingHeader', e.target.value)} />
                        </div>
                      )}
                    </div>
                  )}

                  {effXhttpMode === 'packet-up' && (
                    <div className="form-grid-2">
                      <div className="field">
                        <label className="field-label">上行分片（1024–32768）</label>
                        <input className="tabular" type="number" min={1024} max={32768} value={draft.xhttpPostBytes} onChange={(e) => updateDraft('xhttpPostBytes', Number(e.target.value))} />
                      </div>
                      <div className="field">
                        <label className="field-label">分片最大值（0 固定）</label>
                        <input className="tabular" type="number" min={0} max={32768} value={draft.xhttpPostBytesMax} onChange={(e) => updateDraft('xhttpPostBytesMax', Number(e.target.value))} />
                      </div>
                      <div className="field">
                        <label className="field-label">分片最小间隔（ms）</label>
                        <input className="tabular" type="number" min={0} max={1000} value={draft.xhttpPostInterval} onChange={(e) => updateDraft('xhttpPostInterval', Number(e.target.value))} />
                      </div>
                      <div className="field">
                        <label className="field-label">分片最大间隔（ms）</label>
                        <input className="tabular" type="number" min={0} max={1000} value={draft.xhttpPostIntervalMax} onChange={(e) => updateDraft('xhttpPostIntervalMax', Number(e.target.value))} />
                      </div>
                      <div className="field">
                        <label className="field-label">缓冲分片上限（0–32）</label>
                        <input className="tabular" type="number" min={0} max={32} value={draft.xhttpMaxBufferedPosts} onChange={(e) => updateDraft('xhttpMaxBufferedPosts', Number(e.target.value))} />
                      </div>
                      <div className="field">
                        <label className="field-label">并发上行上限（0–8）</label>
                        <input className="tabular" type="number" min={0} max={Math.min(8, draft.xhttpMaxBufferedPosts + 1)} value={draft.xhttpMaxConcurrentPosts} onChange={(e) => updateDraft('xhttpMaxConcurrentPosts', Number(e.target.value))} />
                      </div>
                      <div className="field">
                        <span className="field-label">上行数据位置</span>
                        <Segmented<'body' | 'header' | 'cookie'>
                          ariaLabel="上行数据位置"
                          value={draft.xhttpDataPlacement}
                          onChange={(v) => updateDraft('xhttpDataPlacement', v)}
                          options={[
                            { value: 'body', label: 'body' },
                            { value: 'header', label: 'header' },
                            { value: 'cookie', label: 'cookie' },
                          ]}
                        />
                      </div>
                      {draft.xhttpDataPlacement !== 'body' && (
                        <>
                          <div className="field">
                            <label className="field-label">数据键名</label>
                            <input className="mono ltr-force" type="text" value={draft.xhttpDataKey} onChange={(e) => updateDraft('xhttpDataKey', e.target.value)} />
                          </div>
                          <div className="field">
                            <label className="field-label">编码块大小（0/64–8192）</label>
                            <input className="tabular" type="number" min={0} max={8192} value={draft.xhttpChunkSize} onChange={(e) => updateDraft('xhttpChunkSize', Number(e.target.value))} />
                          </div>
                        </>
                      )}
                    </div>
                  )}

                  {effXhttpMode !== 'stream-one' && (
                    <div className="form-grid-2">
                      <div className="field">
                        <span className="field-label">会话 ID 位置</span>
                        <Select<MetaPlacement>
                          ariaLabel="会话 ID 位置"
                          value={draft.xhttpSessionPlacement}
                          onChange={(v) => updateActiveEntry((item) => ({ ...item, config: { ...item.config, xhttpSessionPlacement: v, xhttpSessionKey: '' } }))}
                          options={[
                            { value: 'path', label: '路径（默认）' },
                            { value: 'query', label: '查询参数' },
                            { value: 'header', label: '请求头' },
                            { value: 'cookie', label: 'Cookie' },
                          ]}
                        />
                      </div>
                      {draft.xhttpSessionPlacement !== 'path' && (
                        <div className="field">
                          <label className="field-label">会话 ID 键名</label>
                          <input className="mono ltr-force" type="text" value={draft.xhttpSessionKey} onChange={(e) => updateDraft('xhttpSessionKey', e.target.value)} />
                        </div>
                      )}
                      {effXhttpMode === 'packet-up' && (
                        <>
                          <div className="field">
                            <span className="field-label">序号位置</span>
                            <Select<MetaPlacement>
                              ariaLabel="序号位置"
                              value={draft.xhttpSeqPlacement}
                              onChange={(v) => updateActiveEntry((item) => ({ ...item, config: { ...item.config, xhttpSeqPlacement: v, xhttpSeqKey: '' } }))}
                              options={[
                                { value: 'path', label: '路径（默认）' },
                                { value: 'query', label: '查询参数' },
                                { value: 'header', label: '请求头' },
                                { value: 'cookie', label: 'Cookie' },
                              ]}
                            />
                          </div>
                          {draft.xhttpSeqPlacement !== 'path' && (
                            <div className="field">
                              <label className="field-label">序号键名</label>
                              <input className="mono ltr-force" type="text" value={draft.xhttpSeqKey} onChange={(e) => updateDraft('xhttpSeqKey', e.target.value)} />
                            </div>
                          )}
                        </>
                      )}
                      <div className="field">
                        <span className="field-label">会话 ID 字符表</span>
                        <Segmented<'' | 'hex' | 'base62' | 'custom'>
                          ariaLabel="会话字符表"
                          value={sessionTableKind as '' | 'hex' | 'base62' | 'custom'}
                          onChange={(kind) =>
                            updateActiveEntry((item) => ({
                              ...item,
                              config: {
                                ...item.config,
                                xhttpSessionTable: kind === 'custom' ? '0123456789ABCDEFGHIJKLMNOPQRSTUV' : kind,
                                xhttpSessionLength: kind ? 32 : 0,
                              },
                            }))
                          }
                          options={[
                            { value: '', label: 'UUID' },
                            { value: 'hex', label: 'hex' },
                            { value: 'base62', label: 'base62' },
                            { value: 'custom', label: '自定义' },
                          ]}
                        />
                      </div>
                      {sessionTableKind && (
                        <div className="field">
                          <label className="field-label">会话 ID 长度（24–64）</label>
                          <input className="tabular" type="number" min={24} max={64} value={draft.xhttpSessionLength} onChange={(e) => updateDraft('xhttpSessionLength', Number(e.target.value))} />
                        </div>
                      )}
                      {sessionTableKind === 'custom' && (
                        <div className="field" style={{ gridColumn: '1 / -1' }}>
                          <label className="field-label">自定义字符表</label>
                          <input className="mono ltr-force" type="text" value={draft.xhttpSessionTable} onChange={(e) => updateDraft('xhttpSessionTable', e.target.value)} />
                        </div>
                      )}
                    </div>
                  )}

                  {effXhttpMode === 'stream-up' && (
                    <div className="form-grid-2">
                      <div className="field">
                        <label className="field-label">服务端填充周期（秒）</label>
                        <input className="tabular" type="number" min={0} max={300} placeholder="默认" value={draft.streamUpMin} onChange={(e) => updateDraft('streamUpMin', e.target.value === '' ? '' : Number(e.target.value))} />
                      </div>
                      <div className="field">
                        <label className="field-label">最大填充周期（秒）</label>
                        <input className="tabular" type="number" min={0} max={300} placeholder="默认" value={draft.streamUpMax} onChange={(e) => updateDraft('streamUpMax', e.target.value === '' ? '' : Number(e.target.value))} />
                      </div>
                    </div>
                  )}

                  <div className="form-grid-2">
                    <div className="field"><label className="field-label">xmux 单连接并发</label><input className="tabular" type="number" min={0} max={1024} value={draft.xhttpMuxConcurrency} onChange={(e) => updateDraft('xhttpMuxConcurrency', Number(e.target.value))} /></div>
                    <div className="field"><label className="field-label">xmux 连接目标</label><input className="tabular" type="number" min={0} max={128} value={draft.xhttpMuxConnections} onChange={(e) => updateDraft('xhttpMuxConnections', Number(e.target.value))} /></div>
                    <div className="field"><label className="field-label">xmux 连接复用次数</label><input className="tabular" type="number" min={0} max={100000} value={draft.xhttpMuxReuse} onChange={(e) => updateDraft('xhttpMuxReuse', Number(e.target.value))} /></div>
                    <div className="field"><label className="field-label">xmux 请求次数</label><input className="tabular" type="number" min={0} max={100000} value={draft.xhttpMuxRequests} onChange={(e) => updateDraft('xhttpMuxRequests', Number(e.target.value))} /></div>
                    <div className="field"><label className="field-label">xmux 可复用时长（秒）</label><input className="tabular" type="number" min={0} max={86400} value={draft.xhttpMuxSeconds} onChange={(e) => updateDraft('xhttpMuxSeconds', Number(e.target.value))} /></div>
                    <div className="field"><label className="field-label">xmux 保活周期（秒）</label><input className="tabular" type="number" min={0} max={3600} value={draft.xhttpMuxKeepAlive} onChange={(e) => updateDraft('xhttpMuxKeepAlive', Number(e.target.value))} /></div>
                  </div>

                  {(effXhttpMode === 'stream-up' || effXhttpMode === 'stream-one') && (
                    <Checkbox checked={draft.xhttpNoGRPCHeader} label="流式上行不发送 application/grpc 头" onChange={(v) => updateDraft('xhttpNoGRPCHeader', v)} />
                  )}
                  <Checkbox checked={draft.xhttpNoSSEHeader} label="下行不发送 text/event-stream 头" onChange={(v) => updateDraft('xhttpNoSSEHeader', v)} />
                </Collapsible>
              </div>
            )}
          </div>
        </>
      )}
    </Modal>
    <ConfirmModal
      open={open && hasSavedDraft && !node}
      onClose={() => setHasSavedDraft(false)}
      onCancel={discardDraft}
      title="恢复未提交的节点草稿？"
      description="检测到上次尚未保存的节点配置草稿，是否载入并继续编辑？"
      cancelLabel="丢弃草稿"
      confirmLabel="恢复草稿"
      onConfirm={restoreDraft}
    />
    </>
  )
})
