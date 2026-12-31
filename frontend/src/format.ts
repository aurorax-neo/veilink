import type { ConnectEndpoint, Mapping, MappingStatus, Node, NodeTelemetry, RouteHopSpec, TunnelConfig, TunnelEntry } from './types'

export type Tone = 'neutral' | 'info' | 'good' | 'warn' | 'bad' | 'accent'

const actions: Record<string, string> = {
  'node.save': '保存节点',
  'node.disable': '切换节点启停',
  'node.revoke': '吊销或删除节点',
  'node.enroll.token': '签发接入令牌',
  'node.enroll.revoke': '撤销接入令牌',
  'node.credential.reset': '重置节点凭证',
  'node.offline.export': '导出脱机配置',
  'mapping.save': '保存映射',
  'mapping.delete': '删除映射',
  'auth.setup': '初始化注册管理员',
  'auth.password.change': '修改管理员密码',
  'auth.email.change': '修改管理员邮箱',
  'auth.password.reset': '重置管理员密码',
}

export function actionLabel(action: string): string {
  return actions[action] || action
}

export function actionTone(action: string): Tone {
  if (action === 'node.revoke' || action === 'mapping.delete') return 'bad'
  if (action === 'node.enroll.revoke' || action === 'node.credential.reset' || action === 'auth.password.reset') return 'warn'
  if (action === 'node.offline.export' || action === 'node.disable') return 'info'
  if (
    action === 'node.save' ||
    action === 'mapping.save' ||
    action === 'node.enroll.token' ||
    action === 'auth.setup' ||
    action === 'auth.password.change' ||
    action === 'auth.email.change'
  ) {
    return 'good'
  }
  return 'neutral'
}

export function validateEmailAddress(raw: string): string | null {
  const email = raw.trim().toLowerCase()
  if (!email) return '请输入管理员邮箱地址。'
  if (email.length > 254 || /\s/.test(email)) return '邮箱地址不能包含空格且不能超过 254 字符。'
  const parts = email.split('@')
  if (parts.length !== 2) return '用户名必须是有效的电子邮箱格式，例如 admin@example.com。'
  const [local, domain] = parts
  if (!local || local.length > 64 || local.startsWith('.') || local.endsWith('.') || local.includes('..')) {
    return '邮箱前缀格式无效。'
  }
  if (!/^[a-z0-9._%+-]+$/.test(local)) return '邮箱前缀包含不支持的字符。'
  const labels = domain.split('.')
  if (labels.length < 2 || domain.length > 253) return '邮箱域名须包含有效顶级后缀，例如 example.com。'
  if (labels.some((l) => !l || l.length > 63 || l.startsWith('-') || l.endsWith('-') || !/^[a-z0-9-]+$/.test(l))) {
    return '邮箱域名格式无效。'
  }
  const tld = labels[labels.length - 1]
  if (tld.length < 2 || !/^[a-z]+$/.test(tld)) return '邮箱顶级域名无效。'
  return null
}

export function evaluatePasswordStrength(pw: string): {
  score: 0 | 1 | 2 | 3 | 4
  label: string
  tone: Tone
  valid: boolean
} {
  if (!pw) return { score: 0, label: '未输入', tone: 'neutral', valid: false }
  const lenOk = pw.length >= 8 && pw.length <= 128 && pw.trim().length > 0
  let score = 0
  if (pw.length >= 8) score += 1
  if (pw.length >= 12) score += 1
  const classes = [/[a-z]/.test(pw), /[A-Z]/.test(pw), /\d/.test(pw), /[^A-Za-z0-9]/.test(pw)].filter(Boolean).length
  if (classes >= 2) score += 1
  if (classes >= 3 && pw.length >= 10) score += 1
  const clamped = Math.min(4, score) as 0 | 1 | 2 | 3 | 4
  if (!lenOk) return { score: 1, label: '长度不足（至少 8 位）', tone: 'bad', valid: false }
  if (clamped <= 1) return { score: 1, label: '较弱', tone: 'bad', valid: true }
  if (clamped === 2) return { score: 2, label: '一般', tone: 'warn', valid: true }
  if (clamped === 3) return { score: 3, label: '良好', tone: 'accent', valid: true }
  return { score: 4, label: '强密码', tone: 'good', valid: true }
}

export function formatTime(value: number | string | Date): string {
  const date = value instanceof Date ? value : new Date(value)
  if (Number.isNaN(date.getTime())) return String(value)
  return date.toLocaleString('zh-CN', {
    timeZone: 'Asia/Shanghai',
    hour12: false,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  })
}

export function formatBytes(n?: number | null): string {
  if (typeof n !== 'number' || !Number.isFinite(n) || n < 0) return '—'
  const bytes = Math.floor(n)
  if (bytes < 1024) return `${bytes} B`
  const unit = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), 5)
  return `${(bytes / 1024 ** unit).toFixed(1)} ${['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'][unit]}`
}

export function formatRateBps(bytesPerSec?: number | null): string {
  if (typeof bytesPerSec !== 'number' || !Number.isFinite(bytesPerSec) || bytesPerSec < 0) return '—'
  if (bytesPerSec < 1024) return `${Math.floor(bytesPerSec)} B/s`
  if (bytesPerSec < 1024 * 1024) return `${(bytesPerSec / 1024).toFixed(1)} KB/s`
  if (bytesPerSec < 1024 ** 3) return `${(bytesPerSec / 1024 ** 2).toFixed(2)} MB/s`
  if (bytesPerSec < 1024 ** 4) return `${(bytesPerSec / 1024 ** 3).toFixed(2)} GB/s`
  return `${(bytesPerSec / 1024 ** 4).toFixed(2)} TB/s`
}

export function formatUsagePct(used?: number | null, total?: number | null): number | null {
  if (
    typeof used !== 'number' ||
    typeof total !== 'number' ||
    !Number.isFinite(used) ||
    !Number.isFinite(total) ||
    total <= 0 ||
    used < 0
  ) {
    return null
  }
  const clamped = Math.min(100, Math.max(0, (used / total) * 100))
  return Math.round(clamped * 10) / 10
}

export function usageTone(pct?: number | null): 'accent' | 'warn' | 'bad' {
  if (typeof pct !== 'number' || !Number.isFinite(pct) || pct < 80) return 'accent'
  if (pct >= 92) return 'bad'
  return 'warn'
}

export function formatUptimeHuman(seconds?: number | null, _locale?: string): string {
  if (typeof seconds !== 'number' || !Number.isFinite(seconds) || seconds < 0) return '—'
  const totalSec = Math.floor(seconds)
  const days = Math.floor(totalSec / 86400)
  const hours = Math.floor((totalSec % 86400) / 3600)
  const mins = Math.floor((totalSec % 3600) / 60)
  const secs = totalSec % 60
  if (days > 0) return `${days}d ${hours}h`
  if (hours > 0) return `${hours}h ${mins}m`
  if (mins > 0) return `${mins}m ${secs}s`
  return `${secs}s`
}

export function stripIpBrackets(host: string): string {
  const trimmed = host.trim()
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    const inner = trimmed.slice(1, -1)
    if (inner.includes(':') && /^[0-9a-fA-F:.]+$/.test(inner)) return inner
  }
  return trimmed
}

export function endpoint(host: string, port: number): string {
  const clean = stripIpBrackets(host)
  const shown = clean.includes(':') ? `[${clean}]` : clean
  return `${shown}:${port}`
}

export function nodeName(nodes: Node[], id: string): string {
  return nodes.find((n) => n.id === id)?.name || id
}

export function byNameAndId<T extends { name: string; id: string }>(a: T, b: T): number {
  return (a.name || '').localeCompare(b.name || '', 'zh-CN') || a.id.localeCompare(b.id)
}

export const CLOCK_SKEW_TOLERANCE_SEC = 10

export function serverNowMs(localNow?: number): number {
  const host = globalThis as {
    __VEILINK_CLOCK_OFFSET_MS__?: number
    __VEILINK_SERVER_FLOOR_MS__?: number
  }
  const offset =
    typeof host.__VEILINK_CLOCK_OFFSET_MS__ === 'number' && Number.isFinite(host.__VEILINK_CLOCK_OFFSET_MS__)
      ? host.__VEILINK_CLOCK_OFFSET_MS__
      : 0
  if (typeof localNow === 'number') {
    return localNow + offset
  }
  const calibrated = Date.now() + offset
  const floor =
    typeof host.__VEILINK_SERVER_FLOOR_MS__ === 'number' && Number.isFinite(host.__VEILINK_SERVER_FLOOR_MS__)
      ? host.__VEILINK_SERVER_FLOOR_MS__
      : 0
  return Math.max(calibrated, floor)
}

export function isOfflineNode(node?: Pick<Node, 'mode' | 'embedded'> | null): boolean {
  return Boolean(node && !node.embedded && node.mode === 'offline')
}

export const MAX_ROUTE_HOPS = 4

export function mappingUpgradeRequired(st?: MappingStatus | null): boolean {
  return (
    st?.server?.reason === 'upgrade_required' ||
    st?.client?.reason === 'upgrade_required' ||
    Boolean(st?.hops?.some((h) => h.reason === 'upgrade_required'))
  )
}

/** A mapping whose own listener failed to start (e.g. port taken) must never count as linked,
 * even though the shared tunnel session of its binding is up. */
export function mappingApplyFailed(st?: MappingStatus | null): boolean {
  return (
    st?.server?.reason === 'apply_failed' ||
    st?.client?.reason === 'apply_failed' ||
    Boolean(st?.hops?.some((h) => h.reason === 'apply_failed'))
  )
}

export function mappingLinked(st?: MappingStatus | null): boolean {
  if (!st || mappingApplyFailed(st) || mappingUpgradeRequired(st)) return false
  if (st.hops && st.hops.length > 0 && !st.hops.every((h) => h.linked)) return false
  return Boolean(st.server?.linked && st.client?.linked)
}

export function heartbeatOnline(node: Node, now = serverNowMs()): boolean {
  if (isOfflineNode(node)) return false
  if (node.revoked || node.last_seen <= 0) return false
  const deltaSec = now / 1000 - node.last_seen
  return deltaSec >= -CLOCK_SKEW_TOLERANCE_SEC && deltaSec < 90
}

export function nodeOperational(node: Node, now = serverNowMs()): boolean {
  if (node.revoked || node.disabled) return false
  if (isOfflineNode(node)) {
    return node.desired_revision > 0 && (node.exported_revision || 0) >= node.desired_revision
  }
  return heartbeatOnline(node, now)
}

export function presence(node: Node, now = serverNowMs()): { text: string; tone: Tone } {
  if (node.revoked) return { text: '已吊销', tone: 'bad' }
  if (node.disabled) return { text: '已停用', tone: 'neutral' }
  if (isOfflineNode(node)) return { text: '脱机独立', tone: 'info' }
  if (heartbeatOnline(node, now)) return { text: '在线', tone: 'good' }
  if (!node.last_seen) return { text: '尚未连接', tone: 'neutral' }
  if (now / 1000 - node.last_seen < -CLOCK_SKEW_TOLERANCE_SEC) return { text: '时钟偏移', tone: 'warn' }
  return { text: '心跳超时', tone: 'warn' }
}

export function revisionState(node: Node): { text: string; tone: Tone } {
  if (node.revoked) return { text: '不再同步', tone: 'neutral' }
  if (node.disabled) return { text: '已停用', tone: 'neutral' }
  if (isOfflineNode(node)) {
    if (!node.desired_revision) return { text: '尚无配置', tone: 'neutral' }
    const exported = node.exported_revision || 0
    if (exported === 0) return { text: '待导出', tone: 'warn' }
    if (exported < node.desired_revision) return { text: '需重导出', tone: 'warn' }
    return { text: '已导出', tone: 'good' }
  }
  if (node.error) return { text: '应用失败', tone: 'bad' }
  if (!node.desired_revision) return { text: '尚无配置', tone: 'neutral' }
  if (!node.applied_revision && !node.last_seen) return { text: '未上报', tone: 'warn' }
  if (node.applied_revision === node.desired_revision) return { text: '已同步', tone: 'good' }
  return { text: '待同步', tone: 'warn' }
}

export function resolveTunnelProtocol(t?: TunnelConfig): 'vless' | 'hysteria2' | 'tsubasa' {
  if (!t) return 'vless'
  const proto = (t.protocol || '').trim()
  if (proto === 'tsubasa') return 'tsubasa'
  if (proto === 'hysteria2') return 'hysteria2'
  if (proto) return 'vless'
  if (t.hysteria2?.password?.trim()) return 'hysteria2'
  if (t.tsubasa?.password?.trim()) return 'tsubasa'
  return 'vless'
}

export function tsubasaPortCount(t?: TunnelConfig): number {
  const raw = t?.tsubasa?.port_count
  if (!raw || raw <= 0) return 1
  return Math.min(16, Math.max(1, Math.trunc(raw)))
}

function tsubasaLook(t?: TunnelConfig): 'quic' | 'obfs' {
  if (t?.tsubasa?.look === 'quic' || (!t?.tsubasa?.look && t?.tsubasa?.look_domain?.trim())) {
    return 'quic'
  }
  return 'obfs'
}

function tsubasaPortRangeText(t?: TunnelConfig): string {
  const port = t?.listen_port || 0
  const count = tsubasaPortCount(t)
  if (port > 0 && count > 1) return `:${port}-${port + count - 1}`
  return ''
}

export function tunnelConfigNet(t?: TunnelConfig): 'tcp' | 'udp' {
  if (!t) return 'tcp'
  const protocol = resolveTunnelProtocol(t)
  if (protocol === 'hysteria2' || protocol === 'tsubasa') return 'udp'
  if (t.xhttp?.path && t.xhttp?.http_version === '3') return 'udp'
  return 'tcp'
}

export function isTunnelConfigNonEmpty(t?: TunnelConfig | null): boolean {
  if (!t) return false
  return Boolean(
    t.protocol?.trim() ||
      t.transport_security?.trim() ||
      t.cert_pem?.trim() ||
      t.key_pem?.trim() ||
      t.ca_pem?.trim() ||
      t.listen_host?.trim() ||
      (typeof t.listen_port === 'number' && t.listen_port > 0) ||
      t.flow?.trim() ||
      t.decryption?.trim() ||
      t.encryption?.trim() ||
      (t.reality && Object.values(t.reality).some(Boolean)) ||
      t.hysteria2?.password?.trim() ||
      (t.xhttp && (t.xhttp.path?.trim() || t.xhttp.host?.trim())) ||
      (t.tsubasa && (t.tsubasa.password?.trim() || t.tsubasa.look?.trim() || t.tsubasa.look_domain?.trim())),
  )
}

export function effectiveServerTunnels(node?: Node | null): TunnelEntry[] {
  if (!node) return []
  if (node.tunnels?.length) return node.tunnels
  if (node.role === 'client') return []
  if (
    isTunnelConfigNonEmpty(node.tunnel) ||
    (typeof node.port === 'number' && node.port > 0) ||
    Boolean(node.connect_endpoints?.length) ||
    node.role === 'server'
  ) {
    return [
      {
        id: 'primary',
        name: '',
        enabled: true,
        tunnel: node.tunnel || {},
        ...(node.client_tunnel ? { client_tunnel: node.client_tunnel } : {}),
      },
    ]
  }
  return []
}

export function nodeHasInbound(node?: Node | null): boolean {
  if (!node) return false
  return effectiveServerTunnels(node).some(
    (entry) =>
      entry.enabled &&
      (isTunnelConfigNonEmpty(entry.tunnel) ||
        (typeof entry.tunnel?.listen_port === 'number' && entry.tunnel.listen_port > 0) ||
        (typeof node.port === 'number' && node.port > 0) ||
        node.role === 'server'),
  )
}

export function effectiveIngressId(
  m: Pick<Mapping, 'server_id' | 'ingress_node_id'>,
): string {
  return (m.ingress_node_id || m.server_id || '').trim()
}

export function effectiveEgressId(
  m: Pick<Mapping, 'client_id' | 'egress_node_id' | 'hops'>,
): string {
  return (
    m.egress_node_id ||
    (m.hops && m.hops.length > 0 ? m.hops[m.hops.length - 1].next_node_id : '') ||
    m.client_id ||
    ''
  ).trim()
}

export function effectiveMappingHops(
  m: Pick<
    Mapping,
    'server_id' | 'client_id' | 'ingress_node_id' | 'egress_node_id' | 'hops' | 'tunnel_id' | 'connect_endpoint_id' | 'binding_id'
  >,
): RouteHopSpec[] {
  if (m.hops && m.hops.length > 0) {
    return m.hops.map((h) => ({
      next_node_id: (h.next_node_id || '').trim(),
      dial_mode: (h.dial_mode || 'auto') as RouteHopSpec['dial_mode'],
      tunnel_id: (h.tunnel_id || '').trim(),
      connect_endpoint_id: (h.connect_endpoint_id || '').trim(),
      binding_id: h.binding_id || '',
      resolved_direction: h.resolved_direction || '',
    }))
  }
  return [
    {
      next_node_id: effectiveEgressId(m),
      dial_mode: 'reverse',
      tunnel_id: (m.tunnel_id || '').trim(),
      connect_endpoint_id: (m.connect_endpoint_id || '').trim(),
      binding_id: m.binding_id || '',
      resolved_direction: 'reverse',
    },
  ]
}

export function mappingNodeChain(
  m: Pick<
    Mapping,
    'server_id' | 'client_id' | 'ingress_node_id' | 'egress_node_id' | 'hops' | 'tunnel_id' | 'connect_endpoint_id' | 'binding_id'
  >,
): string[] {
  const inId = effectiveIngressId(m)
  const hops = effectiveMappingHops(m)
  const out: string[] = []
  if (inId) out.push(inId)
  for (const h of hops) {
    const nid = (h.next_node_id || '').trim()
    if (nid) out.push(nid)
  }
  return out
}

export function mappingHasHopEdge(
  m: Pick<
    Mapping,
    'server_id' | 'client_id' | 'ingress_node_id' | 'egress_node_id' | 'hops' | 'tunnel_id' | 'connect_endpoint_id' | 'binding_id'
  >,
  fromId: string,
  toId: string,
): boolean {
  const chain = mappingNodeChain(m)
  for (let i = 0; i < chain.length - 1; i++) {
    if (chain[i] === fromId && chain[i + 1] === toId) return true
  }
  return false
}

export function mappingRouteMode(
  m: Pick<
    Mapping,
    'server_id' | 'client_id' | 'ingress_node_id' | 'egress_node_id' | 'hops' | 'tunnel_id' | 'connect_endpoint_id' | 'binding_id'
  >,
  nodes: Node[],
): 'forward' | 'multihop' | 'reverse' {
  const hops = effectiveMappingHops(m)
  if (hops.length > 1) return 'multihop'
  const first = hops[0]
  if (!first) return 'reverse'
  if (first.resolved_direction === 'forward') return 'forward'
  if (first.resolved_direction === 'reverse') return 'reverse'
  if (first.dial_mode === 'forward') return 'forward'
  if (first.dial_mode === 'reverse') return 'reverse'
  const toNode = nodes.find((n) => n.id === first.next_node_id)
  const fromNode = nodes.find((n) => n.id === effectiveIngressId(m))
  if (nodeHasInbound(toNode)) return 'forward'
  if (nodeHasInbound(fromNode)) return 'reverse'
  return 'reverse'
}

export function nodeRouteBreakdown(
  nodeId: string,
  mappings: Mapping[],
): { total: number; ingress: number; relay: number; egress: number } {
  let total = 0
  let ingress = 0
  let relay = 0
  let egress = 0
  if (!nodeId) return { total, ingress, relay, egress }
  for (const m of mappings) {
    const inId = (m.ingress_node_id || m.server_id || '').trim()
    const hops = m.hops
    const outId = (
      m.egress_node_id ||
      (hops && hops.length > 0 ? hops[hops.length - 1].next_node_id : '') ||
      m.client_id ||
      ''
    ).trim()
    const relayIds =
      hops && hops.length > 1
        ? hops
            .slice(0, -1)
            .map((h) => (h.next_node_id || '').trim())
            .filter(Boolean)
        : []
    const isIn = inId === nodeId
    const isRelay = relayIds.includes(nodeId)
    const isOut = outId === nodeId
    if (isIn) ingress += 1
    if (isRelay) relay += 1
    if (isOut) egress += 1
    if (isIn || isRelay || isOut) total += 1
  }
  return { total, ingress, relay, egress }
}

export function tunnelEntryEndpoints(node: Node, entry: TunnelEntry): ConnectEndpoint[] {
  if (entry.connect_endpoints?.length) {
    return entry.connect_endpoints
  }
  const base: ConnectEndpoint[] = node.connect_endpoints?.length
    ? node.connect_endpoints.map((ep) => ({ ...ep }))
    : node.address && node.port
      ? [{ id: 'primary', name: '首选地址', host: node.address, port: node.port, enabled: true }]
      : []
  if (node.tunnels?.length && entry.tunnel?.listen_port && entry.tunnel.listen_port > 0) {
    return base.map((ep) => ({ ...ep, port: entry.tunnel.listen_port! }))
  }
  return base
}

export function tunnelConfigShortName(t?: TunnelConfig): string {
  if (!t) return '未配置'
  const protocol = resolveTunnelProtocol(t)
  if (protocol === 'tsubasa') return 'Tsubasa'
  if (protocol === 'hysteria2') return 'Hysteria2'
  if (t.xhttp?.path) return 'XHTTP'
  if (t.reality && Object.values(t.reality).some(Boolean)) return 'REALITY'
  if (t.transport_security === 'plain') return 'Encryption'
  if (t.transport_security === 'tls') return 'VLESS+TLS'
  return 'VLESS'
}

export function tunnelEntryLabel(entry: TunnelEntry, fallbackPort?: number): string {
  const custom = entry.name?.trim()
  const port = entry.tunnel?.listen_port || fallbackPort || 0
  const short = tunnelConfigShortName(entry.tunnel)
  const isTsubasa = resolveTunnelProtocol(entry.tunnel) === 'tsubasa'
  const count = isTsubasa ? tsubasaPortCount(entry.tunnel) : 1
  const portText = port > 0 ? (count > 1 ? `:${port}-${port + count - 1}` : `:${port}`) : ''
  if (custom) return portText ? `${custom} · ${short} ${portText}` : `${custom} · ${short}`
  return portText ? `${short} ${portText}` : short
}

export function tunnelConfigBadges(t?: TunnelConfig): Array<{ text: string; tone: Tone }> {
  if (!t) return [{ text: '未配置', tone: 'neutral' }]
  const protocol = resolveTunnelProtocol(t)
  if (protocol === 'tsubasa') {
    const look = tsubasaLook(t)
    const chips: Array<{ text: string; tone: Tone }> = [
      { text: 'Tsubasa', tone: 'neutral' },
      { text: look === 'quic' ? 'QUIC' : 'Obfs', tone: 'neutral' },
    ]
    if (look === 'obfs' && t.tsubasa?.obfs_prefix === 'tls') {
      chips.push({ text: 'TLS', tone: 'neutral' })
    }
    if (t.tsubasa?.fec !== false) {
      chips.push({ text: 'FEC', tone: 'neutral' })
    }
    const range = tsubasaPortRangeText(t)
    if (range) chips.push({ text: range, tone: 'neutral' })
    return chips
  }
  if (protocol === 'hysteria2') {
    return [
      { text: 'Hysteria2', tone: 'neutral' },
      { text: 'QUIC + TLS', tone: 'neutral' },
    ]
  }
  const chips: Array<{ text: string; tone: Tone }> = [{ text: 'VLESS', tone: 'neutral' }]
  if (t.xhttp?.path) {
    chips.push({ text: `XHTTP · ${t.xhttp.mode || 'packet-up'}`, tone: 'neutral' })
    if (t.xhttp.http_version) chips.push({ text: `H${t.xhttp.http_version}`, tone: 'neutral' })
  } else {
    chips.push({ text: 'TCP', tone: 'neutral' })
  }
  if (t.reality && Object.values(t.reality).some(Boolean)) {
    chips.push({ text: 'REALITY', tone: 'neutral' })
  } else if (t.transport_security === 'tls') {
    chips.push({ text: 'TLS', tone: 'neutral' })
  } else if (t.transport_security === 'plain') {
    chips.push({ text: 'Plain', tone: 'neutral' })
  }
  if (t.flow === 'xtls-rprx-vision') chips.push({ text: 'Vision', tone: 'neutral' })
  if (t.decryption && t.decryption !== 'none') chips.push({ text: 'Encryption', tone: 'neutral' })
  return chips
}

export function tunnelCompactBadges(t?: TunnelConfig): Array<{ text: string; tone: Tone }> {
  if (!t) return [{ text: '未配置', tone: 'neutral' }]
  const protocol = resolveTunnelProtocol(t)
  if (protocol === 'tsubasa') {
    const look = tsubasaLook(t)
    const chips: Array<{ text: string; tone: Tone }> = [
      { text: 'Tsubasa', tone: 'neutral' },
      { text: look === 'quic' ? 'QUIC' : 'Obfs', tone: 'neutral' },
    ]
    if (t.tsubasa?.fec !== false) {
      chips.push({ text: 'FEC', tone: 'neutral' })
    }
    return chips
  }
  if (protocol === 'hysteria2') {
    return [
      { text: 'Hysteria2', tone: 'neutral' },
      { text: 'QUIC', tone: 'neutral' },
    ]
  }
  if (t.xhttp?.path) {
    const hv = t.xhttp.http_version ? `H${t.xhttp.http_version}` : 'XHTTP'
    const sec = t.transport_security === 'tls' || t.xhttp.tls ? 'TLS' : 'Plain'
    return [
      { text: hv === 'XHTTP' ? 'XHTTP' : `XHTTP · ${hv}`, tone: 'neutral' },
      { text: sec, tone: 'neutral' },
    ]
  }
  if (t.reality && Object.values(t.reality).some(Boolean)) {
    return [
      { text: 'REALITY', tone: 'neutral' },
      t.flow === 'xtls-rprx-vision' ? { text: 'Vision', tone: 'neutral' } : { text: 'TCP', tone: 'neutral' },
    ]
  }
  if (t.transport_security === 'plain') {
    return [
      { text: 'Encryption', tone: 'neutral' },
      { text: 'TCP', tone: 'neutral' },
    ]
  }
  if (t.transport_security === 'tls') {
    return [
      { text: 'VLESS · TLS', tone: 'neutral' },
      t.flow === 'xtls-rprx-vision' ? { text: 'Vision', tone: 'neutral' } : { text: 'TCP', tone: 'neutral' },
    ]
  }
  return [{ text: 'VLESS', tone: 'neutral' }]
}

export function tunnelBadges(node: Node): Array<{ text: string; tone: Tone }> {
  if (!nodeHasInbound(node)) return [{ text: '纯出站', tone: 'neutral' }]
  const active = effectiveServerTunnels(node).filter((e) => e.enabled)
  const primary = active[0]?.tunnel ?? node.tunnel
  return tunnelConfigBadges(primary)
}

export function nodeMatchesProtocol(node: Node, proto: string): boolean {
  const target = proto.trim().toLowerCase()
  if (!target) return true
  if (!nodeHasInbound(node)) return false
  const entries = effectiveServerTunnels(node).filter((e) => e.enabled)
  return entries.some((entry) => {
    const t = entry.tunnel
    if (!t) return false
    const protocol = resolveTunnelProtocol(t)
    const hasReality = Boolean(t.reality && Object.values(t.reality).some(Boolean))
    const hasXhttp = Boolean(t.xhttp?.path)
    if (target === 'tsubasa') return protocol === 'tsubasa'
    if (target === 'hysteria2') return protocol === 'hysteria2'
    if (target === 'vless') return protocol === 'vless'
    if (target === 'reality') return protocol === 'vless' && hasReality
    if (target === 'xhttp') return protocol === 'vless' && hasXhttp
    if (target === 'tls') {
      if (protocol === 'hysteria2') return true
      if (protocol === 'tsubasa') return false
      if (hasReality) return false
      return t.transport_security === 'tls' || Boolean(t.xhttp?.tls)
    }
    return tunnelConfigBadges(t).some((b) => b.text.toLowerCase().includes(target))
  })
}

export function visualTextUnits(text: string): number {
  let units = 0
  for (const ch of text) {
    const cp = ch.codePointAt(0) ?? 0
    units += cp > 0x2e7f ? 1.9 : 1
  }
  return units
}

export function truncateVisualText(text: string, maxUnits: number): string {
  if (maxUnits <= 1 || visualTextUnits(text) <= maxUnits) return text
  let units = 0
  let out = ''
  const budget = Math.max(1, maxUnits - 1.2)
  for (const ch of text) {
    const cp = ch.codePointAt(0) ?? 0
    const w = cp > 0x2e7f ? 1.9 : 1
    if (units + w > budget && out.length > 0) break
    out += ch
    units += w
  }
  return `${out}…`
}

export function tunnelConfigSummaryText(t?: TunnelConfig): string {
  const protocol = resolveTunnelProtocol(t)
  const enc = protocol === 'vless' ? t?.decryption : ''
  const additive = enc && enc !== 'none' ? ' + Encryption' : ''
  if (protocol === 'tsubasa') {
    const look = tsubasaLook(t)
    const range = tsubasaPortRangeText(t)
    const fec = t?.tsubasa?.fec !== false ? ' · FEC' : ''
    const detail =
      look === 'quic'
        ? `QUIC${t?.tsubasa?.look_domain ? ` (${t.tsubasa.look_domain})` : ''}`
        : `Obfs${t?.tsubasa?.obfs_prefix === 'tls' ? ' (TLS)' : ''}`
    return `Tsubasa / ${detail} · UDP${range ? ` ${range}` : ''}${fec}`
  }
  if (protocol === 'hysteria2') return 'Hysteria2 / QUIC + TLS'
  if (t?.xhttp?.path) {
    return `VLESS / XHTTP · ${t.xhttp.mode || 'packet-up'} · 连接 ${t.xhttp.tls ? 'HTTPS' : 'HTTP'} · 回源 ${t.transport_security === 'tls' ? 'HTTPS' : 'HTTP'}${additive}`
  }
  if (t?.reality && Object.values(t.reality).some(Boolean)) {
    return `VLESS / TCP · REALITY${t.flow ? ` · ${t.flow}` : ''}${additive}`
  }
  if (t?.transport_security === 'plain') return 'VLESS / TCP · Encryption'
  if (t?.transport_security === 'tls') return `VLESS / TCP · TLS${t.flow ? ` · ${t.flow}` : ''}${additive}`
  return '未配置安全模式'
}

export function tunnelSummaryText(node: Node): string {
  if (!nodeHasInbound(node)) return '纯出站'
  const active = effectiveServerTunnels(node).filter((e) => e.enabled)
  if (active.length > 1) {
    return active
      .map((e) => `${e.name?.trim() ? `${e.name.trim()}: ` : ''}${tunnelConfigSummaryText(e.tunnel)}`)
      .join(' | ')
  }
  return tunnelConfigSummaryText(active[0]?.tunnel ?? node.tunnel)
}

export function attentionReasons(node: Node, now = serverNowMs()): string[] {
  if (node.revoked || node.disabled) return []
  if (isOfflineNode(node)) {
    const exported = node.exported_revision || 0
    if (node.desired_revision > 0 && exported === 0) return ['配置待导出']
    if (node.desired_revision > 0 && exported < node.desired_revision) return ['配置变更需重导出']
    return []
  }
  const reasons: string[] = []
  if (node.error) reasons.push('应用失败')
  if (node.applied_revision !== node.desired_revision) reasons.push('配置待应用')
  if (!heartbeatOnline(node, now)) {
    if (!node.last_seen) reasons.push('尚未上报心跳')
    else if (now / 1000 - node.last_seen < -CLOCK_SKEW_TOLERANCE_SEC) reasons.push('节点时间戳异常')
    else reasons.push('心跳超过 90 秒')
  }
  return reasons
}

export function nodeSeenSummary(node: Node, now = serverNowMs(), relative = true): string {
  if (isOfflineNode(node)) {
    const exported = node.exported_revision || 0
    return exported > 0 ? `脱机免心跳 · 已导出 r${exported}` : '脱机免心跳 · 待导出'
  }
  return seenText(node.last_seen, now, relative)
}

export function needsAttention(node: Node, now = serverNowMs()): boolean {
  return attentionReasons(node, now).length > 0
}

export function seenText(unix: number, now = serverNowMs(), relative = true): string {
  if (!unix) return '尚未上报'
  const abs = formatTime(unix * 1000)
  if (!relative) return abs
  const delta = Math.round(now / 1000 - unix)
  if (delta < -CLOCK_SKEW_TOLERANCE_SEC) return `${abs}（时间戳超前 ${-delta} 秒）`
  if (delta < 90) return `${Math.max(delta, 0)} 秒前`
  const minutes = Math.floor(delta / 60)
  if (minutes < 120) return `${minutes} 分钟前`
  const hours = Math.floor(minutes / 60)
  if (hours < 48) return `${hours} 小时前`
  return abs
}

export function relativeAge(unix: number, now = serverNowMs()): string {
  if (!unix) return '—'
  const delta = Math.max(0, Math.round(now / 1000 - unix))
  if (delta < 60) return `${delta} 秒前`
  const minutes = Math.floor(delta / 60)
  if (minutes < 60) return `${minutes} 分钟前`
  const hours = Math.floor(minutes / 60)
  if (hours < 24) return `${hours} 小时前`
  return `${Math.floor(hours / 24)} 天前`
}

export function looksLikeIP(value: string): boolean {
  return normalizedIP(value) !== null
}

function normalizedIP(value: string): string | null {
  const raw = value.trim().toLowerCase()
  const input = raw.startsWith('[') && raw.endsWith(']') ? raw.slice(1, -1) : raw
  if (raw.startsWith('[') && !input.includes(':')) return null
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(input)) {
    const octets = input.split('.').map(Number)
    return octets.every((n) => n >= 0 && n <= 255) ? octets.join('.') : null
  }
  if (!input.includes(':') || !/^[0-9a-f:.]+$/.test(input)) return null
  const parts = input.split('::')
  if (parts.length > 2) return null
  const expand = (side: string) =>
    side
      ? side.split(':').flatMap((part) => {
          if (!part.includes('.')) return [part]
          const bytes = part.split('.').map(Number)
          return bytes.length === 4 && bytes.every((byte) => byte >= 0 && byte <= 255)
            ? [((bytes[0] << 8) | bytes[1]).toString(16), ((bytes[2] << 8) | bytes[3]).toString(16)]
            : ['invalid']
        })
      : []
  const left = expand(parts[0])
  const right = expand(parts[1] || '')
  const missing = 8 - left.length - right.length
  if ((parts.length === 2 ? missing < 1 : missing !== 0) || [...left, ...right].some((part) => !/^[0-9a-f]{1,4}$/.test(part))) {
    return null
  }
  return [...left, ...Array(missing).fill('0'), ...right].map((part) => part.padStart(4, '0')).join(':')
}

export function listenOverlap(a: string, b: string): boolean {
  const first = normalizedIP(a)
  const second = normalizedIP(b)
  if (!first || !second) return false
  if (first === second) return true
  const isV6Wild = (value: string) => value === '0000:0000:0000:0000:0000:0000:0000:0000'
  const isV4 = (value: string) => value.includes('.')
  // `::` binds dual-stack (IPv4 + IPv6) and overlaps both families;
  // `0.0.0.0` overlaps all IPv4 addresses while coexisting with unicast IPv6 (`IPV6_V6ONLY=true`).
  if (isV6Wild(first) || isV6Wild(second)) return true
  if ((first === '0.0.0.0' && isV4(second)) || (second === '0.0.0.0' && isV4(first))) return true
  return false
}

function isPublicIpv4(raw: string): boolean {
  const clean = normalizedIP(raw)
  if (!clean || !clean.includes('.')) return false
  const [a, b] = clean.split('.').map(Number)
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false
  if (a === 100 && b >= 64 && b <= 127) return false
  if (a === 169 && b === 254) return false
  if (a === 172 && b >= 16 && b <= 31) return false
  if (a === 192 && b === 168) return false
  return true
}

function isPublicIpv6(raw: string): boolean {
  const clean = normalizedIP(raw)
  if (!clean || !clean.includes(':')) return false
  if (
    clean === '0000:0000:0000:0000:0000:0000:0000:0000' ||
    clean === '0000:0000:0000:0000:0000:0000:0000:0001'
  ) {
    return false
  }
  const firstWord = parseInt(clean.slice(0, 4), 16)
  // fc00::/7 (ULA), fe80::/10 (link-local), ff00::/8 (multicast)
  if ((firstWord & 0xfe00) === 0xfc00) return false
  if ((firstWord & 0xffc0) === 0xfe80) return false
  if ((firstWord & 0xff00) === 0xff00) return false
  return true
}

export function effectiveNodeIps(node: Node): { ipv4?: string; ipv6?: string } {
  const telem = node.telemetry
  const factV4Raw = stripIpBrackets(telem?.facts?.ipv4 || '')
  const exitV4Raw = stripIpBrackets(telem?.exit_ipv4 || '')
  const factV4 = factV4Raw && looksLikeIP(factV4Raw) && !factV4Raw.includes(':') ? factV4Raw : ''
  const exitV4 = exitV4Raw && looksLikeIP(exitV4Raw) && !exitV4Raw.includes(':') ? exitV4Raw : ''

  const factV6Raw = stripIpBrackets(telem?.facts?.ipv6 || '')
  const exitV6Raw = stripIpBrackets(telem?.exit_ipv6 || '')
  const factV6 = factV6Raw && looksLikeIP(factV6Raw) && factV6Raw.includes(':') ? factV6Raw : ''
  const exitV6 = exitV6Raw && looksLikeIP(exitV6Raw) && exitV6Raw.includes(':') ? exitV6Raw : ''

  const out: { ipv4?: string; ipv6?: string } = {}
  if (factV4 && isPublicIpv4(factV4)) out.ipv4 = factV4
  else if (exitV4 && isPublicIpv4(exitV4)) out.ipv4 = exitV4
  else if (factV4) out.ipv4 = factV4
  else if (exitV4) out.ipv4 = exitV4

  if (factV6 && isPublicIpv6(factV6)) out.ipv6 = factV6
  else if (exitV6 && isPublicIpv6(exitV6)) out.ipv6 = exitV6
  else if (factV6) out.ipv6 = factV6
  else if (exitV6) out.ipv6 = exitV6

  return out
}

export function isLoopbackHost(raw: string): boolean {
  const clean = stripIpBrackets(raw || '').trim().toLowerCase()
  if (!clean) return false
  if (clean === 'localhost' || clean.endsWith('.localhost')) return true
  const ip = normalizedIP(clean)
  if (!ip) return false
  if (ip.includes('.')) return ip.startsWith('127.')
  return ip === '0000:0000:0000:0000:0000:0000:0000:0001'
}

export function detectedPublicHost(node?: Node | null): string {
  if (!node) return ''
  const { ipv4, ipv6 } = effectiveNodeIps(node)
  if (ipv4 && isPublicIpv4(ipv4)) return ipv4
  if (ipv6 && isPublicIpv6(ipv6)) return ipv6
  return ''
}

export function applyNodeTelemetryPatch(prev: Node[], payload: unknown): Node[] {
  if (!payload || typeof payload !== 'object') return prev
  const { node_id, telemetry } = payload as { node_id?: unknown; telemetry?: NodeTelemetry | null }
  if (typeof node_id !== 'string' || !node_id || !telemetry || typeof telemetry !== 'object') return prev
  const idx = prev.findIndex((n) => n.id === node_id)
  if (idx === -1) return prev
  const cur = prev[idx]
  if (cur.revoked || isOfflineNode(cur)) return prev
  const mergedTelemetry: NodeTelemetry = {
    ...cur.telemetry,
    ...telemetry,
    facts: telemetry.facts ?? cur.telemetry?.facts,
    metrics: telemetry.metrics ?? cur.telemetry?.metrics,
    exit_ipv4: telemetry.exit_ipv4 || cur.telemetry?.exit_ipv4,
    exit_ipv6: telemetry.exit_ipv6 || cur.telemetry?.exit_ipv6,
  }
  const updatedAt =
    typeof telemetry.updated_at === 'number' && Number.isFinite(telemetry.updated_at) ? telemetry.updated_at : 0
  const nextLastSeen = updatedAt > cur.last_seen ? updatedAt : cur.last_seen
  const next = [...prev]
  next[idx] = {
    ...cur,
    telemetry: mergedTelemetry,
    last_seen: nextLastSeen,
  }
  return next
}

function validHost(value: string, allowName: boolean): boolean {
  const host = stripIpBrackets(value)
  if (!host || host.length > 253 || /[\s/\\@]/.test(host) || host.includes('://')) return false
  if (looksLikeIP(host)) return true
  return allowName && !host.includes(':') && !host.includes('[') && !host.includes(']')
}

function portNumber(value: string): number | null {
  if (!/^\d+$/.test(value)) return null
  const port = Number(value)
  return port >= 1 && port <= 65535 ? port : null
}

export const PEM_MAX_BYTES = 64 * 1024

export function validatePEM(value: string, kind: 'cert' | 'key' | 'ca'): string | null {
  const label = { cert: '证书', key: '私钥', ca: 'CA' }[kind]
  if (new TextEncoder().encode(value).length > PEM_MAX_BYTES) return `${label}不能超过 64 KiB。`
  const text = value.trim()
  if (!text) return null
  const pattern = /-----BEGIN (CERTIFICATE|PRIVATE KEY|RSA PRIVATE KEY|EC PRIVATE KEY)-----\s+([A-Za-z0-9+/=\s]+?)\s+-----END \1-----/g
  const blocks = [...text.matchAll(pattern)]
  const complete = blocks.length > 0 && !text.replace(pattern, '').trim()
  const correctKind = blocks.every((block) => (kind === 'key' ? block[1] !== 'CERTIFICATE' : block[1] === 'CERTIFICATE'))
  if (!complete || !correctKind || (kind === 'key' && blocks.length !== 1)) {
    return `${label}需要完整 PEM（含 BEGIN / END）；私钥须未加密。`
  }
  return null
}

export function validateNode(input: {
  name: string
  role: string
  address: string
  port: string
  listen: string
  listenPort?: string
  protocol?: string
  transport: string
  security: string
  cert: string
  key: string
  ca: string
}): string | null {
  const name = input.name.trim()
  if (!name || name.length > 128) return '节点名称需要 1 到 128 个字符。'
  if (input.role !== 'server' && input.role !== 'client' && input.role !== 'peer') {
    return '角色只能是对等节点、公网网关或内网节点。'
  }
  if (input.role === 'client') return null
  if (!validHost(input.address, true)) return '连接地址须为域名或 IP，不要带协议和端口。'
  if (portNumber(input.port) === null) return '客户端接入端口须在 1 到 65535 之间。'
  if (input.listen.trim() && !looksLikeIP(input.listen.trim())) {
    return '隧道监听地址必须是 IP，例如 0.0.0.0、127.0.0.1 或 ::。'
  }
  if (portNumber(input.listenPort || '') === null) return '本地监听端口须在 1 到 65535 之间。'
  const protocol = input.protocol || (input.transport === 'hysteria2' ? 'hysteria2' : 'vless')
  if (protocol === 'tsubasa') return null
  const tls = protocol === 'hysteria2' || input.transport === 'hysteria2' || input.security === 'tls'
  if (protocol === 'hysteria2' && ((input.transport !== 'quic' && input.transport !== 'hysteria2') || input.security !== 'tls')) {
    return 'Hysteria2 只能使用 QUIC 和 TLS。'
  }
  if (protocol === 'hysteria2' && input.transport === 'xhttp') return 'Hysteria2 不支持 XHTTP。'
  if (protocol === 'hysteria2' && input.security === 'reality') return 'Hysteria2 不支持 REALITY。'
  if (tls) {
    if (!input.cert.trim() || !input.key.trim()) return 'TLS / Hysteria2 需要完整的证书和私钥 PEM。'
    for (const kind of ['cert', 'key'] as const) {
      const problem = validatePEM(input[kind], kind)
      if (problem) return problem
    }
    const caProblem = validatePEM(input.ca, 'ca')
    if (caProblem) return caProblem
  }
  return null
}

export function validateMapping(
  input: {
    name: string
    serverId: string
    clientId: string
    tunnelId?: string
    connectEndpointId?: string
    bandwidthLimit?: string
    pool: number
    listenHost: string
    listenPort: string
    targetHost: string
    targetPort: string
    network?: string
    enabled?: boolean
  },
  nodes: Node[],
  mappings: Mapping[],
  selfId = '',
): string | null {
  const name = input.name.trim()
  if (!name || name.length > 128) return '映射名称需要 1 到 128 个字符。'
  const limit = String(input.bandwidthLimit ?? '').trim()
  if (limit) {
    if (
      !/^[0-9]+(?:\.[0-9]{1,6})?$/.test(limit) ||
      !Number.isFinite(Number(limit)) ||
      Number(limit) > 100000 ||
      (Number(limit) > 0 && Number(limit) < 0.001)
    ) {
      return '带宽上限需为 0 或 0.001 到 100000 的数字，最多六位小数。'
    }
  }
  const net = (input.network || 'tcp').toLowerCase()
  if (net !== 'tcp' && net !== 'udp') return '网络协议只能是 TCP 或 UDP。'
  const server = nodes.find((node) => node.id === input.serverId && nodeHasInbound(node) && !node.revoked)
  const client = nodes.find(
    (node) => node.id === input.clientId && (node.role === 'client' || node.role === 'peer') && !node.revoked,
  )
  if (!server || !client) return '请选择可用的服务端和客户端。'
  const allEntries = effectiveServerTunnels(server)
  const selectedEntry = input.tunnelId
    ? allEntries.find((e) => e.id === input.tunnelId && e.enabled)
    : allEntries.find((e) => e.enabled)
  if (!selectedEntry) {
    return '所选转发协议入口已停用或不存在，请重新选择。'
  }
  const candidates = tunnelEntryEndpoints(server, selectedEntry)
  if (!candidates.some((candidate) => candidate.enabled)) {
    return '所选协议入口没有启用的客户端连接地址，请先编辑服务端。'
  }
  if (input.connectEndpointId && !candidates.some((candidate) => candidate.enabled && candidate.id === input.connectEndpointId)) {
    return '所选连接地址已停用、删除或不属于此协议入口，请重新选择。'
  }
  if (!Number.isInteger(input.pool) || input.pool < 1 || input.pool > 32) return 'Pool 范围为 1–32。'
  if (!looksLikeIP(input.listenHost.trim())) return '公网监听地址必须是 IP。0.0.0.0 表示全部 IPv4，:: 表示双栈全部 IPv4/IPv6 接口。'
  const listenPort = portNumber(input.listenPort)
  const targetPort = portNumber(input.targetPort)
  if (listenPort === null || targetPort === null) return '端口须在 1 到 65535 之间。'
  if (!validHost(input.targetHost, true)) return '内网目标须为节点可访问的域名或 IP，不要带协议和端口。'
  const mappingHost = input.listenHost.trim()
  for (const entry of allEntries) {
    if (!entry.enabled || !entry.tunnel?.listen_port) continue
    const tunnelNet = tunnelConfigNet(entry.tunnel)
    const tunnelHost = entry.tunnel.listen_host?.trim() || '127.0.0.1'
    const tunnelPort = entry.tunnel.listen_port
    const tunnelEnd = resolveTunnelProtocol(entry.tunnel) === 'tsubasa' ? tunnelPort + tsubasaPortCount(entry.tunnel) - 1 : tunnelPort
    if (net === tunnelNet && listenPort >= tunnelPort && listenPort <= tunnelEnd && listenOverlap(mappingHost, tunnelHost)) {
      return '监听地址与服务端本地隧道监听冲突。'
    }
  }
  if (input.enabled === false) return null
  const clash = mappings.find((mapping) => {
    if (!mapping.enabled || mapping.id === selfId || mapping.listen_port !== listenPort) return false
    const mappingNet = (mapping.network || 'tcp').toLowerCase()
    if (mappingNet !== net) return false
    if (mapping.server_id !== input.serverId) return false
    return listenOverlap(mapping.listen_host, mappingHost)
  })
  if (clash) return `与已启用的「${clash.name}」在同一网关和端口上重叠。`
  return null
}

export interface PeerHopDraftInput {
  nextNodeId?: string
  next_node_id?: string
  dialMode?: 'auto' | 'forward' | 'reverse' | ''
  dial_mode?: 'auto' | 'forward' | 'reverse' | ''
  tunnelId?: string
  tunnel_id?: string
  connectEndpointId?: string
  connect_endpoint_id?: string
}

export interface PeerMappingDraftInput {
  name: string
  ingressNodeId?: string
  ingress_node_id?: string
  serverId?: string
  egressNodeId?: string
  egress_node_id?: string
  clientId?: string
  hops?: PeerHopDraftInput[]
  tunnelId?: string
  connectEndpointId?: string
  bandwidthLimit?: string
  pool?: number
  listenHost: string
  listenPort: string | number
  targetHost: string
  targetPort: string | number
  network?: string
  enabled?: boolean
}

export interface ResolvedHopInfo {
  ok: true
  direction: 'forward' | 'reverse'
  listenerNode: Node
  dialerNode: Node
  tunnelEntry: TunnelEntry
  endpoints: ConnectEndpoint[]
}

export interface FailedHopInfo {
  ok: false
  error: string
}

function pickActiveTunnelEntry(
  node: Node,
  tunnelId: string,
): { entry: TunnelEntry | null; hasAnyInbound: boolean } {
  if (!nodeHasInbound(node)) return { entry: null, hasAnyInbound: false }
  const enabledEntries = effectiveServerTunnels(node).filter((e) => e.enabled)
  if (enabledEntries.length === 0) return { entry: null, hasAnyInbound: false }
  if (!tunnelId || (!node.tunnels?.length && tunnelId === 'primary')) {
    return { entry: enabledEntries[0], hasAnyInbound: true }
  }
  const matched = enabledEntries.find((e) => e.id === tunnelId) || null
  return { entry: matched, hasAnyInbound: true }
}

export function resolveHopDirection(
  fromNode: Node | undefined | null,
  toNode: Node | undefined | null,
  hop?: PeerHopDraftInput,
): ResolvedHopInfo | FailedHopInfo {
  if (!fromNode || fromNode.revoked || !toNode || toNode.revoked) {
    return { ok: false, error: '请选择路由链路上所有可用的对等节点。' }
  }
  const rawMode = (hop?.dialMode ?? hop?.dial_mode ?? 'auto').trim().toLowerCase() || 'auto'
  if (rawMode !== 'auto' && rawMode !== 'forward' && rawMode !== 'reverse') {
    return { ok: false, error: `不支持的拨号模式：${rawMode}` }
  }
  const tunnelId = (hop?.tunnelId ?? hop?.tunnel_id ?? '').trim()
  const endpointId = (hop?.connectEndpointId ?? hop?.connect_endpoint_id ?? '').trim()

  const checkListener = (
    direction: 'forward' | 'reverse',
    listener: Node,
    dialer: Node,
  ): ResolvedHopInfo | FailedHopInfo => {
    const { entry, hasAnyInbound } = pickActiveTunnelEntry(listener, tunnelId)
    if (!hasAnyInbound) {
      return {
        ok: false,
        error:
          direction === 'forward'
            ? `跳段「${fromNode.name} → ${toNode.name}」配置为正向拨号，但目标节点「${toNode.name}」未开启入站隧道监听。`
            : `跳段「${fromNode.name} → ${toNode.name}」配置为反向回连，但源节点「${fromNode.name}」未开启入站隧道监听。`,
      }
    }
    if (!entry) {
      return {
        ok: false,
        error: `跳段「${fromNode.name} → ${toNode.name}」所选转发协议入口已停用或不存在，请重新选择。`,
      }
    }
    const allEps = tunnelEntryEndpoints(listener, entry)
    const enabledEps = allEps.filter((ep) => ep.enabled)
    if (enabledEps.length === 0) {
      return {
        ok: false,
        error: `节点「${listener.name}」所选协议入口没有启用的连接地址，请先编辑该节点。`,
      }
    }
    if (endpointId && !enabledEps.some((ep) => ep.id === endpointId)) {
      return {
        ok: false,
        error: `跳段「${fromNode.name} → ${toNode.name}」所选连接地址已停用或不存在，请重新选择。`,
      }
    }
    return {
      ok: true,
      direction,
      listenerNode: listener,
      dialerNode: dialer,
      tunnelEntry: entry,
      endpoints: enabledEps,
    }
  }

  if (rawMode === 'forward') {
    return checkListener('forward', toNode, fromNode)
  }
  if (rawMode === 'reverse') {
    return checkListener('reverse', fromNode, toNode)
  }

  const toHas = nodeHasInbound(toNode)
  const fromHas = nodeHasInbound(fromNode)
  if (!toHas && !fromHas) {
    return {
      ok: false,
      error: `纯出站节点「${fromNode.name}」与「${toNode.name}」两端均未开启入站隧道监听，无法直接建连；请在中间添加含入站监听的中转节点，或为其中一端开启入站监听。`,
    }
  }
  if (toHas && !fromHas) {
    return checkListener('forward', toNode, fromNode)
  }
  if (!toHas && fromHas) {
    return checkListener('reverse', fromNode, toNode)
  }
  const forwardTry = checkListener('forward', toNode, fromNode)
  if (forwardTry.ok) return forwardTry
  const reverseTry = checkListener('reverse', fromNode, toNode)
  if (reverseTry.ok) return reverseTry
  return forwardTry
}

export function validatePeerMapping(
  draft: PeerMappingDraftInput,
  nodes: Node[],
  mappings: Mapping[],
  editingId = '',
): string | null {
  const name = (draft.name || '').trim()
  if (!name || name.length > 128) return '映射名称需要 1 到 128 个字符。'
  const limit = String(draft.bandwidthLimit ?? '').trim()
  if (limit) {
    if (
      !/^[0-9]+(?:\.[0-9]{1,6})?$/.test(limit) ||
      !Number.isFinite(Number(limit)) ||
      Number(limit) > 100000 ||
      (Number(limit) > 0 && Number(limit) < 0.001)
    ) {
      return '带宽上限需为 0 或 0.001 到 100000 的数字，最多六位小数。'
    }
  }
  const net = (draft.network || 'tcp').toLowerCase()
  if (net !== 'tcp' && net !== 'udp') return '网络协议只能是 TCP 或 UDP。'

  const ingressId = (draft.ingressNodeId ?? draft.ingress_node_id ?? draft.serverId ?? '').trim()
  const explicitEgressId = (draft.egressNodeId ?? draft.egress_node_id ?? draft.clientId ?? '').trim()
  if (!ingressId) return '请选择入口节点。'

  const ingressNode = nodes.find((n) => n.id === ingressId && !n.revoked)
  if (!ingressNode) return '请选择可用的入口节点。'

  const rawHops: PeerHopDraftInput[] =
    draft.hops && draft.hops.length > 0
      ? draft.hops
      : explicitEgressId
        ? [
            {
              nextNodeId: explicitEgressId,
              dialMode: 'auto',
              tunnelId: draft.tunnelId,
              connectEndpointId: draft.connectEndpointId,
            },
          ]
        : []

  if (rawHops.length === 0) return '请至少选择一个出口节点。'
  if (rawHops.length > MAX_ROUTE_HOPS) {
    return `路由跳数不能超过 ${MAX_ROUTE_HOPS} 跳（最多 3 个中转节点）。`
  }

  const visited = new Set<string>([ingressId])
  let prevNode = ingressNode
  for (let idx = 0; idx < rawHops.length; idx++) {
    const h = rawHops[idx]
    const nextId = (h.nextNodeId ?? h.next_node_id ?? '').trim()
    if (!nextId) return `请选择第 ${idx + 1} 跳的目标节点。`
    if (visited.has(nextId)) {
      const dupName = nodeName(nodes, nextId)
      return `路由链路存在环路或重复节点「${dupName}」，请确保入口、中转与出口节点互不相同。`
    }
    visited.add(nextId)
    const nextNode = nodes.find((n) => n.id === nextId && !n.revoked)
    if (!nextNode) return `第 ${idx + 1} 跳节点不存在或已吊销。`

    const resolved = resolveHopDirection(prevNode, nextNode, h)
    if (!resolved.ok) return resolved.error
    prevNode = nextNode
  }

  const lastHopId = (rawHops[rawHops.length - 1].nextNodeId ?? rawHops[rawHops.length - 1].next_node_id ?? '').trim()
  if (explicitEgressId && lastHopId !== explicitEgressId) {
    return '最后一跳节点必须与出口节点一致。'
  }

  const pool = draft.pool ?? 1
  if (!Number.isInteger(pool) || pool < 1 || pool > 32) return 'Pool 范围为 1–32。'
  if (!looksLikeIP(String(draft.listenHost || '').trim())) {
    return '监听地址必须是 IP。0.0.0.0 表示全部 IPv4，:: 表示双栈全部 IPv4/IPv6 接口。'
  }
  const listenPort = portNumber(String(draft.listenPort ?? ''))
  const targetPort = portNumber(String(draft.targetPort ?? ''))
  if (listenPort === null || targetPort === null) return '端口须在 1 到 65535 之间。'
  if (!validHost(String(draft.targetHost || ''), true)) {
    return '转发目标须为出口节点可访问的域名或 IP，不要带协议和端口。'
  }

  const mappingHost = String(draft.listenHost || '').trim()
  if (nodeHasInbound(ingressNode)) {
    for (const entry of effectiveServerTunnels(ingressNode)) {
      if (!entry.enabled || !entry.tunnel?.listen_port) continue
      const tunnelNet = tunnelConfigNet(entry.tunnel)
      const tunnelHost = entry.tunnel.listen_host?.trim() || '127.0.0.1'
      const tunnelPort = entry.tunnel.listen_port
      const tunnelEnd =
        resolveTunnelProtocol(entry.tunnel) === 'tsubasa'
          ? tunnelPort + tsubasaPortCount(entry.tunnel) - 1
          : tunnelPort
      if (
        net === tunnelNet &&
        listenPort >= tunnelPort &&
        listenPort <= tunnelEnd &&
        listenOverlap(mappingHost, tunnelHost)
      ) {
        return '入口监听地址与该节点本地隧道监听冲突。'
      }
    }
  }

  if (draft.enabled === false) return null
  const clash = mappings.find((mapping) => {
    if (!mapping.enabled || mapping.id === editingId || mapping.listen_port !== listenPort) return false
    const mappingNet = (mapping.network || 'tcp').toLowerCase()
    if (mappingNet !== net) return false
    if (effectiveIngressId(mapping) !== ingressId) return false
    return listenOverlap(mapping.listen_host, mappingHost)
  })
  if (clash) return `与已启用的「${clash.name}」在同一入口节点和端口上重叠。`
  return null
}

function legacyExecCopy(value: string): boolean {
  if (typeof document === 'undefined' || !document.body) return false
  const prevFocus = (document.activeElement as HTMLElement | null) ?? null
  const host = (prevFocus?.closest?.('[role="dialog"]') as HTMLElement | null) || document.body
  const ta = document.createElement('textarea')
  ta.value = value
  ta.setAttribute('readonly', '')
  ta.setAttribute('aria-hidden', 'true')
  ta.tabIndex = -1
  // Keep visible to WebKit layout (not display:none) with font-size 16px to prevent iOS zoom.
  ta.style.cssText =
    'position:fixed;top:0;left:0;width:2em;height:2em;padding:0;border:0;outline:none;box-shadow:none;background:transparent;color:transparent;opacity:0;font-size:16px;pointer-events:none;z-index:-1;'
  host.appendChild(ta)
  let ok = false
  try {
    ta.focus({ preventScroll: true })
    ta.select()
    ta.setSelectionRange(0, value.length)
    ok = typeof document.execCommand === 'function' && document.execCommand('copy')
  } catch {
    ok = false
  } finally {
    ta.remove()
    try {
      globalThis.getSelection?.()?.removeAllRanges?.()
    } catch { /* ignore */ }
    try {
      prevFocus?.focus?.({ preventScroll: true })
    } catch { /* ignore */ }
  }
  return ok
}

export async function copyText(value: string): Promise<void> {
  // Execute synchronous copy immediately inside the raw touch/click gesture before any
  // Promise boundary can expire transient user activation in iOS WKWebView / Brave / HTTP.
  const syncOk = legacyExecCopy(value)

  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(value)
      return
    } catch {
      if (syncOk) return
    }
  }

  if (syncOk) return
  throw new Error('无法写入剪贴板，请长按文本手动复制。')
}

export function logLevelTone(level: string): Tone {
  switch (level) {
    case 'ERROR':
      return 'bad'
    case 'WARN':
      return 'warn'
    default:
      return 'good'
  }
}

// Spec 7.6: Preserve file extension when truncating long filenames (e.g. "2025年度财务报告-最终版...pdf").
export function truncateFileName(name: string, maxStem = 16): string {
  const trimmed = (name || '').trim()
  if (!trimmed) return ''
  const dotIndex = trimmed.lastIndexOf('.')
  if (dotIndex <= 0 || dotIndex === trimmed.length - 1) {
    return trimmed.length > maxStem + 4 ? `${trimmed.slice(0, maxStem)}...` : trimmed
  }
  const stem = trimmed.slice(0, dotIndex)
  const ext = trimmed.slice(dotIndex + 1)
  if (stem.length <= maxStem) return trimmed
  return `${stem.slice(0, maxStem)}...${ext}`
}

// Spec 7.1: Block Enter while IME is composing or within 500ms after compositionend (Safari quirk).
export function isImeComposingEnter(
  event: { key: string; isComposing?: boolean; keyCode?: number },
  lastCompositionEndAt = 0,
  now = Date.now(),
): boolean {
  if (event.key !== 'Enter') return false
  if (event.isComposing || event.keyCode === 229) return true
  return lastCompositionEndAt > 0 && now - lastCompositionEndAt < 500
}

// Spec 4.4: Lightweight tactile feedback on supported mobile platforms without throwing on desktop.
export function triggerHaptic(durationMs = 12): void {
  try {
    if (typeof globalThis.navigator !== 'undefined' && typeof globalThis.navigator.vibrate === 'function') {
      globalThis.navigator.vibrate(durationMs)
    }
  } catch { /* ignore */ }
}

// Guard clickable table rows so dragging to select/copy an IP or ID never hijacks into opening a modal.
export function hasActiveTextSelection(): boolean {
  try {
    return Boolean(globalThis.window?.getSelection?.()?.toString().trim())
  } catch {
    return false
  }
}
