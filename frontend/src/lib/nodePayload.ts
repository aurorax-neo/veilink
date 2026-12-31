import { detectedPublicHost, listenOverlap, looksLikeIP, nodeHasInbound, stripIpBrackets, validateNode, validatePEM } from '../format'
import type { ConnectEndpoint, Node, NodeRole, TsubasaConfig, TunnelConfig, TunnelEntry, XhttpConfig } from '../types'

export const MAX_SERVER_TUNNELS = 8

export type MetaPlacement = 'path' | 'query' | 'header' | 'cookie'
export type PaddingPlacement = 'query_in_header' | 'query' | 'header' | 'cookie'
export type XhttpMode = 'packet-up' | 'stream-up' | 'stream-one' | 'auto'

export interface NodeDraft {
  id: string
  name: string
  mode: 'online' | 'offline'
  address: string
  port: string
  listenPort: string
  protocol: 'vless' | 'hysteria2' | 'tsubasa'
  transport: 'tcp' | 'xhttp' | 'quic'
  security: 'tls' | 'reality' | 'encryption'
  flow: string
  enc: string
  cert: string
  key: string
  ca: string
  listen: string
  dest: string
  privateKey: string
  shortIDs: string
  names: string
  password: string
  tsubasaPassword?: string
  tsubasaLook: 'quic' | 'obfs'
  tsubasaObfsPrefix: 'plain' | 'tls'
  tsubasaLookDomain: string
  tsubasaFallbackSite: string
  tsubasaPortCount: number
  tsubasaPaths: number
  tsubasaFec: boolean
  tsubasaMaxRate: string
  spiderX: string
  spiderY: string
  mldsa65Verify: string
  mldsa65Seed: string
  xhttpPath: string
  xhttpDownloadEndpoint: string
  xhttpHost: string
  xhttpHeaders: string
  xhttpMode: XhttpMode
  xhttpVersion: '' | '1.1' | '2' | '3'
  xhttpTLS: boolean
  xhttpPostBytes: number
  xhttpPostBytesMax: number
  xhttpPostInterval: number
  xhttpPostIntervalMax: number
  xhttpMaxBufferedPosts: number
  xhttpMaxConcurrentPosts: number
  xhttpDataPlacement: 'body' | 'header' | 'cookie'
  xhttpDataKey: string
  xhttpChunkSize: number
  xhttpMuxConcurrency: number
  xhttpMuxConnections: number
  xhttpMuxReuse: number
  xhttpMuxRequests: number
  xhttpMuxSeconds: number
  xhttpMuxKeepAlive: number
  xhttpTimeout: number
  xhttpPadding: number
  xhttpPaddingMax: number
  xhttpPaddingObfs: boolean
  xhttpPaddingPlacement: PaddingPlacement
  xhttpPaddingKey: string
  xhttpPaddingHeader: string
  xhttpPaddingMethod: 'repeat-x' | 'tokenish'
  xhttpNoGRPCHeader: boolean
  xhttpNoSSEHeader: boolean
  xhttpMaxHeaderBytes: number
  xhttpUplinkMethod: 'POST' | 'PUT' | 'OPTIONS'
  xhttpSessionPlacement: MetaPlacement
  xhttpSessionKey: string
  xhttpSeqPlacement: MetaPlacement
  xhttpSeqKey: string
  xhttpSessionTable: string
  xhttpSessionLength: number
  streamUpMin: number | ''
  streamUpMax: number | ''
}

export interface NodeGenOptions {
  mode: 'xorpub' | 'random'
  authentication: 'x25519' | 'mlkem768'
  ttl: number
}

export interface NodeMetaDraft {
  id: string
  name: string
  mode: 'online' | 'offline'
  address: string
  port: string
}

export interface TunnelDraftEntry {
  id: string
  name: string
  enabled: boolean
  endpointMode: 'inherit' | 'custom'
  customEndpoints: ConnectEndpoint[]
  options: NodeGenOptions
  originalTunnel: TunnelConfig
  config: NodeDraft
}

export function tunnelDraftNet(draft: Pick<NodeDraft, 'protocol' | 'transport' | 'xhttpVersion'>): 'tcp' | 'udp' {
  if (draft.protocol === 'hysteria2' || draft.protocol === 'tsubasa') return 'udp'
  if (draft.transport === 'xhttp' && draft.xhttpVersion === '3') return 'udp'
  return 'tcp'
}

export function tunnelDraftPortRange(
  draft: Pick<NodeDraft, 'protocol' | 'listenPort' | 'tsubasaPortCount'>,
): [number, number] {
  const port = Number(draft.listenPort)
  if (!Number.isInteger(port) || port < 1 || port > 65535) return [0, 0]
  if (draft.protocol === 'tsubasa') {
    const rawCount = Number(draft.tsubasaPortCount)
    const effCount = Number.isInteger(rawCount) && rawCount > 0 ? Math.min(16, rawCount) : 1
    return [port, port + effCount - 1]
  }
  return [port, port]
}

export function tunnelDraftShortProto(draft: Pick<NodeDraft, 'protocol' | 'transport' | 'security'>): string {
  if (draft.protocol === 'tsubasa') return 'Tsubasa'
  if (draft.protocol === 'hysteria2') return 'Hysteria2'
  if (draft.transport === 'xhttp') return 'XHTTP'
  if (draft.security === 'reality') return 'REALITY'
  if (draft.security === 'encryption') return 'Encryption'
  return 'VLESS+TLS'
}

export function tunnelDraftTabLabel(entry: TunnelDraftEntry, idx: number): string {
  const short = tunnelDraftShortProto(entry.config)
  const [start, end] = tunnelDraftPortRange(entry.config)
  const port = entry.config.listenPort.trim()
  const title = entry.name.trim() ? `${entry.name.trim()} (${short})` : `#${idx + 1} ${short}`
  if (start > 0 && end > start) return `${title} :${start}-${end}`
  return port ? `${title} :${port}` : title
}

export function effectiveXhttpMode(draft: Pick<NodeDraft, 'xhttpMode' | 'security' | 'xhttpDownloadEndpoint'>): 'packet-up' | 'stream-up' | 'stream-one' {
  if (draft.xhttpMode !== 'auto') return draft.xhttpMode
  if (draft.security === 'reality') return draft.xhttpDownloadEndpoint ? 'stream-up' : 'stream-one'
  return 'packet-up'
}

export function isFlowAllowed(draft: Pick<NodeDraft, 'protocol' | 'transport' | 'security'>): boolean {
  return draft.protocol === 'vless' && draft.transport === 'tcp' && (draft.security === 'tls' || draft.security === 'reality')
}

export function inferVlessOptions(dec?: string): { mode: 'xorpub' | 'random'; authentication: 'x25519' | 'mlkem768' } {
  const parts = (dec || '').trim().split('.')
  if (parts.length >= 4 && parts[0] === 'mlkem768x25519plus') {
    const mode = (['xorpub', 'random'].includes(parts[1]) ? parts[1] : 'random') as 'xorpub' | 'random'
    const authentication = parts[3] && parts[3].length > 50 ? 'mlkem768' : 'x25519'
    return { mode, authentication }
  }
  return { mode: 'random', authentication: 'x25519' }
}

export function inferCertTtlDays(pem?: string): number {
  const body = (pem || '').replace(/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s+/g, '')
  if (!body) return 30
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
  let bits = 0
  let value = 0
  let raw = ''
  for (let i = 0; i < body.length; i++) {
    const idx = alphabet.indexOf(body[i])
    if (idx < 0) continue
    value = (value << 6) | idx
    bits += 6
    if (bits >= 8) {
      bits -= 8
      raw += String.fromCharCode((value >>> bits) & 0xff)
    }
  }
  const toMs = (tag: number, str: string): number => {
    const full = tag === 0x17 ? `${Number(str.slice(0, 2)) >= 50 ? '19' : '20'}${str}` : str
    return Date.UTC(
      Number(full.slice(0, 4)),
      Number(full.slice(4, 6)) - 1,
      Number(full.slice(6, 8)),
      Number(full.slice(8, 10)),
      Number(full.slice(10, 12)),
      Number(full.slice(12, 14)),
    )
  }
  const match = raw.match(/([\x17\x18])[\x0d\x0f](\d{12,14}Z)([\x17\x18])[\x0d\x0f](\d{12,14}Z)/)
  if (!match) return 30
  const days = Math.round((toMs(match[3].charCodeAt(0), match[4]) - toMs(match[1].charCodeAt(0), match[2])) / 86_400_000)
  return days >= 1 && days <= 365 ? days : 30
}

// Strict tokenizer rejecting duplicate keys and disallowed header names.
export function parseXHTTPHeaders(text: string): Record<string, string> | undefined {
  if (!text.trim()) return undefined
  const fail = (message: string): never => {
    throw new Error(`XHTTP 请求头：${message}`)
  }
  if (new TextEncoder().encode(text).length > 2048) fail('JSON 对象不能超过 2048 字节。')
  let position = 0
  const space = () => {
    while (position < text.length && /[ \t\r\n]/.test(text[position])) position++
  }
  const stringToken = /"(?:\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4})|[^"\\\u0000-\u001f])*"/y
  const readString = (): string => {
    stringToken.lastIndex = position
    const match = stringToken.exec(text)
    if (!match) return fail('须为字符串键和字符串值的 JSON 对象。')
    position = stringToken.lastIndex
    return JSON.parse(match[0]) as string
  }
  space()
  if (text[position++] !== '{') fail('须为 JSON 对象。')
  const headers: Record<string, string> = Object.create(null)
  const seen = new Set<string>()
  space()
  if (text[position] === '}') {
    position++
    space()
    if (position !== text.length) fail('JSON 对象后不能有额外内容。')
    return undefined
  }
  while (position < text.length) {
    space()
    const name = readString()
    const lower = name.toLowerCase()
    if (name.length > 64 || !(/^(user-agent|accept-language)$/.test(lower) || /^x-custom-[a-z0-9-]+$/.test(lower))) {
      fail(`不允许请求头 ${name}。`)
    }
    if (seen.has(lower)) fail(`请求头 ${name} 重复。`)
    seen.add(lower)
    if (seen.size > 8) fail('最多 8 个字段。')
    space()
    if (text[position++] !== ':') fail('JSON 对象缺少冒号。')
    space()
    const value = readString()
    const bytes = new TextEncoder().encode(value).length
    if (
      bytes < 1 ||
      bytes > 256 ||
      value.trim() !== value ||
      /\p{Cc}/u.test(value) ||
      /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(value)
    ) {
      fail(`请求头 ${name} 的值无效。`)
    }
    const canonical = lower.replace(/(^|-)[a-z]/g, (part) => part.toUpperCase())
    headers[canonical] = value
    space()
    const delimiter = text[position++]
    if (delimiter === '}') {
      space()
      if (position !== text.length) fail('JSON 对象后不能有额外内容。')
      const sorted = Object.fromEntries(Object.entries(headers).sort(([a], [b]) => a.localeCompare(b)))
      if (new TextEncoder().encode(JSON.stringify(sorted)).length > 2048) fail('JSON 对象不能超过 2048 字节。')
      return sorted
    }
    if (delimiter !== ',') fail('JSON 对象格式无效。')
    space()
    if (text[position] === '}') fail('JSON 对象不能有尾随逗号。')
  }
  return fail('JSON 对象未闭合。')
}

function tunnelConfigToNodeDraft(
  t: TunnelConfig,
  meta: { id: string; name: string; mode: 'online' | 'offline'; address: string; port: number; isExistingNode: boolean },
): { draft: NodeDraft; options: NodeGenOptions } {
  const vlessOpts = inferVlessOptions(t.decryption)
  const options: NodeGenOptions = {
    mode: vlessOpts.mode,
    authentication: vlessOpts.authentication,
    ttl: inferCertTtlDays(t.cert_pem),
  }
  const listenPort = String(t.listen_port || meta.port || 443)
  const rawProto = (t.protocol || '').trim()
  const nextProtocol: 'vless' | 'hysteria2' | 'tsubasa' =
    rawProto === 'tsubasa'
      ? 'tsubasa'
      : rawProto === 'hysteria2'
        ? 'hysteria2'
        : rawProto
          ? 'vless'
          : t.hysteria2?.password?.trim()
            ? 'hysteria2'
            : t.tsubasa?.password?.trim()
              ? 'tsubasa'
              : 'vless'
  const nextTransport: 'tcp' | 'xhttp' | 'quic' =
    nextProtocol === 'hysteria2' || nextProtocol === 'tsubasa' ? 'quic' : t.xhttp?.path ? 'xhttp' : 'tcp'
  const nextSecurity: 'tls' | 'reality' | 'encryption' =
    nextProtocol === 'hysteria2' || nextProtocol === 'tsubasa'
      ? 'tls'
      : t.reality && Object.values(t.reality).some(Boolean)
        ? 'reality'
        : t.transport_security === 'plain'
          ? 'encryption'
          : 'tls'
  const tsubasaLook: 'quic' | 'obfs' =
    t.tsubasa?.look === 'quic' || (!t.tsubasa?.look && Boolean(t.tsubasa?.look_domain?.trim())) ? 'quic' : 'obfs'

  const draft: NodeDraft = {
    id: meta.id,
    name: meta.name,
    mode: meta.mode,
    address: meta.address,
    port: String(meta.port || 443),
    listenPort,
    protocol: nextProtocol,
    transport: nextTransport,
    security: nextSecurity,
    flow: isFlowAllowed({ protocol: nextProtocol, transport: nextTransport, security: nextSecurity }) ? t.flow || '' : '',
    enc: t.decryption || '',
    cert: t.cert_pem || '',
    key: t.key_pem || '',
    ca: t.ca_pem || '',
    listen: meta.isExistingNode ? t.listen_host || '' : '0.0.0.0',
    dest: t.reality?.dest || '',
    privateKey: t.reality?.private_key || '',
    shortIDs: t.reality?.short_ids || t.reality?.short_id || '',
    names: t.reality?.server_names || '',
    password: t.hysteria2?.password || '',
    tsubasaPassword:
      nextProtocol === 'tsubasa' || t.tsubasa?.password !== undefined || Boolean(t.hysteria2?.password)
        ? t.tsubasa?.password || ''
        : undefined,
    tsubasaLook,
    tsubasaObfsPrefix: t.tsubasa?.obfs_prefix === 'tls' ? 'tls' : 'plain',
    tsubasaLookDomain: t.tsubasa?.look_domain || '',
    tsubasaFallbackSite: t.tsubasa?.fallback_site || '',
    tsubasaPortCount: t.tsubasa?.port_count ? Math.min(16, Math.max(1, Math.trunc(t.tsubasa.port_count))) : 1,
    tsubasaPaths: t.tsubasa?.paths ? Math.min(16, Math.max(0, Math.trunc(t.tsubasa.paths))) : 0,
    tsubasaFec: t.tsubasa?.fec ?? true,
    tsubasaMaxRate: t.tsubasa?.max_rate || '',
    spiderX: t.reality?.spider_x || '',
    spiderY: t.reality?.spider_y || '',
    mldsa65Verify: t.reality?.mldsa65_verify || '',
    mldsa65Seed: t.reality?.mldsa65_seed || '',
    xhttpPath: t.xhttp?.path || '/veilink/',
    xhttpDownloadEndpoint: t.xhttp?.download_endpoint_id || '',
    xhttpHost: t.xhttp?.host || '',
    xhttpHeaders: t.xhttp?.headers
      ? typeof t.xhttp.headers === 'string'
        ? t.xhttp.headers
        : JSON.stringify(t.xhttp.headers)
      : '',
    xhttpMode: t.xhttp?.mode || 'packet-up',
    xhttpVersion: t.xhttp?.http_version || '',
    xhttpTLS: t.xhttp?.tls ?? nextSecurity !== 'reality',
    xhttpPostBytes: t.xhttp?.max_each_post_bytes || 32768,
    xhttpPostBytesMax: t.xhttp?.post_bytes_max || 0,
    xhttpPostInterval: t.xhttp?.min_posts_interval_ms || 0,
    xhttpPostIntervalMax: t.xhttp?.max_posts_interval_ms || 0,
    xhttpMaxBufferedPosts: t.xhttp?.max_buffered_posts ?? 0,
    xhttpMaxConcurrentPosts: t.xhttp?.max_concurrent_posts ?? 0,
    xhttpDataPlacement: t.xhttp?.uplink_data_placement || 'body',
    xhttpDataKey: t.xhttp?.uplink_data_key || '',
    xhttpChunkSize: t.xhttp?.uplink_chunk_size || 0,
    xhttpMuxConcurrency: t.xhttp?.xmux?.max_concurrency || 0,
    xhttpMuxConnections: t.xhttp?.xmux?.max_connections || 0,
    xhttpMuxReuse: t.xhttp?.xmux?.c_max_reuse_times || 0,
    xhttpMuxRequests: t.xhttp?.xmux?.h_max_request_times || 0,
    xhttpMuxSeconds: t.xhttp?.xmux?.h_max_reusable_secs || 0,
    xhttpMuxKeepAlive: t.xhttp?.xmux?.keep_alive_period || 0,
    xhttpTimeout: t.xhttp?.request_timeout_seconds || 15,
    xhttpPadding: t.xhttp?.padding_bytes || 100,
    xhttpPaddingMax: t.xhttp?.padding_max_bytes || (t.xhttp?.padding_bytes ? t.xhttp.padding_bytes : 1000),
    xhttpPaddingObfs: t.xhttp?.padding_obfs_mode || false,
    xhttpPaddingPlacement: t.xhttp?.padding_placement || 'query_in_header',
    xhttpPaddingKey: t.xhttp?.padding_key || 'x_padding',
    xhttpPaddingHeader: t.xhttp?.padding_header || (t.xhttp?.padding_placement === 'header' ? 'X-Padding' : 'Referer'),
    xhttpPaddingMethod: t.xhttp?.padding_method || 'repeat-x',
    xhttpNoGRPCHeader: t.xhttp?.no_grpc_header || false,
    xhttpNoSSEHeader: t.xhttp?.no_sse_header || false,
    xhttpMaxHeaderBytes: t.xhttp?.server_max_header_bytes || 8192,
    xhttpUplinkMethod: t.xhttp?.uplink_http_method || 'POST',
    xhttpSessionPlacement: t.xhttp?.session_id_placement || 'path',
    xhttpSessionKey: t.xhttp?.session_id_key || '',
    xhttpSeqPlacement: t.xhttp?.seq_placement || 'path',
    xhttpSeqKey: t.xhttp?.seq_key || '',
    xhttpSessionTable: t.xhttp?.session_id_table || '',
    xhttpSessionLength: t.xhttp?.session_id_length || 0,
    streamUpMin: t.xhttp?.stream_up_server_secs || '',
    streamUpMax: t.xhttp?.stream_up_server_max_secs || '',
  }
  return { draft, options }
}

export const TSUBASA_DRAFT_DEFAULTS = {
  tsubasaLook: 'quic' as const,
  tsubasaObfsPrefix: 'plain' as const,
  tsubasaLookDomain: '',
  tsubasaFallbackSite: '',
  tsubasaPortCount: 1,
  tsubasaPaths: 0,
  tsubasaFec: true,
  tsubasaMaxRate: '',
}

export function backfillTunnelDraftEntries(entries: TunnelDraftEntry[]): TunnelDraftEntry[] {
  return entries.map((entry) => {
    const cfg = (entry?.config ?? {}) as Partial<NodeDraft>
    const backfilledTsPw =
      typeof cfg.tsubasaPassword === 'string'
        ? cfg.tsubasaPassword
        : cfg.protocol === 'tsubasa'
          ? typeof cfg.password === 'string'
            ? cfg.password
            : ''
          : cfg.protocol === 'hysteria2'
            ? ''
            : undefined
    return {
      ...entry,
      config: {
        ...TSUBASA_DRAFT_DEFAULTS,
        ...cfg,
        ...(backfilledTsPw !== undefined ? { tsubasaPassword: backfilledTsPw } : {}),
        tsubasaLook: cfg.tsubasaLook === 'obfs' || cfg.tsubasaLook === 'quic' ? cfg.tsubasaLook : 'quic',
        tsubasaObfsPrefix: cfg.tsubasaObfsPrefix === 'tls' || cfg.tsubasaObfsPrefix === 'plain' ? cfg.tsubasaObfsPrefix : 'plain',
        tsubasaLookDomain: typeof cfg.tsubasaLookDomain === 'string' ? cfg.tsubasaLookDomain : '',
        tsubasaFallbackSite: typeof cfg.tsubasaFallbackSite === 'string' ? cfg.tsubasaFallbackSite : '',
        tsubasaPortCount:
          typeof cfg.tsubasaPortCount === 'number' && Number.isFinite(cfg.tsubasaPortCount) ? cfg.tsubasaPortCount : 1,
        tsubasaPaths: typeof cfg.tsubasaPaths === 'number' && Number.isFinite(cfg.tsubasaPaths) ? cfg.tsubasaPaths : 0,
        tsubasaFec: typeof cfg.tsubasaFec === 'boolean' ? cfg.tsubasaFec : true,
        tsubasaMaxRate: typeof cfg.tsubasaMaxRate === 'string' ? cfg.tsubasaMaxRate : '',
      } as NodeDraft,
    }
  })
}

function randomUuidV4(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID().toLowerCase()
  }
  const bytes = new Uint8Array(16)
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    crypto.getRandomValues(bytes)
  } else {
    for (let i = 0; i < 16; i++) bytes[i] = Math.floor(Math.random() * 256)
  }
  bytes[6] = (bytes[6] & 0x0f) | 0x40
  bytes[8] = (bytes[8] & 0x3f) | 0x80
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`
}

export function generateDefaultNodeName(existingNames?: Iterable<string>): string {
  const used = existingNames ? new Set(Array.from(existingNames, (s) => s.trim())) : null
  for (let i = 0; i < 16; i++) {
    const candidate = randomUuidV4()
    if (!used || !used.has(candidate)) return candidate
  }
  return randomUuidV4()
}

export function nodeToDraft(node: Node | undefined, defaultName = generateDefaultNodeName()): {
  draft: NodeDraft
  endpoints: ConnectEndpoint[]
  options: NodeGenOptions
  originalTunnel: TunnelConfig
} {
  const originalTunnel: TunnelConfig = node?.tunnel ? JSON.parse(JSON.stringify(node.tunnel)) : {}
  const mode: 'online' | 'offline' = !node?.embedded && node?.mode === 'offline' ? 'offline' : 'online'
  const { draft, options } = tunnelConfigToNodeDraft(originalTunnel, {
    id: node?.id || '',
    name: node?.name || defaultName,
    mode,
    address: node?.address || '',
    port: node?.port || 443,
    isExistingNode: !!node,
  })
  const fallbackPublicHost = detectedPublicHost(node)
  const savedEndpoints: ConnectEndpoint[] = node?.connect_endpoints?.length
    ? node.connect_endpoints.map((ep) => ({ ...ep }))
    : node?.address
      ? [{ id: 'primary', name: '首选地址', host: node.address, port: node.port || 443, enabled: true }]
      : [{ id: `endpoint-${Date.now()}-0`, name: '首选地址', host: fallbackPublicHost, port: Number(draft.listenPort) || 443, enabled: true }]

  return { draft, endpoints: savedEndpoints, options, originalTunnel }
}

export function createNewTunnelDraftEntry(
  existing: TunnelDraftEntry[],
  sharedEndpoints: ConnectEndpoint[],
): TunnelDraftEntry {
  const usedIds = new Set(existing.map((e) => e.id))
  // Never reuse an id: bindings and mappings reference protocol entries by id, so a recycled
  // `proto-N` would silently re-attach the mappings of a deleted entry to a different protocol.
  let id = ''
  do {
    const rand =
      typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function'
        ? Array.from(crypto.getRandomValues(new Uint8Array(4)), (b) => b.toString(16).padStart(2, '0')).join('')
        : Math.random().toString(16).slice(2, 10)
    id = `proto-${Date.now().toString(36)}-${rand}`
  } while (usedIds.has(id))

  const firstPort = Number(existing[0]?.config.listenPort) || 443
  const hasUdpOnFirstPort = existing.some((e) => {
    if (!e.enabled || tunnelDraftNet(e.config) !== 'udp') return false
    const [start, end] = tunnelDraftPortRange(e.config)
    return start > 0 && start <= firstPort && firstPort <= end
  })
  const hasTcpOnFirstPort = existing.some(
    (e) => e.enabled && Number(e.config.listenPort) === firstPort && tunnelDraftNet(e.config) === 'tcp',
  )
  let defaultProto: 'vless' | 'hysteria2' = 'vless'
  let defaultPort = firstPort
  if (hasTcpOnFirstPort && !hasUdpOnFirstPort) {
    defaultProto = 'hysteria2'
    defaultPort = firstPort
  } else {
    const usedRanges = existing
      .map((e) => tunnelDraftPortRange(e.config))
      .filter(([start]) => start > 0)
    let candidate = 8443
    while (candidate <= 65535 && usedRanges.some(([start, end]) => candidate >= start && candidate <= end)) {
      candidate++
    }
    defaultPort = candidate <= 65535 ? candidate : 8443
  }

  const baseHost = sharedEndpoints.find((ep) => ep.enabled)?.host || sharedEndpoints[0]?.host || ''
  const seedTunnel: TunnelConfig =
    defaultProto === 'hysteria2'
      ? { protocol: 'hysteria2', listen_host: '0.0.0.0', listen_port: defaultPort }
      : { protocol: 'vless', reality: { dest: '' }, listen_host: '0.0.0.0', listen_port: defaultPort }
  const { draft, options } = tunnelConfigToNodeDraft(seedTunnel, {
    id: '',
    name: '',
    mode: 'online',
    address: baseHost,
    port: defaultPort,
    isExistingNode: false,
  })
  draft.listen = '0.0.0.0'
  draft.listenPort = String(defaultPort)

  return {
    id,
    name: '',
    enabled: true,
    endpointMode: 'inherit',
    customEndpoints: [
      {
        id: `${id}-ep-0`,
        name: '独立入口',
        host: baseHost,
        port: defaultPort,
        enabled: true,
      },
    ],
    options,
    originalTunnel: {},
    config: draft,
  }
}

export function nodeToMultiDraft(node: Node | undefined, defaultName = generateDefaultNodeName()): {
  meta: NodeMetaDraft
  enableInbound: boolean
  sharedEndpoints: ConnectEndpoint[]
  tunnels: TunnelDraftEntry[]
} {
  const mode: 'online' | 'offline' = !node?.embedded && node?.mode === 'offline' ? 'offline' : 'online'
  const enableInbound = node ? Boolean(node.tunnels?.length) || nodeHasInbound(node) : false
  const meta: NodeMetaDraft = {
    id: node?.id || '',
    name: node?.name || defaultName,
    mode,
    address: node?.address || '',
    port: String(node?.port || 443),
  }

  const defaultListenPort = node?.tunnels?.[0]?.tunnel?.listen_port || node?.tunnel?.listen_port || node?.port || 443
  const fallbackPublicHost = detectedPublicHost(node)
  const sharedEndpoints: ConnectEndpoint[] = node?.connect_endpoints?.length
    ? node.connect_endpoints.map((ep) => ({ ...ep }))
    : node?.address
      ? [{ id: 'primary', name: '首选地址', host: node.address, port: node.port || defaultListenPort, enabled: true }]
      : [{ id: `endpoint-${Date.now()}-0`, name: '首选地址', host: fallbackPublicHost, port: defaultListenPort, enabled: true }]

  const baseHost = sharedEndpoints.find((ep) => ep.enabled)?.host || sharedEndpoints[0]?.host || ''

  if (node?.tunnels?.length) {
    const tunnels: TunnelDraftEntry[] = node.tunnels.map((entry) => {
      const orig: TunnelConfig = entry.tunnel ? JSON.parse(JSON.stringify(entry.tunnel)) : {}
      const { draft, options } = tunnelConfigToNodeDraft(orig, {
        id: node.id,
        name: node.name,
        mode,
        address: baseHost,
        port: orig.listen_port || node.port || 443,
        isExistingNode: true,
      })
      const hasCustomEps = Boolean(entry.connect_endpoints?.length)
      return {
        id: entry.id || 'primary',
        name: entry.name || '',
        enabled: entry.enabled !== false,
        endpointMode: hasCustomEps ? 'custom' : 'inherit',
        customEndpoints: hasCustomEps
          ? entry.connect_endpoints!.map((ep) => ({ ...ep }))
          : sharedEndpoints.map((ep, i) => ({
              ...ep,
              id: ep.id || `${entry.id}-ep-${i}`,
              port: Number(draft.listenPort) || ep.port || 443,
            })),
        options,
        originalTunnel: orig,
        config: draft,
      }
    })
    return { meta, enableInbound, sharedEndpoints, tunnels }
  }

  // Legacy single-tunnel node or brand-new node
  const orig: TunnelConfig = node?.tunnel ? JSON.parse(JSON.stringify(node.tunnel)) : {}
  const { draft, options } = tunnelConfigToNodeDraft(orig, {
    id: node?.id || '',
    name: node?.name || defaultName,
    mode,
    address: baseHost,
    port: orig.listen_port || node?.port || 443,
    isExistingNode: !!node,
  })
  const listenPortNum = Number(draft.listenPort) || 443
  // Preserve custom endpoint ports (e.g. NAT port-forwarding or XHTTP split download endpoint) on legacy nodes
  const legacyNeedsCustomEndpoints = Boolean(
    node &&
      (orig.xhttp?.download_endpoint_id ||
        (orig.listen_port && orig.listen_port > 0 && sharedEndpoints.some((ep) => ep.port !== orig.listen_port))),
  )
  return {
    meta,
    enableInbound,
    sharedEndpoints,
    tunnels: [
      {
        id: 'primary',
        name: '',
        enabled: true,
        endpointMode: legacyNeedsCustomEndpoints ? 'custom' : 'inherit',
        customEndpoints: sharedEndpoints.map((ep) => ({
          ...ep,
          port: legacyNeedsCustomEndpoints ? ep.port : listenPortNum,
        })),
        options,
        originalTunnel: orig,
        config: draft,
      },
    ],
  }
}

function buildXhttpMetaFields(draft: NodeDraft, effMode: 'packet-up' | 'stream-up' | 'stream-one'): Partial<XhttpConfig> {
  const fields: Partial<XhttpConfig> = {}
  if (effMode === 'stream-one') return fields
  const check = (placement: MetaPlacement, key: string, label: string) => {
    if (!['path', 'query', 'header', 'cookie'].includes(placement)) throw new Error(`${label}位置无效。`)
    if (placement === 'path' && key) throw new Error(`${label}路径位置不能填写键名。`)
    if (placement === 'query' && key && (!/^[a-z0-9_]{1,40}$/.test(key) || key === 'x_padding')) {
      throw new Error(`${label}查询键名须为 1–40 位小写字母、数字或下划线，且不能为 x_padding。`)
    }
    if (placement === 'cookie' && key && (!/^x_[a-z0-9_]{1,38}$/.test(key) || key.length > 40 || key === 'x_padding')) {
      throw new Error(`${label}Cookie 键名须以 x_ 开头，最多 40 位小写字母、数字或下划线。`)
    }
    if (
      placement === 'header' &&
      key &&
      (!/^X-[A-Za-z0-9-]{2,46}$/.test(key) || key.length > 48 || /^X-(Veilink-)?(EOF|Upload-Complete)$/i.test(key))
    ) {
      throw new Error(`${label}请求头键名须以 X- 开头，4–48 位字母、数字或连字符且不能使用保留名称。`)
    }
  }
  check(draft.xhttpSessionPlacement, draft.xhttpSessionKey, '会话 ID')
  if (draft.xhttpSessionPlacement !== 'path') fields.session_id_placement = draft.xhttpSessionPlacement
  if (draft.xhttpSessionKey) fields.session_id_key = draft.xhttpSessionKey
  if (effMode === 'packet-up') {
    check(draft.xhttpSeqPlacement, draft.xhttpSeqKey, '序号')
    if (draft.xhttpSeqPlacement !== 'path') fields.seq_placement = draft.xhttpSeqPlacement
    if (draft.xhttpSeqKey) fields.seq_key = draft.xhttpSeqKey
    if (draft.xhttpSessionPlacement === draft.xhttpSeqPlacement && draft.xhttpSessionPlacement !== 'path') {
      const sessionKey = draft.xhttpSessionKey || (draft.xhttpSessionPlacement === 'header' ? 'X-Session-Id' : 'x_session')
      const seqKey = draft.xhttpSeqKey || (draft.xhttpSeqPlacement === 'header' ? 'X-Request-Seq' : 'x_seq')
      if (sessionKey.toLowerCase() === seqKey.toLowerCase()) throw new Error('会话 ID 与序号在相同位置不能使用同一个键名。')
    }
  }
  const table = draft.xhttpSessionTable
  const length = draft.xhttpSessionLength
  if (table || length) {
    if (!table || !Number.isInteger(length) || length < 24 || length > 64) {
      throw new Error('会话 ID 自定义字符表需配合 24–64 位长度。')
    }
    const chars =
      table === 'hex'
        ? '0123456789abcdef'
        : table === 'base62'
          ? '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
          : table
    if (chars.length < 16 || chars.length > 64 || !/^[A-Za-z0-9_-]+$/.test(chars) || new Set(chars).size !== chars.length) {
      throw new Error('会话 ID 字符表须为 16–64 个互异的 URL 安全 ASCII 字符。')
    }
    if (length * Math.log2(chars.length) < 128) throw new Error('会话 ID 长度与字符表须提供至少 128 位熵。')
    fields.session_id_table = table
    fields.session_id_length = length
  }
  return fields
}

function buildXhttpPaddingFields(draft: NodeDraft, effMode: 'packet-up' | 'stream-up' | 'stream-one'): Partial<XhttpConfig> {
  if (!draft.xhttpPaddingObfs) return {}
  const placement = draft.xhttpPaddingPlacement
  const key = draft.xhttpPaddingKey
  const header = draft.xhttpPaddingHeader
  if (!['query_in_header', 'query', 'header', 'cookie'].includes(placement)) throw new Error('XHTTP 填充位置无效。')
  if (!['repeat-x', 'tokenish'].includes(draft.xhttpPaddingMethod)) throw new Error('XHTTP 填充方法无效。')
  if (placement === 'query' || placement === 'query_in_header') {
    if (!/^[a-z0-9_]{1,40}$/.test(key)) throw new Error('XHTTP 填充查询键名无效。')
  }
  if (placement === 'cookie' && !/^x_[a-z0-9_]{1,38}$/.test(key)) {
    throw new Error('XHTTP 填充 Cookie 键名须为私有 x_ 名称。')
  }
  if (placement === 'header' || placement === 'query_in_header') {
    if (header !== 'Referer' && header !== 'X-Padding' && (!/^X-[A-Za-z0-9-]{2,46}$/.test(header) || header.length > 48)) {
      throw new Error('XHTTP 填充请求头名无效。')
    }
    if (placement === 'header' && header === 'Referer') throw new Error('XHTTP 请求头填充不能覆盖 Referer。')
  }
  const sessionKey = draft.xhttpSessionKey || (draft.xhttpSessionPlacement === 'header' ? 'X-Session-Id' : 'x_session')
  const seqKey = draft.xhttpSeqKey || (draft.xhttpSeqPlacement === 'header' ? 'X-Request-Seq' : 'x_seq')
  const activeMeta =
    effMode === 'stream-one'
      ? []
      : [[draft.xhttpSessionPlacement, sessionKey], ...(effMode === 'packet-up' ? [[draft.xhttpSeqPlacement, seqKey]] : [])]
  for (const [position, configured] of activeMeta) {
    if (position === placement && (placement === 'cookie' || placement === 'query') && configured === key) {
      throw new Error('XHTTP 填充键名不能覆盖会话或序号。')
    }
    if (position === 'header' && (placement === 'header' || placement === 'query_in_header') && configured.toLowerCase() === header.toLowerCase()) {
      throw new Error('XHTTP 填充请求头不能覆盖会话或序号。')
    }
  }
  return {
    padding_obfs_mode: true,
    padding_placement: placement,
    ...(placement === 'header' ? {} : { padding_key: key }),
    ...(placement === 'header' || placement === 'query_in_header' ? { padding_header: header } : {}),
    padding_method: draft.xhttpPaddingMethod,
  }
}

function isValidDnsLabels(host: string, requireDot: boolean): boolean {
  if (!host || host.length > 253 || host.toLowerCase() !== host) return false
  if (requireDot && !host.includes('.')) return false
  const labels = host.split('.')
  return labels.every(
    (label) => label.length >= 1 && label.length <= 63 && !label.startsWith('-') && !label.endsWith('-') && /^[a-z0-9-]+$/.test(label),
  )
}

function isValidTsubasaLookDomain(domain: string): boolean {
  if (!domain || domain.length > 253 || domain.includes(':') || looksLikeIP(domain)) return false
  return isValidDnsLabels(domain, true)
}

function validateTsubasaFallbackSite(raw: string): string {
  const s = raw.trim()
  if (!s || s === 'none') return s
  if (s.startsWith('[')) {
    const m = /^\[([^\]]+)\]:(\d+)$/.exec(s)
    if (!m) throw new Error('Tsubasa 回落站点（fallback_site）格式无效，须为 none、host:port 或 [ipv6]:port。')
    const [, host, portStr] = m
    const port = Number(portStr)
    if (host.trim() !== host || !looksLikeIP(host) || !host.includes(':')) {
      throw new Error('Tsubasa 回落站点方括号内须为有效 IPv6 地址。')
    }
    if ((portStr.length > 1 && portStr.startsWith('0')) || !Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error('Tsubasa 回落站点端口须在 1 到 65535 之间。')
    }
    return `[${host.toLowerCase()}]:${port}`
  }
  const sep = s.lastIndexOf(':')
  if (sep <= 0 || s.indexOf(':') !== sep) {
    throw new Error('Tsubasa 回落站点（fallback_site）格式无效，须为 none、host:port 或 [ipv6]:port。')
  }
  const rawHost = s.slice(0, sep)
  if (rawHost.trim() !== rawHost) {
    throw new Error('Tsubasa 回落站点主机名无效。')
  }
  const host = rawHost.toLowerCase()
  const portStr = s.slice(sep + 1)
  if (!/^\d+$/.test(portStr) || (portStr.length > 1 && portStr.startsWith('0'))) {
    throw new Error('Tsubasa 回落站点端口须在 1 到 65535 之间。')
  }
  const port = Number(portStr)
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('Tsubasa 回落站点端口须在 1 到 65535 之间。')
  }
  if (!looksLikeIP(host) && !isValidDnsLabels(host, false)) {
    throw new Error('Tsubasa 回落站点主机名无效。')
  }
  return `${host}:${port}`
}

function validateTsubasaMaxRate(raw: string): string {
  const s = raw.trim()
  if (!s || s === '0') return ''
  const m = /^([0-9]+(?:\.[0-9]{1,3})?)(Kbps|Mbps|Gbps)$/.exec(s)
  if (!m) throw new Error('Tsubasa 带宽上限（max_rate）须为空或 1Kbps–100Gbps（如 200Mbps）。')
  const n = Number(m[1])
  if (n === 0) return ''
  const mult = m[2] === 'Kbps' ? 1e3 : m[2] === 'Mbps' ? 1e6 : 1e9
  const bits = n * mult
  if (!Number.isFinite(bits) || bits < 1000 || bits > 100e9) {
    throw new Error('Tsubasa 带宽上限（max_rate）须在 1Kbps 到 100Gbps 之间。')
  }
  return s
}

function buildSingleTunnelConfig(
  draft: NodeDraft,
  workingEndpoints: ConnectEndpoint[],
  originalTunnel: TunnelConfig,
): TunnelConfig {
  const tunnel: TunnelConfig = {}
  const effMode = effectiveXhttpMode(draft)
  const downloadEndpoints = workingEndpoints.filter((ep) => ep.enabled)

  tunnel.protocol = draft.protocol
  tunnel.transport_security =
    draft.protocol === 'tsubasa' || draft.protocol === 'hysteria2' || draft.security === 'reality'
      ? ''
      : draft.security === 'tls'
        ? 'tls'
        : 'plain'

  if (draft.protocol === 'tsubasa') {
    const rawPassword = draft.tsubasaPassword !== undefined ? draft.tsubasaPassword : draft.password
    const password = (rawPassword || '').trim()
    if (!password) throw new Error('请输入 Tsubasa 鉴权密码。')
    if (new TextEncoder().encode(password).length > 128) throw new Error('Tsubasa 密码不能超过 128 字节。')
    const portCount = Number(draft.tsubasaPortCount)
    if (!Number.isInteger(portCount) || portCount < 1 || portCount > 16) {
      throw new Error('Tsubasa 连续监听端口数须为 1–16 的整数。')
    }
    const paths = Number(draft.tsubasaPaths)
    if (!Number.isInteger(paths) || paths < 0 || paths > 16) {
      throw new Error('Tsubasa 并发路径数须为 0（自动）或 1–16 的整数。')
    }
    const listenPort = Number(draft.listenPort)
    if (Number.isInteger(listenPort) && listenPort > 0 && listenPort + portCount - 1 > 65535) {
      throw new Error(`Tsubasa 监听端口范围 :${listenPort}–${listenPort + portCount - 1} 超出 65535 上限。`)
    }
    for (const ep of workingEndpoints) {
      const epPort = Number(ep.port)
      if (Number.isInteger(epPort) && epPort > 0 && epPort + portCount - 1 > 65535) {
        throw new Error(`Tsubasa 连接入口「${ep.name}」端口范围 :${epPort}–${epPort + portCount - 1} 超出 65535 上限。`)
      }
    }
    const maxRate = validateTsubasaMaxRate(draft.tsubasaMaxRate)
    const tsubasa: TsubasaConfig = {
      password,
      look: draft.tsubasaLook === 'quic' ? 'quic' : 'obfs',
      fec: Boolean(draft.tsubasaFec),
    }
    if (tsubasa.look === 'quic') {
      const lookDomain = draft.tsubasaLookDomain.trim().toLowerCase()
      if (!isValidTsubasaLookDomain(lookDomain)) {
        throw new Error('Tsubasa QUIC 握手域名（look_domain）须为至少两级的小写域名，不能是 IP 或带端口。')
      }
      tsubasa.look_domain = lookDomain
      const fallbackSite = validateTsubasaFallbackSite(draft.tsubasaFallbackSite)
      if (fallbackSite) tsubasa.fallback_site = fallbackSite
    } else if (draft.tsubasaObfsPrefix === 'tls') {
      tsubasa.obfs_prefix = 'tls'
    }
    if (portCount > 1) tsubasa.port_count = portCount
    if (paths > 0) tsubasa.paths = paths
    if (maxRate) tsubasa.max_rate = maxRate
    tunnel.tsubasa = tsubasa
  } else if (draft.protocol === 'hysteria2') {
    if (!draft.password.trim()) throw new Error('请输入 Hysteria2 密码。')
    tunnel.hysteria2 = { password: draft.password.trim() }
    tunnel.cert_pem = draft.cert.trim()
    tunnel.key_pem = draft.key.trim()
    if (draft.ca.trim()) tunnel.ca_pem = draft.ca.trim()
  } else if (draft.transport === 'xhttp') {
    const path = draft.xhttpPath.trim()
    if (path.length > 256 || (!/^\/[A-Za-z0-9/_-]*\/$/.test(path) && path !== '/') || path.includes('//')) {
      throw new Error('XHTTP 路径须以 / 开头和结尾，仅含字母、数字、/、_、-，最多 256 字节。')
    }
    const httpHost = draft.xhttpHost.trim()
    if (
      httpHost &&
      (httpHost.length > 253 ||
        !httpHost.includes('.') ||
        httpHost.split('.').some((label) => !label || label.length > 63 || label.startsWith('-') || label.endsWith('-') || !/^[a-z0-9-]+$/.test(label)))
    ) {
      throw new Error('XHTTP Host 须为小写域名或 IPv4，不含端口。')
    }
    if (effMode !== 'stream-one' && draft.xhttpDownloadEndpoint && !downloadEndpoints.some((ep) => ep.id === draft.xhttpDownloadEndpoint)) {
      throw new Error('请选择当前启用的 XHTTP 分离下行入口。')
    }
    if (!['packet-up', 'stream-up', 'stream-one', 'auto'].includes(draft.xhttpMode)) {
      throw new Error('XHTTP 模式仅支持 packet-up、stream-up、stream-one 或 auto。')
    }
    if (!['', '1.1', '2', '3'].includes(draft.xhttpVersion)) throw new Error('XHTTP HTTP 版本无效。')
    if (effMode !== 'packet-up' && draft.xhttpVersion === '1.1') throw new Error('XHTTP 流模式需要 HTTP/2 或 HTTP/3。')
    if (
      (effMode === 'stream-up' || effMode === 'stream-one') &&
      draft.security !== 'reality' &&
      (draft.security !== 'tls' || !draft.xhttpTLS || draft.xhttpVersion === '1.1')
    ) {
      throw new Error('XHTTP 流模式仅支持直连 HTTPS + TLS 回源的 HTTP/2 或 HTTP/3（或 REALITY）。')
    }
    if (draft.xhttpVersion === '3' && (draft.security !== 'tls' || !draft.xhttpTLS)) {
      throw new Error('XHTTP HTTP/3 仅支持直连 HTTPS + TLS 回源。')
    }
    if (
      draft.xhttpVersion === '2' &&
      !draft.xhttpTLS &&
      draft.security !== 'reality' &&
      (effMode !== 'packet-up' || draft.security !== 'encryption')
    ) {
      throw new Error('XHTTP h2c 仅允许 packet-up、直连 HTTP 与 Encryption 回源；必须启用 VLESS Encryption。')
    }
    if (draft.security === 'reality' && draft.xhttpTLS) {
      throw new Error('XHTTP + REALITY 时必须关闭连接 HTTPS；REALITY 已提供外层安全。')
    }
    if (draft.security !== 'reality' && (draft.security === 'encryption' || !draft.xhttpTLS) && (!draft.enc.trim() || draft.enc.trim() === 'none')) {
      throw new Error('XHTTP 使用 HTTP 时必须启用 VLESS Encryption。')
    }
    if (effMode === 'packet-up') {
      if (!Number.isInteger(draft.xhttpPostBytes) || draft.xhttpPostBytes < 1024 || draft.xhttpPostBytes > 32768) {
        throw new Error('XHTTP 上行分片须为 1024–32768 字节。')
      }
      if (
        !Number.isInteger(draft.xhttpPostBytesMax) ||
        draft.xhttpPostBytesMax < 0 ||
        draft.xhttpPostBytesMax > 32768 ||
        (draft.xhttpPostBytesMax > 0 && draft.xhttpPostBytesMax < draft.xhttpPostBytes)
      ) {
        throw new Error('XHTTP 分片最大值须为 0（固定）或介于最小值和 32768 字节之间。')
      }
      if (!Number.isInteger(draft.xhttpPostInterval) || draft.xhttpPostInterval < 0 || draft.xhttpPostInterval > 1000) {
        throw new Error('XHTTP 分片最小间隔须为 0–1000 毫秒。')
      }
      if (
        !Number.isInteger(draft.xhttpPostIntervalMax) ||
        draft.xhttpPostIntervalMax < 0 ||
        draft.xhttpPostIntervalMax > 1000 ||
        (draft.xhttpPostIntervalMax > 0 && (draft.xhttpPostInterval === 0 || draft.xhttpPostIntervalMax < draft.xhttpPostInterval))
      ) {
        throw new Error('XHTTP 分片最大间隔须为 0（固定）或介于最小间隔和 1000 毫秒之间。')
      }
      if (!Number.isInteger(draft.xhttpMaxBufferedPosts) || draft.xhttpMaxBufferedPosts < 0 || draft.xhttpMaxBufferedPosts > 32) {
        throw new Error('XHTTP 缓冲分片上限须为 0（默认）或 1–32 的整数。')
      }
      if (!Number.isInteger(draft.xhttpMaxConcurrentPosts) || draft.xhttpMaxConcurrentPosts < 0 || draft.xhttpMaxConcurrentPosts > 8) {
        throw new Error('XHTTP 并发上行上限须为 0（默认 1）或 1–8 的整数。')
      }
      if (draft.xhttpMaxConcurrentPosts > draft.xhttpMaxBufferedPosts + 1) {
        throw new Error('XHTTP 并发上行上限不能超过缓冲分片上限加 1。')
      }
      if (!['body', 'header', 'cookie'].includes(draft.xhttpDataPlacement)) throw new Error('XHTTP 上行数据位置无效。')
      if (
        draft.xhttpDataPlacement !== 'body' &&
        draft.xhttpDataKey &&
        (draft.xhttpDataPlacement === 'header'
          ? !/^X-[A-Za-z0-9-]{2,46}$/.test(draft.xhttpDataKey) || /^x-(veilink-)?eof$/i.test(draft.xhttpDataKey)
          : !/^x_[a-z0-9_]{1,48}$/.test(draft.xhttpDataKey))
      ) {
        throw new Error('XHTTP 上行数据键名无效。')
      }
      if (
        !Number.isInteger(draft.xhttpChunkSize) ||
        draft.xhttpChunkSize < 0 ||
        draft.xhttpChunkSize > 8192 ||
        (draft.xhttpChunkSize > 0 && draft.xhttpChunkSize < 64)
      ) {
        throw new Error('XHTTP 上行编码块须为 0 或 64–8192。')
      }
      if (draft.xhttpDataPlacement === 'body' && (draft.xhttpDataKey || draft.xhttpChunkSize)) {
        throw new Error('XHTTP body 位置不能配置数据键或编码块。')
      }
      if (draft.xhttpDataPlacement !== 'body') {
        const placement = draft.xhttpDataPlacement
        const prefix = (draft.xhttpDataKey || (placement === 'header' ? 'X-Payload-Data' : 'x_data')) + (placement === 'header' ? '-' : '_')
        const metaKeys = [
          [draft.xhttpSessionPlacement, draft.xhttpSessionKey || (draft.xhttpSessionPlacement === 'header' ? 'X-Session-Id' : 'x_session')],
          [draft.xhttpSeqPlacement, draft.xhttpSeqKey || (draft.xhttpSeqPlacement === 'header' ? 'X-Request-Seq' : 'x_seq')],
          ...(draft.xhttpPaddingObfs && draft.xhttpPaddingPlacement === 'cookie' ? [['cookie', draft.xhttpPaddingKey]] : []),
        ]
        if (metaKeys.some(([pos, key]) => pos === placement && (placement === 'header' ? key.toLowerCase().startsWith(prefix.toLowerCase()) : key.startsWith(prefix)))) {
          throw new Error('XHTTP 数据键不能与会话、序号或填充键冲突。')
        }
      }
    }
    for (const v of [
      draft.xhttpMuxConcurrency,
      draft.xhttpMuxConnections,
      draft.xhttpMuxReuse,
      draft.xhttpMuxRequests,
      draft.xhttpMuxSeconds,
      draft.xhttpMuxKeepAlive,
    ]) {
      if (!Number.isInteger(v) || v < 0) throw new Error('XHTTP xmux 参数须为非负整数。')
    }
    if (
      draft.xhttpMuxConcurrency > 1024 ||
      draft.xhttpMuxConnections > 128 ||
      draft.xhttpMuxReuse > 100000 ||
      draft.xhttpMuxRequests > 100000 ||
      draft.xhttpMuxSeconds > 86400 ||
      draft.xhttpMuxKeepAlive > 3600
    ) {
      throw new Error('XHTTP xmux 参数超出范围。')
    }
    const streamUpMin = draft.streamUpMin === '' ? 0 : Number(draft.streamUpMin)
    const streamUpMax = draft.streamUpMax === '' ? 0 : Number(draft.streamUpMax)
    if (effMode === 'stream-up') {
      if (!Number.isInteger(streamUpMin) || streamUpMin < 0 || streamUpMin > 300) {
        throw new Error('XHTTP 填充周期须为空、0 或 1–300 秒的整数。')
      }
      if (!Number.isInteger(streamUpMax) || streamUpMax < 0 || streamUpMax > 300 || (streamUpMax > 0 && (streamUpMin === 0 || streamUpMax < streamUpMin))) {
        throw new Error('XHTTP 填充最大周期须为空、0 或介于已指定周期和 300 秒之间的整数。')
      }
    }
    if (!Number.isInteger(draft.xhttpTimeout) || draft.xhttpTimeout < 5 || draft.xhttpTimeout > 60) {
      throw new Error('XHTTP 请求超时须为 5–60 秒。')
    }
    if (!Number.isInteger(draft.xhttpPadding) || draft.xhttpPadding < 1 || draft.xhttpPadding > 1000) {
      throw new Error('XHTTP 填充最小值须为 1–1000 字节。')
    }
    if (!Number.isInteger(draft.xhttpPaddingMax) || draft.xhttpPaddingMax < draft.xhttpPadding || draft.xhttpPaddingMax > 1000) {
      throw new Error('XHTTP 填充最大值须不小于最小值且不超过 1000 字节。')
    }
    if (!['POST', 'PUT', 'OPTIONS'].includes(draft.xhttpUplinkMethod)) {
      throw new Error('XHTTP 上行方法仅支持 POST、PUT 或 OPTIONS。')
    }
    if (!Number.isInteger(draft.xhttpMaxHeaderBytes) || draft.xhttpMaxHeaderBytes < 8192 || draft.xhttpMaxHeaderBytes > 32768) {
      throw new Error('XHTTP 服务端请求头上限须为 8192–32768 字节。')
    }
    const headers = parseXHTTPHeaders(draft.xhttpHeaders)
    const xmuxHas =
      draft.xhttpMuxConcurrency ||
      draft.xhttpMuxConnections ||
      draft.xhttpMuxReuse ||
      draft.xhttpMuxRequests ||
      draft.xhttpMuxSeconds ||
      draft.xhttpMuxKeepAlive
    tunnel.xhttp = {
      path,
      ...(effMode !== 'stream-one' && draft.xhttpDownloadEndpoint ? { download_endpoint_id: draft.xhttpDownloadEndpoint } : {}),
      ...(httpHost ? { host: httpHost } : {}),
      ...(headers ? { headers } : {}),
      mode: draft.xhttpMode,
      tls: draft.xhttpTLS,
      ...(draft.xhttpVersion ? { http_version: draft.xhttpVersion } : {}),
      ...(effMode === 'packet-up'
        ? {
            max_each_post_bytes: draft.xhttpPostBytes,
            ...(draft.xhttpPostBytesMax ? { post_bytes_max: draft.xhttpPostBytesMax } : {}),
            ...(draft.xhttpPostInterval ? { min_posts_interval_ms: draft.xhttpPostInterval } : {}),
            ...(draft.xhttpPostIntervalMax ? { max_posts_interval_ms: draft.xhttpPostIntervalMax } : {}),
            ...(draft.xhttpMaxBufferedPosts ? { max_buffered_posts: draft.xhttpMaxBufferedPosts } : {}),
            ...(draft.xhttpMaxConcurrentPosts ? { max_concurrent_posts: draft.xhttpMaxConcurrentPosts } : {}),
            ...(draft.xhttpDataPlacement !== 'body'
              ? {
                  uplink_data_placement: draft.xhttpDataPlacement,
                  ...(draft.xhttpDataKey ? { uplink_data_key: draft.xhttpDataKey } : {}),
                  ...(draft.xhttpChunkSize ? { uplink_chunk_size: draft.xhttpChunkSize } : {}),
                }
              : {}),
          }
        : {}),
      ...(effMode === 'stream-up'
        ? {
            ...(streamUpMin ? { stream_up_server_secs: streamUpMin } : {}),
            ...(streamUpMax ? { stream_up_server_max_secs: streamUpMax } : {}),
          }
        : {}),
      request_timeout_seconds: draft.xhttpTimeout,
      padding_bytes: draft.xhttpPadding,
      ...(draft.xhttpPaddingMax !== draft.xhttpPadding ? { padding_max_bytes: draft.xhttpPaddingMax } : {}),
      ...buildXhttpPaddingFields(draft, effMode),
      ...((effMode === 'stream-up' || effMode === 'stream-one') && draft.xhttpNoGRPCHeader ? { no_grpc_header: true } : {}),
      ...(draft.xhttpNoSSEHeader ? { no_sse_header: true } : {}),
      ...(draft.xhttpMaxHeaderBytes !== 8192 ? { server_max_header_bytes: draft.xhttpMaxHeaderBytes } : {}),
      ...(draft.xhttpUplinkMethod !== 'POST' ? { uplink_http_method: draft.xhttpUplinkMethod } : {}),
      ...buildXhttpMetaFields(draft, effMode),
      ...(xmuxHas
        ? {
            xmux: {
              ...(draft.xhttpMuxConcurrency ? { max_concurrency: draft.xhttpMuxConcurrency } : {}),
              ...(draft.xhttpMuxConnections ? { max_connections: draft.xhttpMuxConnections } : {}),
              ...(draft.xhttpMuxReuse ? { c_max_reuse_times: draft.xhttpMuxReuse } : {}),
              ...(draft.xhttpMuxRequests ? { h_max_request_times: draft.xhttpMuxRequests } : {}),
              ...(draft.xhttpMuxSeconds ? { h_max_reusable_secs: draft.xhttpMuxSeconds } : {}),
              ...(draft.xhttpMuxKeepAlive ? { keep_alive_period: draft.xhttpMuxKeepAlive } : {}),
            },
          }
        : {}),
    }
    if (draft.xhttpTLS && draft.ca.trim()) {
      const caErr = validatePEM(draft.ca, 'ca')
      if (caErr) throw new Error(caErr)
      tunnel.ca_pem = draft.ca.trim()
    }
  }

  if (draft.protocol === 'vless' && (draft.transport === 'tcp' || draft.transport === 'xhttp') && draft.security === 'tls') {
    tunnel.cert_pem = draft.cert.trim()
    tunnel.key_pem = draft.key.trim()
    if (draft.ca.trim()) tunnel.ca_pem = draft.ca.trim()
  } else if (draft.protocol === 'vless' && draft.security === 'reality') {
    tunnel.reality = {
      ...originalTunnel.reality,
      dest: draft.dest.trim(),
      private_key: draft.privateKey.trim(),
      short_ids: draft.shortIDs.trim(),
      server_names: draft.names.trim(),
      ...(draft.spiderX.trim() ? { spider_x: draft.spiderX.trim() } : {}),
      ...(draft.spiderY.trim() ? { spider_y: draft.spiderY.trim() } : {}),
      ...(draft.mldsa65Verify.trim() ? { mldsa65_verify: draft.mldsa65Verify.trim() } : {}),
      ...(draft.mldsa65Seed.trim() ? { mldsa65_seed: draft.mldsa65Seed.trim() } : {}),
    }
    delete tunnel.reality.public_key
    for (const [field, val] of [
      ['spider_x', draft.spiderX],
      ['spider_y', draft.spiderY],
      ['spider_metadata', ''],
    ] as const) {
      if (field !== 'spider_metadata' && !val.trim()) delete tunnel.reality[field]
    }
    if (!draft.mldsa65Verify.trim()) delete tunnel.reality.mldsa65_verify
    if (!draft.mldsa65Seed.trim()) delete tunnel.reality.mldsa65_seed
  }

  if (draft.protocol === 'vless' && draft.transport === 'tcp' && draft.security === 'encryption' && (!draft.enc.trim() || draft.enc.trim() === 'none')) {
    throw new Error('plain 无 TLS：请输入 VLESS 解密配置，或点击生成配对配置；不能使用 none。')
  }
  if (draft.protocol === 'vless' && draft.enc.trim() && draft.enc.trim() !== 'none') {
    const cleanEnc = draft.enc.trim()
    const encParts = cleanEnc.split('.')
    if (encParts.length < 4 || encParts[0] !== 'mlkem768x25519plus' || (encParts[1] !== 'random' && encParts[1] !== 'xorpub')) {
      throw new Error('VLESS Decryption 格式无效，仅支持 mlkem768x25519plus.random.* 或 xorpub.*。')
    }
    tunnel.decryption = cleanEnc
  }
  if (isFlowAllowed(draft) && draft.flow) tunnel.flow = draft.flow
  if (draft.listen.trim()) tunnel.listen_host = stripIpBrackets(draft.listen)
  tunnel.listen_port = Number(draft.listenPort)
  return tunnel
}

function validateEndpointList(list: ConnectEndpoint[], prefix = ''): ConnectEndpoint[] {
  if (!list.length || !list.some((ep) => ep.enabled)) {
    throw new Error(`${prefix}至少启用一个客户端连接地址。`)
  }
  const seen = new Set<string>()
  return list.map((ep) => {
    const id = ep.id.trim()
    const name = ep.name?.trim() || ''
    const host = stripIpBrackets(ep.host || '')
    const port = Number(ep.port)
    if (!id || seen.has(id)) throw new Error(`${prefix}连接入口 ID 无效或重复。`)
    seen.add(id)
    if (!host) {
      throw new Error(`${prefix}请填写公网可达 IP 或域名（用于其它节点连接本节点）。`)
    }
    if (!name || !Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`${prefix}连接地址需要名称、主机/域名和端口（1–65535）。`)
    }
    return {
      id,
      name,
      host,
      port,
      enabled: ep.enabled,
    }
  })
}

export function buildNodeSavePayload(
  role: 'server' | 'client',
  draft: NodeDraft,
  endpoints: ConnectEndpoint[],
  originalTunnel: TunnelConfig,
): Record<string, unknown> {
  const isServer = role === 'server'
  const workingEndpoints = endpoints.map((ep) => ({ ...ep }))
  const primary = workingEndpoints.find((ep) => ep.enabled) || workingEndpoints[0]
  if (isServer && primary && !primary.host.trim() && draft.address.trim()) {
    primary.host = draft.address.trim()
    primary.port = Number(draft.port)
  }

  const problem = validateNode({
    ...draft,
    address: primary?.host || '',
    port: String(primary?.port || ''),
    role,
  })
  if (problem) throw new Error(problem)
  if (draft.mode && draft.mode !== 'online' && draft.mode !== 'offline') {
    throw new Error('节点模式仅支持 online 或 offline。')
  }
  const modeField = draft.mode === 'offline' ? { mode: 'offline' as const } : {}

  if (!isServer) {
    return { name: draft.name.trim(), role, ...modeField, address: '', port: 0 }
  }

  const normalizedEndpoints = validateEndpointList(workingEndpoints)
  const tunnel = buildSingleTunnelConfig(draft, workingEndpoints, originalTunnel)

  return {
    name: draft.name.trim(),
    role,
    ...modeField,
    address: stripIpBrackets(primary!.host),
    port: Number(primary!.port),
    connect_endpoints: normalizedEndpoints,
    tunnel,
  }
}

export function buildMultiNodeSavePayload(
  role: NodeRole,
  meta: NodeMetaDraft,
  sharedEndpoints: ConnectEndpoint[],
  tunnelEntries: TunnelDraftEntry[],
): Record<string, unknown> {
  const name = meta.name.trim()
  if (!name || name.length > 128) throw new Error('节点名称需要 1 到 128 个字符。')
  if (meta.mode && meta.mode !== 'online' && meta.mode !== 'offline') {
    throw new Error('节点模式仅支持 online 或 offline。')
  }
  const modeField = meta.mode === 'offline' ? { mode: 'offline' as const } : {}

  if (role === 'client') {
    return { name, role, ...modeField, address: '', port: 0 }
  }

  if (!tunnelEntries.length || tunnelEntries.length > MAX_SERVER_TUNNELS) {
    throw new Error(`单个公网网关最多支持 1 到 ${MAX_SERVER_TUNNELS} 个协议栈。`)
  }
  if (!tunnelEntries.some((e) => e.enabled)) {
    throw new Error('至少需要启用一个协议栈。')
  }

  const firstEnabled = tunnelEntries.find((e) => e.enabled)!
  const firstListenPort = Number(firstEnabled.config.listenPort) || 443
  const workingShared = sharedEndpoints.map((ep) => ({
    ...ep,
    port: Number(ep.port) >= 1 && Number(ep.port) <= 65535 ? Number(ep.port) : firstListenPort,
  }))
  const sharedPrimary = workingShared.find((ep) => ep.enabled) || workingShared[0]
  if (sharedPrimary && !sharedPrimary.host.trim() && meta.address.trim()) {
    sharedPrimary.host = meta.address.trim()
  }
  const normalizedShared = validateEndpointList(workingShared, '网关默认连接地址：')

  const seenTunnelIds = new Set<string>()
  const builtTunnels: TunnelEntry[] = []
  const tagTunnelErr = (err: unknown, tunnelIndex: number): Error => {
    const wrapped = err instanceof Error ? err : new Error(String(err))
    ;(wrapped as Error & { tunnelIndex?: number }).tunnelIndex = tunnelIndex
    return wrapped
  }

  for (let idx = 0; idx < tunnelEntries.length; idx++) {
    const entry = tunnelEntries[idx]
    const labelPrefix = `协议「${tunnelDraftTabLabel(entry, idx)}」：`
    const tid = entry.id.trim()
    if (!tid || tid.length > 128 || !/^[A-Za-z0-9_-]+$/.test(tid) || seenTunnelIds.has(tid)) {
      throw tagTunnelErr(new Error(`${labelPrefix}协议标识无效或重复。`), idx)
    }
    seenTunnelIds.add(tid)
    if (entry.name.trim().length > 128) {
      throw tagTunnelErr(new Error(`${labelPrefix}协议备注名称不能超过 128 个字符。`), idx)
    }

    const listenPortNum = Number(entry.config.listenPort)
    let effectiveEndpoints: ConnectEndpoint[]
    try {
      effectiveEndpoints =
        entry.endpointMode === 'custom'
          ? validateEndpointList(entry.customEndpoints, labelPrefix)
          : normalizedShared.map((ep) => ({
              ...ep,
              port: Number.isInteger(listenPortNum) && listenPortNum >= 1 && listenPortNum <= 65535 ? listenPortNum : ep.port,
            }))
    } catch (e) {
      throw tagTunnelErr(e, idx)
    }

    const epPrimary = effectiveEndpoints.find((ep) => ep.enabled) || effectiveEndpoints[0]
    const vProblem = validateNode({
      ...entry.config,
      name,
      role: 'server',
      address: epPrimary?.host || '',
      port: String(epPrimary?.port || ''),
    })
    if (vProblem) throw tagTunnelErr(new Error(`${labelPrefix}${vProblem}`), idx)

    let builtTunnel: TunnelConfig
    try {
      builtTunnel = buildSingleTunnelConfig(entry.config, effectiveEndpoints, entry.originalTunnel)
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e)
      throw tagTunnelErr(new Error(`${labelPrefix}${msg}`), idx)
    }

    builtTunnels.push({
      id: tid,
      ...(entry.name.trim() ? { name: entry.name.trim() } : {}),
      enabled: entry.enabled,
      tunnel: builtTunnel,
      ...(entry.endpointMode === 'custom' ? { connect_endpoints: effectiveEndpoints } : {}),
    })
  }

  // Check same-gateway listener overlaps among enabled protocols (TCP + UDP on same port is allowed!)
  const activeEntries = tunnelEntries
    .map((entry, idx) => ({ entry, idx }))
    .filter(({ entry }) => entry.enabled)
  for (let i = 0; i < activeEntries.length; i++) {
    const a = activeEntries[i]
    const aNet = tunnelDraftNet(a.entry.config)
    const aHost = a.entry.config.listen.trim() || '127.0.0.1'
    const [aStart, aEnd] = tunnelDraftPortRange(a.entry.config)
    for (let j = i + 1; j < activeEntries.length; j++) {
      const b = activeEntries[j]
      const bNet = tunnelDraftNet(b.entry.config)
      const bHost = b.entry.config.listen.trim() || '127.0.0.1'
      const [bStart, bEnd] = tunnelDraftPortRange(b.entry.config)
      if (aNet === bNet && aStart > 0 && bStart > 0 && aStart <= bEnd && bStart <= aEnd && listenOverlap(aHost, bHost)) {
        const rangeLabel = aStart === aEnd && bStart === bEnd ? `:${aStart}` : `:${Math.max(aStart, bStart)}–${Math.min(aEnd, bEnd)}`
        throw tagTunnelErr(
          new Error(
            `协议「${tunnelDraftTabLabel(a.entry, a.idx)}」与「${tunnelDraftTabLabel(b.entry, b.idx)}」的本地监听（${aNet.toUpperCase()} ${rangeLabel}）冲突；同端口仅允许 TCP 与 UDP 协议共存。`,
          ),
          b.idx,
        )
      }
    }
  }

  const primaryBuilt = builtTunnels.find((t) => t.enabled)!
  const topEndpoints =
    firstEnabled.endpointMode === 'inherit'
      ? normalizedShared.map((ep) => ({ ...ep, port: primaryBuilt.tunnel.listen_port || ep.port }))
      : normalizedShared
  const topPrimary = topEndpoints.find((ep) => ep.enabled) || topEndpoints[0]

  return {
    name,
    role,
    ...modeField,
    address: stripIpBrackets(topPrimary!.host),
    port: Number(topPrimary!.port),
    connect_endpoints: topEndpoints,
    tunnel: primaryBuilt.tunnel,
    tunnels: builtTunnels,
  }
}

export function buildPeerNodeSavePayload(
  meta: NodeMetaDraft,
  enableInbound: boolean,
  sharedEndpoints: ConnectEndpoint[],
  tunnelEntries: TunnelDraftEntry[],
): Record<string, unknown> {
  const name = meta.name.trim()
  if (!name || name.length > 128) throw new Error('节点名称需要 1 到 128 个字符。')
  if (meta.mode && meta.mode !== 'online' && meta.mode !== 'offline') {
    throw new Error('节点模式仅支持 online 或 offline。')
  }
  const modeField = meta.mode === 'offline' ? { mode: 'offline' as const } : {}

  if (!enableInbound) {
    return {
      name,
      role: 'peer',
      ...modeField,
      address: '',
      port: 0,
    }
  }

  return buildMultiNodeSavePayload('peer', meta, sharedEndpoints, tunnelEntries)
}
