import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import vm from 'node:vm'
import { test } from 'node:test'
import ts from 'typescript'

function transpile(relPath) {
  const src = readFileSync(new URL(relPath, import.meta.url), 'utf8')
  return ts.transpileModule(src, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
  }).outputText
}

function loadModules() {
  const cache = new Map()
  const req = (spec) => {
    const map = {
      '../format': '../src/format.ts',
      './format': '../src/format.ts',
    }
    const target = map[spec]
    if (!target) throw new Error(`Unexpected import: ${spec}`)
    if (!cache.has(target)) {
      const m = { exports: {} }
      const ctx = vm.createContext({ exports: m.exports, module: m, require: req, TextEncoder, structuredClone })
      vm.runInContext(transpile(target), ctx)
      cache.set(target, m.exports)
    }
    return cache.get(target)
  }
  const format = req('../format')
  const payloadMod = { exports: {} }
  const ctx = vm.createContext({
    exports: payloadMod.exports,
    module: payloadMod,
    require: req,
    TextEncoder,
    structuredClone,
  })
  vm.runInContext(transpile('../src/lib/nodePayload.ts'), ctx)
  return { format, payload: payloadMod.exports }
}

const DEMO_CERT = '-----BEGIN CERTIFICATE-----\nZGVtbw==\n-----END CERTIFICATE-----'
const DEMO_KEY = '-----BEGIN PRIVATE KEY-----\nZGVtbw==\n-----END PRIVATE KEY-----'

test('VLESS + TLS + Vision builds clean server payload', () => {
  const { payload } = loadModules()
  const { draft, endpoints, originalTunnel } = payload.nodeToDraft(undefined, 'gw-1')
  Object.assign(draft, {
    name: 'Edge Tokyo',
    listen: '0.0.0.0',
    listenPort: '443',
    protocol: 'vless',
    transport: 'tcp',
    security: 'tls',
    flow: 'xtls-rprx-vision',
    cert: DEMO_CERT,
    key: DEMO_KEY,
  })
  endpoints[0].host = 'tokyo.example.com'
  const out = payload.buildNodeSavePayload('server', draft, endpoints, originalTunnel)
  assert.equal(out.name, 'Edge Tokyo')
  assert.equal(out.address, 'tokyo.example.com')
  assert.equal(out.tunnel.protocol, 'vless')
  assert.equal(out.tunnel.transport_security, 'tls')
  assert.equal(out.tunnel.flow, 'xtls-rprx-vision')
  assert.equal(out.tunnel.listen_port, 443)
})

test('REALITY + XHTTP auto selects stream-one without download endpoint and rejects xhttpTLS=true', () => {
  const { payload } = loadModules()
  const { draft, endpoints, originalTunnel } = payload.nodeToDraft(undefined, 'gw-2')
  Object.assign(draft, {
    name: 'Reality XHTTP',
    protocol: 'vless',
    transport: 'xhttp',
    security: 'reality',
    xhttpMode: 'auto',
    xhttpTLS: true,
    dest: 'www.microsoft.com:443',
    privateKey: 'privkey',
    shortIDs: 'a1b2c3d4',
    names: 'www.microsoft.com',
  })
  endpoints[0].host = 'edge.example.com'
  assert.equal(payload.effectiveXhttpMode(draft), 'stream-one')
  assert.throws(() => payload.buildNodeSavePayload('server', draft, endpoints, originalTunnel), /关闭连接 HTTPS/)

  draft.xhttpTLS = false
  const out = payload.buildNodeSavePayload('server', draft, endpoints, originalTunnel)
  assert.equal(out.tunnel.xhttp.mode, 'auto')
  assert.equal(out.tunnel.xhttp.tls, false)
  assert.equal(out.tunnel.reality.dest, 'www.microsoft.com:443')
})

test('XHTTP custom header tokenizer rejects duplicate keys and disallowed headers', () => {
  const { payload } = loadModules()
  assert.deepEqual(
    JSON.parse(JSON.stringify(payload.parseXHTTPHeaders('{"User-Agent":"Chrome/156","X-Custom-Env":"prod"}'))),
    { 'User-Agent': 'Chrome/156', 'X-Custom-Env': 'prod' },
  )
  assert.throws(() => payload.parseXHTTPHeaders('{"User-Agent":"A","user-agent":"B"}'), /重复/)
  assert.throws(() => payload.parseXHTTPHeaders('{"Authorization":"Bearer x"}'), /不允许请求头/)
})

test('Hysteria2 enforces QUIC + TLS + password and client payload stays stripped', () => {
  const { payload } = loadModules()
  const { draft, endpoints, originalTunnel } = payload.nodeToDraft(undefined, 'hy-1')
  Object.assign(draft, {
    name: 'HY2 Gateway',
    protocol: 'hysteria2',
    transport: 'quic',
    security: 'tls',
    cert: DEMO_CERT,
    key: DEMO_KEY,
    password: '',
  })
  endpoints[0].host = 'hy.example.com'
  assert.throws(() => payload.buildNodeSavePayload('server', draft, endpoints, originalTunnel), /Hysteria2 密码/)

  draft.password = 'super-secret'
  const out = payload.buildNodeSavePayload('server', draft, endpoints, originalTunnel)
  assert.equal(out.tunnel.protocol, 'hysteria2')
  assert.equal(out.tunnel.hysteria2.password, 'super-secret')

  const clientOut = JSON.parse(JSON.stringify(payload.buildNodeSavePayload('client', draft, endpoints, originalTunnel)))
  assert.deepEqual(clientOut, { name: 'HY2 Gateway', role: 'client', address: '', port: 0 })

  draft.mode = 'offline'
  const offlineServer = payload.buildNodeSavePayload('server', draft, endpoints, originalTunnel)
  assert.equal(offlineServer.mode, 'offline')
  const offlineClient = JSON.parse(JSON.stringify(payload.buildNodeSavePayload('client', draft, endpoints, originalTunnel)))
  assert.deepEqual(offlineClient, { name: 'HY2 Gateway', role: 'client', mode: 'offline', address: '', port: 0 })

  const roundTrip = payload.nodeToDraft({ id: 'c-off', name: 'Airgap', role: 'client', mode: 'offline', address: '', port: 0, revoked: false, desired_revision: 2, applied_revision: 0, exported_revision: 2, last_seen: 0, error: '' })
  assert.equal(roundTrip.draft.mode, 'offline')
  const embeddedLocked = payload.nodeToDraft({ id: 'gw-emb', name: 'Builtin', role: 'server', mode: 'offline', embedded: true, address: '127.0.0.1', port: 443, revoked: false, desired_revision: 1, applied_revision: 1, last_seen: 100, error: '' })
  assert.equal(embeddedLocked.draft.mode, 'online')
})

test('Mapping validation detects tunnel port conflict and enabled overlap', () => {
  const { format } = loadModules()
  const nodes = [
    {
      id: 'srv-1',
      name: 'GW',
      role: 'server',
      address: 'gw.example.com',
      port: 443,
      connect_endpoints: [{ id: 'ep1', name: 'Primary', host: 'gw.example.com', port: 443, enabled: true }],
      tunnel: { listen_host: '0.0.0.0', listen_port: 443 },
      revoked: false,
      desired_revision: 1,
      applied_revision: 1,
      last_seen: Math.floor(Date.now() / 1000),
      error: '',
    },
    {
      id: 'cli-1',
      name: 'Office',
      role: 'client',
      address: '',
      port: 0,
      revoked: false,
      desired_revision: 1,
      applied_revision: 1,
      last_seen: Math.floor(Date.now() / 1000),
      error: '',
    },
  ]
  const conflict = format.validateMapping(
    {
      name: 'Web',
      serverId: 'srv-1',
      clientId: 'cli-1',
      connectEndpointId: 'ep1',
      pool: 2,
      listenHost: '0.0.0.0',
      listenPort: '443',
      targetHost: '127.0.0.1',
      targetPort: '8080',
      network: 'tcp',
      enabled: true,
    },
    nodes,
    [],
  )
  assert.match(conflict || '', /本地隧道监听冲突/)

  const ok = format.validateMapping(
    {
      name: 'Web',
      serverId: 'srv-1',
      clientId: 'cli-1',
      connectEndpointId: 'ep1',
      pool: 2,
      listenHost: '0.0.0.0',
      listenPort: '8443',
      targetHost: '127.0.0.1',
      targetPort: '8080',
      network: 'tcp',
      enabled: true,
    },
    nodes,
    [],
  )
  assert.equal(ok, null)
})

test('Full IPv4, IPv6, bracketed IPv6, and dual-stack validation and payload normalization', () => {
  const { format, payload } = loadModules()

  assert.equal(format.endpoint('fd00:17::6', 8444), '[fd00:17::6]:8444')
  assert.equal(format.endpoint('[fd00:17::6]', 8444), '[fd00:17::6]:8444')
  assert.equal(format.endpoint('::', 8444), '[::]:8444')
  assert.equal(format.endpoint('[::]', 8444), '[::]:8444')
  assert.equal(format.endpoint('0.0.0.0', 8444), '0.0.0.0:8444')

  assert.equal(format.looksLikeIP('::'), true)
  assert.equal(format.looksLikeIP('[::]'), true)
  assert.equal(format.looksLikeIP('fd00:17::6'), true)
  assert.equal(format.looksLikeIP('[fd00:17::6]'), true)
  assert.equal(format.looksLikeIP('[127.0.0.1]'), false)

  const { draft, endpoints, originalTunnel } = payload.nodeToDraft(undefined, 'gw-v6')
  Object.assign(draft, {
    name: 'DualStack GW',
    listen: '[::]',
    listenPort: '8444',
    protocol: 'vless',
    transport: 'tcp',
    security: 'tls',
    cert: DEMO_CERT,
    key: DEMO_KEY,
  })
  endpoints[0].host = '[fd00:17::6]'
  endpoints[0].port = 8444
  const out = payload.buildNodeSavePayload('server', draft, endpoints, originalTunnel)
  assert.equal(out.tunnel.listen_host, '::')
  assert.equal(out.address, 'fd00:17::6')
  assert.equal(out.connect_endpoints[0].host, 'fd00:17::6')

  // Dual-stack `::` conflicts with IPv4 `0.0.0.0` on same port, whereas IPv4 `0.0.0.0` coexists with unicast IPv6 `fd00:17::6`
  const nodesV4Wild = [
    {
      id: 'srv-v4',
      name: 'GW-V4',
      role: 'server',
      address: '1.2.3.4',
      port: 8444,
      connect_endpoints: [{ id: 'ep1', name: 'Primary', host: '1.2.3.4', port: 8444, enabled: true }],
      tunnel: { listen_host: '0.0.0.0', listen_port: 8444 },
      revoked: false,
      desired_revision: 1,
      applied_revision: 1,
      last_seen: Math.floor(Date.now() / 1000),
      error: '',
    },
    {
      id: 'cli-1',
      name: 'Client',
      role: 'client',
      address: '',
      port: 0,
      revoked: false,
      desired_revision: 1,
      applied_revision: 1,
      last_seen: Math.floor(Date.now() / 1000),
      error: '',
    },
  ]
  const dualOverlap = format.validateMapping(
    {
      name: 'DualConflict',
      serverId: 'srv-v4',
      clientId: 'cli-1',
      connectEndpointId: 'ep1',
      pool: 1,
      listenHost: '::',
      listenPort: '8444',
      targetHost: '::1',
      targetPort: '8080',
      network: 'tcp',
      enabled: true,
    },
    nodesV4Wild,
    [],
  )
  assert.match(dualOverlap || '', /本地隧道监听冲突/)

  const unicastV6Coexist = format.validateMapping(
    {
      name: 'UnicastV6',
      serverId: 'srv-v4',
      clientId: 'cli-1',
      connectEndpointId: 'ep1',
      pool: 1,
      listenHost: '[fd00:17::6]',
      listenPort: '8444',
      targetHost: '[fd00:17::9]',
      targetPort: '8080',
      network: 'tcp',
      enabled: true,
    },
    nodesV4Wild,
    [],
  )
  assert.equal(unicastV6Coexist, null)
})

test('Single-gateway multi-protocol payload supports TCP+UDP same-port coexistence, CDN override, and conflict checks', () => {
  const { format, payload } = loadModules()

  const init = payload.nodeToMultiDraft(undefined, 'gw-multi')
  init.meta.name = 'HK-Multi-GW'
  init.sharedEndpoints[0].host = '203.0.113.88'

  // Tab 1: VLESS + REALITY on TCP :443 (inheriting gateway host 203.0.113.88)
  Object.assign(init.tunnels[0].config, {
    listen: '0.0.0.0',
    listenPort: '443',
    protocol: 'vless',
    transport: 'tcp',
    security: 'reality',
    dest: 'www.microsoft.com:443',
    privateKey: 'privkey1',
    shortIDs: '01020304',
    names: 'www.microsoft.com',
  })
  init.tunnels[0].name = 'REALITY直连'

  // Tab 2: createNewTunnelDraftEntry automatically picks Hysteria2 on UDP :443 to coexist with TCP :443!
  const tab2 = payload.createNewTunnelDraftEntry(init.tunnels, init.sharedEndpoints)
  assert.equal(tab2.config.protocol, 'hysteria2')
  assert.equal(tab2.config.listenPort, '443')
  // Deleting an entry and adding another must never recycle its id (mappings bind by tunnel_id)
  const recycled = payload.createNewTunnelDraftEntry(init.tunnels, init.sharedEndpoints)
  assert.notEqual(recycled.id, tab2.id)
  assert.match(tab2.id, /^proto-[0-9a-z]+-[0-9a-f]{8}$/)
  Object.assign(tab2.config, {
    cert: DEMO_CERT,
    key: DEMO_KEY,
    password: 'hy2-secret-password',
  })
  tab2.name = 'HY2高速'
  init.tunnels.push(tab2)

  // Tab 3: VLESS + XHTTP on TCP :18080 with custom Cloudflare CDN endpoint cdn.example.com:443
  const tab3 = payload.createNewTunnelDraftEntry(init.tunnels, init.sharedEndpoints)
  tab3.name = 'XHTTP-CDN'
  tab3.endpointMode = 'custom'
  tab3.customEndpoints = [
    { id: 'cdn-ep', name: 'CF CDN', host: 'cdn.example.com', port: 443, enabled: true },
  ]
  Object.assign(tab3.config, {
    listen: '127.0.0.1',
    listenPort: '18080',
    protocol: 'vless',
    transport: 'xhttp',
    security: 'tls',
    xhttpMode: 'packet-up',
    xhttpTLS: true,
    cert: DEMO_CERT,
    key: DEMO_KEY,
  })
  init.tunnels.push(tab3)

  const savedPayload = payload.buildMultiNodeSavePayload('server', init.meta, init.sharedEndpoints, init.tunnels)
  assert.equal(savedPayload.tunnels.length, 3)
  assert.equal(savedPayload.tunnels[0].id, 'primary')
  assert.equal(savedPayload.tunnels[0].connect_endpoints, undefined, 'inherited mode omits per-tunnel endpoints')
  assert.equal(savedPayload.tunnels[1].tunnel.protocol, 'hysteria2')
  assert.equal(savedPayload.tunnels[1].tunnel.listen_port, 443)
  assert.equal(savedPayload.tunnels[2].connect_endpoints[0].host, 'cdn.example.com')
  assert.equal(savedPayload.tunnels[2].connect_endpoints[0].port, 443)

  // Round-trip back through nodeToMultiDraft
  const roundTrip = payload.nodeToMultiDraft({
    id: 'srv-multi',
    ...savedPayload,
    revoked: false,
    desired_revision: 1,
    applied_revision: 1,
    last_seen: 100,
    error: '',
  })
  assert.equal(roundTrip.tunnels.length, 3)
  assert.equal(roundTrip.tunnels[0].endpointMode, 'inherit')
  assert.equal(roundTrip.tunnels[1].endpointMode, 'inherit')
  assert.equal(roundTrip.tunnels[2].endpointMode, 'custom')
  assert.equal(roundTrip.tunnels[2].customEndpoints[0].host, 'cdn.example.com')

  // Two TCP protocols on overlapping 0.0.0.0:443 must be rejected
  const badTunnels = structuredClone(init.tunnels)
  badTunnels[2].config.listen = '0.0.0.0'
  badTunnels[2].config.listenPort = '443'
  assert.throws(
    () => payload.buildMultiNodeSavePayload('server', init.meta, init.sharedEndpoints, badTunnels),
    /本地监听（TCP :443）冲突/,
  )

  // validateMapping checks conflicts across ALL enabled tunnels on the gateway and validates per-tunnel endpoints
  const multiServerNode = {
    id: 'srv-multi',
    ...savedPayload,
    revoked: false,
    desired_revision: 1,
    applied_revision: 1,
    last_seen: Math.floor(Date.now() / 1000),
    error: '',
  }
  const clientNode = {
    id: 'cli-1',
    name: 'Client-1',
    role: 'client',
    address: '',
    port: 0,
    revoked: false,
    desired_revision: 1,
    applied_revision: 1,
    last_seen: Math.floor(Date.now() / 1000),
    error: '',
  }

  // UDP mapping on :443 conflicts with Tab 2 (Hysteria2 UDP :443) even when mapping selects Tab 1 (REALITY)!
  const udpClash = format.validateMapping(
    {
      name: 'DNS-UDP',
      serverId: 'srv-multi',
      clientId: 'cli-1',
      tunnelId: 'primary',
      pool: 1,
      listenHost: '0.0.0.0',
      listenPort: '443',
      targetHost: '127.0.0.1',
      targetPort: '53',
      network: 'udp',
      enabled: true,
    },
    [multiServerNode, clientNode],
    [],
  )
  assert.match(udpClash || '', /本地隧道监听冲突/)

  // Mapping bound to Tab 3 (XHTTP-CDN) accepts custom endpoint 'cdn-ep' and rejects 'primary'
  const cdnOk = format.validateMapping(
    {
      name: 'Web-CDN',
      serverId: 'srv-multi',
      clientId: 'cli-1',
      tunnelId: tab3.id,
      connectEndpointId: 'cdn-ep',
      pool: 2,
      listenHost: '0.0.0.0',
      listenPort: '20080',
      targetHost: '127.0.0.1',
      targetPort: '8080',
      network: 'tcp',
      enabled: true,
    },
    [multiServerNode, clientNode],
    [],
  )
  assert.equal(cdnOk, null)

  const wrongEp = format.validateMapping(
    {
      name: 'Web-WrongEp',
      serverId: 'srv-multi',
      clientId: 'cli-1',
      tunnelId: tab3.id,
      connectEndpointId: 'non-existent',
      pool: 1,
      listenHost: '0.0.0.0',
      listenPort: '20081',
      targetHost: '127.0.0.1',
      targetPort: '8080',
      network: 'tcp',
      enabled: true,
    },
    [multiServerNode, clientNode],
    [],
  )
  assert.match(wrongEp || '', /所选连接地址/)
})

test('Tsubasa quic & obfs payloads normalize domains, reject overflow & invalid inputs, and clear on tab switch', () => {
  const { format, payload } = loadModules()

  // 1. look: 'quic' normalizes domain, accepts IPv6 bracketed fallback_site and "none", omits obfs_prefix
  const { draft, endpoints, originalTunnel } = payload.nodeToDraft(undefined, 'ts-quic')
  Object.assign(draft, {
    name: 'Tsubasa QUIC GW',
    listen: '0.0.0.0',
    listenPort: '443',
    protocol: 'tsubasa',
    password: 'tsubasa-secret-key-43chars-example-01234567',
    tsubasaLook: 'quic',
    tsubasaObfsPrefix: 'tls',
    tsubasaLookDomain: '  Cloudflare.COM  ',
    tsubasaFallbackSite: '[2606:4700:4700::1111]:443',
    tsubasaPortCount: 4,
    tsubasaPaths: 4,
    tsubasaFec: true,
    tsubasaMaxRate: '200Mbps',
    // Simulate stale TLS / REALITY / XHTTP / VLESS fields that MUST be stripped
    security: 'tls',
    cert: DEMO_CERT,
    key: DEMO_KEY,
    ca: DEMO_CERT,
    flow: 'xtls-rprx-vision',
    enc: 'mlkem768x25519plus.random.600s.demo',
  })
  endpoints[0].host = 'ts.example.com'
  endpoints[0].port = 443

  assert.equal(payload.tunnelDraftNet(draft), 'udp')
  assert.deepEqual(JSON.parse(JSON.stringify(payload.tunnelDraftPortRange(draft))), [443, 446])

  const quicOut = payload.buildNodeSavePayload('server', draft, endpoints, originalTunnel)
  assert.equal(quicOut.tunnel.protocol, 'tsubasa')
  assert.equal(quicOut.tunnel.transport_security, '')
  assert.equal(quicOut.tunnel.cert_pem, undefined)
  assert.equal(quicOut.tunnel.key_pem, undefined)
  assert.equal(quicOut.tunnel.ca_pem, undefined)
  assert.equal(quicOut.tunnel.reality, undefined)
  assert.equal(quicOut.tunnel.hysteria2, undefined)
  assert.equal(quicOut.tunnel.xhttp, undefined)
  assert.equal(quicOut.tunnel.flow, undefined)
  assert.equal(quicOut.tunnel.decryption, undefined)
  assert.equal(quicOut.tunnel.encryption, undefined)
  assert.equal(quicOut.tunnel.tsubasa.look, 'quic')
  assert.equal(quicOut.tunnel.tsubasa.look_domain, 'cloudflare.com')
  assert.equal(quicOut.tunnel.tsubasa.fallback_site, '[2606:4700:4700::1111]:443')
  assert.equal(quicOut.tunnel.tsubasa.obfs_prefix, undefined)
  assert.equal(quicOut.tunnel.tsubasa.port_count, 4)
  assert.equal(quicOut.tunnel.tsubasa.paths, 4)
  assert.equal(quicOut.tunnel.tsubasa.fec, true)
  assert.equal(quicOut.tunnel.tsubasa.max_rate, '200Mbps')

  // fallback_site: "none" accepted
  draft.tsubasaFallbackSite = 'none'
  const noneOut = payload.buildNodeSavePayload('server', draft, endpoints, originalTunnel)
  assert.equal(noneOut.tunnel.tsubasa.fallback_site, 'none')

  // IP literal look_domain rejected
  draft.tsubasaLookDomain = '1.1.1.1'
  assert.throws(() => payload.buildNodeSavePayload('server', draft, endpoints, originalTunnel), /握手域名|look_domain/)

  // Invalid max_rate rejected
  draft.tsubasaLookDomain = 'cloudflare.com'
  draft.tsubasaMaxRate = '0.5Kbps'
  assert.throws(() => payload.buildNodeSavePayload('server', draft, endpoints, originalTunnel), /带宽|max_rate/)
  draft.tsubasaMaxRate = ''

  // 2. look: 'obfs' with obfs_prefix: 'tls' omits look_domain and fallback_site
  draft.tsubasaLook = 'obfs'
  draft.tsubasaObfsPrefix = 'tls'
  draft.tsubasaLookDomain = 'cloudflare.com'
  draft.tsubasaFallbackSite = 'cloudflare.com:443'
  draft.tsubasaPaths = 0
  draft.tsubasaFec = false
  const obfsOut = payload.buildNodeSavePayload('server', draft, endpoints, originalTunnel)
  assert.equal(obfsOut.tunnel.tsubasa.look, 'obfs')
  assert.equal(obfsOut.tunnel.tsubasa.obfs_prefix, 'tls')
  assert.equal(obfsOut.tunnel.tsubasa.look_domain, undefined)
  assert.equal(obfsOut.tunnel.tsubasa.fallback_site, undefined)
  assert.equal(obfsOut.tunnel.tsubasa.paths, undefined)
  assert.equal(obfsOut.tunnel.tsubasa.fec, false)

  // 3. Port-range overflow rejected for BOTH listenPort and custom ConnectEndpoint.port
  const overflowListen = structuredClone(draft)
  overflowListen.listenPort = '65534'
  overflowListen.tsubasaPortCount = 4
  assert.throws(() => payload.buildNodeSavePayload('server', overflowListen, endpoints, originalTunnel), /65535/)

  const multiOverflow = payload.nodeToMultiDraft(undefined, 'gw-ovf')
  multiOverflow.meta.name = 'Overflow GW'
  multiOverflow.sharedEndpoints[0].host = 'ts.example.com'
  Object.assign(multiOverflow.tunnels[0].config, {
    protocol: 'tsubasa',
    listen: '0.0.0.0',
    listenPort: '443',
    password: 'tsubasa-secret-key-43chars-example-01234567',
    tsubasaLook: 'obfs',
    tsubasaPortCount: 2,
  })
  multiOverflow.tunnels[0].endpointMode = 'custom'
  multiOverflow.tunnels[0].customEndpoints = [
    { id: 'ep-hi', name: 'High', host: 'ts.example.com', port: 65535, enabled: true },
  ]
  assert.throws(
    () => payload.buildMultiNodeSavePayload('server', multiOverflow.meta, multiOverflow.sharedEndpoints, multiOverflow.tunnels),
    /65535/,
  )

  // Disabled custom ConnectEndpoint with port overflow must also be rejected (matches backend store.rs)
  const multiDisabledOverflow = structuredClone(multiOverflow)
  multiDisabledOverflow.tunnels[0].customEndpoints = [
    { id: 'ep-ok', name: 'Primary', host: 'ts.example.com', port: 443, enabled: true },
    { id: 'ep-dis-hi', name: 'DisabledHigh', host: 'ts.example.com', port: 65535, enabled: false },
  ]
  assert.throws(
    () =>
      payload.buildMultiNodeSavePayload(
        'server',
        multiDisabledOverflow.meta,
        multiDisabledOverflow.sharedEndpoints,
        multiDisabledOverflow.tunnels,
      ),
    /65535/,
  )

  // 4. Same-gateway UDP range overlap rejected (Hysteria2 :445 vs Tsubasa :443..446), while TCP :443 + Tsubasa UDP :443..446 allowed
  const multi = payload.nodeToMultiDraft(undefined, 'gw-coexist')
  multi.meta.name = 'Coexist GW'
  multi.sharedEndpoints[0].host = 'gw.example.com'
  Object.assign(multi.tunnels[0].config, {
    protocol: 'vless',
    transport: 'tcp',
    security: 'reality',
    listen: '0.0.0.0',
    listenPort: '443',
    dest: 'www.microsoft.com:443',
    privateKey: 'privkey1',
    shortIDs: '01020304',
    names: 'www.microsoft.com',
  })
  const tsTab = payload.createNewTunnelDraftEntry(multi.tunnels, multi.sharedEndpoints)
  Object.assign(tsTab.config, {
    protocol: 'tsubasa',
    transport: 'quic',
    listen: '0.0.0.0',
    listenPort: '443',
    password: 'tsubasa-secret-key-43chars-example-01234567',
    tsubasaLook: 'quic',
    tsubasaLookDomain: 'cloudflare.com',
    tsubasaPortCount: 4,
    tsubasaFec: true,
  })
  multi.tunnels.push(tsTab)
  const coexistSaved = payload.buildMultiNodeSavePayload('server', multi.meta, multi.sharedEndpoints, multi.tunnels)
  assert.equal(coexistSaved.tunnels.length, 2)
  assert.equal(coexistSaved.tunnels[1].tunnel.protocol, 'tsubasa')

  // Round-trip back through nodeToMultiDraft
  const rt = payload.nodeToMultiDraft({
    id: 'srv-coexist',
    ...coexistSaved,
    revoked: false,
    desired_revision: 1,
    applied_revision: 1,
    last_seen: 100,
    error: '',
  })
  assert.equal(rt.tunnels[1].config.protocol, 'tsubasa')
  assert.equal(rt.tunnels[1].config.tsubasaLook, 'quic')
  assert.equal(rt.tunnels[1].config.tsubasaLookDomain, 'cloudflare.com')
  assert.equal(rt.tunnels[1].config.tsubasaPortCount, 4)
  assert.equal(rt.tunnels[1].config.tsubasaFec, true)

  // Adding Hysteria2 on UDP :445 overlaps Tsubasa UDP :443..446
  const hyOverlap = payload.createNewTunnelDraftEntry(multi.tunnels, multi.sharedEndpoints)
  Object.assign(hyOverlap.config, {
    protocol: 'hysteria2',
    transport: 'quic',
    security: 'tls',
    listen: '0.0.0.0',
    listenPort: '445',
    cert: DEMO_CERT,
    key: DEMO_KEY,
    password: 'hy2-password',
  })
  const multiOverlap = structuredClone(multi.tunnels)
  multiOverlap.push(hyOverlap)
  assert.throws(
    () => payload.buildMultiNodeSavePayload('server', multi.meta, multi.sharedEndpoints, multiOverlap),
    /UDP.*冲突/,
  )

  // validateMapping rejects UDP mapping on :445 overlapping Tsubasa :443..446
  const srvNode = {
    id: 'srv-coexist',
    ...coexistSaved,
    revoked: false,
    desired_revision: 1,
    applied_revision: 1,
    last_seen: Math.floor(Date.now() / 1000),
    error: '',
  }
  const cliNode = {
    id: 'cli-1',
    name: 'Client-1',
    role: 'client',
    address: '',
    port: 0,
    revoked: false,
    desired_revision: 1,
    applied_revision: 1,
    last_seen: Math.floor(Date.now() / 1000),
    error: '',
  }
  const mapClash = format.validateMapping(
    {
      name: 'UDP-445',
      serverId: 'srv-coexist',
      clientId: 'cli-1',
      tunnelId: 'primary',
      pool: 1,
      listenHost: '0.0.0.0',
      listenPort: '445',
      targetHost: '127.0.0.1',
      targetPort: '53',
      network: 'udp',
      enabled: true,
    },
    [srvNode, cliNode],
    [],
  )
  assert.match(mapClash || '', /本地隧道监听冲突/)

  // 5. Switching draft tab from tsubasa back to vless or hysteria2 emits undefined for tunnel.tsubasa
  const switchedVless = structuredClone(draft)
  switchedVless.protocol = 'vless'
  switchedVless.transport = 'tcp'
  switchedVless.security = 'tls'
  switchedVless.cert = DEMO_CERT
  switchedVless.key = DEMO_KEY
  const vlessOut = payload.buildNodeSavePayload('server', switchedVless, endpoints, originalTunnel)
  assert.equal(vlessOut.tunnel.tsubasa, undefined)

  const switchedHy2 = structuredClone(draft)
  switchedHy2.protocol = 'hysteria2'
  switchedHy2.transport = 'quic'
  switchedHy2.security = 'tls'
  switchedHy2.cert = DEMO_CERT
  switchedHy2.key = DEMO_KEY
  switchedHy2.password = 'hy2-secret'
  const hy2Out = payload.buildNodeSavePayload('server', switchedHy2, endpoints, originalTunnel)
  assert.equal(hy2Out.tunnel.tsubasa, undefined)
})

test('Pre-upgrade sessionStorage draft backfill fills missing tsubasa fields without throwing', () => {
  const { payload } = loadModules()
  const preUpgrade = [
    {
      id: 'primary',
      name: '',
      enabled: true,
      endpointMode: 'inherit',
      customEndpoints: [],
      options: { mode: 'random', authentication: 'x25519', ttl: 30 },
      originalTunnel: {},
      config: {
        id: '',
        name: 'Legacy Draft',
        mode: 'online',
        address: '',
        port: '443',
        listenPort: '443',
        protocol: 'vless',
        transport: 'tcp',
        security: 'tls',
        flow: '',
        enc: '',
        cert: DEMO_CERT,
        key: DEMO_KEY,
        ca: '',
        listen: '0.0.0.0',
        dest: '',
        privateKey: '',
        shortIDs: '',
        names: '',
        password: 'tsubasa-secret-key-43chars-example-01234567',
      },
    },
    {
      id: 'ts-existing',
      name: 'Existing Obfs',
      enabled: true,
      endpointMode: 'inherit',
      customEndpoints: [],
      options: { mode: 'random', authentication: 'x25519', ttl: 30 },
      originalTunnel: {},
      config: {
        id: '',
        name: 'Existing Obfs',
        mode: 'online',
        address: '',
        port: '8443',
        listenPort: '8443',
        protocol: 'tsubasa',
        transport: 'quic',
        security: 'tls',
        flow: '',
        enc: '',
        cert: '',
        key: '',
        ca: '',
        listen: '0.0.0.0',
        dest: '',
        privateKey: '',
        shortIDs: '',
        names: '',
        password: 'tsubasa-secret-key-43chars-example-01234567',
        tsubasaLook: 'obfs',
        tsubasaObfsPrefix: 'tls',
        tsubasaLookDomain: '',
        tsubasaFallbackSite: '',
        tsubasaPortCount: 4,
        tsubasaPaths: 2,
        tsubasaFec: false,
        tsubasaMaxRate: '200Mbps',
      },
    },
  ]

  const restored = payload.backfillTunnelDraftEntries(preUpgrade)
  assert.equal(restored[0].config.tsubasaLook, 'quic')
  assert.equal(restored[0].config.tsubasaObfsPrefix, 'plain')
  assert.equal(restored[0].config.tsubasaLookDomain, '')
  assert.equal(restored[0].config.tsubasaFallbackSite, '')
  assert.equal(restored[0].config.tsubasaPortCount, 1)
  assert.equal(restored[0].config.tsubasaPaths, 0)
  assert.equal(restored[0].config.tsubasaFec, true)
  assert.equal(restored[0].config.tsubasaMaxRate, '')

  // Existing explicit values are preserved intact
  assert.equal(restored[1].config.tsubasaLook, 'obfs')
  assert.equal(restored[1].config.tsubasaObfsPrefix, 'tls')
  assert.equal(restored[1].config.tsubasaPortCount, 4)
  assert.equal(restored[1].config.tsubasaPaths, 2)
  assert.equal(restored[1].config.tsubasaFec, false)
  assert.equal(restored[1].config.tsubasaMaxRate, '200Mbps')

  // Switching pre-upgrade draft to Tsubasa must validate cleanly rather than throw TypeError on undefined.trim()
  restored[0].config.protocol = 'tsubasa'
  restored[0].config.transport = 'quic'
  const meta = { id: '', name: 'Restored GW', mode: 'online', address: '', port: '443' }
  const endpoints = [{ id: 'ep1', name: 'Primary', host: 'gw.example.com', port: 443, enabled: true }]
  assert.throws(
    () => payload.buildMultiNodeSavePayload('server', meta, endpoints, [restored[0]]),
    /look_domain/,
  )
})

test('Tsubasa isolates tsubasaPassword from Hysteria2 password, normalizes 0 max_rate, rejects leading-zero fallback port, and matches backend protocol fallback order', () => {
  const { payload, format } = loadModules()

  // 1. Existing Hysteria2 node loaded into multi-draft must NOT leak its password when protocol switches to tsubasa
  const hy2Loaded = payload.nodeToMultiDraft({
    id: 'srv-hy2',
    name: 'Hy2 GW',
    role: 'server',
    address: 'gw.example.com',
    port: 443,
    revoked: false,
    desired_revision: 1,
    applied_revision: 1,
    last_seen: 100,
    error: '',
    tunnel: {
      protocol: 'hysteria2',
      listen_port: 443,
      cert_pem: DEMO_CERT,
      key_pem: DEMO_KEY,
      hysteria2: { password: 'hy2-only-secret-password' },
    },
  })
  assert.equal(hy2Loaded.tunnels[0].config.password, 'hy2-only-secret-password')
  assert.equal(hy2Loaded.tunnels[0].config.tsubasaPassword, '')

  // Switching protocol to tsubasa without setting tsubasaPassword must reject empty Tsubasa password (never submit hy2 password!)
  const switchedToTs = structuredClone(hy2Loaded)
  switchedToTs.tunnels[0].config.protocol = 'tsubasa'
  switchedToTs.tunnels[0].config.tsubasaLook = 'obfs'
  assert.throws(
    () =>
      payload.buildMultiNodeSavePayload(
        'server',
        switchedToTs.meta,
        switchedToTs.sharedEndpoints,
        switchedToTs.tunnels,
      ),
    /Tsubasa.*密码/,
  )

  // Setting tsubasaPassword preserves Hysteria2 password untouched on the draft
  switchedToTs.tunnels[0].config.tsubasaPassword = 'tsubasa-distinct-secret'
  const tsSaved = payload.buildMultiNodeSavePayload(
    'server',
    switchedToTs.meta,
    switchedToTs.sharedEndpoints,
    switchedToTs.tunnels,
  )
  assert.equal(tsSaved.tunnel.tsubasa.password, 'tsubasa-distinct-secret')
  assert.equal(switchedToTs.tunnels[0].config.password, 'hy2-only-secret-password')

  // 2. "0" and "0Mbps" max_rate normalize to omitted max_rate (unlimited, matching backend model::bandwidth_bytes)
  for (const zeroRate of ['0', '0Kbps', '0Mbps', '0Gbps']) {
    switchedToTs.tunnels[0].config.tsubasaMaxRate = zeroRate
    const outZero = payload.buildMultiNodeSavePayload(
      'server',
      switchedToTs.meta,
      switchedToTs.sharedEndpoints,
      switchedToTs.tunnels,
    )
    assert.equal(outZero.tunnel.tsubasa.max_rate, undefined, `max_rate=${zeroRate} should normalize to unlimited`)
  }

  // 3. Leading-zero fallback_site port (e.g. "cloudflare.com:0443") rejected to match backend parse_fallback_site
  switchedToTs.tunnels[0].config.tsubasaLook = 'quic'
  switchedToTs.tunnels[0].config.tsubasaLookDomain = 'cloudflare.com'
  switchedToTs.tunnels[0].config.tsubasaFallbackSite = 'cloudflare.com:0443'
  assert.throws(
    () =>
      payload.buildMultiNodeSavePayload(
        'server',
        switchedToTs.meta,
        switchedToTs.sharedEndpoints,
        switchedToTs.tunnels,
      ),
    /端口|fallback_site/,
  )

  // 4. Empty protocol fallback order matches backend LocalTLS::effective_protocol (hysteria2 before tsubasa, whitespace ignored)
  assert.equal(
    format.tunnelConfigNet({
      protocol: '',
      hysteria2: { password: '   ' },
      tsubasa: { password: '   ' },
    }),
    'tcp',
  )
})

test('nodeHasInbound, buildPeerNodeSavePayload, and nodeRouteBreakdown support pure-outbound and multi-protocol inbound peers', () => {
  const { format, payload } = loadModules()

  assert.equal(format.nodeHasInbound(null), false)
  assert.equal(format.nodeHasInbound(undefined), false)

  // 1. Pure-outbound peer payload (enableInbound === false) emits role: 'peer', empty address/port, and zero tunnels/connect_endpoints
  const initOut = payload.nodeToMultiDraft(undefined, 'NAS-Home')
  assert.equal(initOut.enableInbound, false, 'Brand-new peer draft defaults enableInbound to false')
  initOut.meta.name = '  Home-NAS  '
  const pureOutboundPayload = JSON.parse(
    JSON.stringify(
      payload.buildPeerNodeSavePayload(initOut.meta, false, initOut.sharedEndpoints, initOut.tunnels),
    ),
  )
  assert.deepEqual(pureOutboundPayload, {
    name: 'Home-NAS',
    role: 'peer',
    address: '',
    port: 0,
  })

  initOut.meta.mode = 'offline'
  const offlineOutboundPayload = JSON.parse(
    JSON.stringify(
      payload.buildPeerNodeSavePayload(initOut.meta, false, initOut.sharedEndpoints, initOut.tunnels),
    ),
  )
  assert.deepEqual(offlineOutboundPayload, {
    name: 'Home-NAS',
    role: 'peer',
    mode: 'offline',
    address: '',
    port: 0,
  })

  const savedOutboundNode = {
    id: 'peer-out-1',
    ...pureOutboundPayload,
    revoked: false,
    desired_revision: 1,
    applied_revision: 1,
    last_seen: 100,
    error: '',
  }
  assert.equal(format.nodeHasInbound(savedOutboundNode), false)
  assert.equal(payload.nodeToMultiDraft(savedOutboundNode).enableInbound, false)

  // 2. Multi-protocol inbound peer payload (enableInbound === true) emits role: 'peer', connect_endpoints, tunnel, and tunnels
  const initIn = payload.nodeToMultiDraft(undefined, 'Relay-HK')
  initIn.meta.name = 'Relay-HK'
  initIn.sharedEndpoints[0].host = '203.0.113.55'
  Object.assign(initIn.tunnels[0].config, {
    listen: '0.0.0.0',
    listenPort: '443',
    protocol: 'vless',
    transport: 'tcp',
    security: 'reality',
    dest: 'www.microsoft.com:443',
    privateKey: 'privkey-hk',
    shortIDs: 'a1b2c3d4',
    names: 'www.microsoft.com',
  })
  const tsEntry = payload.createNewTunnelDraftEntry(initIn.tunnels, initIn.sharedEndpoints)
  Object.assign(tsEntry.config, {
    listen: '0.0.0.0',
    listenPort: '443',
    protocol: 'tsubasa',
    transport: 'quic',
    tsubasaPassword: 'tsubasa-peer-secret-key-0123456789abcdef',
    tsubasaLook: 'quic',
    tsubasaLookDomain: 'cloudflare.com',
    tsubasaPortCount: 2,
    tsubasaFec: true,
  })
  initIn.tunnels.push(tsEntry)

  const inboundPeerPayload = payload.buildPeerNodeSavePayload(
    initIn.meta,
    true,
    initIn.sharedEndpoints,
    initIn.tunnels,
  )
  assert.equal(inboundPeerPayload.role, 'peer')
  assert.equal(inboundPeerPayload.address, '203.0.113.55')
  assert.equal(inboundPeerPayload.port, 443)
  assert.equal(inboundPeerPayload.tunnels.length, 2)
  assert.equal(inboundPeerPayload.tunnels[0].tunnel.protocol, 'vless')
  assert.equal(inboundPeerPayload.tunnels[1].tunnel.protocol, 'tsubasa')

  const savedInboundPeer = {
    id: 'peer-in-1',
    ...inboundPeerPayload,
    revoked: false,
    desired_revision: 2,
    applied_revision: 2,
    last_seen: 200,
    error: '',
  }
  assert.equal(format.nodeHasInbound(savedInboundPeer), true)
  assert.equal(format.nodeMatchesProtocol(savedInboundPeer, 'reality'), true)
  assert.equal(format.nodeMatchesProtocol(savedInboundPeer, 'tsubasa'), true)
  assert.equal(format.nodeMatchesProtocol(savedInboundPeer, 'hysteria2'), false)
  assert.equal(format.nodeMatchesProtocol(savedOutboundNode, 'vless'), false)
  assert.equal(payload.nodeToMultiDraft(savedInboundPeer).enableInbound, true)

  // Disabled-only inbound entries report nodeHasInbound === false while keeping legacy server/client compatibility
  const allDisabledPeer = {
    ...savedInboundPeer,
    port: 0,
    tunnel: {},
    tunnels: savedInboundPeer.tunnels.map((t) => ({ ...t, enabled: false })),
  }
  assert.equal(format.nodeHasInbound(allDisabledPeer), false)
  assert.equal(
    format.nodeHasInbound({
      id: 'legacy-srv',
      name: 'Legacy-GW',
      role: 'server',
      address: '1.2.3.4',
      port: 443,
      tunnel: { protocol: 'vless', listen_port: 443 },
      revoked: false,
      desired_revision: 1,
      applied_revision: 1,
      last_seen: 100,
      error: '',
    }),
    true,
  )
  assert.equal(
    format.nodeHasInbound({
      id: 'legacy-cli',
      name: 'Legacy-CLI',
      role: 'client',
      address: '',
      port: 0,
      revoked: false,
      desired_revision: 1,
      applied_revision: 1,
      last_seen: 100,
      error: '',
    }),
    false,
  )

  // 3. Route participation breakdown (ingress / relay / egress) across single-hop and multi-hop routes
  const sampleMappings = [
    {
      id: 'm1',
      name: '2-Hop Transit',
      server_id: 'peer-out-1',
      client_id: 'peer-out-2',
      ingress_node_id: 'peer-out-1',
      egress_node_id: 'peer-out-2',
      hops: [
        { next_node_id: 'peer-in-1', resolved_direction: 'forward' },
        { next_node_id: 'peer-out-2', resolved_direction: 'reverse' },
      ],
      pool: 2,
      mux: false,
      listen_host: '0.0.0.0',
      listen_port: 10080,
      target_host: '127.0.0.1',
      target_port: 8080,
      enabled: true,
    },
    {
      id: 'm2',
      name: 'Direct Reverse',
      server_id: 'peer-in-1',
      client_id: 'peer-out-1',
      pool: 2,
      mux: false,
      listen_host: '0.0.0.0',
      listen_port: 10081,
      target_host: '127.0.0.1',
      target_port: 9000,
      enabled: true,
    },
  ]
  assert.deepEqual(
    JSON.parse(JSON.stringify(format.nodeRouteBreakdown('peer-out-1', sampleMappings))),
    { total: 2, ingress: 1, relay: 0, egress: 1 },
  )
  assert.deepEqual(
    JSON.parse(JSON.stringify(format.nodeRouteBreakdown('peer-in-1', sampleMappings))),
    { total: 2, ingress: 1, relay: 1, egress: 0 },
  )
})

test('generateDefaultNodeName produces unique RFC 4122 v4 UUIDs and nodeToMultiDraft defaults new node names to random UUID', () => {
  const { payload } = loadModules()
  const uuidV4Re = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/

  assert.equal(typeof payload.generateDefaultNodeName, 'function')
  const u1 = payload.generateDefaultNodeName()
  const u2 = payload.generateDefaultNodeName([u1])
  assert.match(u1, uuidV4Re)
  assert.match(u2, uuidV4Re)
  assert.notEqual(u1, u2)

  const d1 = payload.nodeToMultiDraft(undefined)
  const d2 = payload.nodeToDraft(undefined)
  assert.match(d1.meta.name, uuidV4Re)
  assert.match(d2.draft.name, uuidV4Re)
  assert.notEqual(d1.meta.name, d2.draft.name)
})

test('New inbound node requires explicit public host instead of 127.0.0.1 trap, prefills online public telemetry IP, detects loopback hosts, and tags multi-protocol errors with tunnelIndex', () => {
  const { format, payload } = loadModules()

  // 1. Brand-new node drafts never prefill 127.0.0.1 as public connect host
  const freshMulti = payload.nodeToMultiDraft(undefined, 'fresh-peer')
  assert.equal(freshMulti.sharedEndpoints[0].host, '')
  const freshSingle = payload.nodeToDraft(undefined, 'fresh-single')
  assert.equal(freshSingle.endpoints[0].host, '')

  // Saving an inbound peer with blank public host fails with an explicit public-address prompt
  Object.assign(freshMulti.tunnels[0].config, {
    protocol: 'vless',
    transport: 'tcp',
    security: 'reality',
    dest: 'www.microsoft.com:443',
    privateKey: 'privkey1',
    shortIDs: '01020304',
    names: 'www.microsoft.com',
  })
  assert.throws(
    () => payload.buildPeerNodeSavePayload(freshMulti.meta, true, freshMulti.sharedEndpoints, freshMulti.tunnels),
    /公网可达 IP 或域名/,
  )

  // 2. Existing pure-outbound online node with public telemetry IPv4 prefills sharedEndpoints[0].host when edited, whereas private LAN IP is not treated as public
  const onlineWithPublicIp = payload.nodeToMultiDraft({
    id: 'peer-pub',
    name: 'tokyo-edge',
    role: 'peer',
    address: '',
    port: 0,
    revoked: false,
    desired_revision: 1,
    applied_revision: 1,
    last_seen: 200,
    error: '',
    telemetry: {
      exit_ipv4: '203.0.113.77',
      facts: { ipv4: '192.168.1.20' },
    },
  })
  assert.equal(onlineWithPublicIp.sharedEndpoints[0].host, '203.0.113.77')

  const onlineLanOnly = payload.nodeToMultiDraft({
    id: 'peer-lan',
    name: 'home-nas',
    role: 'peer',
    address: '',
    port: 0,
    revoked: false,
    desired_revision: 1,
    applied_revision: 1,
    last_seen: 200,
    error: '',
    telemetry: {
      facts: { ipv4: '192.168.1.20' },
    },
  })
  assert.equal(onlineLanOnly.sharedEndpoints[0].host, '')

  // 3. Loopback detector flags 127.0.0.1, ::1, [::1], and localhost
  assert.equal(format.isLoopbackHost('127.0.0.1'), true)
  assert.equal(format.isLoopbackHost('127.0.1.1'), true)
  assert.equal(format.isLoopbackHost('::1'), true)
  assert.equal(format.isLoopbackHost('[::1]'), true)
  assert.equal(format.isLoopbackHost('localhost'), true)
  assert.equal(format.isLoopbackHost('203.0.113.77'), false)
  assert.equal(format.isLoopbackHost('edge.example.com'), false)

  // 4. Multi-protocol validation errors carry numeric tunnelIndex so NodeEditorModal auto-switches to the failing tab
  freshMulti.sharedEndpoints[0].host = '203.0.113.77'
  const tab2 = payload.createNewTunnelDraftEntry(freshMulti.tunnels, freshMulti.sharedEndpoints)
  Object.assign(tab2.config, {
    protocol: 'hysteria2',
    transport: 'quic',
    security: 'tls',
    cert: DEMO_CERT,
    key: DEMO_KEY,
    password: '', // missing password on tab index 1
  })
  freshMulti.tunnels.push(tab2)

  let caughtErr = null
  try {
    payload.buildPeerNodeSavePayload(freshMulti.meta, true, freshMulti.sharedEndpoints, freshMulti.tunnels)
  } catch (err) {
    caughtErr = err
  }
  assert.ok(caughtErr, 'Expected tab 2 validation failure')
  assert.equal(caughtErr.tunnelIndex, 1)
})
