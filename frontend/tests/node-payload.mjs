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
