import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import vm from 'node:vm'
import { test } from 'node:test'
import ts from 'typescript'

function readSrc(rel) {
  return readFileSync(new URL(`../src/${rel}`, import.meta.url), 'utf8')
}

function loadTs(rel, extraDeps = {}) {
  const src = readSrc(rel)
  const out = ts.transpileModule(src, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
  }).outputText
  const m = { exports: {} }
  const ctx = vm.createContext({
    exports: m.exports,
    module: m,
    require: (spec) => {
      if (extraDeps[spec]) return extraDeps[spec]
      throw new Error(`Unexpected import ${spec} from ${rel}`)
    },
    URLSearchParams,
    Math,
  })
  vm.runInContext(out, ctx)
  return m.exports
}

test('topologyLayout minimizes edge crossings via Barycenter ordering and separates unconnected nodes', () => {
  const layout = loadTs('lib/topologyLayout.ts')

  // Deliberately crossed edges in alphabetical input order:
  // s1 -> c3, s2 -> c2, s3 -> c1 (3 crossings before optimization), plus s4 & c4 unconnected
  const servers = [
    { id: 's1', name: 'GW-A', abnormal: false },
    { id: 's2', name: 'GW-B', abnormal: false },
    { id: 's3', name: 'GW-C', abnormal: false },
    { id: 's4', name: 'GW-Isolated', abnormal: false },
  ]
  const clients = [
    { id: 'c1', name: 'CLI-1', abnormal: false },
    { id: 'c2', name: 'CLI-2', abnormal: false },
    { id: 'c3', name: 'CLI-3', abnormal: false },
    { id: 'c4', name: 'CLI-Isolated', abnormal: false },
  ]
  const pairs = [
    { key: 's1->c3', serverId: 's1', clientId: 'c3', count: 2, enabled: 2, linked: 2, abnormal: false },
    { key: 's2->c2', serverId: 's2', clientId: 'c2', count: 1, enabled: 1, linked: 1, abnormal: false },
    { key: 's3->c1', serverId: 's3', clientId: 'c1', count: 3, enabled: 3, linked: 3, abnormal: false },
  ]

  const result = layout.buildTopologyLayout({ servers, clients, pairs })
  assert.equal(result.orderedServers.length, 4)
  assert.equal(result.orderedClients.length, 4)

  // Unconnected nodes must be grouped after connected nodes so they never bisect edges
  assert.equal(result.orderedServers[3].id, 's4')
  assert.equal(result.orderedClients[3].id, 'c4')

  // Edge crossings must drop from 3 to 0!
  const crossings = layout.countEdgeCrossings(
    result.orderedServers.map((s) => s.id),
    result.orderedClients.map((c) => c.id),
    pairs,
  )
  assert.equal(crossings, 0, `Expected 0 crossings after Barycenter ordering, got ${crossings}`)
  assert.ok(result.boundsWidth > 600)
  assert.ok(result.boundsHeight > 200)

  // Fit transform cleanly fits tall graph inside viewport
  const fit = layout.computeFitTransform(1100, 1400, 1200, 700)
  assert.ok(fit.scale >= 0.35 && fit.scale <= 1, `Unexpected fit scale ${fit.scale}`)
  assert.ok(1400 * fit.scale <= 700, 'Scaled graph height must fit inside viewport height')

  // Empty graph is safe
  const empty = layout.buildTopologyLayout({ servers: [], clients: [], pairs: [] })
  assert.equal(empty.orderedServers.length, 0)
  assert.equal(empty.orderedClients.length, 0)
  assert.ok(empty.boundsWidth > 0 && empty.boundsHeight > 0)
})

test('Standalone /topology route is registered in types, router, i18n, AppShell, App, and decoupled from DashboardView', () => {
  const types = loadTs('types.ts')
  assert.ok(types.PAGE_IDS.includes('topology'), 'PAGE_IDS must include topology')

  const router = loadTs('lib/router.ts', { '../types': types })
  const parsed = router.parseRoute('/topology', '', '')
  assert.equal(parsed.state.page, 'topology')
  assert.equal(parsed.normalizedUrl, '/topology')
  assert.equal(parsed.needsReplace, false)

  const app = readSrc('App.tsx')
  const shell = readSrc('components/AppShell.tsx')
  const dash = readSrc('views/DashboardView.tsx')
  const topoView = readSrc('views/TopologyView.tsx')

  assert.match(app, /page === 'topology'.*<TopologyView/)
  assert.match(shell, /'topology'/)
  assert.doesNotMatch(dash, /<TopologyCanvas\b/, 'DashboardView must no longer embed cramped TopologyCanvas')
  assert.match(dash, /navigate\('topology'\)|buildRouteUrl\('topology'\)/, 'DashboardView must provide direct link to /topology')

  assert.match(topoView, /buildTopologyLayout/)
  assert.match(topoView, /computeFitTransform/)
  assert.match(topoView, /topology-context-menu/)
  assert.doesNotMatch(topoView, /topology-selection-bar/)
  assert.match(topoView, /<DetailModal\b/)
  assert.doesNotMatch(topoView, /<InspectorDrawer\b|<Drawer\b/)
})

test('computeWheelZoomFactor scales proportionally without hypersensitive trackpad or mouse jumps', () => {
  const layout = loadTs('lib/topologyLayout.ts')
  assert.equal(layout.computeWheelZoomFactor(0, 0, false), 1)

  // macOS trackpad micro-event (deltaY = -4px) must nudge < 1%, never jump 12%
  const trackpadTiny = layout.computeWheelZoomFactor(-4, 0, false)
  assert.ok(trackpadTiny > 1.001 && trackpadTiny < 1.01, `Expected gentle micro zoom, got ${trackpadTiny}`)

  // Coarse discrete mouse wheel notch (deltaY = -120px) stays clamped to <= 6%
  const mouseNotch = layout.computeWheelZoomFactor(-120, 0, false)
  assert.ok(mouseNotch > 1.04 && mouseNotch <= 1.06, `Expected calm ~5.4% notch zoom, got ${mouseNotch}`)

  // Zoom in then out by equal delta returns cleanly to 1.0
  const roundTrip = layout.computeWheelZoomFactor(-32, 0, false) * layout.computeWheelZoomFactor(32, 0, false)
  assert.ok(Math.abs(roundTrip - 1) < 1e-9)

  // Trackpad pinch (ctrlKey=true) stays responsive yet bounded
  const pinch = layout.computeWheelZoomFactor(-6, 0, true)
  assert.ok(pinch > 1.01 && pinch < 1.03, `Expected smooth pinch zoom, got ${pinch}`)
})

test('Tsubasa protocol filter, neutral badges, and port-range pill work across formatters and TopologyView', () => {
  const format = loadTs('format.ts')
  const topoView = readSrc('views/TopologyView.tsx')

  const tsubasaQuicServer = {
    id: 'srv-ts-1',
    name: 'TS-QUIC',
    role: 'server',
    address: 'ts.example.com',
    port: 443,
    revoked: false,
    desired_revision: 1,
    applied_revision: 1,
    last_seen: Math.floor(Date.now() / 1000),
    error: '',
    tunnel: {
      protocol: 'tsubasa',
      listen_host: '0.0.0.0',
      listen_port: 443,
      tsubasa: {
        password: 'pw',
        look: 'quic',
        look_domain: 'cloudflare.com',
        port_count: 4,
        paths: 4,
        fec: true,
      },
    },
  }

  assert.equal(format.nodeMatchesProtocol(tsubasaQuicServer, 'tsubasa'), true)
  assert.equal(format.nodeMatchesProtocol(tsubasaQuicServer, 'vless'), false)
  assert.equal(format.nodeMatchesProtocol(tsubasaQuicServer, 'tls'), false)

  const badges = JSON.parse(JSON.stringify(format.tunnelConfigBadges(tsubasaQuicServer.tunnel)))
  assert.deepEqual(badges, [
    { text: 'Tsubasa', tone: 'neutral' },
    { text: 'QUIC', tone: 'neutral' },
    { text: 'FEC', tone: 'neutral' },
    { text: ':443-446', tone: 'neutral' },
  ])

  const obfsBadges = JSON.parse(
    JSON.stringify(
      format.tunnelConfigBadges({
        protocol: 'tsubasa',
        listen_port: 9000,
        tsubasa: { password: 'pw', look: 'obfs', obfs_prefix: 'plain', port_count: 1, fec: false },
      }),
    ),
  )
  assert.deepEqual(obfsBadges, [
    { text: 'Tsubasa', tone: 'neutral' },
    { text: 'Obfs', tone: 'neutral' },
  ])

  assert.match(topoView, /\{\s*value:\s*'tsubasa',\s*label:\s*'Tsubasa'\s*\}/)
})
