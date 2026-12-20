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
  assert.match(topoView, /<DetailModal\b/)
  assert.doesNotMatch(topoView, /<InspectorDrawer\b|<Drawer\b/)
})
