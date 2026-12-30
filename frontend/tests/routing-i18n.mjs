import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import vm from 'node:vm'
import { test } from 'node:test'
import ts from 'typescript'

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8')

function loadTs(rel, extraGlobals = {}) {
  const js = ts.transpileModule(read(rel), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
  }).outputText
  const m = { exports: {} }
  const req = (spec) => {
    if (spec === '../types' || spec === './types') {
      return loadTs('../src/types.ts')
    }
    throw new Error(`Unexpected require: ${spec}`)
  }
  vm.runInContext(js, vm.createContext({ exports: m.exports, module: m, require: req, URLSearchParams, ...extraGlobals }))
  return m.exports
}

function collectLeafStrings(obj, prefix = '') {
  const out = []
  for (const [k, v] of Object.entries(obj)) {
    const path = prefix ? `${prefix}.${k}` : k
    if (typeof v === 'string') {
      out.push([path, v])
    } else if (v && typeof v === 'object') {
      out.push(...collectLeafStrings(v, path))
    }
  }
  return out
}

test('History API router parses /nodes canonical path, legacy /servers & /clients compatibility redirects, query params, and unknown fallback', () => {
  const types = loadTs('../src/types.ts')
  const router = loadTs('../src/lib/router.ts')

  assert.ok(types.PAGE_IDS.includes('nodes'), 'PAGE_IDS must include canonical nodes page')
  assert.ok(!types.PAGE_IDS.includes('servers'), 'PAGE_IDS must not retain legacy servers page')
  assert.ok(!types.PAGE_IDS.includes('clients'), 'PAGE_IDS must not retain legacy clients page')

  assert.deepEqual(
    JSON.parse(JSON.stringify(router.parseRoute('/nodes', '?inspect=node-1', ''))),
    {
      state: { page: 'nodes', tab: '', inspect: 'node-1' },
      normalizedUrl: '/nodes?inspect=node-1',
      needsReplace: false,
    },
  )

  // Legacy /servers and /clients routes redirect cleanly to /nodes with inbound / outbound filter tabs
  assert.deepEqual(
    JSON.parse(JSON.stringify(router.parseRoute('/servers', '?inspect=node-1', ''))),
    {
      state: { page: 'nodes', tab: 'inbound', inspect: 'node-1' },
      normalizedUrl: '/nodes?tab=inbound&inspect=node-1',
      needsReplace: true,
    },
  )
  assert.deepEqual(
    JSON.parse(JSON.stringify(router.parseRoute('/clients', '', ''))),
    {
      state: { page: 'nodes', tab: 'outbound', inspect: '' },
      normalizedUrl: '/nodes?tab=outbound',
      needsReplace: true,
    },
  )
  assert.deepEqual(
    JSON.parse(JSON.stringify(router.parseRoute('/', '', '#/servers?create=1'))),
    {
      state: { page: 'nodes', tab: 'inbound', inspect: '', create: true },
      normalizedUrl: '/nodes?tab=inbound&create=1',
      needsReplace: true,
    },
  )
  assert.deepEqual(
    JSON.parse(JSON.stringify(router.parseRoute('/', '', '#/clients'))),
    {
      state: { page: 'nodes', tab: 'outbound', inspect: '' },
      normalizedUrl: '/nodes?tab=outbound',
      needsReplace: true,
    },
  )

  // Review Focus #1: Legacy hash URL normalizes to clean History API URL via replaceState
  assert.deepEqual(
    JSON.parse(JSON.stringify(router.parseRoute('/', '', '#/proxies'))),
    {
      state: { page: 'proxies', tab: '', inspect: '' },
      normalizedUrl: '/proxies',
      needsReplace: true,
    },
  )

  // Root and unknown paths normalize to /dashboard with needsReplace: true
  assert.deepEqual(
    JSON.parse(JSON.stringify(router.parseRoute('/', '', ''))),
    {
      state: { page: 'dashboard', tab: '', inspect: '' },
      normalizedUrl: '/dashboard',
      needsReplace: true,
    },
  )
  assert.deepEqual(
    JSON.parse(JSON.stringify(router.parseRoute('/unknown-page', '', ''))),
    {
      state: { page: 'dashboard', tab: '', inspect: '' },
      normalizedUrl: '/dashboard',
      needsReplace: true,
    },
  )

  // Clean URL construction with ?tab=, ?inspect=, and ?create=1
  assert.equal(router.buildRouteUrl('settings', { tab: 'appearance' }), '/settings?tab=appearance')
  assert.equal(router.buildRouteUrl('proxies', { inspect: 'm-1' }), '/proxies?inspect=m-1')
  assert.equal(router.buildRouteUrl('nodes', { create: true }), '/nodes?create=1')
  assert.equal(router.buildRouteUrl('nodes', { tab: 'inbound' }), '/nodes?tab=inbound')
  assert.equal(router.buildRouteUrl('about'), '/about')
  assert.deepEqual(
    JSON.parse(JSON.stringify(router.parseRoute('/proxies', '?create=1', ''))),
    {
      state: { page: 'proxies', tab: '', inspect: '', create: true },
      normalizedUrl: '/proxies?create=1',
      needsReplace: false,
    },
  )
})

test('Release checker extracts Vite entry asset hash and detects stale version mismatch', () => {
  const releaseCheck = loadTs('../src/lib/releaseCheck.ts')
  const html1 = '<!doctype html><html><head><script type="module" crossorigin src="/assets/index-AbC123.js"></script></head></html>'
  const html2 = '<!doctype html><html><head><script type="module" crossorigin src="/assets/index-XyZ789.js"></script></head></html>'

  assert.equal(releaseCheck.extractEntryAssetSrc(html1), '/assets/index-AbC123.js')
  assert.equal(releaseCheck.extractEntryAssetSrc('<html><body>empty</body></html>'), null)
  assert.equal(releaseCheck.hasEntryAssetChanged('/assets/index-AbC123.js', html1), false)
  assert.equal(releaseCheck.hasEntryAssetChanged('/assets/index-AbC123.js', html2), true)
})

test('All 7 locales define complete non-empty Dict keys including about, pagination, logs, audit, dashboard, and RTL ar', () => {
  const i18n = loadTs('../src/i18n.ts')
  const zh = i18n.getDict('zh-CN')
  const en = i18n.getDict('en')
  const requiredKeys = [
    'pages.nodes.title',
    'pages.nodes.subtitle',
    'pages.about.title',
    'nodes.newNode',
    'nodes.filterInbound',
    'nodes.filterOutbound',
    'nodes.pureOutboundBadge',
    'nodes.enableInboundLabel',
    'nodes.routeParticipation',
    'proxies.modeForward',
    'proxies.modeMultihop',
    'proxies.modeReverse',
    'proxies.ingressNode',
    'proxies.egressNode',
    'proxies.addRelayHop',
    'proxies.dialAuto',
    'proxies.dialForward',
    'proxies.dialReverse',
    'proxies.upgradeRequired',
    'dashboard.onlinePeers',
    'dashboard.inboundPeers',
    'common.backToDashboard',
    'common.updateAvailable',
    'common.reloadNow',
    'common.later',
    'pagination.total',
    'pagination.perPage',
    'pagination.jumpTo',
    'pagination.page',
    'about.runtimeTitle',
    'about.licenseTitle',
    'about.shortcutsTitle',
    'logs.exportLogs',
    'logs.pendingNew',
    'audit.rangeAll',
    'audit.rangeToday',
    'audit.rangeLast7',
    'audit.rangeLast30',
    'dashboard.updatedAt',
    'dashboard.metricHelp',
    'dashboard.clearFilter',
    'telemetry.colLoadSpeed',
    'telemetry.hostInspector',
    'telemetry.liveSectionTitle',
    'telemetry.factsSectionTitle',
    'telemetry.refreshNow',
    'telemetry.cpuCardTitle',
    'telemetry.memCardTitle',
    'telemetry.swapDisabled',
    'telemetry.diskCardTitle',
    'telemetry.netCardTitle',
    'telemetry.factHostname',
    'telemetry.factOs',
    'telemetry.factKernel',
    'telemetry.factUptime',
    'telemetry.fleetTitle',
    'telemetry.fleetAvgCpu',
    'telemetry.fleetAvgMem',
    'telemetry.fleetLiveBandwidth',
  ]

  const zhLeaves = new Map(collectLeafStrings(zh))
  for (const key of requiredKeys) {
    assert.ok(zhLeaves.has(key) && zhLeaves.get(key).length > 0, `zh-CN missing required key ${key}`)
  }

  for (const meta of i18n.LOCALES) {
    const dict = i18n.getDict(meta.code)
    const leaves = new Map(collectLeafStrings(dict))
    for (const [key, zhVal] of zhLeaves) {
      if (zhVal.length === 0) continue
      const val = leaves.get(key)
      assert.ok(typeof val === 'string' && val.trim().length > 0, `Locale ${meta.code} missing non-empty value for ${key}`)
    }
    // Verify non-English locales actually translate key chrome strings rather than falling back to English verbatim
    if (meta.code !== 'en' && meta.code !== 'zh-CN') {
      assert.notEqual(dict.pages.nodes.title, en.pages.nodes.title, `${meta.code} pages.nodes.title should be natively translated`)
      assert.notEqual(dict.proxies.modeForward, en.proxies.modeForward, `${meta.code} proxies.modeForward should be natively translated`)
      assert.notEqual(dict.pages.about.title, en.pages.about.title, `${meta.code} pages.about.title should be natively translated`)
      assert.notEqual(dict.common.backToDashboard, en.common.backToDashboard, `${meta.code} backToDashboard should be natively translated`)
      assert.notEqual(dict.logs.exportLogs, en.logs.exportLogs, `${meta.code} exportLogs should be natively translated`)
      assert.notEqual(dict.telemetry.liveSectionTitle, en.telemetry.liveSectionTitle, `${meta.code} telemetry.liveSectionTitle should be natively translated`)
      assert.notEqual(dict.telemetry.fleetTitle, en.telemetry.fleetTitle, `${meta.code} telemetry.fleetTitle should be natively translated`)
    }
  }

  assert.equal(i18n.getLocaleDir('ar'), 'rtl')
  assert.equal(i18n.LOCALES.find((l) => l.code === 'ar')?.dir, 'rtl')

  for (const code of ['zh-CN', 'en', 'de', 'id', 'th', 'vi', 'ar']) {
    const dict = i18n.getDict(code)
    assert.equal(dict.about.licenseName, 'PolyForm-Noncommercial-1.0.0', `${code} licenseName must be PolyForm-Noncommercial-1.0.0`)
    assert.ok(
      typeof dict.about.requiredNoticesTitle === 'string' && dict.about.requiredNoticesTitle.trim().length > 0,
      `${code} missing non-empty about.requiredNoticesTitle`,
    )
    assert.match(dict.about.licenseDesc, /PolyForm Noncommercial/i, `${code} licenseDesc must reference PolyForm Noncommercial`)
  }
})
