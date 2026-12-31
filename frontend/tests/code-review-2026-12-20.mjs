import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import vm from 'node:vm'
import { test } from 'node:test'
import ts from 'typescript'

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8')

function loadTs(rel, extraRequires = {}, extraGlobals = {}) {
  const js = ts.transpileModule(read(rel), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
  }).outputText
  const m = { exports: {} }
  const ctx = vm.createContext({
    exports: m.exports,
    module: m,
    require: (spec) => {
      if (spec in extraRequires) return extraRequires[spec]
      throw new Error(`Unexpected require("${spec}") while loading ${rel}`)
    },
    URLSearchParams,
    TextEncoder,
    Date,
    Math,
    ...extraGlobals,
  })
  vm.runInContext(js, ctx)
  return m.exports
}

test('F-C2: VeilinkStream keeps retrying with exponential backoff across repeated /stream/token failures after es.onerror', async () => {
  const timers = []
  let nextTimerId = 1
  const fakeSetTimeout = (fn, delay) => {
    const id = nextTimerId++
    timers.push({ id, fn, delay })
    return id
  }
  const fakeClearTimeout = (id) => {
    const idx = timers.findIndex((t) => t.id === id)
    if (idx >= 0) timers.splice(idx, 1)
  }

  const createdEventSources = []
  class FakeEventSource {
    constructor(url) {
      this.url = url
      this.listeners = new Map()
      this.onopen = null
      this.onerror = null
      this.onmessage = null
      this.closed = false
      createdEventSources.push(this)
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, [])
      this.listeners.get(type).push(fn)
    }
    close() {
      this.closed = true
    }
  }

  let shouldFailToken = false
  let tokenSeq = 0
  const fakeApiMod = {
    api: async (path, method) => {
      assert.equal(path, '/stream/token')
      assert.equal(method, 'POST')
      if (shouldFailToken) {
        throw new Error('502 Bad Gateway during master restart')
      }
      tokenSeq += 1
      return { token: `tok-${tokenSeq}` }
    },
    buildUrl: (p) => `http://127.0.0.1:8080${p}`,
  }

  const { VeilinkStream } = loadTs(
    '../src/stream.ts',
    { './api': fakeApiMod },
    {
      setTimeout: fakeSetTimeout,
      clearTimeout: fakeClearTimeout,
      EventSource: FakeEventSource,
      console,
    },
  )

  const s = new VeilinkStream()
  await s.connect(['node', 'tunnel'])
  assert.equal(createdEventSources.length, 1)
  createdEventSources[0].onopen()
  assert.equal(s.getState(), 'connected')

  // Simulate Master restart: SSE drops and subsequent /stream/token requests fail twice before recovering
  shouldFailToken = true
  createdEventSources[0].onerror()
  assert.equal(s.getState(), 'reconnecting')
  assert.equal(timers.length, 1)
  assert.equal(timers[0].delay, 1500)

  // Retry #1 -> /stream/token throws (previously died permanently due to gen !== this.generation!)
  const flushMicrotasks = () => new Promise((r) => setImmediate(r))
  const t1 = timers.shift()
  t1.fn()
  await flushMicrotasks()
  assert.equal(timers.length, 1, 'Stream must schedule another reconnect after /stream/token failure')
  assert.equal(timers[0].delay, 3000)

  // Retry #2 -> /stream/token throws again -> backoff doubles to 6000ms
  const t2 = timers.shift()
  t2.fn()
  await flushMicrotasks()
  assert.equal(timers.length, 1)
  assert.equal(timers[0].delay, 6000)

  // Retry #3 -> Master is back up, /stream/token succeeds -> EventSource opens -> backoff resets to 1500ms
  shouldFailToken = false
  const t3 = timers.shift()
  t3.fn()
  await flushMicrotasks()
  assert.equal(createdEventSources.length, 2)
  assert.match(createdEventSources[1].url, /token=tok-2/)
  createdEventSources[1].onopen()
  assert.equal(s.getState(), 'connected')

  // Next disconnect starts fresh at 1500ms backoff
  createdEventSources[1].onerror()
  assert.equal(timers.length, 1)
  assert.equal(timers[0].delay, 1500)
  s.disconnect()
  assert.equal(s.getState(), 'disconnected')
  assert.equal(timers.length, 0)
})

test('F-C1: NodeEditorModal and ProxiesView guard sessionStorage draft auto-save with isDirty', () => {
  const nodeEditor = read('../src/components/NodeEditorModal.tsx')
  const isDirtyIdx = nodeEditor.indexOf('const isDirty =')
  const saveDraftIdx = nodeEditor.indexOf('setItem(NODE_DRAFT_KEY')
  assert.ok(isDirtyIdx > -1 && saveDraftIdx > isDirtyIdx, 'isDirty must be computed before draft auto-save effect')
  const draftEffectSlice = nodeEditor.slice(isDirtyIdx, saveDraftIdx + 80)
  assert.match(
    draftEffectSlice,
    /if\s*\(\s*!open\s*\|\|\s*node\s*\|\|\s*!isServer\s*\|\|\s*!isDirty\s*\)\s*return/,
    'NodeEditorModal must not clobber existing drafts before the user dirties the form',
  )

  const proxies = read('../src/views/ProxiesView.tsx')
  const mapSaveIdx = proxies.indexOf('setItem(MAPPING_DRAFT_KEY')
  assert.ok(mapSaveIdx > -1)
  const mapSlice = proxies.slice(Math.max(0, mapSaveIdx - 220), mapSaveIdx + 60)
  assert.match(mapSlice, /!isDirty/, 'ProxiesView mapping draft auto-save must require isDirty')
})

test('F-C3: Overlay layer stack coordinates topmost Esc/Tab, capture-phase child popovers, focus traps, and ⌘K blocking', () => {
  const overlays = read('../src/components/ui/Overlays.tsx')
  const controls = read('../src/components/ui/Controls.tsx')
  const cmdk = read('../src/components/ui/CommandPalette.tsx')
  const tour = read('../src/components/ui/Tour.tsx')
  const shell = read('../src/components/AppShell.tsx')

  assert.match(overlays, /export function pushOverlayLayer\(/)
  assert.match(overlays, /export function isTopOverlayLayer\(/)
  assert.match(overlays, /export function hasBlockingOverlay\(/)
  assert.match(overlays, /export function trapTabWithinContainer\(/)
  assert.match(overlays, /\.select-popover,\s*\.dropdown-menu,\s*\.popconfirm-card/)

  // ConfirmModal intercepts Escape in capture phase with stopImmediatePropagation so stacked parent Modal never closes simultaneously
  const confirmBlock = overlays.slice(overlays.indexOf('export function ConfirmModal('), overlays.indexOf('export function AlertDialog('))
  assert.ok(confirmBlock.length > 0, 'Expected ConfirmModal export in Overlays.tsx')
  assert.match(confirmBlock, /is-confirm-layer/)
  assert.match(confirmBlock, /pushOverlayLayer\(true\b/)
  assert.match(confirmBlock, /trapTabWithinContainer\(/)
  assert.match(confirmBlock, /addEventListener\('keydown',\s*onKey,\s*true\)/)
  assert.match(confirmBlock, /stopImmediatePropagation/)

  // AlertDialog and ActionSheet must trap Tab focus and participate in overlay stack
  const alertBlock = overlays.slice(overlays.indexOf('export function AlertDialog('), overlays.indexOf('export function Popconfirm('))
  assert.match(alertBlock, /pushOverlayLayer\(/)
  assert.match(alertBlock, /trapTabWithinContainer\(/)
  assert.match(alertBlock, /focusFallbackOverlayPanel\(openerRef\.current\)|openerRef\.current\?\.isConnected/)

  const sheetBlock = overlays.slice(overlays.indexOf('export function ActionSheet('))
  assert.match(sheetBlock, /pushOverlayLayer\(/)
  assert.match(sheetBlock, /trapTabWithinContainer\(/)
  assert.match(sheetBlock, /e\.key === 'Escape'/)

  // Popconfirm, Select, and Dropdown must intercept Escape in capture phase so enclosing Modal never closes simultaneously
  const popBlock = overlays.slice(overlays.indexOf('export function Popconfirm('), overlays.indexOf('export function ActionSheet('))
  assert.match(popBlock, /addEventListener\('keydown',\s*onKey,\s*true\)/)
  assert.match(popBlock, /stopImmediatePropagation/)

  assert.match(controls, /addEventListener\('keydown',\s*onKey,\s*true\)/)
  assert.match(controls, /stopImmediatePropagation/)

  // CommandPalette and Tour must trap Tab focus and restore opener
  assert.match(cmdk, /pushOverlayLayer\(/)
  assert.match(cmdk, /trapTabWithinContainer\(/)
  assert.match(tour, /pushOverlayLayer\(/)
  assert.match(tour, /trapTabWithinContainer\(/)
  assert.match(tour, /e\.key === 'Escape'/)

  // Global ⌘K shortcut must not stack CommandPalette on top of an active form/alert modal
  assert.match(shell, /hasBlockingOverlay\(\)/)
})

test('F-C4 & I-5: Mobile <= 768px inputs/textareas stay >= 16px without !important overrides and Select matches 44px height', () => {
  const css = read('../src/styles/app.css')
  const cmdkIdx = css.indexOf('.cmdk-input {')
  assert.ok(cmdkIdx > -1)
  const cmdkRule = css.slice(cmdkIdx, css.indexOf('}', cmdkIdx) + 1)
  assert.doesNotMatch(cmdkRule, /font-size:[^;]*!important/, '.cmdk-input must not override mobile 16px font-size with !important')

  assert.match(css, /textarea\.onboarding-cmd-box\s*\{/)
  assert.match(css, /@media\s+screen\s+and\s*\(max-width:\s*768px\)[\s\S]*?textarea\.onboarding-cmd-box[\s\S]*?font-size:\s*16px/)
  assert.match(css, /@media\s+screen\s+and\s*\(max-width:\s*768px\)[\s\S]*?\.select-trigger\s*\{\s*min-height:\s*44px/)
  assert.match(css, /\.pagination-jump-group\s*\{[^}]*flex-wrap:\s*nowrap/)
  assert.match(css, /\.pagination-bar\s+input\.pagination-jump\s*\{[^}]*width:\s*56px/)
  assert.match(css, /\.select-popover\s+input\.select-search\s*\{/)

  const onboarding = read('../src/components/NodeOnboardingModal.tsx')
  assert.doesNotMatch(onboarding, /<textarea[\s\S]{0,200}?fontSize:\s*['"]var\(--fs-caption\)['"]/)

  const settings = read('../src/views/SettingsView.tsx')
  assert.match(settings, /className="form-actions"[\s\S]{0,360}?dict\.settings\.saveConfig/)
})

test('I-1..I-6 & M-1..M-4: Topology protocol matcher, CJK visual truncation, 7-locale topology dict, non-passive wheel, and history back cleanup', () => {
  const format = loadTs('../src/format.ts')

  const mkServer = (id, tunnel) => ({
    id,
    name: id,
    role: 'server',
    address: '198.51.100.10',
    port: 443,
    revoked: false,
    desired_revision: 1,
    applied_revision: 1,
    last_seen: Math.floor(Date.now() / 1000),
    error: '',
    tunnel,
  })

  const srvReality = mkServer('s-reality', {
    protocol: 'vless',
    flow: 'xtls-rprx-vision',
    reality: { dest: 'www.microsoft.com:443', public_key: 'pk', short_id: '01ab' },
  })
  const srvXhttpTls = mkServer('s-xhttp', {
    protocol: 'vless',
    transport_security: 'plain',
    xhttp: { path: '/api/v1/upload', mode: 'packet-up', tls: true, http_version: '2' },
  })
  const srvPlainEnc = mkServer('s-enc', {
    protocol: 'vless',
    transport_security: 'plain',
    decryption: 'mlkem768x25519plus.native.600s.demo',
  })
  const srvHy2 = mkServer('s-hy2', {
    protocol: 'hysteria2',
    transport_security: 'tls',
    hysteria2: { enabled: true, password: 'secret' },
  })

  // VLESS filter matches all VLESS variants (REALITY, XHTTP, Encryption) and excludes Hysteria2-only
  assert.equal(format.nodeMatchesProtocol(srvReality, 'vless'), true)
  assert.equal(format.nodeMatchesProtocol(srvXhttpTls, 'vless'), true)
  assert.equal(format.nodeMatchesProtocol(srvPlainEnc, 'vless'), true)
  assert.equal(format.nodeMatchesProtocol(srvHy2, 'vless'), false)

  // TLS filter matches Hysteria2 (QUIC+TLS) and XHTTP-TLS, while excluding REALITY and Plain-Encryption
  assert.equal(format.nodeMatchesProtocol(srvHy2, 'tls'), true)
  assert.equal(format.nodeMatchesProtocol(srvXhttpTls, 'tls'), true)
  assert.equal(format.nodeMatchesProtocol(srvReality, 'tls'), false)
  assert.equal(format.nodeMatchesProtocol(srvPlainEnc, 'tls'), false)

  // CJK visual-width truncation keeps wide Chinese names strictly within budget
  const longCjk = '亚太香港高防旗舰多协议边缘网关节点-01'
  const truncated = format.truncateVisualText(longCjk, 14)
  assert.ok(truncated.endsWith('…'))
  assert.ok(format.visualTextUnits(truncated) <= 14.5, `Expected <= 14.5 visual units, got ${format.visualTextUnits(truncated)}`)

  // All 7 locales provide complete topology translations and zero legacy right-drawer copy
  const i18n = loadTs('../src/i18n.ts')
  for (const code of ['zh-CN', 'en', 'de', 'id', 'th', 'vi', 'ar']) {
    const d = i18n.getDict(code)
    assert.ok(d.topology && d.topology.viewFull.length > 0, `Missing topology.viewFull in ${code}`)
    assert.ok(d.topology.zoomFit.length > 0, `Missing topology.zoomFit in ${code}`)
    assert.doesNotMatch(d.nodes.selectHint, /右侧只读检视器/, `Legacy side-drawer wording found in ${code}`)
  }

  // ConsoleContext includes 'topology' in live status/traffic/periodic sync and pops history cleanly on close
  const ctx = read('../src/context/ConsoleContext.tsx')
  assert.match(ctx, /curPage === 'topology'/)
  assert.match(ctx, /next === 'topology'/)
  assert.match(ctx, /veilinkInspectPush/)
  assert.match(ctx, /window\.history\.back\(\)/)

  // TopologyCanvas binds non-passive wheel listener and isolates pointercancel from selection clear
  const canvas = read('../src/components/TopologyCanvas.tsx')
  assert.match(canvas, /addEventListener\('wheel',\s*onWheel,\s*\{\s*passive:\s*false\s*\}\)/)
  assert.doesNotMatch(canvas, /onWheel=\{/)
  assert.match(canvas, /onPointerCancel=\{handlePointerCancel\}/)

  // Root-absolute favicon
  const html = read('../index.html')
  assert.match(html, /href="\/favicon\.svg"/)
})
