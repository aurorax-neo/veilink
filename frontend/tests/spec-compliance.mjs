import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import vm from 'node:vm'
import { test } from 'node:test'
import ts from 'typescript'

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8')

function loadTs(rel) {
  const js = ts.transpileModule(read(rel), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
  }).outputText
  const m = { exports: {} }
  vm.runInContext(js, vm.createContext({ exports: m.exports, module: m, TextEncoder }))
  return m.exports
}

test('Design tokens satisfy 4-tier typography, single-accent palette, surface ladder, and dark weight compensation', () => {
  const tokens = read('../src/styles/tokens.css')
  assert.match(tokens, /--surface-0:\s*#0b0b0a/i)
  assert.match(tokens, /--surface-1:\s*#151515/i)
  assert.match(tokens, /--surface-2:\s*#1a1a19/i)
  assert.match(tokens, /--surface-3:\s*#20201e/i)
  assert.match(tokens, /--surface-4:\s*#272724/i)
  assert.match(tokens, /--surface-0:\s*#f5f5f3/i)
  assert.match(tokens, /--surface-2:\s*#fcfcfb/i)
  assert.match(tokens, /--fw-regular:\s*360/)
  assert.match(tokens, /--fw-medium:\s*460/)
  assert.match(tokens, /--fw-semibold:\s*560/)
  assert.match(tokens, /--fw-bold:\s*660/)
  assert.match(tokens, /--fw-regular:\s*400/)
  assert.match(tokens, /--fs-metric:\s*24px/)
  assert.match(tokens, /--fs-title:\s*18px/)
  assert.match(tokens, /--fs-body:\s*14px/)
  assert.match(tokens, /--fs-caption:\s*12px/)
  assert.match(tokens, /--header-height:\s*48px/)
  assert.match(tokens, /--shell-pad-top:\s*16px/)
  assert.match(tokens, /--sidebar-width:\s*224px/)
  assert.match(tokens, /--sidebar-collapsed:\s*60px/)
  assert.doesNotMatch(tokens, /--purple/i, 'tokens.css must not define --purple under single-accent discipline')

  const viteCfg = read('../vite.config.ts')
  assert.match(viteCfg, /base:\s*['"]\/['"]/, 'vite.config.ts must use root base "/" for History API routes')
})

test('Global CSS satisfies Spec 2.3/2.6/3.2/4.1/5.4/6.4-6.9/7.4 layout, motion, and single scroll contracts', () => {
  const css = read('../src/styles/app.css')
  // Modal exact widths 480 / 680 / min(92vw, 880px)
  assert.match(css, /\.modal-sm\s*\{\s*max-width:\s*480px/)
  assert.match(css, /\.modal-md\s*\{\s*max-width:\s*680px/)
  assert.match(css, /\.modal-lg\s*\{\s*max-width:\s*min\(92vw,\s*880px\)/)
  // Zero side drawers (AGENTS.md §1): all overlays are centered Modals
  assert.doesNotMatch(css, /\.inspector-drawer\b|\.drawer-panel\b|\.overlay-backdrop\.is-drawer\b/)
  // Select max-height 264px
  assert.match(css, /\.select-list\s*\{[^}]*max-height:\s*264px/)
  // Hit target >= 40px
  assert.match(css, /\.icon-btn\s*\{[^}]*min-width:\s*40px[^}]*min-height:\s*40px/)
  // Safe line-height, tabular-nums, inline-icon -0.125em, text-wrap pretty, Grid 0fr -> 1fr
  assert.match(css, /line-height:\s*1\.5/)
  assert.match(css, /font-variant-numeric:\s*tabular-nums/)
  assert.match(css, /vertical-align:\s*-0\.125em/)
  assert.match(css, /text-wrap:\s*pretty/)
  assert.match(css, /grid-template-rows:\s*0fr/)
  assert.match(css, /grid-template-rows:\s*1fr/)
  assert.match(css, /blur\(6px\)/)
  // Zero uppercase, zero background-attachment: fixed, zero backdrop-filter on overlay-backdrop, preserve horizontal swipe-back
  assert.doesNotMatch(css, /text-transform:\s*uppercase/i)
  assert.doesNotMatch(css, /background-attachment:\s*fixed/i)
  assert.doesNotMatch(css, /\.overlay-backdrop[^{]*\{[^}]*backdrop-filter/i)
  assert.doesNotMatch(css, /overscroll-behavior:\s*(none|contain)/i)
  assert.doesNotMatch(css, /overscroll-behavior-x:\s*contain/i)
  assert.match(css, /overscroll-behavior-x:\s*auto/)
  assert.match(css, /corner-shape:\s*squircle/)
  assert.match(css, /text-box:\s*trim-both cap alphabetic/)
  assert.match(css, /\[data-modal-open='true'\][^{]*\.badge-dot-pulse/)
  assert.match(css, /\.data-table\s+thead\s+th\s*\{[^}]*position:\s*sticky/)
  // Strict 4-tier typography: every font-size declaration must use var(--fs-*) or mobile 16px floor
  const fontSizes = [...css.matchAll(/font-size:\s*([^;!}]+)/g)].map((m) => m[1].trim())
  assert.ok(fontSizes.length > 0)
  for (const val of fontSizes) {
    assert.ok(
      /^var\(--fs-(metric|title|body|caption)\)$/.test(val) || val === '16px',
      `Disallowed ad-hoc font-size "${val}" in app.css — use var(--fs-metric|title|body|caption) or mobile 16px`,
    )
  }
  // Single vertical scroll stage in app-shell
  assert.match(css, /\.app-shell\s*\{[^}]*height:\s*100dvh[^}]*overflow:\s*hidden/)
  assert.match(css, /\.app-stage\s*\{[^}]*overflow-y:\s*auto[^}]*scrollbar-gutter:\s*stable/)
  // Table headers explicitly override UA default `th { text-align: center }` so columns align with cells
  assert.match(css, /\.data-table th\s*\{[^}]*text-align:\s*start/)
  assert.match(css, /\.data-table td\s*\{[^}]*text-align:\s*start/)
  // Multi-column log & audit lists keep fixed column tracks and start-aligned badges
  assert.match(css, /\.log-row\s*\{[^}]*grid-template-columns:/)
  assert.match(css, /\.audit-item\s*\{[^}]*justify-items:\s*start/)
})

test('Format helpers satisfy Spec 7.1 IME 500ms guard & Spec 7.6 filename truncation with extension', () => {
  const format = loadTs('../src/format.ts')
  assert.equal(format.truncateFileName('2025年度财务报告-最终版-完整审核稿.pdf', 14), '2025年度财务报告-最终版...pdf')
  assert.equal(format.truncateFileName('short.pem', 16), 'short.pem')

  assert.equal(format.isImeComposingEnter({ key: 'Enter', isComposing: true }, 0, 1000), true)
  assert.equal(format.isImeComposingEnter({ key: 'Enter', isComposing: false }, 800, 1100), true)
  assert.equal(format.isImeComposingEnter({ key: 'Enter', isComposing: false }, 500, 1100), false)
})

test('i18n supports Spec 5.6 verification locales including DE, ID, TH, VI, and Arabic RTL', () => {
  const i18n = loadTs('../src/i18n.ts')
  const codes = i18n.LOCALES.map((l) => l.code)
  for (const required of ['zh-CN', 'en', 'de', 'id', 'th', 'vi', 'ar']) {
    assert.ok(codes.includes(required), `Missing locale ${required}`)
    const dict = i18n.getDict(required)
    assert.ok(dict.pages.dashboard.title.length > 0)
  }
  assert.equal(i18n.getLocaleDir('ar'), 'rtl')
  assert.equal(i18n.getLocaleDir('zh-CN'), 'ltr')
})

test('Overlays enforce AlertDialog Esc blocking and SplitPane drag shield + Esc/50-50/80% rules', () => {
  const overlays = read('../src/components/ui/Overlays.tsx')
  const controls = read('../src/components/ui/Controls.tsx')
  assert.match(overlays, /role="alertdialog"/)
  assert.match(overlays, /if \(e\.key === 'Escape'\)[\s\S]*e\.preventDefault\(\)/)
  assert.match(controls, /split-drag-shield/)
  assert.match(controls, /rawPct > 80/)
  assert.match(controls, /setRatio\(50\)/)
})

test('Email/password validation, Setup Wizard anti-visitor flow, and multi-resolution responsive CSS', () => {
  const format = loadTs('../src/format.ts')
  assert.equal(format.validateEmailAddress('admin@veilink.io'), null)
  assert.equal(format.validateEmailAddress('Ops.User+prod@sub.example.org'), null)
  assert.notEqual(format.validateEmailAddress('admin'), null)
  assert.notEqual(format.validateEmailAddress('admin@localhost'), null)
  assert.notEqual(format.validateEmailAddress('a..b@example.com'), null)
  assert.notEqual(format.validateEmailAddress('has space@example.com'), null)

  assert.equal(format.evaluatePasswordStrength('short').valid, false)
  assert.equal(format.evaluatePasswordStrength('StrongPass!2026').valid, true)
  assert.equal(format.evaluatePasswordStrength('StrongPass!2026').score, 4)

  const html = read('../index.html')
  assert.match(html, /viewport-fit=cover/)
  assert.doesNotMatch(html, /<script(?![^>]*src=)/i, 'strict CSP prohibits inline scripts')

  const css = read('../src/styles/app.css')
  assert.match(css, /input\[type='email'\]/)
  assert.match(css, /@media\s+screen\s+and\s*\(min-width:\s*1800px\)/)
  assert.match(css, /\.mobile-cards\s*\{/)
  assert.match(css, /\.mobile-bottom-nav\s*\{/)
  assert.match(css, /safe-area-inset-bottom/)
  assert.match(css, /font-size:\s*16px/)
  assert.match(css, /prefers-reduced-motion/)

  const setupView = read('../src/views/SetupView.tsx')
  assert.match(setupView, /install_secret|installSecret/)
  assert.match(setupView, /validateEmailAddress/)
  assert.match(setupView, /evaluatePasswordStrength/)

  // Alerts are consolidated into the topbar NotificationCenter so Dashboard has zero layout shift
  const dashboardView = read('../src/views/DashboardView.tsx')
  const appShell = read('../src/components/AppShell.tsx')
  const notifCenter = read('../src/components/NotificationCenter.tsx')
  const loginView = read('../src/views/LoginView.tsx')
  const onboardingModal = read('../src/components/NodeOnboardingModal.tsx')
  const topologyCanvas = read('../src/components/TopologyCanvas.tsx')
  assert.doesNotMatch(dashboardView, /<Alert\b/, 'Dashboard should not render inline top warning banners that shift KPI content')
  assert.match(appShell, /<NotificationCenter\s*\/>/)
  assert.doesNotMatch(appShell, /page-subtitle/, 'Page headers must stay concise without verbose subtitles')
  assert.match(notifCenter, /notif-popover/)

  // Minimal Login & Setup ("登录就是登录") and compact 1:1 TopologyCanvas
  assert.doesNotMatch(loginView, /login-showcase|单管理员锁|Collapsible|PBKDF2/)
  assert.doesNotMatch(setupView, /login-showcase|setup-stepper|PBKDF2/)
  assert.doesNotMatch(onboardingModal, /<Collapsible|result\?\.warning/)
  assert.match(topologyCanvas, /ResizeObserver/)
  assert.match(topologyCanvas, /buildTopologyLayout/)

  // Sign-out secondary confirmation across AppShell and AccountView (SettingsView stays purely system-focused)
  const settingsView = read('../src/views/SettingsView.tsx')
  const accountView = read('../src/views/AccountView.tsx')
  const consoleCtx = read('../src/context/ConsoleContext.tsx')
  assert.match(appShell, /requestLogout/)
  assert.doesNotMatch(appShell, /onClick=\{\(\) => void logout\(\)\}/)
  assert.match(accountView, /requestLogout/)
  assert.doesNotMatch(settingsView, /requestLogout/)
  assert.match(consoleCtx, /logoutConfirmOpen/)
})

test('copyText falls back to synchronous mobile-compatible textarea selection when Clipboard API is blocked or missing', async () => {
  const code = ts.transpileModule(read('../src/format.ts'), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
  }).outputText

  let selectedRange = null
  let execCopiedValue = null
  let removed = false
  const fakeTa = {
    value: '',
    style: { cssText: '' },
    tabIndex: 0,
    setAttribute() {},
    focus() {},
    select() {},
    setSelectionRange(start, end) {
      selectedRange = [start, end]
    },
    remove() {
      removed = true
    },
  }
  const fakeDoc = {
    activeElement: { closest: () => null, focus() {} },
    body: { appendChild() {} },
    createElement: () => fakeTa,
    execCommand: (cmd) => {
      if (cmd === 'copy') {
        execCopiedValue = fakeTa.value
        return true
      }
      return false
    },
  }

  // Case 1: iOS WKWebView / Brave where navigator.clipboard.writeText rejects with NotAllowedError
  const m1 = { exports: {} }
  vm.runInContext(
    code,
    vm.createContext({
      exports: m1.exports,
      module: m1,
      TextEncoder,
      document: fakeDoc,
      navigator: {
        clipboard: {
          writeText: async () => {
            throw new Error('NotAllowedError: Clipboard write blocked in WKWebView')
          },
        },
      },
    }),
  )
  await m1.exports.copyText('veilink-mobile-cmd-123')
  assert.equal(execCopiedValue, 'veilink-mobile-cmd-123')
  assert.deepEqual(selectedRange, [0, 'veilink-mobile-cmd-123'.length])
  assert.equal(removed, true)

  // Case 2: Non-HTTPS HTTP origin where navigator.clipboard is undefined
  execCopiedValue = null
  const m2 = { exports: {} }
  vm.runInContext(
    code,
    vm.createContext({
      exports: m2.exports,
      module: m2,
      TextEncoder,
      document: fakeDoc,
      navigator: {},
    }),
  )
  await m2.exports.copyText('http-fallback-ok')
  assert.equal(execCopiedValue, 'http-fallback-ok')
})

test('Transport badges avoid neutral surface collision and offline nodes suppress heartbeat checks', () => {
  const format = loadTs('../src/format.ts')
  const tokens = read('../src/styles/tokens.css')
  const css = read('../src/styles/app.css')
  const onboarding = read('../src/components/NodeOnboardingModal.tsx')
  const editor = read('../src/components/NodeEditorModal.tsx')

  assert.match(tokens, /--info-soft:/)
  assert.match(tokens, /--badge-neutral-bg:/)
  assert.match(tokens, /--segmented-track:/)
  assert.match(css, /\.badge-info\s*\{/)
  assert.match(onboarding, /\/offline/)
  assert.match(editor, /脱机独立/)

  const chips = format.tunnelBadges({
    id: 'srv-reality',
    name: 'Edge',
    role: 'server',
    address: '1.2.3.4',
    port: 443,
    revoked: false,
    desired_revision: 1,
    applied_revision: 1,
    last_seen: Math.floor(Date.now() / 1000),
    error: '',
    tunnel: {
      protocol: 'vless',
      flow: 'xtls-rprx-vision',
      decryption: 'mlkem768x25519plus.random.600s.demo',
      reality: { dest: 'www.microsoft.com:443', public_key: 'pk', short_id: '0102' },
    },
  })
  const tcpBadge = chips.find((b) => b.text === 'TCP')
  assert.ok(tcpBadge)
  assert.equal(tcpBadge.tone, 'neutral', 'Routine protocol/transport badges must use neutral tokens instead of rainbow colors')
  for (const chip of chips) {
    assert.equal(chip.tone, 'neutral', `Expected neutral tone for routine protocol badge "${chip.text}", got "${chip.tone}"`)
  }

  const offlinePending = {
    id: 'cli-off',
    name: 'Airgap-Client',
    role: 'client',
    mode: 'offline',
    address: '',
    port: 0,
    revoked: false,
    desired_revision: 3,
    applied_revision: 0,
    exported_revision: 0,
    last_seen: 0,
    error: 'stale-online-error',
  }
  assert.equal(format.isOfflineNode(offlinePending), true)
  assert.equal(format.heartbeatOnline(offlinePending), false)
  assert.deepEqual(JSON.parse(JSON.stringify(format.presence(offlinePending))), { text: '脱机独立', tone: 'info' })
  assert.deepEqual(JSON.parse(JSON.stringify(format.revisionState(offlinePending))), { text: '待导出', tone: 'warn' })
  assert.deepEqual(JSON.parse(JSON.stringify(format.attentionReasons(offlinePending))), ['配置待导出'])

  const offlineExported = { ...offlinePending, exported_revision: 3 }
  assert.equal(format.nodeOperational(offlineExported), true)
  assert.deepEqual(JSON.parse(JSON.stringify(format.revisionState(offlineExported))), { text: '已导出', tone: 'good' })
  assert.deepEqual(JSON.parse(JSON.stringify(format.attentionReasons(offlineExported))), [])
})

test('Modals and Drawers stay flicker-free under 2s clock ticks and SSE node updates', () => {
  const onboarding = read('../src/components/NodeOnboardingModal.tsx')
  const editor = read('../src/components/NodeEditorModal.tsx')
  const overlays = read('../src/components/ui/Overlays.tsx')
  const cmdk = read('../src/components/ui/CommandPalette.tsx')
  const tour = read('../src/components/ui/Tour.tsx')

  // NodeOnboardingModal must NOT depend on object `node` or callback `onExported` in effect/callback deps,
  // and must keep .subpanel-card mounted unconditionally to prevent open/reload height flicker.
  assert.doesNotMatch(onboarding, /\},\s*\[node\b/)
  assert.doesNotMatch(onboarding, /\[onExported\]/)
  assert.doesNotMatch(onboarding, /\{onlineResult\s*&&\s*\(/)
  assert.doesNotMatch(onboarding, /\{offlineResult\s*&&\s*\(\s*<div className="subpanel-card"/)
  assert.match(onboarding, /\[nodeId,\s*offlineMode,\s*nodeEmbedded,\s*generateOnline,\s*exportOffline\]/)

  // NodeEditorDrawer must key draft reset on primitive sessionKey, never raw `node` or `defaultName`.
  assert.doesNotMatch(editor, /\[open,\s*node,\s*defaultName/)
  assert.match(editor, /\[sessionKey,\s*isServer\]/)

  // Overlays must ref-wrap callbacks instead of re-binding global key listeners on parent clock ticks.
  assert.doesNotMatch(overlays, /\[open,\s*busy,\s*onClose\]/)
  assert.doesNotMatch(cmdk, /onClose\]/)
  assert.doesNotMatch(tour, /\[open,\s*index,\s*steps\]/)
})

test('Server clock calibration eliminates false clock-ahead warnings and all edit dialogs use centered Modal', () => {
  const editor = read('../src/components/NodeEditorModal.tsx')
  const proxies = read('../src/views/ProxiesView.tsx')
  const nodesView = read('../src/views/NodesView.tsx')

  // Both NodeEditorDrawer and ProxiesView mapping editor must render centered <Modal isForm ...>, never side <Drawer
  assert.doesNotMatch(editor, /<Drawer\b/)
  assert.match(editor, /<Modal[\s\S]*isForm/)
  assert.doesNotMatch(proxies, /<Drawer\b/)
  assert.match(proxies, /<Modal[\s\S]*isForm/)

  // NodesView details inspector must also render centered <Modal, with zero <SplitPane or <Drawer
  assert.doesNotMatch(nodesView, /<SplitPane\b/)
  assert.doesNotMatch(nodesView, /<Drawer\b/)
  assert.match(nodesView, /open=\{!!selectedNode\}/)

  // AppShell must NOT duplicate version in sidebar-foot, must route Account Dropdown to dedicated account view + signOut without duplicating settings
  const appShell = read('../src/components/AppShell.tsx')
  assert.doesNotMatch(appShell, /HardDrive/)
  assert.match(appShell, /sidebar-account-btn/)
  assert.match(appShell, /id:\s*'account-security'/)
  assert.match(appShell, /id:\s*'account-logout'/)
  assert.doesNotMatch(appShell, /id:\s*'account-settings'/)

  // NodesView inspector and rows must pass calibrated renderNow, never stale raw Date.now()
  assert.doesNotMatch(nodesView, /Date\.now\(\)/)
  assert.match(nodesView, /serverNowMs\(\)/)

  // Simulate server clock 10 minutes ahead of local browser + 2s React tick lag
  const host = {
    __VEILINK_CLOCK_OFFSET_MS__: 600_000,
    __VEILINK_SERVER_FLOOR_MS__: Date.now() + 600_000,
  }
  const js = ts.transpileModule(read('../src/format.ts'), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
  }).outputText
  const m = { exports: {} }
  vm.runInContext(js, vm.createContext({ exports: m.exports, module: m, TextEncoder, Date, globalThis: host }))
  const format = m.exports

  const serverSec = Math.floor((Date.now() + 600_000) / 1000)
  const onlineNode = {
    id: 'gw-1',
    name: 'Edge-1',
    role: 'server',
    address: '1.2.3.4',
    port: 443,
    revoked: false,
    desired_revision: 4,
    applied_revision: 4,
    last_seen: serverSec,
    error: '',
  }
  // Even with a 3-second tick lag behind last_seen, node stays online with "0 秒前" and zero false warnings
  const laggedNow = (serverSec - 3) * 1000
  assert.equal(format.heartbeatOnline(onlineNode), true)
  assert.equal(format.heartbeatOnline(onlineNode, laggedNow), true)
  assert.deepEqual(JSON.parse(JSON.stringify(format.presence(onlineNode, laggedNow))), { text: '在线', tone: 'good' })
  assert.deepEqual(JSON.parse(JSON.stringify(format.attentionReasons(onlineNode, laggedNow))), [])
  assert.equal(format.seenText(serverSec, laggedNow, true), '0 秒前')

  // A mapping whose own listener failed (port taken) is never "linked" even if its binding session is up
  const okSt = { server: { acknowledged: true, reason: 'acknowledged', linked: true }, client: { acknowledged: true, reason: 'acknowledged', linked: true } }
  const failedSt = { ...okSt, server: { acknowledged: false, reason: 'apply_failed', linked: true } }
  assert.equal(format.mappingLinked(okSt), true)
  assert.equal(format.mappingLinked(failedSt), false)
  assert.equal(format.mappingApplyFailed(failedSt), true)
  assert.equal(format.mappingLinked(undefined), false)

  // Compact protocol badges produce concise max-2 neutral chips per protocol stack without rainbow clutter
  assert.deepEqual(
    JSON.parse(
      JSON.stringify(
        format.tunnelCompactBadges({
          protocol: 'vless',
          flow: 'xtls-rprx-vision',
          reality: { dest: 'www.microsoft.com:443', public_key: 'pk', short_id: '0102' },
        }),
      ),
    ),
    [
      { text: 'REALITY', tone: 'neutral' },
      { text: 'Vision', tone: 'neutral' },
    ],
  )

  // Meanwhile a genuinely dead node (5 minutes old on server) is still accurately reported as timed out even when browser is 10m behind
  const deadNode = { ...onlineNode, last_seen: serverSec - 300 }
  assert.equal(format.heartbeatOnline(deadNode), false)
  assert.deepEqual(JSON.parse(JSON.stringify(format.presence(deadNode))), { text: '心跳超时', tone: 'warn' })
})

test('TopologyCanvas renders horizontal SVG edges via userSpaceOnUse gradients and mutations return without multi-roundtrip reload blocking', () => {
  const topo = read('../src/components/TopologyCanvas.tsx')
  assert.match(topo, /id="topo-edge-normal"[\s\S]*?gradientUnits="userSpaceOnUse"/)
  assert.match(topo, /id="topo-edge-warn"[\s\S]*?gradientUnits="userSpaceOnUse"/)
  assert.match(topo, /computeFitTransform/)

  const cssFull = read('../src/styles/app.css')
  assert.match(cssFull, /\.segmented\s*\{[\s\S]*?flex-wrap:\s*nowrap/)
  assert.match(cssFull, /\.page-header-slot/)

  const ctx = read('../src/context/ConsoleContext.tsx')
  assert.match(ctx, /lastNodesSyncAtRef/)
  assert.match(ctx, /scheduleLive\('state',\s*150\)/)
  assert.match(ctx, /if \(dueAt >= coalesceDueAt\) return/)
  assert.match(ctx, /pageSyncAtRef/)
  assert.match(ctx, /streamStateRef\.current === 'connected'\s*\?\s*18_000\s*:\s*10_000/)

  const nodesView = read('../src/views/NodesView.tsx')
  assert.match(nodesView, /upsertNode\(saved\)/)
  assert.doesNotMatch(nodesView, /handleEditorSaved[\s\S]*?await reload\(\)/)

  const proxiesView = read('../src/views/ProxiesView.tsx')
  assert.match(proxiesView, /upsertMapping\(saved\)/)
  assert.doesNotMatch(proxiesView, /saveMapping[\s\S]*?await reload\(\)/)
  assert.doesNotMatch(proxiesView, /kpi-bar/)

  const nodeEditor = read('../src/components/NodeEditorModal.tsx')
  assert.match(nodeEditor, /export const NodeEditorModal = memo\(/)

  const css = read('../src/styles/app.css')
  assert.doesNotMatch(css, /\.overlay-backdrop::before\s*\{[\s\S]*?backdrop-filter:/)
  assert.match(css, /\.overlay-body\s*\{[\s\S]*?overscroll-behavior-y:\s*contain;[\s\S]*?overscroll-behavior-x:\s*auto;/)
  assert.match(css, /\.switch-track\s*\{[\s\S]*?box-shadow:\s*inset 0 0 0 1px var\(--line-strong\)/)
  assert.match(css, /\.switch-thumb\s*\{[\s\S]*?inset-block:\s*0;[\s\S]*?margin-block:\s*auto;[\s\S]*?inset-inline-start:\s*3px;/)

  const controls = read('../src/components/ui/Controls.tsx')
  assert.doesNotMatch(controls, /className="switch-track"[\s\S]{0,120}?style=\{\{/)
})

test('Flattened 48px AppShell uses real <a href> nav, removes duplicate topbar version, adds AboutView, and polishes mobile auth', () => {
  const appShell = read('../src/components/AppShell.tsx')
  const aboutView = read('../src/views/AboutView.tsx')
  const appTsx = read('../src/App.tsx')
  const loginView = read('../src/views/LoginView.tsx')
  const setupView = read('../src/views/SetupView.tsx')

  // AppShell uses real <a href> nav links, includes 'about' in NAV_GROUPS, drops topbar version duplication, mounts release-update-bar
  assert.match(appShell, /<a\b[^>]*className="nav-item"[^>]*href=\{buildRouteUrl\(id\)\}/)
  assert.match(appShell, /items:\s*\['settings',\s*'about'\]/)
  assert.doesNotMatch(appShell, /software\?\.backend_version/, 'Topbar must not duplicate version info — version lives solely on /about')
  assert.match(appShell, /release-update-bar/)
  assert.match(appShell, /backToDashboard/)
  assert.match(appShell, /inspect:\s*n\.id/)

  // Dedicated AboutView is the sole home of version numbers, GPL-3.0-or-later license, and keyboard shortcuts
  assert.match(aboutView, /backend_version/)
  assert.match(aboutView, /api_version/)
  assert.match(aboutView, /web_version/)
  assert.match(aboutView, /PolyForm-Noncommercial-1\.0\.0|licenseName/)
  assert.match(aboutView, /shortcutsTitle/)
  assert.match(appTsx, /<AboutView\s*\/>/)
  assert.match(appTsx, /<SkeletonKpiGrid/)

  // LoginView and SetupView polish mobile keyboards and avoid mobile autoFocus
  assert.match(loginView, /enterKeyHint=/)
  assert.match(loginView, /inputMode="email"/)
  assert.match(loginView, /autoCapitalize="none"/)
  assert.match(loginView, /window\.innerWidth\s*>\s*768/)
  assert.doesNotMatch(loginView, /\bautoFocus\b/)

  assert.match(setupView, /enterKeyHint=/)
  assert.match(setupView, /inputMode="email"/)
  assert.match(setupView, /autoCapitalize="none"/)
  assert.match(setupView, /window\.innerWidth\s*>\s*768/)
  assert.doesNotMatch(setupView, /\bautoFocus\b/)
})

test('Dashboard renders 4 equal-height KPI cards without progress bars, timestamp+help, skeletons, and links cleanly to standalone /topology', () => {
  const dash = read('../src/views/DashboardView.tsx')
  const topo = read('../src/components/TopologyCanvas.tsx')
  const topoView = read('../src/views/TopologyView.tsx')

  const kpiCards = dash.match(/className="kpi-card"/g) || []
  assert.equal(kpiCards.length, 4, `DashboardView must render exactly 4 KPI cards, found ${kpiCards.length}`)
  assert.doesNotMatch(dash, /kpi-bar/, 'DashboardView must remove decorative kpi-bar progress bars')
  assert.match(dash, /dict\.dashboard\.updatedAt/)
  assert.match(dash, /dict\.dashboard\.metricHelp/)
  assert.match(dash, /<SkeletonKpiGrid/)
  assert.doesNotMatch(dash, /<TopologyCanvas\b/, 'DashboardView must not embed cramped TopologyCanvas')
  assert.match(dash, /topology-entry-bar/)
  assert.doesNotMatch(dash, /key=\{`\$\{item\.at\}-\$\{item\.action\}-\$\{idx\}`\}/, 'Recent audit keys must not rely on array index')

  assert.match(topo, /export interface TopologySelection\b/)
  assert.match(topo, /topology-mobile-list/)
  assert.match(topo, /<DetailModal\b/)
  assert.match(topo, /max-width:\s*768px/)
  assert.match(topo, /buildTopologyLayout/)
  assert.match(topoView, /topology-context-menu/)
  assert.match(topoView, /<DetailModal\b/)
})

test('NodesView uses unified single-row Segmented toolbar, uniform protocol rows, 3-state sort, Pagination, SkeletonTable, centered NodeEditorModal with Checkbox/numeric ports, and pure-copy Onboarding', () => {
  const nodesView = read('../src/views/NodesView.tsx')
  const editor = read('../src/components/NodeEditorModal.tsx')
  const onboarding = read('../src/components/NodeOnboardingModal.tsx')

  assert.throws(() => read('../src/components/NodeEditorDrawer.tsx'), /ENOENT/, 'Legacy NodeEditorDrawer.tsx must be removed after rename to NodeEditorModal.tsx')
  assert.match(editor, /<Modal[\s\S]*isForm[\s\S]*dirty=/)
  assert.doesNotMatch(editor, /<Drawer\b/)
  assert.doesNotMatch(editor, /<Switch\b/, 'NodeEditorModal save-button form must use Checkbox instead of Switch')
  assert.match(editor, /<Checkbox\b/)
  assert.match(editor, /inputMode="numeric"/)

  assert.match(nodesView, /<Segmented<NodeFilter>/)
  assert.doesNotMatch(nodesView, /<PageTabBar/)
  assert.doesNotMatch(nodesView, /protocol-stack-row \$\{isMulti/, 'Single-protocol and multi-protocol rows must share uniform visual styling')
  assert.match(nodesView, /<Pagination\b/)
  assert.match(nodesView, /sortRows/)
  assert.match(nodesView, /cycleSort/)
  assert.match(nodesView, /<SkeletonTable/)
  assert.match(nodesView, /<DetailModal\b/)
  assert.match(nodesView, /inspectId/)
  assert.match(nodesView, /setInspectId/)
  assert.match(nodesView, /sticky-col-end/)

  assert.match(onboarding, /openSnapshotRef/)
  assert.doesNotMatch(onboarding, /# 将导出的 JSON/, 'Copied onboarding commands must never embed # comment lines')
})

test('SVG topology nodes and mouse-clicked focusables never render native UA blue focus outlines', () => {
  const css = read('../src/styles/app.css')
  const mainTsx = read('../src/main.tsx')
  const badge = read('../src/components/ui/Badge.tsx')
  const appShell = read('../src/components/AppShell.tsx')
  const dash = read('../src/views/DashboardView.tsx')
  const nodesView = read('../src/views/NodesView.tsx')
  const proxiesView = read('../src/views/ProxiesView.tsx')
  const topoCanvas = read('../src/components/TopologyCanvas.tsx')
  assert.match(css, /a\[href\],\s*img\s*\{\s*-webkit-user-drag:\s*none;/)
  assert.match(appShell, /className="nav-item"[\s\S]*draggable=\{false\}/)
  assert.match(dash, /href=\{buildRouteUrl\('topology'\)\}[\s\S]*draggable=\{false\}/)
  assert.match(css, /:focus:not\(:focus-visible\)\s*\{\s*outline:\s*none;/)
  assert.match(css, /\.topology-svg\s+\[role='button'\]:focus,\s*\.topology-svg\s+\[role='button'\]:focus-visible\s*\{\s*outline:\s*none;/)
  assert.match(css, /\.nav-item:focus-visible[\s\S]*box-shadow:\s*inset 0 0 0 1\.5px var\(--focus-ring\);/)
  assert.match(appShell, /if \(e\.detail > 0\)\s*\{\s*e\.currentTarget\.blur\(\)/)
  assert.match(badge, /matches\(':focus-visible'\)/)
  assert.match(badge, /onMouseDown=\{hideNow\}/)
  assert.match(mainTsx, /el\.type === 'number'[\s\S]*el\.blur\(\)/)
  assert.match(nodesView, /if \(hasActiveTextSelection\(\)\) return/)
  assert.match(proxiesView, /if \(hasActiveTextSelection\(\)\) return/)
  assert.doesNotMatch(topoCanvas, /<title>/, 'TopologyCanvas SVG must not render native OS <title> tooltips over cards/edges')
})

test('repository license migrated to PolyForm-Noncommercial-1.0.0 with upstream Tsubasa Required Notice', () => {
  const license = read('../../LICENSE')
  const notice = read('../../NOTICE')
  const thirdParty = read('../../THIRD_PARTY_NOTICES.md')
  const readme = read('../../README.md')
  const cargoToml = read('../../backend/Cargo.toml')

  assert.ok(
    license.startsWith('# PolyForm Noncommercial License 1.0.0'),
    'LICENSE must start with "# PolyForm Noncommercial License 1.0.0"',
  )
  assert.match(license, /<https:\/\/polyformproject\.org\/licenses\/noncommercial\/1\.0\.0>/)
  assert.doesNotMatch(license, /GNU GENERAL PUBLIC LICENSE/)

  assert.match(
    notice,
    /^Required Notice: Copyright 2026 Veilink Authors \(https:\/\/github\.com\/aurorax-neo\/veilink\)$/m,
  )
  assert.match(
    notice,
    /^Required Notice: Copyright 2026 AFK-in-RL \(https:\/\/github\.com\/AFK-in-RL\)$/m,
  )
  assert.match(notice, /SPDX-License-Identifier: PolyForm-Noncommercial-1\.0\.0/)
  assert.doesNotMatch(notice, /internal\/tunnel\/hysteria_bbr\.go/)
  assert.doesNotMatch(notice, /sing-mux/)

  assert.match(thirdParty, /PolyForm-Noncommercial-1\.0\.0/)
  assert.match(thirdParty, /argon2[^\n]*MIT OR Apache-2\.0/)
  assert.match(thirdParty, /AFK-in-RL\/tsubasa/)

  assert.match(readme, /PolyForm-Noncommercial-1\.0\.0/)

  assert.match(cargoToml, /license\s*=\s*"PolyForm-Noncommercial-1\.0\.0"/)
  assert.match(cargoToml, /argon2\s*=\s*"0\.5"/)
})

test('NodeEditorModal uses Checkbox for tsubasaFec without side drawers and AboutView displays Required Notices in .mono.ltr-force', () => {
  const editor = read('../src/components/NodeEditorModal.tsx')
  const aboutView = read('../src/views/AboutView.tsx')

  assert.match(editor, /updateDraft\('tsubasaFec'/)
  assert.match(editor, /<Checkbox[\s\S]{0,200}tsubasaFec/)
  assert.match(editor, /label="Tsubasa 鉴权密码"/)
  assert.doesNotMatch(editor, /label="Tsubasa 共享密钥密码"/)
  assert.match(editor, /updateDraft\('tsubasaPassword'/)
  assert.match(editor, /e > 65535/)
  assert.doesNotMatch(editor, /<Switch\b|<Drawer\b|InspectorDrawer/)
  assert.match(editor, /<Modal[\s\S]*isForm/)

  const css = read('../src/styles/app.css')
  assert.match(css, /\.overlay-foot\s*\{[^}]*justify-content:\s*flex-end/)

  assert.match(aboutView, /requiredNoticesTitle/)
  assert.match(
    aboutView,
    /mono ltr-force[\s\S]*Required Notice: Copyright 2026 Veilink Authors \(https:\/\/github\.com\/aurorax-neo\/veilink\)/,
  )
  assert.match(
    aboutView,
    /mono ltr-force[\s\S]*Required Notice: Copyright 2026 AFK-in-RL \(https:\/\/github\.com\/AFK-in-RL\)/,
  )
})
