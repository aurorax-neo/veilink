import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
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

test('Design tokens satisfy 4-tier typography, single-accent Titanium Stage palette, surface ladder, and dark weight compensation', () => {
  const tokens = read('../src/styles/tokens.css')
  assert.match(tokens, /--surface-0:\s*#090b0e/i)
  assert.match(tokens, /--surface-1:\s*#10141b/i)
  assert.match(tokens, /--surface-2:\s*#161b24/i)
  assert.match(tokens, /--surface-3:\s*#1d2430/i)
  assert.match(tokens, /--surface-4:\s*#252e3d/i)
  assert.match(tokens, /--accent:\s*#0ea5e9/i)
  assert.match(tokens, /--surface-0:\s*#e8edf3/i)
  assert.match(tokens, /--surface-1:\s*#f7f9fc/i)
  assert.match(tokens, /--surface-2:\s*#ffffff/i)
  assert.match(tokens, /--accent:\s*#0284c7/i)
  assert.match(tokens, /--fw-regular:\s*360/)
  assert.match(tokens, /--fw-medium:\s*460/)
  assert.match(tokens, /--fw-semibold:\s*560/)
  assert.match(tokens, /--fw-bold:\s*660/)
  assert.match(tokens, /--fw-regular:\s*400/)
  assert.match(tokens, /--fs-metric:\s*24px/)
  assert.match(tokens, /--fs-title:\s*18px/)
  assert.match(tokens, /--fs-body:\s*14px/)
  assert.match(tokens, /--fs-caption:\s*12px/)
  assert.match(tokens, /--header-height:\s*54px/)
  assert.match(tokens, /--shell-pad-top:\s*16px/)
  assert.match(tokens, /--sidebar-width:\s*224px/)
  assert.match(tokens, /--sidebar-collapsed:\s*64px/)
  assert.doesNotMatch(tokens, /--purple/i, 'tokens.css must not define --purple under single-accent discipline')
  // Zero legacy warm-black / teal color residue across tokens, index.html, and favicon
  assert.doesNotMatch(tokens, /#0b0b0a|#14b8a6|#2dd4bf|#0f766e/i)
  assert.doesNotMatch(read('../index.html'), /#0b0b0a|#14b8a6/i)
  assert.doesNotMatch(read('../public/favicon.svg'), /#087f73|#14b8a6/i)

  // WCAG AA >= 4.5:1 contrast for dark --text-muted on --surface-1 and --surface-2
  const hexLum = (hex) => {
    const n = parseInt(hex.replace('#', ''), 16)
    const ch = [(n >> 16) & 255, (n >> 8) & 255, n & 255].map((v) => {
      const s = v / 255
      return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4
    })
    return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2]
  }
  const darkBlock = tokens.split(":root[data-theme='light']")[0]
  const mutedHex = darkBlock.match(/--text-muted:\s*(#[0-9a-f]{6})/i)?.[1]
  const surf2Hex = darkBlock.match(/--surface-2:\s*(#[0-9a-f]{6})/i)?.[1]
  assert.ok(mutedHex && surf2Hex)
  const ratio = (hexLum(mutedHex) + 0.05) / (hexLum(surf2Hex) + 0.05)
  assert.ok(ratio >= 4.5, `Expected dark --text-muted (${mutedHex}) contrast >= 4.5 on ${surf2Hex}, got ${ratio.toFixed(2)}`)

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
  assert.match(dash, /<SkeletonKpiGrid/)
  assert.doesNotMatch(dash, /<TopologyCanvas\b/, 'DashboardView must not embed cramped TopologyCanvas')
  assert.doesNotMatch(dash, /topology-entry-bar/, 'DashboardView must omit redundant topology-entry-bar status ribbon')
  assert.match(dash, /flow-matrix-3/, 'DashboardView must render Titanium Stage 3-column end-to-end forwarding matrix')
  assert.doesNotMatch(dash, /key=\{`\$\{item\.at\}-\$\{item\.action\}-\$\{idx\}`\}/, 'Recent audit keys must not rely on array index')

  const appShell = read('../src/components/AppShell.tsx')
  assert.match(appShell, /domain-switcher/, 'AppShell stage header must render contextual domain switcher')
  assert.match(appShell, /placement="inline-end"/, 'Collapsed 64px Titanium rail must use Portal inline-end Tooltips')
  assert.doesNotMatch(appShell, /\btitle=/, 'AppShell must not use native browser title attributes on rail items')
  assert.match(appShell, /id="stage-page-title"/, 'Stage h1 must expose id for main aria-labelledby')
  assert.match(appShell, /aria-labelledby="stage-page-title"/, 'Main stage must reference stage-page-title')
  assert.match(appShell, /collapseBtnRef[\s\S]*expandBtnRef/, 'Rail toggle must preserve keyboard focus across expand/collapse')

  // Container-aware single-line topbar & overlap-proof KPI grid + one-click create modal wiring
  const css = read('../src/styles/app.css')
  assert.match(css, /\.app-topbar\s*\{[^}]*container-type:\s*inline-size/)
  assert.match(css, /\.page-header-actions\s*\{[^}]*flex-shrink:\s*0[^}]*flex-wrap:\s*nowrap/)
  assert.match(css, /\.kpi-grid\s*\{[^}]*container-type:\s*inline-size/)
  assert.doesNotMatch(css, /\.topbar-end\s*\{|\.kpi-meta-bar\s*\{/, 'Dead CSS selectors must be removed')

  assert.match(dash, /resolveTunnelProtocol/)
  assert.match(dash, /tsubasaPortCount/)
  assert.match(dash, /st\.tone === 'good' && rev\.tone !== 'good'\s*\?\s*rev\.text/, 'Gateway row badge must show rev.text when online with degraded revision')
  assert.match(dash, /navigate\('proxies',\s*\{\s*create:\s*true\s*\}\)/)
  assert.doesNotMatch(dash, /<PageHeaderActions\b/, 'DashboardView topbar must not mount + 新建转发路由 PageHeaderActions')

  const nodesView = read('../src/views/NodesView.tsx')
  const proxiesView = read('../src/views/ProxiesView.tsx')
  assert.match(nodesView, /consumeCreateRequest\(\)/)
  assert.match(proxiesView, /consumeCreateRequest\(\)/)
  assert.match(topoView, /domain-switcher-fallback/)
  assert.match(topoView, /navigate\('nodes',\s*\{[^}]*create:\s*true\s*\}\)/)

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
  const nodesView = read('../src/views/NodesView.tsx')
  const proxiesView = read('../src/views/ProxiesView.tsx')
  const topoCanvas = read('../src/components/TopologyCanvas.tsx')
  assert.match(css, /a\[href\],\s*img\s*\{\s*-webkit-user-drag:\s*none;/)
  assert.match(appShell, /className="nav-item"[\s\S]*draggable=\{false\}/)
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

test('Live node telemetry formatters handle rates, usage %, uptime, effective public/private IPs, empty fallbacks, and in-place SSE patches', () => {
  const format = loadTs('../src/format.ts')

  // formatBytes extended for nullable telemetry values
  assert.equal(format.formatBytes(undefined), '—')
  assert.equal(format.formatBytes(null), '—')
  assert.equal(format.formatBytes(-1), '—')
  assert.equal(format.formatBytes(0), '0 B')
  assert.equal(format.formatBytes(1024), '1.0 KiB')

  // formatRateBps
  assert.equal(format.formatRateBps(0), '0 B/s')
  assert.equal(format.formatRateBps(512), '512 B/s')
  assert.equal(format.formatRateBps(1024), '1.0 KB/s')
  assert.equal(format.formatRateBps(1536), '1.5 KB/s')
  assert.equal(format.formatRateBps(1048576), '1.00 MB/s')
  assert.equal(format.formatRateBps(1073741824), '1.00 GB/s')
  assert.equal(format.formatRateBps(undefined), '—')
  assert.equal(format.formatRateBps(null), '—')
  assert.equal(format.formatRateBps(Number.NaN), '—')
  assert.equal(format.formatRateBps(-100), '—')

  // formatUsagePct & usageTone thresholds (<80 accent, >=80 warn, >=92 bad)
  assert.equal(format.formatUsagePct(0, 4096), 0)
  assert.equal(format.formatUsagePct(1536, 4096), 37.5)
  assert.equal(format.formatUsagePct(5000, 4096), 100)
  assert.equal(format.formatUsagePct(100, 0), null)
  assert.equal(format.formatUsagePct(null, 4096), null)
  assert.equal(format.formatUsagePct(100, undefined), null)
  assert.equal(format.formatUsagePct(-10, 100), null)
  assert.equal(format.usageTone(38.2), 'accent')
  assert.equal(format.usageTone(80), 'warn')
  assert.equal(format.usageTone(91.9), 'warn')
  assert.equal(format.usageTone(92), 'bad')

  // formatUptimeHuman
  assert.equal(format.formatUptimeHuman(14 * 86400 + 6 * 3600), '14d 6h')
  assert.equal(format.formatUptimeHuman(3 * 3600 + 24 * 60), '3h 24m')
  assert.equal(format.formatUptimeHuman(12 * 60 + 5), '12m 5s')
  assert.equal(format.formatUptimeHuman(45), '45s')
  assert.equal(format.formatUptimeHuman(0), '0s')
  assert.equal(format.formatUptimeHuman(undefined), '—')
  assert.equal(format.formatUptimeHuman(null), '—')
  assert.equal(format.formatUptimeHuman(-5), '—')

  // effectiveNodeIps: prefers public interface IP or exit_ipv4/exit_ipv6, falling back to private interface IP
  const baseNode = {
    id: 'n-1',
    name: 'Node-1',
    role: 'client',
    address: '',
    port: 0,
    revoked: false,
    desired_revision: 1,
    applied_revision: 1,
    last_seen: 1700000000,
    error: '',
  }
  assert.deepEqual(JSON.parse(JSON.stringify(format.effectiveNodeIps(baseNode))), {})

  const natNode = {
    ...baseNode,
    telemetry: {
      facts: { ipv4: '10.0.1.15', ipv6: 'fe80::1234' },
      exit_ipv4: '198.51.100.44',
      exit_ipv6: '2001:db8::44',
      updated_at: 1700000010,
    },
  }
  assert.deepEqual(JSON.parse(JSON.stringify(format.effectiveNodeIps(natNode))), {
    ipv4: '198.51.100.44',
    ipv6: '2001:db8::44',
  })

  const publicIfNode = {
    ...baseNode,
    telemetry: {
      facts: { ipv4: '203.0.113.10', ipv6: '2001:db8:abcd::1' },
      exit_ipv4: '198.51.100.44',
      updated_at: 1700000010,
    },
  }
  assert.deepEqual(JSON.parse(JSON.stringify(format.effectiveNodeIps(publicIfNode))), {
    ipv4: '203.0.113.10',
    ipv6: '2001:db8:abcd::1',
  })

  const lanOnlyNode = {
    ...baseNode,
    telemetry: {
      facts: { ipv4: '192.168.1.50', ipv6: 'fd00::50' },
      updated_at: 1700000010,
    },
  }
  assert.deepEqual(JSON.parse(JSON.stringify(format.effectiveNodeIps(lanOnlyNode))), {
    ipv4: '192.168.1.50',
    ipv6: 'fd00::50',
  })

  // applyNodeTelemetryPatch merges delta metrics while preserving sticky facts and untouched sibling nodes
  const sibling = { ...baseNode, id: 'n-2', name: 'Node-2' }
  const initialNodes = [
    {
      ...baseNode,
      last_seen: 1700000000,
      telemetry: {
        facts: { hostname: 'edge-hk', cpu_cores: 4, mem_total: 4096 },
        updated_at: 1700000000,
      },
    },
    sibling,
  ]
  const patched = format.applyNodeTelemetryPatch(initialNodes, {
    node_id: 'n-1',
    telemetry: {
      metrics: {
        uptime: 3600,
        cpu: 18.4,
        load: [0.2, 0.15, 0.1],
        mem_used: 1024,
        disk_used: 2048,
        net_rx: 4096,
        net_tx: 2048,
        net_rx_total: 81920,
        net_tx_total: 40960,
        tcp: 24,
        udp: 4,
        procs: 88,
      },
      exit_ipv4: '198.51.100.44',
      updated_at: 1700000005,
    },
  })
  assert.notEqual(patched, initialNodes)
  assert.equal(patched[1], sibling, 'Untouched sibling node reference must be preserved')
  assert.equal(patched[0].last_seen, 1700000005)
  assert.equal(patched[0].telemetry.facts.hostname, 'edge-hk', 'Sticky facts must be preserved on metrics delta')
  assert.equal(patched[0].telemetry.metrics.cpu, 18.4)
  assert.equal(patched[0].telemetry.exit_ipv4, '198.51.100.44')
})

test('Live telemetry SSE stream, NodesView centered lg DetailModal, and DashboardView fleet resource strip obey AGENTS.md rules', () => {
  const streamSrc = read('../src/stream.ts')
  const ctxSrc = read('../src/context/ConsoleContext.tsx')
  const nodesView = read('../src/views/NodesView.tsx')
  const dashView = read('../src/views/DashboardView.tsx')
  const css = read('../src/styles/app.css')

  // Stream & ConsoleContext subscribe to SSE "telemetry" and update nodes in-place
  assert.match(streamSrc, /'telemetry'/)
  assert.match(ctxSrc, /'telemetry'/)
  assert.match(ctxSrc, /stream\.on\('telemetry'/)
  assert.match(ctxSrc, /applyNodeTelemetryPatch/)

  // NodesView renders live load/speed column with '—' fallback and centered size="lg" DetailModal
  assert.match(nodesView, /colLoadSpeed/)
  assert.match(nodesView, /formatRateBps/)
  assert.match(nodesView, /formatUsagePct/)
  assert.match(nodesView, /formatUptimeHuman/)
  assert.match(nodesView, /effectiveNodeIps/)
  assert.match(nodesView, /<DetailModal[\s\S]*?size="lg"/)
  assert.doesNotMatch(nodesView, /<Drawer\b|InspectorDrawer/)

  // DetailModal footer keeps refresh action on the left and primary close action pinned on the far right
  const detailSlice = nodesView.slice(nodesView.indexOf('<DetailModal'), nodesView.indexOf('</DetailModal>'))
  assert.doesNotMatch(detailSlice, /width:\s*'100%'/)
  const refreshIdx = detailSlice.indexOf('dict.telemetry.refreshNow')
  const closeIdx = detailSlice.lastIndexOf('dict.common.close')
  assert.ok(refreshIdx > -1 && closeIdx > refreshIdx, 'DetailModal footer must place manual refresh on the left and close button pinned on the far right')

  // DashboardView renders online fleet resource overview strip when online nodes report telemetry.metrics
  assert.match(dashView, /fleet-telemetry-strip/)
  assert.match(dashView, /formatRateBps/)
  assert.match(dashView, /formatUsagePct/)
  assert.match(dashView, /dict\.telemetry\.fleetTitle/)

  // Logical CSS & 4-tier typography for telemetry components
  assert.match(css, /\.fleet-telemetry-strip\s*\{/)
  assert.match(css, /\.telemetry-modal-grid\s*\{/)
  assert.match(css, /\.telemetry-facts-grid\s*\{/)
  assert.match(css, /\.telemetry-bar-track\s*\{/)

  // RTL alignment & 7-locale timestamp guards inside Host DetailModal
  assert.match(
    css,
    /\.telemetry-metric-value\s*\{[^}]*align-self:\s*flex-start;/,
    '.telemetry-metric-value must use align-self: flex-start so .ltr-force aligns to inline-start in RTL',
  )
  assert.match(
    css,
    /\.telemetry-net-rates\s*\{[^}]*align-self:\s*flex-start;/,
    '.telemetry-net-rates must use align-self: flex-start so .ltr-force aligns to inline-start in RTL',
  )
  assert.doesNotMatch(
    nodesView,
    /className="[^"]*telemetry-metric-sub[^"]*ltr-force[^"]*"/,
    '.telemetry-metric-sub outer container must not force direction: ltr in RTL locales',
  )
  assert.doesNotMatch(
    nodesView,
    /dict\.dashboard\.updatedAt[\s\S]{0,80}seenText\([^)]*,\s*true\)/,
    'NodesView must not concatenate localized updatedAt prefix with Chinese relative seenText(..., true)',
  )
  assert.match(nodesView, /seenText\(telem\.updated_at,\s*renderNow,\s*false\)/)
  assert.doesNotMatch(
    nodesView,
    /formatBytes\(liveMetrics\?\.swap_used\s*\?\?\s*0\)/,
    'NodesView must not display 0 B for swap_used when liveMetrics is undefined',
  )
  assert.match(
    nodesView,
    /liveMetrics\s*\?\s*formatBytes\(liveMetrics\.swap_used\s*\?\?\s*0\)\s*:\s*'—'/,
    'NodesView must display — for swap_used when liveMetrics is undefined',
  )
})

test('Action button bars enforce physical right-alignment across desktop, mobile cards, forms, banners, and RTL', () => {
  const css = read('../src/styles/app.css')
  const overlays = read('../src/components/ui/Overlays.tsx')
  const settingsView = read('../src/views/SettingsView.tsx')
  const accountView = read('../src/views/AccountView.tsx')
  const nodeEditor = read('../src/components/NodeEditorModal.tsx')
  const onboarding = read('../src/components/NodeOnboardingModal.tsx')
  const proxiesView = read('../src/views/ProxiesView.tsx')
  const appShell = read('../src/components/AppShell.tsx')

  // 1. CSS action containers must lock physical right alignment (`direction: ltr; justify-content: flex-end`)
  for (const selector of [
    '\\.overlay-foot',
    '\\.popconfirm-actions',
    '\\.form-actions',
    '\\.mobile-card-actions',
    '\\.action-group-end',
  ]) {
    const re = new RegExp(`${selector}\\s*\\{([^}]*)\\}`)
    const m = css.match(re)
    assert.ok(m, `Missing CSS rule for ${selector}`)
    assert.match(m[1], /direction:\s*ltr\s*;/, `${selector} must lock direction: ltr so [dir="rtl"] never flips buttons to the physical left`)
    assert.match(m[1], /justify-content:\s*flex-end\s*;/, `${selector} must right-align buttons with justify-content: flex-end`)
  }

  // 2. Mobile card action buttons must be compactly right-aligned, never stretched from the left edge via flex: 1
  const mobileBtnRule = css.match(/\.mobile-card-actions\s*>\s*\.btn\s*\{([^}]*)\}/)
  assert.ok(mobileBtnRule, 'Missing .mobile-card-actions > .btn rule')
  assert.match(mobileBtnRule[1], /flex:\s*0\s+0\s+auto\s*;/)
  assert.doesNotMatch(mobileBtnRule[1], /flex:\s*1\b/)

  // 3. Card forms in SettingsView & AccountView must use shared .form-actions instead of ad-hoc inline justifyContent
  assert.match(settingsView, /className="form-actions"/)
  assert.doesNotMatch(settingsView, /justifyContent:\s*'flex-end'/)
  const accountFormActions = accountView.match(/className="form-actions"/g) || []
  assert.equal(accountFormActions.length, 2, 'AccountView email & password forms must both use .form-actions')
  assert.doesNotMatch(accountView, /justifyContent:\s*'flex-end'/)

  // 4. Secondary/cancel actions stay on the left and primary actions stay pinned on the physical far right;
  //    all secondary confirmations (dirty form discard, draft restore, token rotation) use centered ConfirmModal instead of inline banners
  assert.doesNotMatch(overlays, /modal-discard-bar/, 'Modal must use centered ConfirmModal instead of inline .modal-discard-bar')
  assert.match(overlays, /<ConfirmModal[\s\S]*?open=\{confirmDiscard\}/)
  assert.doesNotMatch(nodeEditor, /draft-banner/, 'NodeEditorModal must use centered ConfirmModal instead of inline .draft-banner')
  assert.match(nodeEditor, /<ConfirmModal[\s\S]*?onCancel=\{discardDraft\}[\s\S]*?onConfirm=\{restoreDraft\}/)
  assert.doesNotMatch(proxiesView, /draft-banner/, 'ProxiesView must use centered ConfirmModal instead of inline .draft-banner')
  assert.match(proxiesView, /<ConfirmModal[\s\S]*?onCancel=\{discardDraft\}[\s\S]*?onConfirm=\{restoreDraft\}/)
  assert.match(onboarding, /<ConfirmModal[\s\S]*?rotateConfirmOpen/)

  const releaseSlice = appShell.slice(appShell.indexOf('release-update-bar'), appShell.indexOf('Mobile Thumb-Reachable Bottom Dock'))
  assert.match(releaseSlice, /className="action-group-end"/)
  assert.ok(
    releaseSlice.indexOf('dismissUpdateAvailable') > -1 &&
      releaseSlice.indexOf('window.location.reload()') > releaseSlice.indexOf('dismissUpdateAvailable'),
    'AppShell release-update-bar must place secondary later action on the left and primary reloadNow action on the far right',
  )

  assert.match(onboarding, /className="action-group-end"/)
})

test('Unified /nodes console consolidates AppShell nav & mobile dock, syncs inbound/outbound filter tabs, and provides opt-in inbound Checkbox in NodeEditorModal', () => {
  const appTsx = read('../src/App.tsx')
  const appShell = read('../src/components/AppShell.tsx')
  const nodesView = read('../src/views/NodesView.tsx')
  const nodeEditor = read('../src/components/NodeEditorModal.tsx')
  const onboarding = read('../src/components/NodeOnboardingModal.tsx')

  // App.tsx mounts unified <NodesView /> under page === 'nodes' without legacy role split
  assert.match(appTsx, /page === 'nodes'\s*&&\s*<NodesView\s*\/>/)
  assert.doesNotMatch(appTsx, /page === 'servers'|page === 'clients'|<NodesView\s+role=/)

  // AppShell consolidates servers + clients into 'nodes' in NAV_GROUPS, NETWORK_DOMAIN_TABS, and 4-item MobileBottomNav
  assert.match(appShell, /key:\s*'network',\s*items:\s*\['topology',\s*'nodes',\s*'proxies'\]/)
  assert.match(appShell, /NETWORK_DOMAIN_TABS:\s*PageId\[\]\s*=\s*\['nodes',\s*'proxies',\s*'topology'\]/)
  assert.match(appShell, /\(\['dashboard',\s*'nodes',\s*'proxies',\s*'topology'\]\s*as\s*PageId\[\]\)/)
  assert.doesNotMatch(appShell, /'servers'|'clients'/)

  // NodesView renders inbound/outbound Segmented filters synced with routeTab, pure-outbound badge, and route breakdown
  assert.match(nodesView, /routeTab/)
  assert.match(nodesView, /setRouteTab/)
  assert.match(nodesView, /value:\s*'inbound'/)
  assert.match(nodesView, /value:\s*'outbound'/)
  assert.match(nodesView, /nodeHasInbound/)
  assert.match(nodesView, /pureOutboundBadge/)
  assert.match(nodesView, /nodeRouteBreakdown/)

  // NodeEditorModal renders centered Modal (size={enableInbound ? 'lg' : 'md'}) with Checkbox for opt-in inbound listener stack
  assert.match(nodeEditor, /size=\{enableInbound\s*\?\s*'lg'\s*:\s*'md'\}/)
  assert.match(nodeEditor, /开启入站加密隧道监听（允许其它节点主动连入本节点）/)
  assert.match(nodeEditor, /buildPeerNodeSavePayload/)
  assert.doesNotMatch(nodeEditor, /<Switch\b|<Drawer\b/)

  // NodeOnboardingModal normalizes unified veilink node CLI invocation
  assert.match(onboarding, /veilink\s+node|normalizePeerCliCommand/)
})

test('validatePeerMapping enforces 1..4 hop direction resolution, dual-NAT relay requirement, cycle rejection, and multi-hop UI contracts', () => {
  const format = loadTs('../src/format.ts')
  assert.equal(typeof format.validatePeerMapping, 'function', 'format.ts must export validatePeerMapping')

  const nowSec = Math.floor(Date.now() / 1000)
  const outboundA = {
    id: 'peer-out-a',
    name: 'Branch-NAT-A',
    role: 'peer',
    address: '',
    port: 0,
    revoked: false,
    desired_revision: 1,
    applied_revision: 1,
    last_seen: nowSec,
    error: '',
  }
  const inboundB = {
    id: 'peer-in-b',
    name: 'Relay-Tokyo-B',
    role: 'peer',
    address: 'tokyo.example.com',
    port: 443,
    connect_endpoints: [{ id: 'ep-b1', name: 'Tokyo Primary', host: 'tokyo.example.com', port: 443, enabled: true }],
    tunnels: [
      {
        id: 'tun-b1',
        name: 'REALITY',
        enabled: true,
        tunnel: {
          protocol: 'vless',
          listen_host: '0.0.0.0',
          listen_port: 443,
          reality: { dest: 'www.microsoft.com:443', public_key: 'pk', short_id: '0102' },
        },
      },
    ],
    revoked: false,
    desired_revision: 1,
    applied_revision: 1,
    last_seen: nowSec,
    error: '',
  }
  const outboundC = {
    id: 'peer-out-c',
    name: 'Home-NAS-C',
    role: 'peer',
    address: '',
    port: 0,
    revoked: false,
    desired_revision: 1,
    applied_revision: 1,
    last_seen: nowSec,
    error: '',
  }
  const nodes = [outboundA, inboundB, outboundC]

  // (a) 1-hop forward: [outboundA -> inboundB]
  const errForward = format.validatePeerMapping(
    {
      name: 'Forward-SSH',
      ingressNodeId: 'peer-out-a',
      egressNodeId: 'peer-in-b',
      hops: [{ nextNodeId: 'peer-in-b', dialMode: 'auto' }],
      pool: 2,
      listenHost: '127.0.0.1',
      listenPort: '10022',
      targetHost: '127.0.0.1',
      targetPort: '22',
      network: 'tcp',
      enabled: true,
    },
    nodes,
    [],
    '',
  )
  assert.equal(errForward, null, `Expected 1-hop forward [outboundA -> inboundB] to pass, got: ${errForward}`)

  // (b) 1-hop reverse: [inboundB -> outboundC]
  const errReverse = format.validatePeerMapping(
    {
      name: 'Reverse-NAS',
      ingressNodeId: 'peer-in-b',
      egressNodeId: 'peer-out-c',
      hops: [{ nextNodeId: 'peer-out-c', dialMode: 'auto' }],
      pool: 2,
      listenHost: '0.0.0.0',
      listenPort: '20022',
      targetHost: '192.168.1.50',
      targetPort: '22',
      network: 'tcp',
      enabled: true,
    },
    nodes,
    [],
    '',
  )
  assert.equal(errReverse, null, `Expected 1-hop reverse [inboundB -> outboundC] to pass, got: ${errReverse}`)

  // (c) 2-hop dual-NAT bridge: [outboundA -> inboundB -> outboundC]
  const errDualNat = format.validatePeerMapping(
    {
      name: 'Dual-NAT-Bridge',
      ingressNodeId: 'peer-out-a',
      egressNodeId: 'peer-out-c',
      hops: [
        { nextNodeId: 'peer-in-b', dialMode: 'auto' },
        { nextNodeId: 'peer-out-c', dialMode: 'auto' },
      ],
      pool: 4,
      listenHost: '127.0.0.1',
      listenPort: '33389',
      targetHost: '192.168.1.50',
      targetPort: '3389',
      network: 'tcp',
      enabled: true,
    },
    nodes,
    [],
    '',
  )
  assert.equal(errDualNat, null, `Expected 2-hop dual-NAT bridge [outboundA -> inboundB -> outboundC] to pass, got: ${errDualNat}`)

  // (d) Invalid [outboundA -> outboundC] without relay must return actionable error
  const errNoRelay = format.validatePeerMapping(
    {
      name: 'Broken-Direct-NAT',
      ingressNodeId: 'peer-out-a',
      egressNodeId: 'peer-out-c',
      hops: [{ nextNodeId: 'peer-out-c', dialMode: 'auto' }],
      pool: 1,
      listenHost: '127.0.0.1',
      listenPort: '18080',
      targetHost: '127.0.0.1',
      targetPort: '8080',
      network: 'tcp',
      enabled: true,
    },
    nodes,
    [],
    '',
  )
  assert.ok(typeof errNoRelay === 'string' && errNoRelay.length > 0, 'Direct [outboundA -> outboundC] without relay must fail validation')
  assert.match(errNoRelay, /中转|入站/, `Expected actionable relay/inbound guidance, got: ${errNoRelay}`)

  // (e) Cycle [A -> B -> A] rejection
  const errCycle = format.validatePeerMapping(
    {
      name: 'Cycle-Route',
      ingressNodeId: 'peer-out-a',
      egressNodeId: 'peer-out-a',
      hops: [
        { nextNodeId: 'peer-in-b', dialMode: 'auto' },
        { nextNodeId: 'peer-out-a', dialMode: 'auto' },
      ],
      pool: 1,
      listenHost: '127.0.0.1',
      listenPort: '19000',
      targetHost: '127.0.0.1',
      targetPort: '9000',
      network: 'tcp',
      enabled: true,
    },
    nodes,
    [],
    '',
  )
  assert.ok(typeof errCycle === 'string' && errCycle.length > 0, 'Cycle [A -> B -> A] must fail validation')
  assert.match(errCycle, /环路|重复/, `Expected cycle rejection message, got: ${errCycle}`)

  // Ingress port conflict against ingress node's own inbound listener (:443 on inboundB)
  const errPortClash = format.validatePeerMapping(
    {
      name: 'Ingress-Tunnel-Clash',
      ingressNodeId: 'peer-in-b',
      egressNodeId: 'peer-out-c',
      hops: [{ nextNodeId: 'peer-out-c', dialMode: 'reverse' }],
      pool: 1,
      listenHost: '0.0.0.0',
      listenPort: '443',
      targetHost: '127.0.0.1',
      targetPort: '80',
      network: 'tcp',
      enabled: true,
    },
    nodes,
    [],
    '',
  )
  assert.match(errPortClash || '', /本地隧道监听冲突/)

  // Same-ingress enabled mapping port overlap & >4 hops rejection & route mode / upgrade_required helpers
  const existingForward = {
    id: 'm-existing',
    name: 'Existing-10022',
    server_id: 'peer-out-a',
    client_id: 'peer-in-b',
    ingress_node_id: 'peer-out-a',
    egress_node_id: 'peer-in-b',
    hops: [{ next_node_id: 'peer-in-b', dial_mode: 'forward', resolved_direction: 'forward' }],
    pool: 1,
    mux: false,
    listen_host: '0.0.0.0',
    listen_port: 10022,
    target_host: '127.0.0.1',
    target_port: 22,
    network: 'tcp',
    enabled: true,
  }
  const errIngressOverlap = format.validatePeerMapping(
    {
      name: 'Clash-On-Peer-A',
      ingressNodeId: 'peer-out-a',
      egressNodeId: 'peer-in-b',
      hops: [{ nextNodeId: 'peer-in-b', dialMode: 'auto' }],
      pool: 1,
      listenHost: '127.0.0.1',
      listenPort: '10022',
      targetHost: '127.0.0.1',
      targetPort: '2222',
      network: 'tcp',
      enabled: true,
    },
    nodes,
    [existingForward],
    '',
  )
  assert.match(errIngressOverlap || '', /Existing-10022/)

  const fiveHopNodes = [0, 1, 2, 3, 4, 5].map((i) => ({
    ...inboundB,
    id: `n-${i}`,
    name: `Peer-${i}`,
  }))
  const errTooManyHops = format.validatePeerMapping(
    {
      name: 'Five-Hop-Overflow',
      ingressNodeId: 'n-0',
      egressNodeId: 'n-5',
      hops: ['n-1', 'n-2', 'n-3', 'n-4', 'n-5'].map((nextNodeId) => ({ nextNodeId, dialMode: 'auto' })),
      pool: 1,
      listenHost: '127.0.0.1',
      listenPort: '10080',
      targetHost: '127.0.0.1',
      targetPort: '80',
      network: 'tcp',
      enabled: true,
    },
    fiveHopNodes,
    [],
    '',
  )
  assert.match(errTooManyHops || '', /4/)

  assert.equal(format.mappingRouteMode(existingForward, nodes), 'forward')
  assert.equal(
    format.mappingRouteMode(
      { ...existingForward, server_id: 'peer-in-b', client_id: 'peer-out-c', ingress_node_id: 'peer-in-b', egress_node_id: 'peer-out-c', hops: [{ next_node_id: 'peer-out-c', dial_mode: 'reverse' }] },
      nodes,
    ),
    'reverse',
  )
  assert.equal(
    format.mappingRouteMode(
      {
        ...existingForward,
        egress_node_id: 'peer-out-c',
        client_id: 'peer-out-c',
        hops: [{ next_node_id: 'peer-in-b', dial_mode: 'forward' }, { next_node_id: 'peer-out-c', dial_mode: 'reverse' }],
      },
      nodes,
    ),
    'multihop',
  )

  const upgradeSt = {
    server: { acknowledged: false, reason: 'upgrade_required', linked: false },
    client: { acknowledged: true, reason: 'acknowledged', linked: false },
    hops: [{ from_node_id: 'peer-out-a', to_node_id: 'peer-in-b', binding_id: 'b1', direction: 'forward', linked: false, reason: 'upgrade_required' }],
  }
  assert.equal(format.mappingUpgradeRequired(upgradeSt), true)
  assert.equal(format.mappingLinked(upgradeSt), false)

  // UI source contracts for ProxiesView multi-hop builder & TopologyCanvas/TopologyView layered DAG
  const proxiesView = read('../src/views/ProxiesView.tsx')
  const topoCanvas = read('../src/components/TopologyCanvas.tsx')
  const topoView = read('../src/views/TopologyView.tsx')

  assert.match(proxiesView, /validatePeerMapping/)
  assert.match(proxiesView, /ingress_node_id/)
  assert.match(proxiesView, /egress_node_id/)
  assert.match(proxiesView, /addRelayHop/)
  assert.match(proxiesView, /upgrade_required|mappingUpgradeRequired/)
  // Ensure form Modal body never embeds Switch (Switch is strictly restricted to table row toggle)
  const modalFormSlice = proxiesView.slice(proxiesView.indexOf('<Modal\n'))
  assert.doesNotMatch(modalFormSlice, /<Switch\b/, 'ProxiesView route editor Modal must use Checkbox, never Switch')

  assert.match(topoCanvas, /layout\.columns/)
  assert.match(topoView, /ingressLayerHeader/)
  assert.match(topoView, /relayLayerHeader/)
  assert.match(topoView, /egressLayerHeader/)
  assert.match(topoView, /upgrade_required|mappingUpgradeRequired/)
})

test('ConsoleContext avoids shallow stale-field resurrection and views use per-hop offline status + effectiveIngressId/effectiveEgressId', () => {
  const ctxSrc = read('../src/context/ConsoleContext.tsx')
  const topoView = read('../src/views/TopologyView.tsx')
  const dashView = read('../src/views/DashboardView.tsx')
  const nodesView = read('../src/views/NodesView.tsx')

  // Item 2: ConsoleContext must never shallow-merge `{ ...prev[idx], ...saved }` in upsertNode or upsertMapping
  assert.doesNotMatch(
    ctxSrc,
    /\{\s*\.\.\.prev\[idx\]\s*,\s*\.\.\.saved\s*\}/,
    'ConsoleContext.tsx must not shallow-merge { ...prev[idx], ...saved }, which resurrects omitted skip_serializing_if fields',
  )
  const upsertNodeSlice = ctxSrc.slice(ctxSrc.indexOf('const upsertNode ='), ctxSrc.indexOf('const removeNodeLocal ='))
  assert.match(upsertNodeSlice, /prev\[idx\]\.telemetry/)
  assert.match(upsertNodeSlice, /prev\[idx\]\.software_version/)
  assert.match(upsertNodeSlice, /prev\[idx\]\.software_commit/)
  assert.match(upsertNodeSlice, /\.\.\.saved/)

  const upsertMapSlice = ctxSrc.slice(ctxSrc.indexOf('const upsertMapping ='), ctxSrc.indexOf('const removeMappingLocal ='))
  assert.match(upsertMapSlice, /next\[idx\]\s*=\s*saved\b/)

  // Item 6a: TopologyView DetailModal must require every hop to be linked or offline_exported when hop statuses exist
  assert.doesNotMatch(
    topoView,
    /const linked\s*=\s*m\.enabled\s*&&\s*!upgradeReq\s*&&\s*!applyFail\s*&&\s*\(mappingLinked\(st\)\s*\|\|\s*anyOffline\)/,
    'TopologyView DetailModal must not treat anyOffline alone as linked when another hop is broken or offline_export_pending',
  )
  assert.match(
    topoView,
    /st\?\.hops\?\.length\s*\?\s*st\.hops\.every\(\(h\)\s*=>\s*h\.linked\s*\|\|\s*h\.reason\s*===\s*'offline_exported'\)/,
  )

  // Item 6b: DashboardView and NodesView must use effectiveIngressId(m) / effectiveEgressId(m) instead of ad-hoc m.egress_node_id || m.client_id
  assert.match(dashView, /effectiveIngressId\(m\)/)
  assert.match(dashView, /effectiveEgressId\(m\)/)
  assert.doesNotMatch(dashView, /m\.egress_node_id\s*\|\|\s*m\.client_id/)

  assert.match(nodesView, /effectiveIngressId\(m\)/)
  assert.match(nodesView, /effectiveEgressId\(m\)/)
  assert.doesNotMatch(nodesView, /m\.egress_node_id\s*\|\|\s*m\.client_id/)
})

test('New node modal defaults to a fresh random UUIDv4 and docker-healthcheck.sh accepts unified node role', () => {
  const nodesView = read('../src/views/NodesView.tsx')
  const healthcheck = read('../../docker/docker-healthcheck.sh')

  assert.match(nodesView, /generateDefaultNodeName/)
  assert.doesNotMatch(
    nodesView,
    /while\s*\(\s*used\.has\(String\(num\)\)\s*\)\s*num\+\+/,
    'NodesView must not default new node names to sequential integers 1, 2, 3',
  )
  assert.match(
    healthcheck,
    /node\|server\|client|server\|client\|node/,
    'docker-healthcheck.sh must treat role=node alongside server|client as healthy when PID 1 is alive',
  )
})

test('Top-right uniform ToastRegion deduplicates by key/text, NodesView aggregates page refresh into one summary toast, and 正向转发 terminology is unified', () => {
  const toastRegion = read('../src/components/ui/ToastRegion.tsx')
  const consoleCtx = read('../src/context/ConsoleContext.tsx')
  const nodesView = read('../src/views/NodesView.tsx')
  const css = read('../src/styles/app.css')
  const i18n = read('../src/i18n.ts')
  const readme = read('../../README.md')

  // 1. ToastRegion & ConsoleContext support key/text deduplication and uniform top-right card geometry
  assert.match(consoleCtx, /toast:\s*\(text:\s*string,\s*bad\?:\s*boolean,\s*key\?:\s*string\)\s*=>\s*void/)
  assert.match(toastRegion, /toast-icon-badge/)
  const stackRule = css.match(/\.toast-stack\s*\{([^}]*)\}/)
  assert.ok(stackRule, 'Missing .toast-stack CSS rule')
  assert.match(stackRule[1], /inset-inline-end:\s*16px/)
  assert.match(stackRule[1], /z-index:\s*1800/)
  assert.doesNotMatch(stackRule[1], /translateX\(-50%\)/, '.toast-stack must anchor top-right instead of covering center toolbar')

  // 2. NodesView page refresh suppresses per-node toasts and emits one consolidated summary toast; inline refresh has no Popconfirm
  assert.match(nodesView, /silentToast\?:\s*boolean/)
  assert.match(nodesView, /page-refresh/)
  assert.doesNotMatch(nodesView, /<Popconfirm\b/, 'NodesView single-node refresh icon must refresh directly without Popconfirm')

  // 3. Terminology unified: zero "正向真转发" in UI dictionary or README
  assert.doesNotMatch(i18n, /正向真转发/, 'i18n.ts must use 正向转发 instead of 正向真转发')
  assert.match(i18n, /modeForward:\s*'正向转发'/)
  assert.doesNotMatch(readme, /正向真转发/, 'README.md must use 正向转发 instead of 正向真转发')
})

test('LoginView and SetupView emit Toast notifications without InlineAlert layout shift and render Titanium brand header', () => {
  const loginView = read('../src/views/LoginView.tsx')
  const setupView = read('../src/views/SetupView.tsx')
  const consoleCtx = read('../src/context/ConsoleContext.tsx')

  assert.doesNotMatch(loginView, /InlineAlert/, 'LoginView must report errors via Toast instead of layout-shifting InlineAlert')
  assert.doesNotMatch(setupView, /InlineAlert/, 'SetupView must report errors via Toast instead of layout-shifting InlineAlert')
  assert.match(loginView, /toast\(/)
  assert.match(setupView, /toast\(/)
  assert.match(loginView, /auth-brand-mark/)
  assert.match(setupView, /auth-brand-mark/)
  assert.match(consoleCtx, /toast\(msg,\s*true,\s*'auth-notice'\)/)
})

test('Stacked ConfirmModal mounts as sibling after Modal to preserve Esc stack order & focus containment, separates dismiss from destructive draft discard, clears stale auth toast on login, and coalesces batch refresh reload', () => {
  const overlays = read('../src/components/ui/Overlays.tsx')
  const nodeEditor = read('../src/components/NodeEditorModal.tsx')
  const proxiesView = read('../src/views/ProxiesView.tsx')
  const onboarding = read('../src/components/NodeOnboardingModal.tsx')
  const consoleCtx = read('../src/context/ConsoleContext.tsx')
  const nodesView = read('../src/views/NodesView.tsx')

  // 1. Critical #1: ConfirmModal must render AFTER </Modal> (not nested inside Modal children) so parent Modal pushes its overlay layer first
  for (const [name, src] of [
    ['NodeEditorModal.tsx', nodeEditor],
    ['ProxiesView.tsx', proxiesView],
    ['NodeOnboardingModal.tsx', onboarding],
  ]) {
    const closeModalIdx = src.lastIndexOf('</Modal>')
    const confirmIdx = src.lastIndexOf('<ConfirmModal')
    assert.ok(
      closeModalIdx > -1 && confirmIdx > closeModalIdx,
      `${name} must render stacked <ConfirmModal> as a sibling after </Modal> so Escape & focus stack order never invert`,
    )
  }
  assert.match(overlays, /if\s*\(isTopOverlayLayer\(layer\.id\)\s*&&\s*panelRef\.current/, 'Overlays rAF focus must guard isTopOverlayLayer(layer.id)')
  assert.match(overlays, /focusFallbackOverlayPanel/, 'Closing a stacked ConfirmModal must keep focus inside active parent Modal instead of leaking behind backdrop')

  // 2. Important #1: Draft-restore ConfirmModal separates dismiss (Esc/X -> setHasSavedDraft(false)) from destructive discard (onCancel={discardDraft}) and clears hasSavedDraft in finally
  assert.match(overlays, /onCancel\?:\s*\(\)\s*=>\s*void/)
  assert.match(nodeEditor, /finally\s*\{\s*setHasSavedDraft\(false\)\s*\}/)
  assert.match(proxiesView, /finally\s*\{\s*setHasSavedDraft\(false\)\s*\}/)

  // 3. Important #2: Entering app or switching 409 -> setup immediately dismisses stale 'auth-notice' error toast
  assert.match(consoleCtx, /dismissToastByKey\('auth-notice'\)/)

  // 4. Re-graded Important (batch refresh N+1 storm): silentToast batch refresh skips per-node reloadNode and reloads once after Promise.all
  assert.match(nodesView, /if\s*\(!options\?\.silentToast\)\s*\{\s*await reloadNode\(node\.id\)/)
})

test('Frontend source and index.html contain zero anti-censorship or camouflage sensitive keywords across all 7 locales', () => {
  const srcRoot = new URL('../src/', import.meta.url)
  const forbidden =
    /抗审查|审查|伪装|爬取|翻墙|科学上网|防封锁|抗封锁|censor|zensur|tahan\s+sensor|ต้านทานการบล็อก|kiểm\s+duyệt|الرقابة|camoufl|disguis|circumvent|gfw/i

  const files = [new URL('../index.html', import.meta.url)]
  const walk = (dirUrl) => {
    for (const ent of readdirSync(dirUrl, { withFileTypes: true })) {
      const child = new URL(ent.isDirectory() ? `${ent.name}/` : ent.name, dirUrl)
      if (ent.isDirectory()) walk(child)
      else if (/\.(ts|tsx|css|html)$/.test(ent.name)) files.push(child)
    }
  }
  walk(srcRoot)

  const hits = []
  for (const f of files) {
    const content = readFileSync(f, 'utf8')
    const m = content.match(forbidden)
    if (m) hits.push(`${f.pathname.split('/frontend/')[1]} -> "${m[0]}"`)
  }
  assert.deepEqual(hits, [], `Sensitive keywords must be completely removed from frontend: ${hits.join('; ')}`)
})

test('Shared UX primitives upgrade: Modal error auto-scroll & onError, Select/Dropdown dynamic space & scroll dismiss, SearchInput clear/Esc, CommandPalette scrollIntoView & balanced groups, Tour mobile/sidebar guard & physical right-aligned footers, Toast hover-pause, audit sync & unified page refresh', () => {
  const overlays = read('../src/components/ui/Overlays.tsx')
  const controls = read('../src/components/ui/Controls.tsx')
  const toastRegion = read('../src/components/ui/ToastRegion.tsx')
  const cmdk = read('../src/components/ui/CommandPalette.tsx')
  const tour = read('../src/components/ui/Tour.tsx')
  const notif = read('../src/components/NotificationCenter.tsx')
  const appShell = read('../src/components/AppShell.tsx')
  const consoleCtx = read('../src/context/ConsoleContext.tsx')
  const pageRefresh = read('../src/pageRefresh.ts')
  const css = read('../src/styles/app.css')

  // 1. Modal error auto-scroll & optional onError callback & noValidate so off-screen/multi-tab validation never gets silently swallowed by browser HTML5 bubbles
  assert.match(overlays, /errorAnchorRef[\s\S]*?scrollIntoView/)
  assert.match(overlays, /onError\?:\s*\(msg:\s*string\)\s*=>\s*void/)
  assert.match(overlays, /<form\s+noValidate\s+onSubmit=\{handleFormSubmit\}/)

  // 2. Select & Dropdown dynamic space clamping + ancestor scroll outside-bounds auto-close + SearchInput & Switch ariaLabel
  assert.match(controls, /export function SearchInput\(/)
  assert.match(controls, /ariaLabel\?:\s*string/)
  assert.match(controls, /listMaxHeight/)
  assert.match(controls, /isClippedByScrollParent/)
  assert.doesNotMatch(controls, /setCopyMsg\('已复制/, 'SecretField must use zero-CLS button state instead of mounting 2.5s helper text')

  // 3. CommandPalette scrollIntoView on Arrow keys, Escape clear-query-first, and balanced empty-query groups
  assert.match(cmdk, /scrollIntoView\(\{\s*block:\s*'nearest'\s*\}\)/)
  assert.match(cmdk, /if\s*\(queryRef\.current\.length\s*>\s*0\)\s*\{\s*setQuery\(''\)/)

  // 4. Tour skips hidden elements (preventing mobile Step 1 blackout), avoids covering tall sidebar rail, and right-aligns footer
  assert.match(tour, /getComputedStyle\(el\)\.visibility === 'hidden'/)
  assert.match(tour, /rect\.height > window\.innerHeight \* 0\.6/)
  assert.match(tour, /className="action-group-end"/)

  // 5. NotificationCenter registers in pushOverlayLayer and physically right-aligns .notif-foot
  assert.match(notif, /pushOverlayLayer\(/)
  const notifFootRule = css.match(/\.notif-foot\s*\{([^}]*)\}/)
  assert.ok(notifFootRule, 'Missing .notif-foot rule')
  assert.match(notifFootRule[1], /direction:\s*ltr\s*;/)
  assert.match(notifFootRule[1], /justify-content:\s*flex-end\s*;/)

  // 6. ToastRegion supports hover/focus pause + full-text title attribute
  assert.match(toastRegion, /onPauseChange/)
  assert.match(toastRegion, /title=\{item\.text\}/)
  assert.match(consoleCtx, /setToastsPaused/)

  // 7. ConsoleContext syncs /audit on AuditView navigation & emits unified page-refresh toast; pageRefresh caps wait <= 4000ms
  assert.match(consoleCtx, /next === 'audit'/)
  assert.match(pageRefresh, /Date\.now\(\)\s*\+\s*3800/)

  // 8. AppShell mobile drawer Escape/modalLock & "更多" dock active highlight
  assert.match(appShell, /const isMorePage =/)
  assert.match(appShell, /mobileMenuOpen[\s\S]*?acquireModalLock/)
})

test('NodeEditorModal, NodeOnboardingModal, and NodesView UX upgrades: loopback warning, multi-tab tunnelIndex auto-switch, UUID focus-select, live onboarding connection banner, and filter reset', () => {
  const editor = read('../src/components/NodeEditorModal.tsx')
  const onboarding = read('../src/components/NodeOnboardingModal.tsx')
  const nodesView = read('../src/views/NodesView.tsx')

  // 1. NodeEditorModal warns on loopback public host, switches activeIdx on tunnelIndex errors, passes onError toast, and auto-selects default UUID on focus
  assert.match(editor, /isLoopbackHost/)
  assert.match(editor, /tunnelIndex/)
  assert.match(editor, /onError=\{/)
  assert.match(editor, /e\.currentTarget\.select\(\)/)
  assert.doesNotMatch(editor, /\|\|\s*'127\.0\.0\.1'/, 'NodeEditorModal endpoint helpers must not silently fall back to 127.0.0.1')

  // 2. NodeOnboardingModal displays live control-plane connection banner, token expiry time, and copy toast
  assert.match(onboarding, /节点已成功连入控制面/)
  assert.match(onboarding, /expires_at\s*\*\s*1000/)
  assert.match(onboarding, /toast\(/)

  // 3. NodesView passes live node from nodes list to NodeOnboardingModal, uses SearchInput, and offers 1-click filter reset when nodes exist
  assert.match(nodesView, /liveOnboardingNode/)
  assert.match(nodesView, /<SearchInput/)
  assert.match(nodesView, /清除筛选/)
})

test('ProxiesView and DashboardView UX upgrades: 1-click reverseRouteDirection, inline dual-NAT relay insertion, peer slot annotations, cycle live alert, filter counts + reset, Switch busy lock, and Dashboard offline route readiness', () => {
  const proxies = read('../src/views/ProxiesView.tsx')
  const dash = read('../src/views/DashboardView.tsx')

  // 1. ProxiesView Route Builder: reverse direction, inline insert relay on dual pure-outbound hop, peer annotations, cycle live warning, Modal onError
  assert.match(proxies, /reverseRouteDirection/)
  assert.match(proxies, /insertRelayAtHop/)
  assert.match(proxies, /已在链路中/)
  assert.match(proxies, /cycleDuplicateNames/)
  assert.match(proxies, /onError=\{/)

  // 2. ProxiesView list toolbar: SearchInput, enabled/disabled counts, filter-no-match 1-click reset, and Switch ariaLabel + togglingIds lock
  assert.match(proxies, /<SearchInput/)
  assert.match(proxies, /清除筛选/)
  assert.match(proxies, /togglingIds/)
  assert.match(proxies, /ariaLabel=\{`\$\{m\.enabled \? '停用' : '启用'\}/)

  // 3. DashboardView treats exported offline routes as ready (not degraded), surfaces mappingUpgradeRequired, and drills down to attention tab when needed
  assert.match(dash, /isMappingReadyOnDashboard/)
  assert.match(dash, /mappingUpgradeRequired/)
  assert.match(dash, /attentionPeers > 0 \? \{ tab: 'attention' \} : undefined/)
})

test('Final review fix pass: Dropdown maxHeight clamping & Select mobile chrome math, ToastRegion empty-unmount unpause, auto-hop reverse clear, rotated onboarding baseline, NotificationCenter conditional focus restore, Topology mobile search selector, and per-audit throttle', () => {
  const controls = read('../src/components/ui/Controls.tsx')
  const toastRegion = read('../src/components/ui/ToastRegion.tsx')
  const consoleCtx = read('../src/context/ConsoleContext.tsx')
  const proxies = read('../src/views/ProxiesView.tsx')
  const onboarding = read('../src/components/NodeOnboardingModal.tsx')
  const notif = read('../src/components/NotificationCenter.tsx')
  const topoView = read('../src/views/TopologyView.tsx')
  const css = read('../src/styles/app.css')

  // 1. Dropdown clamps maxHeight + overflowY: 'auto' and Select accounts for mobile search chrome + [open, autoSearch] deps
  assert.match(controls, /maxHeight:\s*pos\.maxHeight/)
  assert.match(controls, /overflowY:\s*'auto'/)
  assert.match(controls, /\[open,\s*autoSearch\]/)

  // 2. ToastRegion / ConsoleContext resets toastsPausedRef when toasts become empty so dismissing a hovered toast never stalls future timers
  assert.match(toastRegion, /if\s*\(toasts\.length === 0\)\s*onPauseChange\?\.\(false\)/)
  assert.match(consoleCtx, /if\s*\(next\.length === 0\)\s*toastsPausedRef\.current = false/)

  // 3. ProxiesView reverseRouteDirection clears pinned tunnelId/connectEndpointId on 'auto' hops so dual-inbound reverse re-resolves cleanly
  assert.match(proxies, /const isAuto = link\.dialMode === 'auto'/)

  // 4. NodeOnboardingModal tracks rotatedLastSeen so rotating credentials on an online node waits for a fresh post-rotation heartbeat
  assert.match(onboarding, /rotatedLastSeen/)

  // 5. NotificationCenter restores focus to bell trigger ONLY when closed via keyboard/close button (not outside mousedown)
  assert.match(notif, /restoreFocusRef\.current/)

  // 6. TopologyView SearchInput sits directly under .topology-toolbar-start and CSS matches descendant .toolbar-search
  assert.match(css, /\.topology-toolbar-start\s+\.toolbar-search/)
  assert.doesNotMatch(topoView, /<div style=\{\{\s*minWidth:\s*180,\s*maxWidth:\s*260/)

  // 7. ConsoleContext syncPageData uses dedicated lastAuditSyncAtRef so fast page transitions never skip /audit
  assert.match(consoleCtx, /lastAuditSyncAtRef/)
})

test('Packaging workflows, Dockerfiles, and .dockerignore match reorganized repository layout', () => {
  const existsAtRepo = (repoRel) => existsSync(new URL(`../../${repoRel}`, import.meta.url))

  // 1. Canonical reorganized directories and root packaging inputs exist; stale root files stay removed
  for (const requiredPath of [
    'VERSION',
    'CHANGELOG.md',
    'LICENSE',
    'NOTICE',
    'THIRD_PARTY_NOTICES.md',
    'README.md',
    'docker/Dockerfile',
    'docker/Dockerfile.release',
    'docker/docker-entrypoint.sh',
    'docker/docker-healthcheck.sh',
    'tools/backup-master.sh',
    'tools/verify-node.py',
    'tools/install.sh',
    'tools/install.ps1',
  ]) {
    assert.ok(existsAtRepo(requiredPath), `Expected repository path ${requiredPath} to exist`)
  }
  for (const removedPath of [
    'Dockerfile',
    'Dockerfile.release',
    'docker-entrypoint.sh',
    'docker-healthcheck.sh',
    'RELEASE_NOTES.md',
    'scripts',
  ]) {
    assert.ok(!existsAtRepo(removedPath), `Expected stale root path ${removedPath} to stay removed`)
  }

  // 2. GitHub Actions workflows reference docker/Dockerfile* and valid root archive files
  const releaseYml = read('../../.github/workflows/release.yml')
  const devYml = read('../../.github/workflows/development-artifacts.yml')
  assert.match(releaseYml, /file:\s*docker\/Dockerfile\.release\b/)
  assert.doesNotMatch(releaseYml, /file:\s*Dockerfile\.release\b/)
  assert.match(devYml, /file:\s*docker\/Dockerfile\b/)

  // 3. Every local COPY source in docker/Dockerfile and docker/Dockerfile.release (except CI-staged docker-bin) exists
  for (const dfRel of ['../../docker/Dockerfile', '../../docker/Dockerfile.release']) {
    const df = read(dfRel)
    for (const line of df.split(/\r?\n/)) {
      const trimmed = line.trim()
      if (!trimmed.startsWith('COPY ') || trimmed.includes('--from=')) continue
      const parts = trimmed.replace(/^COPY\s+/, '').split(/\s+/)
      const sources = parts.slice(0, -1)
      for (const src of sources) {
        if (src.startsWith('docker-bin/')) continue
        const cleanSrc = src.replace(/\/+$/, '')
        assert.ok(existsAtRepo(cleanSrc), `${dfRel} COPY source "${src}" does not exist in repo root context`)
      }
    }
  }
  assert.match(read('../../docker/Dockerfile'), /COPY VERSION \/src\/VERSION/)

  // 4. .dockerignore excludes heavy backend/target & node_modules while keeping docker-bin and docker/ unignored
  const dockerignoreLines = read('../../.dockerignore')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'))
  assert.ok(dockerignoreLines.includes('backend/target'), '.dockerignore must exclude backend/target')
  assert.ok(dockerignoreLines.includes('frontend/node_modules'), '.dockerignore must exclude frontend/node_modules')
  assert.ok(!dockerignoreLines.includes('docker-bin'), '.dockerignore must NOT exclude CI-staged docker-bin')
  assert.ok(!dockerignoreLines.includes('docker'), '.dockerignore must NOT exclude docker/')
})
