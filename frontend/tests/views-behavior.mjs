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
  const req = (spec) => {
    if (spec === '../format') {
      return loadTs('../src/format.ts')
    }
    throw new Error(`Unexpected require: ${spec}`)
  }
  vm.runInContext(js, vm.createContext({ exports: m.exports, module: m, require: req, Date, Intl, TextEncoder }))
  return m.exports
}

test('logExport produces BOM + CRLF RFC 4180 CSV with Excel formula-injection neutralization and Asia/Shanghai timestamps', () => {
  const exp = loadTs('../src/lib/logExport.ts')
  const rows = [
    { at: Math.floor(Date.parse('2026-12-19T02:00:00Z') / 1000), level: 'ERROR', source: 'master', message: '=cmd|" /C calc"!A0' },
    { at: Math.floor(Date.parse('2026-12-19T02:01:00Z') / 1000), level: 'WARN', source: 'node', node_id: 'n1', message: '+1, "quoted"\nline2' },
    { at: Math.floor(Date.parse('2026-12-19T02:02:00Z') / 1000), level: 'INFO', source: 'node', node_id: 'n2', message: '-2 @SUM(A1)' },
    { at: Math.floor(Date.parse('2026-12-19T02:03:00Z') / 1000), level: 'INFO', source: 'master', message: '@exec' },
  ]
  const csv = exp.formatLogsCsv(rows, (e) => (e.source === 'master' ? 'Master' : `Node:${e.node_id}`))

  assert.equal(csv.startsWith('\uFEFF'), true, 'CSV must start with UTF-8 BOM')
  assert.ok(csv.includes('\r\n'), 'CSV must use CRLF line endings')
  assert.ok(!/(?<!\r)\n(?=time|2026)/.test(csv), 'CSV row separators must be CRLF')
  // Review Focus #2: formula injection prefixes neutralized with leading single quote
  assert.ok(csv.includes(`"'=cmd|"" /C calc""!A0"`), 'Leading = and quotes must be neutralized and RFC 4180 escaped')
  assert.ok(csv.includes(`"'+1, ""quoted""\nline2"`), 'Leading +, comma, quotes, and newline must be escaped')
  assert.ok(csv.includes(`"'-2 @SUM(A1)"`) || csv.includes(`'-2 @SUM(A1)`), 'Leading - must be neutralized')
  assert.ok(csv.includes(`"'@exec"`) || csv.includes(`'@exec`), 'Leading @ must be neutralized')
  // Asia/Shanghai (+08:00): 02:00:00Z -> 10:00:00
  assert.ok(csv.includes('10:00:00'), 'CSV timestamp must format in Asia/Shanghai')

  const json = exp.formatLogsJson(rows)
  assert.equal(JSON.parse(json).length, 4)

  const plain = exp.formatLogsPlain(rows, (e) => e.source)
  assert.ok(plain.includes('ERROR') && plain.includes('master'))
})

test('auditTime computes Asia/Shanghai inclusive date ranges with explicit labels', () => {
  const at = loadTs('../src/lib/auditTime.ts')
  // 2026-12-19T02:00:00Z == 2026-12-19 10:00:00 Asia/Shanghai
  const nowMs = Date.parse('2026-12-19T02:00:00Z')

  const rAll = at.computeAuditRange('all', nowMs)
  assert.equal(rAll.fromSec, null)

  const r7 = at.computeAuditRange('7d', nowMs)
  assert.equal(r7.label, '2026-12-13 至 2026-12-19，含今天共 7 天')
  assert.equal(r7.fromSec, Math.floor(Date.parse('2026-12-13T00:00:00+08:00') / 1000))

  const rToday = at.computeAuditRange('today', nowMs)
  assert.equal(rToday.label, '2026-12-19（今天）')
  assert.equal(rToday.fromSec, Math.floor(Date.parse('2026-12-19T00:00:00+08:00') / 1000))

  const r30 = at.computeAuditRange('30d', nowMs)
  assert.equal(r30.label, '2026-11-20 至 2026-12-19，含今天共 30 天')
})

test('ProxiesView, LogsView, AuditView, SettingsView, and AccountView satisfy redesign contracts', () => {
  const proxies = read('../src/views/ProxiesView.tsx')
  const logs = read('../src/views/LogsView.tsx')
  const audit = read('../src/views/AuditView.tsx')
  const settings = read('../src/views/SettingsView.tsx')
  const account = read('../src/views/AccountView.tsx')

  // ProxiesView: pagination, 3-state sort, InspectorDrawer (?inspect=), inline Switch stopPropagation, centered md Modal with Checkbox & numeric/decimal inputMode
  assert.match(proxies, /<Pagination\b/)
  assert.match(proxies, /sortRows/)
  assert.match(proxies, /cycleSort/)
  assert.match(proxies, /<DetailModal\b/)
  assert.match(proxies, /inspectId/)
  assert.match(proxies, /setInspectId/)
  assert.match(proxies, /e\.stopPropagation\(\)/)
  assert.match(proxies, /<Modal[\s\S]*size="md"/)
  assert.match(proxies, /<Checkbox\b/)
  assert.match(proxies, /inputMode="numeric"/)
  assert.match(proxies, /inputMode="decimal"/)
  assert.match(proxies, /sticky-col-end/)

  // LogsView: pagination, SSE pendingLogs buffer (Review Focus #4), direct export Dropdown, SkeletonTable
  assert.match(logs, /<Pagination\b/)
  assert.match(logs, /pendingLogs/)
  assert.match(logs, /scrolledAwayRef\.current/)
  assert.match(logs, /formatLogsCsv/)
  assert.match(logs, /formatLogsJson/)
  assert.match(logs, /formatLogsPlain/)
  assert.match(logs, /<Dropdown\b/)
  assert.match(logs, /<SkeletonTable\b/)

  // AuditView: Pagination (no loadMore button), AuditTimePreset with computeAuditRange
  assert.match(audit, /<Pagination\b/)
  assert.doesNotMatch(audit, /dict\.audit\.loadMore/)
  assert.match(audit, /computeAuditRange/)

  // SettingsView: PageTabBar synced to routeTab/setRouteTab, removes duplicate status.active_version, centered Modal confirmation
  assert.match(settings, /<PageTabBar/)
  assert.match(settings, /routeTab/)
  assert.match(settings, /setRouteTab/)
  assert.doesNotMatch(settings, /status\.active_version/, 'SettingsView must not duplicate version display — version lives solely on /about')
  assert.match(settings, /<(?:Confirm)?Modal\b/)

  // AccountView: Checkbox (no Switch inside save-button password form), centered ConfirmModal for revoking other sessions, inputMode/enterKeyHint
  assert.doesNotMatch(account, /<Switch\b/)
  assert.match(account, /<Checkbox\b/)
  assert.match(account, /<(?:Confirm)?Modal\b/)
  assert.doesNotMatch(account, /<Popconfirm\b/)
  assert.match(account, /inputMode="email"/)
  assert.match(account, /enterKeyHint=/)
})

test('LogsView, AuditView, SettingsView, AboutView, and AccountView UX audit fixes: liveFollow SSE pause buffering, filter reset, Settings dirty guard, About page refresh, and zero-CLS Account password toggles', () => {
  const logs = read('../src/views/LogsView.tsx')
  const audit = read('../src/views/AuditView.tsx')
  const settings = read('../src/views/SettingsView.tsx')
  const about = read('../src/views/AboutView.tsx')
  const account = read('../src/views/AccountView.tsx')
  const consoleCtx = read('../src/context/ConsoleContext.tsx')

  // 1. LogsView: true liveFollow pause buffering for SSE + polling, scrolledAwayRef reset on filter change, SearchInput, and 1-click filter clear
  assert.match(logs, /liveFollow/)
  assert.match(logs, /!liveFollowRef\.current/)
  assert.match(logs, /<SearchInput/)
  assert.match(logs, /清除筛选/)

  // 2. AuditView & ConsoleContext: SearchInput, filter-no-match reset in EmptyState, and silent reload /audit sync
  assert.match(audit, /<SearchInput/)
  assert.match(audit, /清除筛选/)
  assert.match(consoleCtx, /needAudit/)

  // 3. SettingsView: savedService baseline, isDirty silent-refresh protection, pre-ConfirmModal validation, and no duplicate post-save Alert
  assert.match(settings, /savedService/)
  assert.match(settings, /isDirtyRef\.current/)
  assert.match(settings, /handleRequestSaveService/)

  // 4. AboutView: registerPageRefresh + checking spinner & completion toast
  assert.match(about, /registerPageRefresh/)
  assert.match(about, /checking/)
  assert.match(about, /toast\(/)

  // 5. AccountView: .auth-eye-btn password reveal toggles, always-mounted .strength-bars, and Toast validation without InlineAlert layout shift
  assert.match(account, /auth-eye-btn/)
  assert.doesNotMatch(account, /pwNext\.length > 0 && \(\s*<div className="strength-bars/)
  assert.doesNotMatch(account, /<InlineAlert/)
})
