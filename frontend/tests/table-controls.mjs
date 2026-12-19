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
  vm.runInContext(js, vm.createContext({ exports: m.exports, module: m }))
  return m.exports
}

test('tableSort cycles 3-state sort, compares IPv4 numerically, and pins null/empty values last', () => {
  const sort = loadTs('../src/lib/tableSort.ts')

  // 3-state cycle: null -> desc -> asc -> null, switching column resets to desc
  let st = { key: null, dir: null }
  st = sort.cycleSort(st, 'port')
  assert.deepEqual(JSON.parse(JSON.stringify(st)), { key: 'port', dir: 'desc' })
  st = sort.cycleSort(st, 'port')
  assert.deepEqual(JSON.parse(JSON.stringify(st)), { key: 'port', dir: 'asc' })
  st = sort.cycleSort(st, 'port')
  assert.deepEqual(JSON.parse(JSON.stringify(st)), { key: null, dir: null })

  st = sort.cycleSort({ key: 'name', dir: 'asc' }, 'port')
  assert.deepEqual(JSON.parse(JSON.stringify(st)), { key: 'port', dir: 'desc' })

  // Numeric IPv4 comparison + non-IPv4 after valid IPv4
  assert.ok(sort.compareIpv4('10.0.0.2', '10.0.0.10') < 0)
  assert.ok(sort.compareIpv4('192.168.1.1', '10.0.0.1') > 0)
  assert.ok(sort.compareIpv4('10.0.0.1', 'edge.example.com') < 0)

  // sortRows keeps null/empty values last in both desc and asc directions
  const rows = [
    { id: 'a', port: null },
    { id: 'b', port: 443 },
    { id: 'c', port: 80 },
    { id: 'd', port: undefined },
  ]
  const comparators = {
    port: (x, y) => sort.compareNullable(x.port, y.port, (a, b) => a - b),
  }
  const fallback = (x, y) => x.id.localeCompare(y.id)

  const desc = sort.sortRows(rows, { key: 'port', dir: 'desc' }, comparators, fallback)
  assert.deepEqual(Array.from(desc, (r) => r.id), ['b', 'c', 'a', 'd'])

  const asc = sort.sortRows(rows, { key: 'port', dir: 'asc' }, comparators, fallback)
  assert.deepEqual(Array.from(asc, (r) => r.id), ['c', 'b', 'a', 'd'])

  const reset = sort.sortRows(rows, { key: null, dir: null }, comparators, fallback)
  assert.deepEqual(Array.from(reset, (r) => r.id), ['a', 'b', 'c', 'd'])
})

test('Shared UI primitives satisfy Portal Tooltip, useLayoutEffect PageHeaderActions, Keyboard Select, Checkbox, Focus-Trapped Modal, Pagination, and 99+ NotificationCenter', () => {
  const controls = read('../src/components/ui/Controls.tsx')
  const badge = read('../src/components/ui/Badge.tsx')
  const overlays = read('../src/components/ui/Overlays.tsx')
  const pagination = read('../src/components/ui/Pagination.tsx')
  const skeleton = read('../src/components/ui/Skeleton.tsx')
  const toastRegion = read('../src/components/ui/ToastRegion.tsx')
  const notif = read('../src/components/NotificationCenter.tsx')

  // PageHeaderActions uses useLayoutEffect and returns null until slot mounts (zero CLS)
  assert.match(controls, /useLayoutEffect/)
  assert.match(controls, /if\s*\(!slot\)\s*return\s*null/)

  // Checkbox with indeterminate support and PageTabBar
  assert.match(controls, /export function Checkbox\b/)
  assert.match(controls, /indeterminate/)
  assert.match(controls, /export function PageTabBar\b/)

  // Select keyboard navigation + >8 auto-search threshold
  assert.match(controls, /options\.length\s*>\s*8/)
  assert.match(controls, /ArrowDown/)
  assert.match(controls, /ArrowUp/)
  assert.match(controls, /'Home'/)
  assert.match(controls, /'End'/)

  // Anti-selection guard on repeated clicks (Review Focus #3)
  assert.match(controls, /e\.detail\s*>\s*1/)

  // Portal Tooltip to document.body
  assert.match(badge, /createPortal\(/)
  assert.match(badge, /tooltip-portal/)

  // Modal focus trap, data-modal-open lock, opener focus restore, dirty Esc guard (Review Focus #5)
  assert.match(overlays, /dataset\.modalOpen/)
  assert.match(overlays, /e\.key\s*===\s*'Tab'/)
  assert.match(overlays, /dirty/)
  assert.match(overlays, /有未保存的更改/)
  assert.match(overlays, /export function InspectorDrawer\b/)
  assert.match(overlays, /onStep/)
  assert.match(overlays, /ArrowDown/)

  // Pagination defaults and inputMode="numeric"
  assert.match(pagination, /\[10,\s*20,\s*50,\s*100\]/)
  assert.match(pagination, /inputMode="numeric"/)

  // Skeleton primitives
  assert.match(skeleton, /export function SkeletonKpiGrid\b/)
  assert.match(skeleton, /export function SkeletonTable\b/)
  assert.match(skeleton, /export function SkeletonTopology\b/)
  assert.match(skeleton, /export function SkeletonCards\b/)

  // Toast multiline safety & NotificationCenter 99+ clamp
  assert.match(toastRegion, /toast-pill-text/)
  assert.match(notif, /99\+/)
})
