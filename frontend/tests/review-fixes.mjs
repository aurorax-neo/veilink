import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'

const SRC_DIR = new URL('../src', import.meta.url).pathname

function readSrc(rel) {
  return readFileSync(join(SRC_DIR, rel), 'utf8')
}

function collectTsxFiles(dir) {
  const out = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name)
    if (entry.isDirectory()) out.push(...collectTsxFiles(full))
    else if (entry.name.endsWith('.tsx')) out.push(full)
  }
  return out
}

test('Critical #1: Modal focus/lock effect tracks busy via ref instead of [open, busy] deps', () => {
  const overlays = readSrc('components/ui/Overlays.tsx')
  const modalBlock = overlays.slice(overlays.indexOf('export function Modal('), overlays.indexOf('export function InspectorDrawer('))
  assert.match(modalBlock, /busyRef\s*=\s*useRef/, 'Modal must keep busy in a ref')
  assert.doesNotMatch(
    modalBlock,
    /\},\s*\[\s*open\s*,\s*busy\s*\]\s*\)/,
    'Modal mount/focus-lock useEffect must NOT depend on busy (would release lock and clobber openerRef mid-submit)',
  )
})

test('Critical #2: Dropdown isolates initial activeIndex reset from keyboard/listener effect', () => {
  const controls = readSrc('components/ui/Controls.tsx')
  const dropdownBlock = controls.slice(controls.indexOf('export function Dropdown('))
  assert.doesNotMatch(
    dropdownBlock,
    /\},\s*\[\s*open\s*,\s*align\s*,\s*activeIndex\s*,\s*items\s*\]\s*\)/,
    'Dropdown listener effect must NOT depend on activeIndex while resetting setActiveIndex to 0',
  )
  assert.match(dropdownBlock, /activeIndexRef\s*=\s*useRef/, 'Dropdown keyboard handler must read activeIndex via ref')
  assert.match(dropdownBlock, /itemsRef\s*=\s*useRef/, 'Dropdown keyboard handler must read items via ref')
})

test('Important #1: Select Escape stops propagation and Modal/InspectorDrawer respect defaultPrevented', () => {
  const controls = readSrc('components/ui/Controls.tsx')
  const selectBlock = controls.slice(controls.indexOf('export function Select<'), controls.indexOf('export interface DropdownItem'))
  const escIdx = selectBlock.indexOf("if (e.key === 'Escape')")
  assert.ok(escIdx > -1)
  const escHandler = selectBlock.slice(escIdx, escIdx + 240)
  assert.match(escHandler, /e\.stopPropagation\(\)/, 'Select Escape must stop propagation so enclosing Modal stays open')

  const overlays = readSrc('components/ui/Overlays.tsx')
  const modalBlock = overlays.slice(overlays.indexOf('export function Modal('), overlays.indexOf('export function InspectorDrawer('))
  const drawerBlock = overlays.slice(overlays.indexOf('export function InspectorDrawer('), overlays.indexOf('export function Drawer('))
  assert.match(modalBlock, /if\s*\(\s*e\.defaultPrevented\s*\)\s*return/, 'Modal keydown handler must ignore defaultPrevented Escape')
  assert.match(drawerBlock, /if\s*\(\s*e\.defaultPrevented\s*\)\s*return/, 'InspectorDrawer keydown handler must ignore defaultPrevented Escape')
})

test('Important #2: Inspector open, route tab switch, and mobile Topology BottomSheet integrate with browser Back history', () => {
  const ctx = readSrc('context/ConsoleContext.tsx')
  const setTabBlock = ctx.slice(ctx.indexOf('const setRouteTab ='), ctx.indexOf('const setInspectId ='))
  const setInspectBlock = ctx.slice(ctx.indexOf('const setInspectId ='), ctx.indexOf('const enterApp ='))
  assert.match(setTabBlock, /applyRouteHistory\(\{ \.\.\.cur, tab: clean \}, false, false\)/, 'setRouteTab must pushState for browser Back support')
  assert.match(
    setInspectBlock,
    /const shouldPush = !cur\.inspect && Boolean\(clean\)/,
    'setInspectId must pushState when opening inspector from empty so Back closes BottomSheet/Drawer',
  )
  assert.match(setInspectBlock, /applyRouteHistory\(\{ \.\.\.cur, inspect: clean \}, !shouldPush, false\)/)

  const topo = readSrc('components/TopologyCanvas.tsx')
  assert.match(topo, /popstate/, 'TopologyCanvas mobile BottomSheet must handle browser Back via popstate')
})

test('Important #3 & #5: Snackbar centers cleanly in RTL and mobile <=768px inputs never get overridden by !important', () => {
  const css = readSrc('styles/app.css')
  const snackIdx = css.indexOf('.snackbar-host {')
  assert.ok(snackIdx > -1)
  const snackRule = css.slice(snackIdx, css.indexOf('}', snackIdx) + 1)
  assert.match(snackRule, /left:\s*50%;/, '.snackbar-host must use physical left: 50% with translateX(-50%) so RTL does not shift off-screen')
  assert.doesNotMatch(snackRule, /inset-inline-start:\s*50%;/)

  const selectSearchIdx = css.indexOf('.select-search {')
  const selectSearchRule = css.slice(selectSearchIdx, css.indexOf('}', selectSearchIdx) + 1)
  assert.doesNotMatch(selectSearchRule, /font-size:[^;]*!important/, '.select-search must not use !important on font-size (breaks mobile 16px iOS zoom guard)')

  const jumpIdx = css.indexOf('.pagination-jump {')
  const jumpRule = css.slice(jumpIdx, css.indexOf('}', jumpIdx) + 1)
  assert.doesNotMatch(jumpRule, /font-size:[^;]*!important/, '.pagination-jump must not use !important on font-size (breaks mobile 16px iOS zoom guard)')
})

test('Important #4: TSX and SVG inline font sizes strictly obey 4-tier scale (12/14/18/24px)', () => {
  const allowed = new Set([12, 14, 18, 24])
  const violations = []
  for (const file of collectTsxFiles(SRC_DIR)) {
    const src = readFileSync(file, 'utf8')
    for (const m of src.matchAll(/fontSize\s*[:=]\s*(?:\{?\s*(\d+(?:\.\d+)?)\s*\}?|['"](\d+(?:\.\d+)?)(?:px)?['"])/g)) {
      const val = Number(m[1] ?? m[2])
      if (!allowed.has(val)) {
        violations.push(`${file.replace(SRC_DIR + '/', '')}: fontSize=${val}`)
      }
    }
  }
  assert.deepEqual(violations, [], `Found disallowed inline fontSize values outside 12/14/18/24: ${violations.join(', ')}`)
})
