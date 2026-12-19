import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'

const SRC_DIR = new URL('../src', import.meta.url).pathname

function collectFiles(dir, exts) {
  const out = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name)
    if (entry.isDirectory()) out.push(...collectFiles(full, exts))
    else if (exts.some((ext) => entry.name.endsWith(ext))) out.push(full)
  }
  return out
}

test('Hard Rule (AGENTS.md §1): zero side slide-over drawers or InspectorDrawer exist anywhere in frontend/src', () => {
  const violations = []
  for (const file of collectFiles(SRC_DIR, ['.ts', '.tsx', '.css'])) {
    const src = readFileSync(file, 'utf8')
    const rel = file.replace(SRC_DIR + '/', '')
    if (/\bInspectorDrawer\b/.test(src)) violations.push(`${rel}: forbidden InspectorDrawer`)
    if (/export\s+function\s+Drawer\b|<Drawer\b/.test(src)) violations.push(`${rel}: forbidden Drawer component`)
    if (/\.inspector-drawer\b|\.drawer-panel\b|\.overlay-backdrop\.is-drawer\b/.test(src)) {
      violations.push(`${rel}: forbidden side drawer CSS class`)
    }
  }
  assert.deepEqual(violations, [], `Found forbidden side slide-over drawer references: ${violations.join('; ')}`)
})

test('Centered DetailModal replaces InspectorDrawer with focus trap, keyboard ↑/↓ stepping, and defaultPrevented guard', () => {
  const overlays = readFileSync(join(SRC_DIR, 'components/ui/Overlays.tsx'), 'utf8')
  assert.match(overlays, /export function DetailModal\b/)
  const detailBlock = overlays.slice(overlays.indexOf('export function DetailModal('), overlays.indexOf('export function AlertDialog('))
  assert.match(detailBlock, /modal-panel modal-\$\{size\}/)
  assert.match(detailBlock, /if\s*\(\s*e\.defaultPrevented\s*\)\s*return/)
  assert.match(detailBlock, /e\.key === 'ArrowUp'/)
  assert.match(detailBlock, /e\.key === 'ArrowDown'/)
  assert.match(detailBlock, /e\.key === 'Tab'/)
  assert.match(detailBlock, /acquireModalLock/)
  assert.match(detailBlock, /openerRef\.current\?\.isConnected/)
})

test('NodesView and ProxiesView inspect details in centered DetailModal', () => {
  const nodes = readFileSync(join(SRC_DIR, 'views/NodesView.tsx'), 'utf8')
  const proxies = readFileSync(join(SRC_DIR, 'views/ProxiesView.tsx'), 'utf8')
  assert.match(nodes, /<DetailModal\b/)
  assert.match(proxies, /<DetailModal\b/)
})
