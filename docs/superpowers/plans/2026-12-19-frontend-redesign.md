# Veilink Frontend Redesign Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Redesign Veilink's embedded React 19 control plane into a restrained, high-craft network operations workbench (Approach A: Tailscale/Headplane + Linear) fully compliant with `AGY_PROJECTS_FRONTEND_DESIGN_SUMMARY.md` and `FRONTEND_DESIGN_VIDEO_SPEC.md`.

**Architecture:** Preserve the lightweight React 19 + TypeScript + Vite + pure CSS semantic-token stack embedded via `rust-embed` with zero backend API schema breaks. Replace ad-hoc styles, Hash-only routing, unpaginated tables, and inconsistent overlays with a strict 4-tier typography/single-accent token system, History API routing (`/dashboard`..`/about` + `?tab=`/`?inspect=`), unified `Pagination` + 3-state type-aware sorting, 100% centered `Modal` editing with `Checkbox` form semantics, dual-mode Desktop/Mobile Topology, and full §14 multi-resolution real-browser verification.

**Tech Stack:** React 19, TypeScript 5.8, Vite 6, `lucide-react`, native CSS custom properties & logical properties, Node `--test` runner, Rust (`backend/src/httpapi.rs` static cache headers).

**Spec:** `docs/superpowers/specs/2026-12-19-frontend-redesign-design.md`

## Global Constraints

- Zero new frontend runtime dependencies (no Tailwind, MUI, AntD, Radix); bundle stays lightweight for `rust-embed`.
- Strict 4-tier typography scale (`--fs-metric: 24px`, `--fs-title: 18px`, `--fs-body: 14px`, `--fs-caption: 12px`; mobile `<=768px` inputs `16px`); zero `0.5px/1px` drift font sizes; zero `text-transform: uppercase` or explanatory `font-style: italic`.
- Single accent color (`--accent`: `#14b8a6` dark / `#0f766e` light); remove `--purple`; routine protocol pills (`VLESS`, `Hysteria2`, `REALITY`, `XHTTP`, `TCP`, `UDP`, `Vision`, `Encryption`) use high-separation neutral tokens; semantic green/amber/red/blue reserved strictly for live health/risk/offline status.
- Surface ladder: dark `#0b0b0a → #151515 → #1a1a19 → #20201e → #272724`; light `#f5f5f3 → #fafaf8 → #fcfcfb → #f0f0ec → #e6e6e0` (opaque, no translucent gray wash); dark font weights `360/460/560/660` vs light `400/500/600/700`; single border discipline (`<= 1` border crossed); `corner-shape: squircle` + concentric radii (`outer = inner + gap`); downward-only 2-layer shadows; `text-box: trim-both cap alphabetic` on buttons/badges; zero `backdrop-filter` on scrolling overlay backdrops.
- **Hard Rule (§4.1)**: Every create/edit/config form opens in a centered viewport `Modal` (`sm: 480px`, `md: 680px`, `lg: min(92vw, 880px)`, max-height `min(88vh, 88dvh)`, fixed header/footer, single scrolling `.overlay-body`, `isForm` blocks backdrop close, `Tab` focus trap, `data-modal-open="true"` locks scroll & pauses `.badge-dot-pulse`). Side `Drawer` is strictly read-only inspection or mobile navigation.
- Logical CSS properties only (`inline-start`/`inline-end`/`inset-inline-*`); explicit `overscroll-behavior-x: auto` everywhere to preserve trackpad/mobile swipe-back; all interactive controls have `user-select: none; touch-action: manipulation;`.
- All 7 locales in `frontend/src/i18n.ts` (`zh-CN`, `en`, `de`, `id`, `th`, `vi`, `ar` RTL) have complete `Dict` keys with zero missing properties; time formatting explicitly locked to `Asia/Shanghai` with `serverNowMs()` clock calibration.
- Existing backend `/api/v1/*` JSON contracts, same-origin auth (`sessionStorage` token + cookie credentials), and 74 Rust unit tests must remain 100% green.

## Review Focus

1. **Legacy Hash URLs & unknown `?inspect=` IDs** (`/#/proxies`, `/servers?inspect=ghost`): Router must normalize `#/` to clean path via `replaceState` without duplicate history entries, and views must silently ignore missing `inspect` IDs without crashing or opening an empty drawer. (Pinned in Task 3.)
2. **CSV formula injection & escaping in Log Export**: Log messages starting with `=`, `+`, `-`, `@`, `\t`, `\r`, or containing `,`, `"`, `\n` must be RFC 4180 escaped and formula-neutralized with `'`, prefixed with UTF-8 BOM `\uFEFF`, and joined with `\r\n`. (Pinned in Task 8.)
3. **Inline `Switch` / row actions vs row-click Inspector**: Clicking an instant `Switch`, `Popconfirm`, or action button inside a `NodesView`/`ProxiesView` row must never open `InspectorDrawer`; multi-clicking sort/pagination controls must never trigger text selection. (Pinned in Task 4 & Task 8.)
4. **SSE arrival while viewing Logs Page 2+ or scrolled away**: Incoming SSE logs must accumulate in a pending buffer (preserving current page rows verbatim), show the `"有 N 条新日志 · 跳至最新"` pill, and flush to Page 1 top only when requested. (Pinned in Task 8.)
5. **Dirty Form `Modal` `Esc` guard & focus restoration**: Pressing `Esc` in a dirty form modal must guard against silent data loss rather than immediately discarding edits, and closing any modal must restore focus to the opener and clear `data-modal-open`. (Pinned in Task 4.)

---

### Task 1: Backend Static Cache Headers & SPA Fallback Verification

**Files:**
- Modify: `backend/src/httpapi.rs:578-612`
- Test: `backend/src/httpapi.rs` (inline `#[cfg(test)] mod tests`)

**Interfaces:**
- Consumes: `WebManager::read_file(&str) -> Option<Vec<u8>>`
- Produces: HTTP static serving contract:
  - `/` and `index.html` and SPA fallback routes (`/dashboard`, `/servers`, `/about`, etc.) → `200 OK` + `Cache-Control: no-cache, no-store, must-revalidate`
  - `/assets/*` existing hashed files → `200 OK` + `Cache-Control: public, max-age=31536000, immutable`
  - Unknown `/assets/*` or `/api/v1/*` → `404 Not Found`

- [ ] **Step 1: Write the failing Rust test in `backend/src/httpapi.rs`**

Add test `spa_fallback_and_index_no_store_cache_headers` in `httpapi::tests` creating a temp `html_dir` with `index.html` and `assets/app-abc123.js`, constructing `Api` with `WebManager::new(html_dir)`, and asserting:
- `GET /` returns `200` and `cache-control == "no-cache, no-store, must-revalidate"`.
- `GET /about` and `GET /servers` return `200`, body equals `index.html`, and `cache-control == "no-cache, no-store, must-revalidate"`.
- `GET /assets/app-abc123.js` returns `200` and `cache-control == "public, max-age=31536000, immutable"`.
- `GET /assets/missing.js` returns `404`.
- `GET /api/v1/does-not-exist` returns `404` (or `401` if unauthenticated, never `index.html`).

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /Users/wunk/code/veilink/backend && cargo test httpapi::tests::spa_fallback_and_index_no_store_cache_headers`
Expected: FAIL because `index.html` currently returns `Cache-Control: no-cache` instead of `no-cache, no-store, must-revalidate` and `/assets/*` returns `no-cache`.

- [ ] **Step 3: Update static response `Cache-Control` logic in `backend/src/httpapi.rs:578-612`**

Select `cache_control`:
- If `path == "/" || path == "/index.html"` or serving SPA fallback `index.html` → `"no-cache, no-store, must-revalidate"`.
- Else if `path.starts_with("/assets/")` → `"public, max-age=31536000, immutable"`.
- Else → `"no-cache"`.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd /Users/wunk/code/veilink/backend && cargo test httpapi::tests::spa_fallback_and_index_no_store_cache_headers`
Expected: PASS (`1 passed; 0 failed`).

- [ ] **Step 5: Commit**

```bash
git add backend/src/httpapi.rs
git commit -m "chore(httpapi): enforce index.html no-store and immutable hashed asset caching"
```

---

### Task 2: Design Tokens, 4-Tier Typography, Single-Accent Palette & Global Stylesheet Overhaul

**Files:**
- Modify: `frontend/vite.config.ts:1-19`
- Modify: `frontend/src/styles/tokens.css:1-190`
- Modify: `frontend/src/styles/app.css` (full token & component visual overhaul)
- Modify: `frontend/src/format.ts:1-40, 290-420` (remove `'purple'` from `Tone`; neutral protocol pills)
- Modify: `frontend/tests/spec-compliance.mjs`

**Interfaces:**
- Consumes: CSS custom properties consumed by all React views and UI primitives.
- Produces:
  - `tokens.css` variables: `--surface-0..4`, `--surface-input`, `--accent`, `--accent-strong`, `--good/--warn/--bad/--info` (no `--purple`), `--fs-metric: 24px`, `--fs-title: 18px`, `--fs-body: 14px`, `--fs-caption: 12px`, `--fw-regular/medium/semibold/bold`, `--header-height: 48px`, `--shell-pad-top: 16px`, `--sidebar-width: 224px`, `--sidebar-collapsed: 60px`, `--shadow-card`, `--shadow-popover`, `--shadow-modal`.
  - `format.ts` exported type `Tone = 'neutral' | 'info' | 'good' | 'warn' | 'bad' | 'accent'` (no `'purple'`), and `tunnelCompactBadges` / `tunnelConfigBadges` returning `'neutral'` tones for routine protocol/transport pills.

- [ ] **Step 1: Write failing compliance tests in `frontend/tests/spec-compliance.mjs`**

Update/add tests asserting:
1. `tokens.css` defines `--fs-metric: 24px`, `--fs-title: 18px`, `--fs-body: 14px`, `--fs-caption: 12px`, `--header-height: 48px`, `--shell-pad-top`, dark weights `360/460/560/660`, light `#f5f5f3`/`#fcfcfb`, and contains **no** `--purple` token.
2. `app.css` contains **zero** `text-transform: uppercase`, **zero** `background-attachment: fixed`, **zero** `backdrop-filter:` on `.overlay-backdrop`, **zero** `overscroll-behavior: none` or `overscroll-behavior-x: contain`, includes `overscroll-behavior-x: auto`, `corner-shape: squircle`, `text-box: trim-both cap alphabetic`, `data-modal-open="true"` animation pause for `.badge-dot-pulse`, sticky table headers (`position: sticky`), and all `font-size` declarations resolve strictly to `var(--fs-*)` or mobile `16px` input floor (zero rogue `10.5px/11px/11.5px/12.5px/13px/13.5px/14.5px/15px/16.5px/22px/26px` values).
3. `format.ts` `tunnelBadges` / `tunnelCompactBadges` returns `'neutral'` tone for routine protocol/transport pills (`VLESS`, `TCP`, `REALITY`, `Vision`, `Hysteria2`) instead of rainbow `'purple'`/`'info'` (update the legacy `tcpBadge.tone === 'info'` assertion in `frontend/tests/spec-compliance.mjs` to `'neutral'`).
4. `vite.config.ts` sets `base: '/'`.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /Users/wunk/code/veilink/frontend && npm test`
Expected: FAIL on the new token, typography scale, `uppercase`, `overscroll-behavior`, and neutral badge assertions.

- [ ] **Step 3: Implement `vite.config.ts`, `tokens.css`, `format.ts`, and `app.css`**

- In `frontend/vite.config.ts`: change `base: './'` to `base: '/'`.
- In `frontend/src/format.ts`: remove `'purple'` from `Tone`; update `tunnelCompactBadges`, `tunnelConfigBadges`, and `tunnelBadges` so routine protocol/transport/security badges emit `tone: 'neutral'` (preserving semantic `'good'`/`'warn'`/`'bad'`/`'info'` strictly for live node/tunnel/offline status helpers). Fix any view referencing `tone="purple"` (`NodeEditorDrawer.tsx` / `DashboardView.tsx` — replace with `tone="neutral"` or `tone="accent"`).
- In `frontend/src/styles/tokens.css`: define exact spec surfaces, single `--accent` (`#14b8a6` dark / `#0f766e` light), delete `--purple*`, add `--fs-metric/title/body/caption`, `--header-height: 48px`, `--shell-pad-top: 16px`, `--sidebar-width: 224px`, `--sidebar-collapsed: 60px`, and downward 2-layer single-light shadows (`--shadow-card`, `--shadow-popover`, `--shadow-modal`).
- In `frontend/src/styles/app.css`:
  - Replace all ad-hoc `font-size` rules with `var(--fs-metric)`, `var(--fs-title)`, `var(--fs-body)`, `var(--fs-caption)` (plus `font-size: 16px` on inputs inside `@media screen and (max-width: 768px)`).
  - Delete every `text-transform: uppercase`, remove `backdrop-filter` from `.overlay-backdrop`, replace `overscroll-behavior: contain` / `overscroll-behavior-x: contain` with `overscroll-behavior-y: contain; overscroll-behavior-x: auto;` (root `html, body` gets `overscroll-behavior-y: none; overscroll-behavior-x: auto;`).
  - Add `corner-shape: squircle` to cards, panels, modals, buttons, inputs, and segmented tracks; enforce concentric radii (`16px` outer / `8px` pad / `8px` inner).
  - Add `text-box: trim-both cap alphabetic` to `.btn` and `.badge`; add button active `transform: translateY(1px)` + loading lock `.btn.is-loading` + `user-select: none; touch-action: manipulation;` on all interactive controls.
  - Add `[data-modal-open='true'] { overflow: hidden; }` and `[data-modal-open='true'] .badge-dot-pulse { animation-play-state: paused !important; }`.
  - Add styles for new components: `.page-tab-bar`, `.pagination-bar`, `.skeleton-box` / `.skeleton-shimmer`, `.checkbox-row`, `.sticky-col-end`, `.inspector-drawer`, `.topology-mobile-list`, `.release-update-bar`, and `.modal-panel` sizes (`sm: 480px`, `md: 680px`, `lg: min(92vw, 880px)`).
  - Scope all mobile responsive `@media (max-width: ...)` rules with `@media screen and (...)` per §11.2.

- [ ] **Step 4: Run tests and TypeScript check**

Run: `cd /Users/wunk/code/veilink/frontend && npm test && npm run typecheck`
Expected: PASS (all tests green, `tsc --noEmit` exits 0).

- [ ] **Step 5: Commit**

```bash
git add frontend/vite.config.ts frontend/src/styles/tokens.css frontend/src/styles/app.css frontend/src/format.ts frontend/src/components/NodeEditorDrawer.tsx frontend/src/views/DashboardView.tsx frontend/tests/spec-compliance.mjs
git commit -m "style(web): overhaul tokens, 4-tier typography, single-accent palette, and global CSS rules"
```

---

### Task 3: History API Routing, Stale Release Check & Complete 7-Locale `i18n.ts`

**Files:**
- Modify: `frontend/src/types.ts:248-293`
- Create: `frontend/src/lib/router.ts`
- Create: `frontend/src/lib/releaseCheck.ts`
- Modify: `frontend/src/i18n.ts:1-756`
- Modify: `frontend/src/context/ConsoleContext.tsx:1-769`
- Test: `frontend/tests/routing-i18n.mjs`

**Interfaces:**
- Consumes: `PageId`, `LocaleCode`, `Dict` from `types.ts` and `i18n.ts`.
- Produces:
  - `types.ts`: `PageId = 'dashboard' | 'servers' | 'clients' | 'proxies' | 'logs' | 'audit' | 'settings' | 'account' | 'about'` and `PAGE_IDS`.
  - `lib/router.ts`:
    - `export interface RouteState { page: PageId; tab: string; inspect: string }`
    - `export function parseRoute(pathname: string, search: string, hash: string): { state: RouteState; normalizedUrl: string; needsReplace: boolean }`
    - `export function buildRouteUrl(page: PageId, opts?: { tab?: string; inspect?: string }): string`
  - `lib/releaseCheck.ts`:
    - `export function extractEntryAssetSrc(html: string): string | null`
    - `export function startReleaseWatcher(onUpdateAvailable: () => void): () => void`
  - `ConsoleContext.tsx` additions to `ConsoleState`: `routeTab: string`, `inspectId: string`, `navigate: (next: PageId, opts?: { tab?: string; inspect?: string; replace?: boolean }) => void`, `setRouteTab: (tab: string) => void`, `setInspectId: (id: string) => void`, `updateAvailable: boolean`.
  - `i18n.ts` `Dict` additions: `pages.about`, `common.backToDashboard`, `common.updateAvailable`, `common.reloadNow`, `common.later`, `pagination.*`, `about.*`, `logs.exportLogs`, `logs.pendingNew`, `audit.rangeAll/Today/Last7/Last30`, `dashboard.updatedAt`, `dashboard.metricHelp`, `dashboard.clearFilter` — natively translated in all 7 locales.

- [ ] **Step 1: Write failing tests in `frontend/tests/routing-i18n.mjs`**

Test:
1. `parseRoute('/servers', '?inspect=node-1', '')` returns `{ state: { page: 'servers', tab: '', inspect: 'node-1' }, normalizedUrl: '/servers?inspect=node-1', needsReplace: false }`.
2. Legacy hash `parseRoute('/', '', '#/proxies')` returns `{ state: { page: 'proxies', tab: '', inspect: '' }, normalizedUrl: '/proxies', needsReplace: true }` (Review Focus #1).
3. Root `parseRoute('/', '', '')` normalizes to `/dashboard` with `needsReplace: true`; unknown path `/unknown` falls back to `/dashboard` with `needsReplace: true`.
4. `buildRouteUrl('settings', { tab: 'appearance' }) === '/settings?tab=appearance'` and `buildRouteUrl('proxies', { inspect: 'm-1' }) === '/proxies?inspect=m-1'`.
5. `extractEntryAssetSrc('<script type="module" crossorigin src="/assets/index-AbC123.js"></script>') === '/assets/index-AbC123.js'`, and mismatch detection returns true when hash changes.
6. Every locale in `LOCALES` (`zh-CN`, `en`, `de`, `id`, `th`, `vi`, `ar`) provides non-empty strings for every leaf key of `Dict` (including `pages.about`, `pagination`, `about`, `audit` time ranges, `logs` export/pending, `dashboard` updatedAt) and `ar` has `dir === 'rtl'`.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /Users/wunk/code/veilink/frontend && node --test tests/routing-i18n.mjs`
Expected: FAIL because `lib/router.ts`, `lib/releaseCheck.ts`, and new `Dict` keys do not exist yet.

- [ ] **Step 3: Implement `types.ts`, `lib/router.ts`, `lib/releaseCheck.ts`, `i18n.ts`, and `ConsoleContext.tsx`**

- Update `types.ts` adding `'about'` to `PageId` and `PAGE_IDS`.
- Implement `lib/router.ts` (`parseRoute`, `buildRouteUrl`) with clean single-segment paths + `?tab=`/`?inspect=` query params and legacy `#/` normalization.
- Implement `lib/releaseCheck.ts` (`extractEntryAssetSrc`, `startReleaseWatcher` with focus-throttled 60s check, 5min interval check via `fetch('/', { cache: 'no-store' })`, and `vite:preloadError` listener).
- Update `i18n.ts` adding all new `Dict` fields and complete native translations across `zh-CN`, `en`, `de`, `id`, `th`, `vi`, `ar` (replacing missing/untranslated `...en` fallbacks for all `Dict` keys).
- Refactor `ConsoleContext.tsx` to drive `(page, routeTab, inspectId)` via `window.history.pushState` / `replaceState` + `popstate` (deduplicating identical URL pushes), sync `document.title = "${dict.pages[page].title} · ${dict.appName}"`, close transient overlays on `popstate`, wire `startReleaseWatcher` to show a non-disruptive bottom-end `.release-update-bar`, and increase toast durations to `3500ms` (info) / `6500ms` (error).

- [ ] **Step 4: Run tests and TypeScript check**

Run: `cd /Users/wunk/code/veilink/frontend && npm test && npm run typecheck`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add frontend/src/types.ts frontend/src/lib/router.ts frontend/src/lib/releaseCheck.ts frontend/src/i18n.ts frontend/src/context/ConsoleContext.tsx frontend/tests/routing-i18n.mjs
git commit -m "feat(web): add History API router, release update watcher, and complete 7-locale Dict"
```

---

### Task 4: Shared UI Primitives (`Pagination`, `tableSort`, `Skeleton`, `Checkbox`, `PageTabBar`, Portal `Tooltip`, Keyboard `Select`/`Dropdown`, Focus-Trapped `Modal` & `InspectorDrawer`)

**Files:**
- Create: `frontend/src/lib/tableSort.ts`
- Create: `frontend/src/components/ui/Pagination.tsx`
- Create: `frontend/src/components/ui/Skeleton.tsx`
- Modify: `frontend/src/components/ui/Badge.tsx`
- Modify: `frontend/src/components/ui/Controls.tsx`
- Modify: `frontend/src/components/ui/Overlays.tsx`
- Modify: `frontend/src/components/ui/ToastRegion.tsx`
- Modify: `frontend/src/components/NotificationCenter.tsx`
- Test: `frontend/tests/table-controls.mjs`

**Interfaces:**
- Consumes: `Dict` from `i18n.ts`, `Tone` from `format.ts`.
- Produces:
  - `lib/tableSort.ts`:
    - `export type SortDir = 'desc' | 'asc' | null`
    - `export interface SortState<K extends string = string> { key: K | null; dir: SortDir }`
    - `export function cycleSort<K extends string>(curr: SortState<K>, key: K): SortState<K>`
    - `export function compareIpv4(a: string, b: string): number`
    - `export function sortRows<T, K extends string>(rows: readonly T[], state: SortState<K>, comparators: Record<K, (a: T, b: T) => number>, fallback: (a: T, b: T) => number): T[]` (always places empty/null values last regardless of `asc`/`desc`)
  - `components/ui/Pagination.tsx`:
    - `export const PAGE_SIZE_OPTIONS = [10, 20, 50, 100] as const`
    - `export function Pagination({ total, page, pageSize, onPageChange, onPageSizeChange, scrollTargetRef, compact }: PaginationProps)`
  - `components/ui/Skeleton.tsx`:
    - `export function SkeletonKpiGrid({ count = 4 })`
    - `export function SkeletonTable({ rows = 6, cols = 5 })`
    - `export function SkeletonTopology()`
    - `export function SkeletonCards({ count = 3 })`
  - `components/ui/Controls.tsx`:
    - `PageHeaderActions` (using `useLayoutEffect`, returning `null` until `#page-header-slot` resolves)
    - `Checkbox({ checked, indeterminate, onChange, label, disabled, id })`
    - `PageTabBar<T>({ value, options, onChange, ariaLabel })`
    - `Select` & `Dropdown` with `ArrowDown`/`ArrowUp`/`Home`/`End`/`Enter`/`Escape` keyboard nav & auto-search when `options.length > 8`
  - `components/ui/Overlays.tsx`:
    - `Modal` (`size?: 'sm' | 'md' | 'lg'`, `dirty?: boolean`, `Tab` focus trap, restores opener focus, sets `document.documentElement.dataset.modalOpen = 'true'`, `Esc` prompts inline confirm when `isForm && dirty`)
    - `InspectorDrawer` (read-only desktop right drawer / mobile `BottomSheet` `30%/60%/80% dvh` with velocity-aware drag + close button + `onStep?: (delta: -1 | 1) => void` keyboard `↑/↓`)
  - `components/ui/Badge.tsx`: Portal `Tooltip` (`document.body`, `z-index: 1730`, edge clamping).

- [ ] **Step 1: Write failing tests in `frontend/tests/table-controls.mjs`**

Test:
1. `cycleSort` transitions `{ key: null, dir: null } -> { key: 'port', dir: 'desc' } -> { key: 'port', dir: 'asc' } -> { key: null, dir: null }`, and switching column starts at `'desc'`.
2. `compareIpv4('10.0.0.2', '10.0.0.10') < 0` and non-IPv4 strings sort cleanly after valid IPv4.
3. `sortRows` handles `desc` / `asc` / `null` and keeps null/undefined/empty values at the bottom in both directions.
4. Static/structural checks on `Controls.tsx`, `Badge.tsx`, `Overlays.tsx`, `Pagination.tsx`, `ToastRegion.tsx`, `NotificationCenter.tsx`:
   - `PageHeaderActions` uses `useLayoutEffect` and returns `null` when `!slot`.
   - `Tooltip` renders via `createPortal(..., document.body)`.
   - `Select` handles `ArrowDown`, `ArrowUp`, `Home`, `End`, `Enter`, `Escape` and sets `autoSearch = options.length > 8`.
   - `Checkbox` supports `indeterminate`.
   - `Modal` implements `Tab` focus trap, `dataset.modalOpen`, and dirty-`Esc` confirmation guard (Review Focus #5).
   - `Pagination` defaults to `[10, 20, 50, 100]` and uses `inputmode="numeric"`.
   - `NotificationCenter` clamps count badge > 99 to `'99+'`.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /Users/wunk/code/veilink/frontend && node --test tests/table-controls.mjs`
Expected: FAIL because `tableSort.ts`, `Pagination.tsx`, `Skeleton.tsx`, `Checkbox`, and `PageTabBar` do not exist yet.

- [ ] **Step 3: Implement all shared UI primitives**

- Implement `frontend/src/lib/tableSort.ts` with `cycleSort`, `compareIpv4`, `compareNullable`, and `sortRows`.
- Implement `frontend/src/components/ui/Pagination.tsx` using `Select` for page sizes `[10, 20, 50, 100]`, page buttons, `inputmode="numeric"` jump input, single top hairline, and smooth scroll-to-top on `scrollTargetRef`.
- Implement `frontend/src/components/ui/Skeleton.tsx` with shimmer placeholders.
- Upgrade `frontend/src/components/ui/Badge.tsx` (`Tooltip` via Portal with hover/focus triggers and viewport edge clamp).
- Upgrade `frontend/src/components/ui/Controls.tsx`: refactor `PageHeaderActions` to `useLayoutEffect` + `null`, add `Checkbox` (with `indeterminate` via ref) and `PageTabBar`, add `onMouseDown={(e) => { if (e.detail > 1) e.preventDefault() }}` anti-selection guard to segmented/tab buttons (Review Focus #3), and implement full keyboard navigation + `options.length > 8` auto-search in `Select` and `Dropdown`.
- Upgrade `frontend/src/components/ui/Overlays.tsx`:
  - Enhance `Modal`: `Tab`/`Shift+Tab` focus trap + opener focus restore, `data-modal-open` reference-counted lock on `<html>`, `dirty` prop with inline `Esc` discard guard (`有未保存的更改，确定放弃并关闭吗？` + `继续编辑` / `放弃更改`), and `480/680/880px` size classes.
  - Add `InspectorDrawer` (read-only desktop drawer + mobile `BottomSheet` with `30%/60%/80% dvh`, velocity-aware snap physics, drag handle, explicit Close button, and keyboard `↑/↓` navigation when focus is not inside an input). Keep `ActionSheet`, `AlertDialog`, `Popconfirm` compliant.
- Upgrade `frontend/src/components/ui/ToastRegion.tsx`: multiline clamp (`-webkit-line-clamp: 4; overflow: hidden; overflow-wrap: anywhere`) on toast text so long errors/URLs never burst corners.
- Upgrade `frontend/src/components/NotificationCenter.tsx`: anchor count badge top-end expanding inward, render `> 99 ? '99+' : String(count)`.

- [ ] **Step 4: Run tests and TypeScript check**

Run: `cd /Users/wunk/code/veilink/frontend && npm test && npm run typecheck`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add frontend/src/lib/tableSort.ts frontend/src/components/ui/ frontend/src/components/NotificationCenter.tsx frontend/tests/table-controls.mjs
git commit -m "feat(web): add Pagination, 3-state sort, Skeleton, Checkbox, Portal Tooltip, and focus-trapped Modal"
```

---

### Task 5: Flattened Precision Shell, Auth Screens & Dedicated `AboutView`

**Files:**
- Create: `frontend/src/views/AboutView.tsx`
- Modify: `frontend/src/App.tsx:1-72`
- Modify: `frontend/src/components/AppShell.tsx:1-538`
- Modify: `frontend/src/views/LoginView.tsx:1-147`
- Modify: `frontend/src/views/SetupView.tsx:1-250`
- Test: `frontend/tests/spec-compliance.mjs`

**Interfaces:**
- Consumes: `ConsoleState` (`page`, `navigate`, `software`, `updateAvailable`, etc.), `SkeletonKpiGrid`, `PageTabBar`, `Dropdown`, `Tooltip`, `NotificationCenter`.
- Produces:
  - `AboutView` rendered at `/about` — **sole version display in the entire app**.
  - Flattened `48px` topbar with 4 right-side tools (`⌘K`, `NotificationCenter`, `Locale`, `Theme`) + subtle SSE live dot beside breadcrumb + back-to-dashboard affordance on global pages (`/settings`, `/account`, `/about`).

- [ ] **Step 1: Add failing structural assertions in `frontend/tests/spec-compliance.mjs`**

Assert:
1. `AppShell.tsx` renders sidebar links as `<a href=` (not `<button>`), includes `'about'` in `NAV_GROUPS`, does **not** render `software?.backend_version` in the topbar, and renders the stale-release update bar when `updateAvailable` is true.
2. `AboutView.tsx` exists and displays `backend_version`, `api_version`, `web_version`, GPL-3.0-or-later license, and keyboard shortcuts.
3. `LoginView.tsx` and `SetupView.tsx` include `enterKeyHint`, `inputMode`, `autoCapitalize="none"`, and do not force `autoFocus` on narrow mobile viewports (`window.innerWidth > 768`).

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /Users/wunk/code/veilink/frontend && npm test`
Expected: FAIL because `AboutView.tsx` doesn't exist and `AppShell.tsx` still has the topbar version dropdown and `<button>` nav items.

- [ ] **Step 3: Implement `AboutView.tsx`, `App.tsx`, `AppShell.tsx`, `LoginView.tsx`, and `SetupView.tsx`**

- Create `frontend/src/views/AboutView.tsx`: clean 2-section page showing Runtime & Version (unique home of `backend_version`, `api_version`, `web_version`, prebundled mode, `reloadVersion` button), License (GPL-3.0-or-later), Guided Tour trigger, and Keyboard Shortcuts (`⌘K / Ctrl+K`, `↑ / ↓`, `Esc`).
- Update `frontend/src/App.tsx`: render `<AboutView />` for `page === 'about'`, and replace the raw inline boot gray boxes with `<SkeletonKpiGrid />` + `<SkeletonTable />`.
- Refactor `frontend/src/components/AppShell.tsx`:
  - Sidebar `NAV_GROUPS`: `overview: ['dashboard']`, `network: ['servers', 'clients', 'proxies']`, `observability: ['logs', 'audit']`, `system: ['settings', 'about']`.
  - Render nav items as `<a href={buildRouteUrl(id)}>` with `e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0` pass-through for real new-tab opening.
  - Flatten topbar to `48px`: left side has mobile menu button + back-to-dashboard button when `page === 'settings' || page === 'account' || page === 'about'` + concise breadcrumb with subtle live SSE status dot (with Portal `Tooltip`); right side has ONLY `⌘K`, `NotificationCenter`, `Locale`, and `Theme` (removing the duplicate Version dropdown and Tour icon).
  - Add `/about` to `CommandPalette`, and wire node/mapping search hits to navigate with `?inspect=<id>` (`/servers?inspect=...`, `/clients?inspect=...`, `/proxies?inspect=...`).
  - Mount the non-disruptive `.release-update-bar` when `updateAvailable` is true.
- Upgrade `frontend/src/views/LoginView.tsx` & `SetupView.tsx`: `100dvh` layout with upward golden-ratio mobile positioning, `inputMode="email"`, `autoCapitalize="none"`, `enterKeyHint="next"` / `"go"`, desktop-only autoFocus via `useEffect` checking `window.innerWidth > 768`.

- [ ] **Step 4: Run tests and TypeScript check**

Run: `cd /Users/wunk/code/veilink/frontend && npm test && npm run typecheck`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add frontend/src/App.tsx frontend/src/components/AppShell.tsx frontend/src/views/AboutView.tsx frontend/src/views/LoginView.tsx frontend/src/views/SetupView.tsx frontend/tests/spec-compliance.mjs
git commit -m "feat(web): flatten 48px shell, add AboutView as sole version page, and polish mobile auth"
```

---

### Task 6: Interactive 4-KPI Dashboard & Dual-Mode Desktop/Mobile Topology

**Files:**
- Modify: `frontend/src/components/TopologyCanvas.tsx:1-658`
- Modify: `frontend/src/views/DashboardView.tsx:1-322`
- Test: `frontend/tests/spec-compliance.mjs`

**Interfaces:**
- Consumes: `SkeletonKpiGrid`, `SkeletonTopology`, `SkeletonTable`, `InspectorDrawer`, `Badge`, `Tooltip`, `formatTime` (`Asia/Shanghai`).
- Produces:
  - `TopologyCanvas` props:
    ```ts
    export interface TopologySelection {
      kind: 'node' | 'edge'
      nodeId?: string
      serverId?: string
      clientId?: string
      label: string
    }
    ```
    Accepts `selection: TopologySelection | null` and `onSelect: (next: TopologySelection | null) => void` in addition to `nodes`, `mappings`, `statuses`, `now`, `onNavigate`.

- [ ] **Step 1: Add failing assertions in `frontend/tests/spec-compliance.mjs`**

Assert:
1. `DashboardView.tsx` renders exactly 4 KPI cards (`kpi-card`), contains **no** `.kpi-bar` progress bar elements, renders `数据更新于` timestamp +口径 `Tooltip`, uses `SkeletonKpiGrid`/`SkeletonTopology` on initial load, and wires `TopologySelection` to filter Gateways/Clients and show matched mappings when an edge is selected.
2. `TopologyCanvas.tsx` keeps `gradientUnits="userSpaceOnUse"`, uses neutral gray for healthy paths/nodes and semantic red/amber + icon/text for abnormal nodes, collapses healthy groups when count `> 8` while keeping abnormal nodes pinned at top, and renders a mobile collapsible list + `BottomSheet` (`InspectorDrawer`) on viewports `<= 768px`.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /Users/wunk/code/veilink/frontend && npm test`
Expected: FAIL because `DashboardView.tsx` still has 5 KPI cards + `.kpi-bar` and `TopologyCanvas.tsx` lacks mobile list mode and selection linkage.

- [ ] **Step 3: Implement `TopologyCanvas.tsx` and `DashboardView.tsx`**

- Upgrade `frontend/src/components/TopologyCanvas.tsx`:
  - Detect mobile viewport (`<= 768px` via `matchMedia`).
  - **Desktop (`>= 769px`)**: sort abnormal/unlinked/error nodes to the top of each column; render normal nodes & healthy edges in restrained neutral warm-gray (`--line-strong` / `--surface-3`) with accent highlight on hover/selection; render abnormal/pending edges & nodes in semantic `--bad`/`--warn` with inline warning icon + text; when healthy nodes on a side exceed `8`, collapse healthy nodes into an expandable summary card (`正常节点 N 台 · 展开`) while keeping abnormal nodes visible above; clicking a node or edge calls `onSelect(...)` (clicking again toggles off).
  - **Mobile (`<= 768px`)**: render `.topology-mobile-list` with abnormal nodes pinned first + collapsible healthy group (`>= 44px` touch rows); tapping a node opens read-only `InspectorDrawer` (`BottomSheet` `30%/60%/80% dvh`) displaying status, connected peers, mapping counts, and quick navigation to `/servers?inspect=<id>` or `/clients?inspect=<id>`.
- Rebuild `frontend/src/views/DashboardView.tsx`:
  - Initial loading renders `<SkeletonKpiGrid count={4} />`, `<SkeletonTopology />`, and `<SkeletonTable rows={4} cols={4} />`.
  - Exactly 4 equal-height KPI cards: Gateways (`ready / total`), Clients (`ready / total`), Mappings (`linked / enabled`), Total Traffic (`total`, `↑ up · ↓ down`), zero `.kpi-bar` bars.
  - KPI section header displays `数据更新于 ${formatTime(lastSyncedAt)}` (`Asia/Shanghai`) +口径 `Tooltip`.
  - Topology selection drives a dismissible filter strip above the 2-column Gateways & Clients tables; selecting an edge dynamically reveals a compact "该链路关联映射" card linking straight to `/proxies?inspect=<mappingId>`.
  - Recent Audit list uses stable content-signature keys (not `idx`).

- [ ] **Step 4: Run tests and TypeScript check**

Run: `cd /Users/wunk/code/veilink/frontend && npm test && npm run typecheck`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add frontend/src/components/TopologyCanvas.tsx frontend/src/views/DashboardView.tsx frontend/tests/spec-compliance.mjs
git commit -m "feat(web): redesign 4-KPI linked dashboard and desktop/mobile dual-mode topology"
```

---

### Task 7: Nodes Workbench, Read-Only Inspector & Centered `NodeEditorModal`

**Files:**
- Rename/Refactor: `frontend/src/components/NodeEditorDrawer.tsx` → `frontend/src/components/NodeEditorModal.tsx` (and update imports)
- Modify: `frontend/src/views/NodesView.tsx:1-1066`
- Modify: `frontend/src/components/NodeOnboardingModal.tsx:1-356`
- Test: `frontend/tests/spec-compliance.mjs`, `frontend/tests/node-payload.mjs`

**Interfaces:**
- Consumes: `Pagination`, `sortRows`, `cycleSort`, `PageTabBar`, `Checkbox`, `Modal`, `InspectorDrawer`, `SkeletonTable`, `useConsole` (`inspectId`, `setInspectId`).
- Produces:
  - `NodeEditorModal` (centered `Modal` `size={isServer ? 'lg' : 'md'}`, `isForm`, `dirty` protection, zero `Switch` inside save-button form — uses `Checkbox`, `inputMode="numeric"` on ports).
  - `NodesView` with `PageTabBar` status filter (5 tabs), 3-state sortable sticky paginated table (default 20/page, right-sticky action column), `?inspect=<id>` read-only `InspectorDrawer` with `↑/↓` keyboard stepping.

- [ ] **Step 1: Add failing assertions in `frontend/tests/spec-compliance.mjs`**

Assert:
1. `NodeEditorModal.tsx` exists (and `NodeEditorDrawer.tsx` is removed; update existing `NodeEditorDrawer.tsx` path/symbol assertions in `frontend/tests/spec-compliance.mjs` to `NodeEditorModal.tsx` / `export const NodeEditorModal = memo(`), uses centered `<Modal` (never `<Drawer`), uses `Checkbox` rather than `Switch` inside the form, and uses `inputMode="numeric"` (not `type="number"`) for port fields.
2. `NodesView.tsx` uses `PageTabBar` (not 5-item `Segmented`), `Pagination`, `sortRows`/`cycleSort`, `SkeletonTable`, and `InspectorDrawer` wired to `inspectId`/`setInspectId`.
3. `NodeOnboardingModal.tsx` freezes its node snapshot while open and strips any `#` comment lines from copied commands.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /Users/wunk/code/veilink/frontend && npm test`
Expected: FAIL.

- [ ] **Step 3: Refactor `NodeEditorModal.tsx`, `NodesView.tsx`, and `NodeOnboardingModal.tsx`**

- Move `NodeEditorDrawer.tsx` → `NodeEditorModal.tsx`, export `NodeEditorModal`, ensure it renders strictly via `<Modal size={isServer ? 'lg' : 'md'} isForm dirty={isDirty} ...>`, replace all form-bound `Switch` controls with `Checkbox`, switch port inputs to `type="text" inputMode="numeric"`, remove any `tone="purple"` remnants, and keep all validation/payload logic in `lib/nodePayload.ts` 100% intact.
- Upgrade `NodesView.tsx`:
  - Use `PageTabBar` for the 5 status tabs (`全部 / 在线 / 脱机 / 待处理 / 已停用`) with live counts; keep fixed-width search box; place primary CTA in `<PageHeaderActions>`.
  - Wire 3-state column sorting (`name`, `status`, `mappings`, `revision`) via `sortRows`/`cycleSort` + `Pagination` (default `20` per page, reset to Page 1 on filter/query change).
  - Sticky table header + `.sticky-col-end` action column with restrained ghost icon buttons.
  - Row click calls `setInspectId(node.id)` (ignoring clicks from inline buttons/dropdowns via `stopPropagation`), opening read-only `InspectorDrawer` (or mobile `BottomSheet`) with `onStep` for `↑/↓` keyboard navigation across current page rows and auto-scroll-to-top on node change; ignore unknown `inspectId` cleanly (Review Focus #1).
  - Replace loading `EmptyState` with `<SkeletonTable />`.
- Upgrade `NodeOnboardingModal.tsx`: use `<Modal size="lg">`, freeze displayed node metadata on open (`openSnapshotRef`), add click-to-select on read-only `<pre>/<code>` command boxes, and guarantee zero `#` comment lines in copied commands.

- [ ] **Step 4: Run tests and TypeScript check**

Run: `cd /Users/wunk/code/veilink/frontend && npm test && npm run typecheck`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add -A frontend/src/components/NodeEditorModal.tsx frontend/src/components/NodeEditorDrawer.tsx frontend/src/components/NodeOnboardingModal.tsx frontend/src/views/NodesView.tsx frontend/tests/
git commit -m "feat(web): upgrade NodesView with PageTabBar, sorting, pagination, inspector, and centered NodeEditorModal"
```

---

### Task 8: Mappings, Logs, Audit, Settings & Account Views Redesign

**Files:**
- Create: `frontend/src/lib/logExport.ts`
- Create: `frontend/src/lib/auditTime.ts`
- Modify: `frontend/src/views/ProxiesView.tsx:1-949`
- Modify: `frontend/src/views/LogsView.tsx:1-318`
- Modify: `frontend/src/views/AuditView.tsx:1-222`
- Modify: `frontend/src/views/SettingsView.tsx:1-215`
- Modify: `frontend/src/views/AccountView.tsx:1-274`
- Test: `frontend/tests/views-behavior.mjs`

**Interfaces:**
- Consumes: `Pagination`, `sortRows`, `cycleSort`, `PageTabBar`, `Checkbox`, `Switch`, `Modal`, `InspectorDrawer`, `SkeletonTable`, `SkeletonCards`, `useConsole` (`routeTab`, `setRouteTab`, `inspectId`, `setInspectId`).
- Produces:
  - `lib/logExport.ts`:
    - `export function formatLogsPlain(rows: readonly LogEntry[], labelOf: (e: LogEntry) => string): string`
    - `export function formatLogsJson(rows: readonly LogEntry[]): string`
    - `export function formatLogsCsv(rows: readonly LogEntry[], labelOf: (e: LogEntry) => string): string` (UTF-8 BOM `\uFEFF`, `CRLF`, RFC 4180 quoting, formula-injection escaping for leading `=`, `+`, `-`, `@`, `\t`, `\r`, explicit `Asia/Shanghai` timestamp column)
    - `export function triggerTextDownload(filename: string, content: string, mime: string): void`
  - `lib/auditTime.ts`:
    - `export type AuditTimePreset = 'all' | 'today' | '7d' | '30d'`
    - `export function computeAuditRange(preset: AuditTimePreset, nowMs: number): { fromSec: number | null; label: string }` (explicit `Asia/Shanghai` start–end date string, e.g. `2026-12-13 至 2026-12-19，含今天共 7 天`).

- [ ] **Step 1: Write failing tests in `frontend/tests/views-behavior.mjs`**

Test:
1. `formatLogsCsv` prefixes `\uFEFF`, uses `\r\n`, quotes embedded commas/quotes/newlines per RFC 4180, and neutralizes `=cmd()`, `+1`, `-2`, `@SUM` with leading `'` (Review Focus #2).
2. `computeAuditRange('7d', Date.parse('2026-12-19T02:00:00Z'))` computes `Asia/Shanghai` range `2026-12-13 至 2026-12-19，含今天共 7 天`.
3. Structural/behavior checks across the 5 views:
   - `ProxiesView.tsx`: uses `Pagination`, `sortRows`/`cycleSort`, `InspectorDrawer` (`inspectId`), `stopPropagation` on row `Switch` and action buttons (Review Focus #3), centered `<Modal size="md" isForm` with `Checkbox` (not `Switch`) for form initial enabled and `inputMode="numeric"`/`"decimal"`.
   - `LogsView.tsx`: uses `Pagination`, buffers incoming SSE logs into `pendingLogs` when `page > 1 || scrolledAwayRef.current` (Review Focus #4), and wires `Dropdown` export using `logExport.ts`.
   - `AuditView.tsx`: uses `Pagination` (no `loadMore` button), `AuditTimePreset` with explicit date range label.
   - `SettingsView.tsx`: uses `PageTabBar` synced to `routeTab`/`setRouteTab`, removes `status.active_version` duplicate display, and confirms Master config save via centered `Modal`.
   - `AccountView.tsx`: replaces password-form `Switch` with `Checkbox`, uses centered `Modal` for revoking other sessions and signing out, adds `enterKeyHint`/`inputMode`.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /Users/wunk/code/veilink/frontend && node --test tests/views-behavior.mjs`
Expected: FAIL.

- [ ] **Step 3: Implement `lib/logExport.ts`, `lib/auditTime.ts`, and refactor `ProxiesView`, `LogsView`, `AuditView`, `SettingsView`, `AccountView`**

- Implement `frontend/src/lib/logExport.ts` with BOM + CRLF + RFC 4180 + formula escaping.
- Implement `frontend/src/lib/auditTime.ts` with `AuditTimePreset` and `computeAuditRange` locked to `Asia/Shanghai`.
- Refactor `frontend/src/views/ProxiesView.tsx`:
  - Add Gateway `Select` filter alongside 3-state `Segmented` (`all/on/off`) and fixed-width search box.
  - Add 3-state column sorting (`name`, `status`, `listen_port`, `traffic`) + `Pagination` (default `20`), sticky header, `.sticky-col-end` action column.
  - Keep instant row `Switch` (wrapped with `stopPropagation`, triggers immediate PUT + 6s Undo `Snackbar`); row click opens symmetric read-only `InspectorDrawer` / mobile `BottomSheet` (`?inspect=<id>`, `↑/↓` stepping) showing server/client status reasons, tunnel/endpoint metadata, listen→target route, pool/mux/bandwidth, up/down bytes, and quick Edit/Toggle/Delete actions.
  - Ensure editor renders via centered `<Modal size="md" isForm dirty={isDirty}>` with `Checkbox` for initial enabled state and `inputMode="numeric"`/`"decimal"` on ports and bandwidth.
- Refactor `frontend/src/views/LogsView.tsx`:
  - Add `Pagination` (default `20`, `[10, 20, 50, 100]`) + fixed-column Grid rows (`148px 64px 152px minmax(0, 1fr)`).
  - Buffer incoming silent SSE fetches into `pendingLogs` whenever `page > 1 || scrolledAwayRef.current`; show floating pill `"有 N 条新日志 · 跳至最新"` that flushes `pendingLogs`, jumps to Page 1, and scrolls `.log-viewport` to top.
  - Add `#page-header-slot` Export `Dropdown` (`.log` / `.json` / `.csv`) using `logExport.ts`.
  - Replace loading `EmptyState` with `<SkeletonTable />`.
- Refactor `frontend/src/views/AuditView.tsx`:
  - Add quick time-range `Segmented` (`all | today | 7d | 30d`) with explicit computed `Asia/Shanghai` date span notice.
  - Replace `loadMore` with unified `Pagination` (default `20`) and fixed-column Grid rows.
- Refactor `frontend/src/views/SettingsView.tsx`:
  - Use `PageTabBar` (`service | appearance`) synced via `routeTab`/`setRouteTab` (`?tab=`).
  - Remove duplicate runtime version card (keep only Master listen config under `service` and theme/language under `appearance`; version lives solely on `/about`).
  - Guard saving Master listen/scheme changes with a centered confirmation `Modal` explaining restart requirement.
- Refactor `frontend/src/views/AccountView.tsx`:
  - Replace `Switch` inside the Change Password form with `Checkbox`.
  - Upgrade "注销其它会话" from `Popconfirm` to centered confirmation `Modal` (§4.3 high-impact action).
  - Add `inputMode="email"` and `enterKeyHint="next"`/`"done"`.

- [ ] **Step 4: Run tests and TypeScript check**

Run: `cd /Users/wunk/code/veilink/frontend && npm test && npm run typecheck`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add frontend/src/lib/logExport.ts frontend/src/lib/auditTime.ts frontend/src/views/ProxiesView.tsx frontend/src/views/LogsView.tsx frontend/src/views/AuditView.tsx frontend/src/views/SettingsView.tsx frontend/src/views/AccountView.tsx frontend/tests/views-behavior.mjs
git commit -m "feat(web): redesign Proxies, Logs, Audit, Settings, and Account views with unified pagination, sorting, and inspector"
```

---

### Task 9: Full Build, Backend Sync & Mandatory §14 Real-Browser Multi-Resolution Audit

**Files:**
- Build output synced via `backend/build.rs`: `backend/internal/webui/dist/index.html`
- Any layout/interaction fixes uncovered during live Chrome audit.

**Interfaces:**
- Consumes: built `frontend/dist` embedded into `backend/target/debug/veilink` (or release binary).
- Produces: verified zero-error, zero-overflow, full-interaction evidence across all §14 required resolutions, themes, and locales.

- [ ] **Step 1: Run full frontend & backend test suites and build**

Run:
```bash
cd /Users/wunk/code/veilink/frontend && npm test && npm run build
cd /Users/wunk/code/veilink/backend && cargo test && cargo build
```
Expected: All frontend tests pass, `vite build` succeeds with 0 TypeScript errors, all Rust tests (including new `spa_fallback_and_index_no_store_cache_headers`) pass, `backend/target/debug/veilink` builds with embedded web assets.

- [ ] **Step 2: Launch isolated local `veilink master` with realistic seeded data**

Start a temporary `veilink master` on `127.0.0.1:38545` (with temp DB/state under scratch dir), complete `/auth/setup`, seed multiple public gateways (including multi-protocol stack: REALITY+Vision + Hysteria2 + XHTTP), multiple clients (online + offline mode + error state), multiple port mappings (enabled/disabled/multi-protocol), and audit/log entries so every UI state (normal, multi-page, error, offline, empty filter) is testable in real Chrome.

- [ ] **Step 3: Execute mandatory §14 real-browser layout & interaction audit via `browser` subagent**

Verify in live Chrome across the full mandatory resolution matrix:
- Desktop / Ultrawide: `2560×1440`, `1920×1080`, `1440×900`
- Laptop / Compact: `1366×768`, `1280×800`
- Tablet: `1024×768`, `768×1024`
- Mobile: `390×844`, `360×740`
Check on every core route (`/dashboard`, `/servers`, `/clients`, `/proxies`, `/logs`, `/audit`, `/settings`, `/account`, `/about`, plus `/login` in logged-out check):
1. `document.documentElement.scrollWidth <= window.innerWidth` (`0` horizontal overflow).
2. `getBoundingClientRect()` confirms zero clipping, overlap, or misaligned `th`/`td` columns; centered `Modal` editing bounds within `<= 90vh` with safe viewport margins; no right-side editing `Drawer`.
3. Dark & Light themes, plus `de` (long German words) and `ar` (RTL mirroring + LTR IPs/numbers) spot checks.
4. Full interactive walkthrough: navigation `<a href>`, browser Back/Forward (`popstate` + `document.title`), `⌘K` CommandPalette, NotificationCenter, Topology node/edge click linkage (desktop SVG + mobile list/BottomSheet), `PageTabBar`, 3-state column sorting, `Pagination` (page flip + page size + jump), search focus `0px` shift, row `Switch` + Undo `Snackbar`, read-only `InspectorDrawer` (`↑/↓`), centered `NodeEditorModal` & `MappingEditorModal` (validation, backdrop-block, dirty `Esc` guard, submit, save), `LogsView` export download & pending-log pill, `AuditView` time presets, `SettingsView` sub-tab sync, `AboutView` unique version, and `0` Console Errors / PageErrors / unexpected 4xx/5xx.

- [ ] **Step 4: Fix any defects found, re-verify failed viewports/interactions, stop temporary server, and commit**

Re-run `npm test && npm run build && cargo test` after any polish fix, verify `git status` is clean of temp files, and commit final verified assets.

```bash
git add -A frontend/ backend/internal/webui/dist/index.html
git commit -m "chore(web): finalize verified frontend redesign and embedded dist assets"
```
