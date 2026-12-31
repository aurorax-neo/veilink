import { useEffect, useId, useRef, useState, type FormEvent, type KeyboardEvent, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { AlertTriangle, ChevronDown, ChevronUp, X } from 'lucide-react'
import { isImeComposingEnter, triggerHaptic } from '../../format'
import { InlineAlert, Tooltip } from './Badge'

const FOCUSABLE_SELECTOR =
  'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'

let activeModalLocks = 0
let nextOverlayLayerId = 1
const overlayLayerStack: Array<{ id: number; blocking: boolean; getPanel?: () => HTMLElement | null }> = []

export function acquireModalLock(): () => void {
  if (typeof document === 'undefined') return () => {}
  activeModalLocks += 1
  document.documentElement.dataset.modalOpen = 'true'
  return () => {
    activeModalLocks = Math.max(0, activeModalLocks - 1)
    if (activeModalLocks === 0) {
      delete document.documentElement.dataset.modalOpen
    }
  }
}

export function pushOverlayLayer(
  blocking = false,
  getPanel?: () => HTMLElement | null,
): { id: number; release: () => void } {
  const id = nextOverlayLayerId++
  overlayLayerStack.push({ id, blocking, getPanel })
  return {
    id,
    release: () => {
      const idx = overlayLayerStack.findIndex((item) => item.id === id)
      if (idx !== -1) overlayLayerStack.splice(idx, 1)
    },
  }
}

function focusFallbackOverlayPanel(opener: HTMLElement | null) {
  if (overlayLayerStack.length > 0) {
    const topPanel = overlayLayerStack[overlayLayerStack.length - 1]?.getPanel?.() || null
    if (opener?.isConnected && (!topPanel || topPanel.contains(opener))) {
      opener.focus({ preventScroll: true })
    } else if (topPanel?.isConnected) {
      topPanel.focus({ preventScroll: true })
    }
    return
  }
  if (opener?.isConnected) {
    opener.focus({ preventScroll: true })
  }
}

export function isTopOverlayLayer(id: number): boolean {
  return overlayLayerStack.length === 0 || overlayLayerStack[overlayLayerStack.length - 1]?.id === id
}

export function hasBlockingOverlay(): boolean {
  return overlayLayerStack.some((item) => item.blocking)
}

export function trapTabWithinContainer(e: globalThis.KeyboardEvent, container: HTMLElement | null) {
  const active = document.activeElement as HTMLElement | null
  // Do not hijack Tab when focus is inside an active portaled Select/Dropdown/Popconfirm
  if (active && active.closest('.select-popover, .dropdown-menu, .popconfirm-card')) {
    return
  }
  const focusables = getFocusableElements(container)
  if (focusables.length === 0) {
    e.preventDefault()
    return
  }
  const first = focusables[0]
  const last = focusables[focusables.length - 1]
  if (e.shiftKey) {
    if (!active || active === first || !container?.contains(active)) {
      e.preventDefault()
      last.focus()
    }
  } else if (!active || active === last || !container?.contains(active)) {
    e.preventDefault()
    first.focus()
  }
}

function getFocusableElements(container: HTMLElement | null): HTMLElement[] {
  if (!container) return []
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (el) => el.offsetParent !== null || el === document.activeElement,
  )
}

function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false
  const tag = target.tagName
  return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || target.isContentEditable
}

/* ============================================================================
   1. Modal — Centered viewport overlay (480 / 680 / min(92vw, 880px))
      - Tab/Shift+Tab focus trap + opener focus restore
      - data-modal-open scroll lock + pulse-pause
      - Form modals block backdrop click and guard dirty Esc dismissal
   ============================================================================ */
export function Modal({
  open,
  onClose,
  title,
  kicker,
  size = 'md',
  isForm = false,
  dirty = false,
  danger = false,
  saveLabel = '保存',
  cancelLabel = '取消',
  hideFooter = false,
  hideSave = false,
  disabled = false,
  onSubmit,
  onError,
  children,
}: {
  open: boolean
  onClose: () => void
  title: string
  kicker?: string
  size?: 'sm' | 'md' | 'lg'
  isForm?: boolean
  dirty?: boolean
  danger?: boolean
  saveLabel?: string
  cancelLabel?: string
  hideFooter?: boolean
  hideSave?: boolean
  disabled?: boolean
  onSubmit?: () => Promise<boolean> | boolean
  onError?: (msg: string) => void
  children: ReactNode
}) {
  const titleId = useId()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [confirmDiscard, setConfirmDiscard] = useState(false)
  const panelRef = useRef<HTMLDivElement>(null)
  const errorAnchorRef = useRef<HTMLDivElement>(null)
  const openerRef = useRef<HTMLElement | null>(null)
  const composingRef = useRef(false)
  const compEndRef = useRef(0)
  const onCloseRef = useRef(onClose)
  const dirtyRef = useRef(dirty)
  const isFormRef = useRef(isForm)
  const busyRef = useRef(busy)
  onCloseRef.current = onClose
  dirtyRef.current = dirty
  isFormRef.current = isForm
  busyRef.current = busy

  const requestClose = () => {
    if (busyRef.current) return
    if (isFormRef.current && dirtyRef.current) {
      setConfirmDiscard(true)
      return
    }
    onCloseRef.current()
  }

  useEffect(() => {
    if (!open) {
      setError('')
      setBusy(false)
      setConfirmDiscard(false)
      return
    }
    openerRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null
    const releaseLock = acquireModalLock()
    const layer = pushOverlayLayer(isFormRef.current, () => panelRef.current)

    // Focus panel for immediate keyboard accessibility without hijacking mobile keyboards
    const rafId = window.requestAnimationFrame(() => {
      if (isTopOverlayLayer(layer.id) && panelRef.current && !panelRef.current.contains(document.activeElement)) {
        panelRef.current.focus({ preventScroll: true })
      }
    })

    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.defaultPrevented) return
      if (!isTopOverlayLayer(layer.id)) return
      if (e.key === 'Escape' && !busyRef.current) {
        e.preventDefault()
        if (isFormRef.current && dirtyRef.current) {
          setConfirmDiscard((curr) => !curr)
        } else {
          onCloseRef.current()
        }
        return
      }
      if (e.key === 'Tab') {
        trapTabWithinContainer(e, panelRef.current)
      }
    }

    window.addEventListener('keydown', onKey)
    return () => {
      window.cancelAnimationFrame(rafId)
      window.removeEventListener('keydown', onKey)
      layer.release()
      releaseLock()
      focusFallbackOverlayPanel(openerRef.current)
    }
  }, [open])

  useEffect(() => {
    if (!error) return
    const id = window.requestAnimationFrame(() => {
      errorAnchorRef.current?.scrollIntoView?.({ behavior: 'smooth', block: 'nearest' })
    })
    return () => window.cancelAnimationFrame(id)
  }, [error])

  if (!open) return null

  const handleFormSubmit = async (e: FormEvent) => {
    e.preventDefault()
    if (!onSubmit || busy || disabled || hideSave) return
    if (composingRef.current || (compEndRef.current > 0 && Date.now() - compEndRef.current < 500)) return
    setBusy(true)
    setError('')
    setConfirmDiscard(false)
    try {
      const shouldClose = await onSubmit()
      if (shouldClose) {
        setBusy(false)
        onClose()
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : '操作失败'
      setError(msg)
      onError?.(msg)
    } finally {
      setBusy(false)
    }
  }

  const handleKeyDown = (e: KeyboardEvent) => {
    if (composingRef.current || isImeComposingEnter(e.nativeEvent, compEndRef.current)) {
      e.preventDefault()
    }
  }

  return createPortal(
    <div
      className="overlay-backdrop"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !isForm && !busy) onClose()
      }}
    >
      <div
        ref={panelRef}
        tabIndex={-1}
        className={`modal-panel modal-${size}`}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
      >
        <form
          noValidate
          onSubmit={handleFormSubmit}
          onCompositionStart={() => { composingRef.current = true }}
          onCompositionEnd={() => {
            composingRef.current = false
            compEndRef.current = Date.now()
          }}
          onKeyDown={handleKeyDown}
          style={{ display: 'flex', flexDirection: 'column', flex: '1 1 auto', minHeight: 0, width: '100%', overflow: 'hidden' }}
        >
          <header className="overlay-head">
            <div style={{ minWidth: 0 }}>
              {kicker && <p className="overlay-kicker">{kicker}</p>}
              <h2 id={titleId}>{title}</h2>
            </div>
            <button type="button" className="icon-btn" aria-label="关闭" disabled={busy} onClick={requestClose}>
              <X size={16} />
            </button>
          </header>

          <div className="overlay-body">
            <fieldset disabled={busy} style={{ border: 0, margin: 0, padding: 0, display: 'flex', flexDirection: 'column', flexShrink: 0, gap: 16, minWidth: 0 }}>
              {children}
            </fieldset>
            <div ref={errorAnchorRef}>
              <InlineAlert message={error} />
            </div>
          </div>

          {!hideFooter && (
            <footer className={`overlay-foot ${hideSave ? 'single-action' : 'elastic-bar'}`}>
              <button
                type="button"
                className={`btn ${hideSave ? 'primary-action' : 'aux-action'}`}
                disabled={busy}
                onClick={requestClose}
              >
                {hideSave ? '关闭' : cancelLabel}
              </button>
              {!hideSave && (
                <button
                  type="submit"
                  className={`btn ${danger ? 'btn-danger-solid' : 'btn-primary'} primary-action ${busy ? 'is-loading' : ''}`.trim()}
                  disabled={busy || disabled}
                >
                  {busy ? '处理中…' : saveLabel}
                </button>
              )}
            </footer>
          )}
        </form>
      </div>
      <ConfirmModal
        open={confirmDiscard}
        onClose={() => setConfirmDiscard(false)}
        title="放弃未保存的更改？"
        description="当前表单有未保存的更改，关闭后本次修改将不会生效。"
        cancelLabel="继续编辑"
        confirmLabel="放弃更改"
        danger
        onConfirm={() => {
          setConfirmDiscard(false)
          onClose()
        }}
      />
    </div>,
    document.body,
  )
}

/* ============================================================================
   2. DetailModal — Centered Read-Only Detail / Inspection Modal
      - Strictly centered viewport modal (NO side slide-over drawers)
      - Tab focus trap, opener focus restore, data-modal-open scroll lock
      - Supports ↑/↓ keyboard stepping, backdrop click & Esc / Back dismissal
   ============================================================================ */
export function DetailModal({
  open,
  onClose,
  title,
  kicker,
  size = 'md',
  resetScrollKey,
  headerActions,
  footer,
  onStep,
  canStepPrev = true,
  canStepNext = true,
  children,
}: {
  open: boolean
  onClose: () => void
  title: string
  kicker?: string
  size?: 'sm' | 'md' | 'lg'
  resetScrollKey?: string
  headerActions?: ReactNode
  footer?: ReactNode
  onStep?: (delta: -1 | 1) => void
  canStepPrev?: boolean
  canStepNext?: boolean
  children: ReactNode
}) {
  const titleId = useId()
  const bodyRef = useRef<HTMLDivElement>(null)
  const panelRef = useRef<HTMLDivElement>(null)
  const openerRef = useRef<HTMLElement | null>(null)
  const onCloseRef = useRef(onClose)
  const onStepRef = useRef(onStep)
  onCloseRef.current = onClose
  onStepRef.current = onStep

  useEffect(() => {
    if (bodyRef.current) {
      bodyRef.current.scrollTop = 0
    }
  }, [resetScrollKey])

  useEffect(() => {
    if (!open) return
    openerRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null
    const releaseLock = acquireModalLock()
    const layer = pushOverlayLayer(false, () => panelRef.current)

    const rafId = window.requestAnimationFrame(() => {
      if (isTopOverlayLayer(layer.id) && panelRef.current && !panelRef.current.contains(document.activeElement)) {
        panelRef.current.focus({ preventScroll: true })
      }
    })

    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.defaultPrevented) return
      if (!isTopOverlayLayer(layer.id)) return
      if (e.key === 'Escape') {
        e.preventDefault()
        onCloseRef.current()
        return
      }
      if (e.key === 'Tab') {
        trapTabWithinContainer(e, panelRef.current)
        return
      }
      if (!onStepRef.current || isEditableTarget(e.target)) return
      if (e.key === 'ArrowUp') {
        e.preventDefault()
        onStepRef.current(-1)
      } else if (e.key === 'ArrowDown') {
        e.preventDefault()
        onStepRef.current(1)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => {
      window.cancelAnimationFrame(rafId)
      window.removeEventListener('keydown', onKey)
      layer.release()
      releaseLock()
      focusFallbackOverlayPanel(openerRef.current)
    }
  }, [open])

  if (!open) return null

  return createPortal(
    <div
      className="overlay-backdrop"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose()
      }}
    >
      <div
        ref={panelRef}
        tabIndex={-1}
        className={`modal-panel modal-${size}`}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
      >
        <header className="overlay-head">
          <div style={{ minWidth: 0 }}>
            {kicker && <p className="overlay-kicker">{kicker}</p>}
            <h2 id={titleId} style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{title}</h2>
          </div>
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 4, flexShrink: 0 }}>
            {onStep && (
              <>
                <Tooltip content="上一条（↑）">
                  <button
                    type="button"
                    className="icon-btn icon-btn-compact"
                    aria-label="上一条（↑）"
                    disabled={!canStepPrev}
                    onClick={() => onStep(-1)}
                  >
                    <ChevronUp size={15} />
                  </button>
                </Tooltip>
                <Tooltip content="下一条（↓）">
                  <button
                    type="button"
                    className="icon-btn icon-btn-compact"
                    aria-label="下一条（↓）"
                    disabled={!canStepNext}
                    onClick={() => onStep(1)}
                  >
                    <ChevronDown size={15} />
                  </button>
                </Tooltip>
              </>
            )}
            {headerActions}
            <button type="button" className="icon-btn" aria-label="关闭" onClick={onClose}>
              <X size={16} />
            </button>
          </div>
        </header>

        <div ref={bodyRef} className="overlay-body">
          {children}
        </div>

        {footer && <footer className="overlay-foot detail-modal-foot">{footer}</footer>}
      </div>
    </div>,
    document.body,
  )
}

/* ============================================================================
   2.5 ConfirmModal — Stacked Centered Secondary Action Confirmation
       - Replaces all inline discard/draft banners & Popconfirm bubbles
       - Renders above active Modal (z-index 1680) and intercepts Esc in capture
         phase with stopImmediatePropagation so underlying Modal stays open
   ============================================================================ */
export function ConfirmModal({
  open,
  onClose,
  onCancel,
  onConfirm,
  title,
  description,
  kicker,
  confirmLabel,
  cancelLabel = '取消',
  danger = false,
  closeOnBackdrop = false,
}: {
  open: boolean
  onClose: () => void
  onCancel?: () => void
  onConfirm: () => Promise<void> | void
  title: string
  description?: ReactNode
  kicker?: string
  confirmLabel: string
  cancelLabel?: string
  danger?: boolean
  closeOnBackdrop?: boolean
}) {
  const titleId = useId()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const panelRef = useRef<HTMLDivElement>(null)
  const openerRef = useRef<HTMLElement | null>(null)
  const onCloseRef = useRef(onClose)
  const busyRef = useRef(busy)
  onCloseRef.current = onClose
  busyRef.current = busy

  useEffect(() => {
    if (!open) {
      setBusy(false)
      setError('')
      return
    }
    openerRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null
    const releaseLock = acquireModalLock()
    const layer = pushOverlayLayer(true, () => panelRef.current)
    const rafId = window.requestAnimationFrame(() => {
      if (isTopOverlayLayer(layer.id) && panelRef.current && !panelRef.current.contains(document.activeElement)) {
        panelRef.current.focus({ preventScroll: true })
      }
    })
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (!isTopOverlayLayer(layer.id)) return
      if (e.key === 'Escape') {
        e.preventDefault()
        e.stopPropagation()
        e.stopImmediatePropagation()
        if (!busyRef.current) onCloseRef.current()
        return
      }
      if (e.key === 'Tab') {
        trapTabWithinContainer(e, panelRef.current)
      }
    }
    window.addEventListener('keydown', onKey, true)
    return () => {
      window.cancelAnimationFrame(rafId)
      window.removeEventListener('keydown', onKey, true)
      layer.release()
      releaseLock()
      focusFallbackOverlayPanel(openerRef.current)
    }
  }, [open])

  if (!open) return null

  const handleConfirm = async () => {
    if (busy) return
    triggerHaptic(danger ? 16 : 10)
    setBusy(true)
    setError('')
    try {
      await onConfirm()
      setBusy(false)
    } catch (err) {
      setError(err instanceof Error ? err.message : '操作失败')
      setBusy(false)
    }
  }

  return createPortal(
    <div
      className="overlay-backdrop is-confirm-layer"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && closeOnBackdrop && !danger && !busy) onClose()
      }}
    >
      <div
        ref={panelRef}
        tabIndex={-1}
        className="modal-panel modal-sm"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
      >
        <header className="overlay-head">
          <div style={{ minWidth: 0 }}>
            {kicker && <p className={`overlay-kicker ${danger ? 'is-danger' : ''}`.trim()}>{kicker}</p>}
            <h2 id={titleId}>{title}</h2>
          </div>
          <button type="button" className="icon-btn" aria-label="关闭" disabled={busy} onClick={onClose}>
            <X size={16} />
          </button>
        </header>

        {(description || error) && (
          <div className="overlay-body">
            {description && (
              <p style={{ margin: 0, fontSize: 'var(--fs-body)', color: 'var(--text-secondary)', lineHeight: 1.6 }}>
                {description}
              </p>
            )}
            <InlineAlert message={error} />
          </div>
        )}

        <footer className="overlay-foot elastic-bar">
          <button type="button" className="btn aux-action" disabled={busy} onClick={() => (onCancel ?? onClose)()}>
            {cancelLabel}
          </button>
          <button
            type="button"
            className={`btn ${danger ? 'btn-danger-solid' : 'btn-primary'} primary-action ${busy ? 'is-loading' : ''}`.trim()}
            disabled={busy}
            onClick={() => void handleConfirm()}
          >
            {busy ? '处理中…' : confirmLabel}
          </button>
        </footer>
      </div>
    </div>,
    document.body,
  )
}

/* ============================================================================
   3. AlertDialog — Irreversible destructive ops (blocks Esc & backdrop click)
   ============================================================================ */
export function AlertDialog({
  open,
  onClose,
  title,
  lossSummary,
  description,
  confirmLabel,
  cancelLabel = '保留当前状态',
  onConfirm,
}: {
  open: boolean
  onClose: () => void
  title: string
  lossSummary: string
  description?: ReactNode
  confirmLabel: string
  cancelLabel?: string
  onConfirm: () => Promise<void> | void
}) {
  const titleId = useId()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const panelRef = useRef<HTMLDivElement>(null)
  const openerRef = useRef<HTMLElement | null>(null)

  useEffect(() => {
    if (!open) {
      setBusy(false)
      setError('')
      return
    }
    openerRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null
    const releaseLock = acquireModalLock()
    const layer = pushOverlayLayer(true, () => panelRef.current)
    const rafId = window.requestAnimationFrame(() => {
      if (isTopOverlayLayer(layer.id) && panelRef.current && !panelRef.current.contains(document.activeElement)) {
        panelRef.current.focus({ preventScroll: true })
      }
    })
    const blockEsc = (e: globalThis.KeyboardEvent) => {
      if (!isTopOverlayLayer(layer.id)) return
      if (e.key === 'Escape') {
        e.preventDefault()
        e.stopPropagation()
      }
    }
    const onTab = (e: globalThis.KeyboardEvent) => {
      if (e.defaultPrevented || !isTopOverlayLayer(layer.id)) return
      if (e.key === 'Tab') {
        trapTabWithinContainer(e, panelRef.current)
      }
    }
    window.addEventListener('keydown', blockEsc, true)
    window.addEventListener('keydown', onTab)
    return () => {
      window.cancelAnimationFrame(rafId)
      window.removeEventListener('keydown', blockEsc, true)
      window.removeEventListener('keydown', onTab)
      layer.release()
      releaseLock()
      focusFallbackOverlayPanel(openerRef.current)
    }
  }, [open])

  if (!open) return null

  const handleConfirm = async () => {
    if (busy) return
    triggerHaptic(18)
    setBusy(true)
    setError('')
    try {
      await onConfirm()
      setBusy(false)
      onClose()
    } catch (err) {
      setError(err instanceof Error ? err.message : '操作失败')
      setBusy(false)
    }
  }

  return createPortal(
    <div className="overlay-backdrop">
      <div
        ref={panelRef}
        tabIndex={-1}
        className="modal-panel modal-sm"
        role="alertdialog"
        aria-modal="true"
        aria-labelledby={titleId}
      >
        <header className="overlay-head">
          <div>
            <p className="overlay-kicker is-danger">
              <span className="inline-icon" style={{ marginInlineEnd: 4 }}>
                <AlertTriangle size={12} />
              </span>
              不可逆高危操作
            </p>
            <h2 id={titleId}>{title}</h2>
          </div>
        </header>

        <div className="overlay-body">
          <div className="page-banner-alert tone-bad" style={{ padding: '10px 12px' }}>
            <span style={{ fontWeight: 'var(--fw-medium)' }}>{lossSummary}</span>
          </div>
          {description && <p style={{ fontSize: 'var(--fs-body)', color: 'var(--text-secondary)' }}>{description}</p>}
          <InlineAlert message={error} />
        </div>

        <footer className="overlay-foot elastic-bar">
          <button type="button" className="btn aux-action" disabled={busy} onClick={onClose}>
            {cancelLabel}
          </button>
          <button type="button" className="btn btn-danger-solid primary-action" disabled={busy} onClick={handleConfirm}>
            {busy ? '正在执行…' : confirmLabel}
          </button>
        </footer>
      </div>
    </div>,
    document.body,
  )
}

/* ============================================================================
   4. Popconfirm — Anchored low-risk quick confirmation
   ============================================================================ */
export function Popconfirm({
  title,
  confirmLabel,
  cancelLabel = '保留当前',
  danger = false,
  onConfirm,
  children,
}: {
  title: string
  confirmLabel: string
  cancelLabel?: string
  danger?: boolean
  onConfirm: () => Promise<void> | void
  children: (toggle: () => void, open: boolean) => ReactNode
}) {
  const [open, setOpen] = useState(false)
  const [pos, setPos] = useState<{ top: number; left: number; openUp: boolean } | null>(null)
  const [busy, setBusy] = useState(false)
  const wrapRef = useRef<HTMLDivElement>(null)
  const cardRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!open) {
      setPos(null)
      return
    }
    const updatePos = () => {
      const rect = wrapRef.current?.getBoundingClientRect()
      if (!rect) return
      const width = 268
      const openUp = window.innerHeight - rect.bottom < 160
      const top = openUp ? rect.top - 8 : rect.bottom + 8
      const left = Math.min(window.innerWidth - width - 12, Math.max(12, rect.right - width))
      setPos({ top, left, openUp })
    }
    updatePos()
    const onDocDown = (e: MouseEvent) => {
      const target = e.target as Node
      if (wrapRef.current?.contains(target) || cardRef.current?.contains(target)) return
      setOpen(false)
    }
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault()
        e.stopPropagation()
        e.stopImmediatePropagation()
        setOpen(false)
      }
    }
    document.addEventListener('mousedown', onDocDown)
    window.addEventListener('keydown', onKey, true)
    window.addEventListener('resize', updatePos)
    window.addEventListener('scroll', updatePos, true)
    return () => {
      document.removeEventListener('mousedown', onDocDown)
      window.removeEventListener('keydown', onKey, true)
      window.removeEventListener('resize', updatePos)
      window.removeEventListener('scroll', updatePos, true)
    }
  }, [open])

  const run = async () => {
    if (busy) return
    setBusy(true)
    try {
      await onConfirm()
      setOpen(false)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div ref={wrapRef} className="popconfirm-wrap">
      {children(() => setOpen((v) => !v), open)}
      {open &&
        pos &&
        createPortal(
          <div
            ref={cardRef}
            className="popconfirm-card"
            style={{
              position: 'fixed',
              inset: 'auto',
              top: pos.top,
              left: pos.left,
              transform: pos.openUp ? 'translateY(-100%)' : undefined,
            }}
            role="dialog"
            aria-label={title}
          >
            <p style={{ fontSize: 'var(--fs-body)', fontWeight: 'var(--fw-medium)' }}>{title}</p>
            <div className="popconfirm-actions">
              <button type="button" className="btn btn-sm btn-ghost" disabled={busy} onClick={() => setOpen(false)}>
                {cancelLabel}
              </button>
              <button
                type="button"
                className={`btn btn-sm ${danger ? 'btn-danger-solid' : 'btn-primary'}`}
                disabled={busy}
                onClick={run}
              >
                {busy ? '处理中…' : confirmLabel}
              </button>
            </div>
          </div>,
          document.body,
        )}
    </div>
  )
}

/* ============================================================================
   5. ActionSheet (Mobile) — Separated Cancel + red danger options
   ============================================================================ */
export interface ActionSheetOption {
  label: string
  icon?: ReactNode
  danger?: boolean
  disabled?: boolean
  onSelect: () => void
}

export function ActionSheet({
  open,
  title,
  options,
  cancelLabel = '取消',
  onClose,
}: {
  open: boolean
  title?: string
  options: ActionSheetOption[]
  cancelLabel?: string
  onClose: () => void
}) {
  const sheetRef = useRef<HTMLDivElement>(null)
  const openerRef = useRef<HTMLElement | null>(null)
  const onCloseRef = useRef(onClose)
  onCloseRef.current = onClose

  useEffect(() => {
    if (!open) return
    openerRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null
    const releaseLock = acquireModalLock()
    const layer = pushOverlayLayer(false, () => sheetRef.current)
    const rafId = window.requestAnimationFrame(() => {
      if (isTopOverlayLayer(layer.id) && sheetRef.current && !sheetRef.current.contains(document.activeElement)) {
        sheetRef.current.focus({ preventScroll: true })
      }
    })
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.defaultPrevented) return
      if (!isTopOverlayLayer(layer.id)) return
      if (e.key === 'Escape') {
        e.preventDefault()
        onCloseRef.current()
      } else if (e.key === 'Tab') {
        trapTabWithinContainer(e, sheetRef.current)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => {
      window.cancelAnimationFrame(rafId)
      window.removeEventListener('keydown', onKey)
      layer.release()
      releaseLock()
      focusFallbackOverlayPanel(openerRef.current)
    }
  }, [open])

  if (!open) return null
  return createPortal(
    <div
      className="overlay-backdrop is-action-sheet"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose()
      }}
    >
      <div ref={sheetRef} tabIndex={-1} className="action-sheet" role="dialog" aria-modal="true" aria-label={title || '操作菜单'}>
        <div className="action-sheet-group">
          {title && <div className="action-sheet-title">{title}</div>}
          {options.map((opt) => (
            <button
              key={opt.label}
              type="button"
              className={`action-sheet-btn ${opt.danger ? 'is-danger' : ''}`}
              disabled={opt.disabled}
              onClick={() => {
                triggerHaptic(12)
                onClose()
                opt.onSelect()
              }}
            >
              {opt.icon}
              <span>{opt.label}</span>
            </button>
          ))}
        </div>
        <div className="action-sheet-group">
          <button type="button" className="action-sheet-btn" onClick={onClose}>
            {cancelLabel}
          </button>
        </div>
      </div>
    </div>,
    document.body,
  )
}
