import { useEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { ArrowLeft, ArrowRight, Check } from 'lucide-react'
import { acquireModalLock, isTopOverlayLayer, pushOverlayLayer, trapTabWithinContainer } from './Overlays'

export interface TourStep {
  selector: string
  title: string
  description: string
}

function findVisibleTargetRect(selector: string): DOMRect | null {
  if (typeof document === 'undefined' || typeof window === 'undefined') return null
  const nodes = Array.from(document.querySelectorAll<HTMLElement>(selector))
  for (const el of nodes) {
    if (window.getComputedStyle(el).visibility === 'hidden' || window.getComputedStyle(el).display === 'none') {
      continue
    }
    const r = el.getBoundingClientRect()
    if (r.width <= 0 || r.height <= 0 || r.right <= 0 || r.left >= window.innerWidth) {
      continue
    }
    return r
  }
  return null
}

export function Tour({
  open,
  steps,
  onClose,
}: {
  open: boolean
  steps: TourStep[]
  onClose: () => void
}) {
  const [index, setIndex] = useState(0)
  const [rect, setRect] = useState<DOMRect | null>(null)
  const cardRef = useRef<HTMLDivElement>(null)
  const openerRef = useRef<HTMLElement | null>(null)
  const onCloseRef = useRef(onClose)
  onCloseRef.current = onClose
  const stepsRef = useRef(steps)
  stepsRef.current = steps

  useEffect(() => {
    if (!open) {
      setIndex(0)
      return
    }
    openerRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null
    const releaseLock = acquireModalLock()
    const layer = pushOverlayLayer(false, () => cardRef.current)
    const rafId = window.requestAnimationFrame(() => {
      if (isTopOverlayLayer(layer.id) && cardRef.current && !cardRef.current.contains(document.activeElement)) {
        cardRef.current.focus({ preventScroll: true })
      }
    })
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.defaultPrevented || !isTopOverlayLayer(layer.id)) return
      if (e.key === 'Escape') {
        e.preventDefault()
        onCloseRef.current()
      } else if (e.key === 'Tab') {
        trapTabWithinContainer(e, cardRef.current)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => {
      window.cancelAnimationFrame(rafId)
      window.removeEventListener('keydown', onKey)
      layer.release()
      releaseLock()
      if (openerRef.current?.isConnected) {
        openerRef.current.focus({ preventScroll: true })
      }
    }
  }, [open])

  useEffect(() => {
    if (!open) return
    const update = () => {
      const step = stepsRef.current[index]
      if (!step) return
      setRect(findVisibleTargetRect(step.selector))
    }
    update()
    window.addEventListener('resize', update)
    window.addEventListener('scroll', update, true)
    return () => {
      window.removeEventListener('resize', update)
      window.removeEventListener('scroll', update, true)
    }
  }, [open, index])

  if (!open || !steps[index]) return null
  const current = steps[index]
  const isLast = index === steps.length - 1
  const isRtl = typeof document !== 'undefined' && document.documentElement.dir === 'rtl'
  const isTallSidebar = Boolean(rect && rect.height > window.innerHeight * 0.6)

  const cardTop = !rect
    ? Math.max(16, window.innerHeight / 2 - 90)
    : isTallSidebar
      ? Math.min(window.innerHeight - 210, 68)
      : Math.min(
          window.innerHeight - 210,
          Math.max(16, rect.bottom + 14 > window.innerHeight - 200 ? rect.top - 190 : rect.bottom + 14),
        )
  const cardLeft = !rect
    ? Math.max(12, window.innerWidth / 2 - 170)
    : isTallSidebar
      ? isRtl
        ? Math.max(12, rect.left - 354)
        : Math.min(window.innerWidth - 356, Math.max(12, rect.right + 14))
      : Math.min(window.innerWidth - 356, Math.max(12, rect.left))

  return createPortal(
    <div className="tour-spotlight-layer" role="dialog" aria-modal="true" aria-label={current.title}>
      {rect && (
        <div
          className="tour-highlight-ring"
          style={{
            top: rect.top - 4,
            left: rect.left - 4,
            width: rect.width + 8,
            height: rect.height + 8,
          }}
        />
      )}
      <div ref={cardRef} tabIndex={-1} className="tour-card" style={{ top: cardTop, left: cardLeft }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <span className="badge badge-accent tabular">
            {index + 1} / {steps.length}
          </span>
          <button type="button" className="btn btn-sm btn-ghost" onClick={onClose}>
            跳过
          </button>
        </div>
        <h3 style={{ fontSize: 'var(--fs-body)' }}>{current.title}</h3>
        <p style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-secondary)' }}>{current.description}</p>
        <div className="action-group-end" style={{ width: '100%', marginBlockStart: 6 }}>
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            disabled={index === 0}
            onClick={() => setIndex((i) => Math.max(0, i - 1))}
          >
            <ArrowLeft size={14} className="rtl-flip" />
            <span>上一步</span>
          </button>
          <button
            type="button"
            className="btn btn-sm btn-primary"
            onClick={() => {
              if (isLast) onClose()
              else setIndex((i) => i + 1)
            }}
          >
            <span>{isLast ? '完成导览' : '下一步'}</span>
            {isLast ? <Check size={14} /> : <ArrowRight size={14} className="rtl-flip" />}
          </button>
        </div>
      </div>
    </div>,
    document.body,
  )
}
