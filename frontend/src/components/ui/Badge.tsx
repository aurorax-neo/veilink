import { useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { AlertCircle, AlertTriangle, CheckCircle2, Info } from 'lucide-react'
import type { Tone } from '../../format'

export function Badge({
  text,
  tone = 'neutral',
  dot = false,
  pulse = false,
  title,
  className = '',
}: {
  text: string
  tone?: Tone
  dot?: boolean
  pulse?: boolean
  title?: string
  className?: string
}) {
  return (
    <span className={`badge badge-${tone} ${className}`.trim()} title={title}>
      {dot && <span className={`badge-dot ${pulse ? 'badge-dot-pulse' : ''}`.trim()} aria-hidden="true" />}
      <span>{text}</span>
    </span>
  )
}

export function Tooltip({
  content,
  placement = 'vertical',
  wrapClassName = '',
  children,
}: {
  content: string
  placement?: 'vertical' | 'inline-end'
  wrapClassName?: string
  children: ReactNode
}) {
  const [open, setOpen] = useState(false)
  const [pos, setPos] = useState<{ top: number; left: number; transform: string } | null>(null)
  const wrapRef = useRef<HTMLSpanElement>(null)
  const tipRef = useRef<HTMLSpanElement>(null)
  const hoverTimerRef = useRef<number | null>(null)
  const tipId = useId()

  const clearHoverTimer = () => {
    if (hoverTimerRef.current !== null) {
      window.clearTimeout(hoverTimerRef.current)
      hoverTimerRef.current = null
    }
  }

  const hideNow = () => {
    clearHoverTimer()
    setOpen(false)
  }

  useEffect(() => clearHoverTimer, [])

  useLayoutEffect(() => {
    if (!open || !content) {
      setPos(null)
      return
    }
    const update = () => {
      const rect = wrapRef.current?.getBoundingClientRect()
      if (!rect) return
      const vw = window.innerWidth
      const vh = window.innerHeight
      if (placement === 'inline-end') {
        const isRtl = typeof document !== 'undefined' && document.documentElement.dir === 'rtl'
        const midY = Math.min(vh - 20, Math.max(20, rect.top + rect.height / 2))
        if (isRtl) {
          setPos({
            top: midY,
            left: Math.max(12, rect.left - 10),
            transform: 'translate(-100%, -50%)',
          })
        } else {
          setPos({
            top: midY,
            left: Math.min(vw - 12, rect.right + 10),
            transform: 'translate(0, -50%)',
          })
        }
        return
      }
      const placeBelow = rect.top < 56
      const center = rect.left + rect.width / 2
      const measuredHalf = tipRef.current ? tipRef.current.getBoundingClientRect().width / 2 : 0
      const halfEst = Math.min(Math.max(measuredHalf, 140), (vw - 24) / 2)
      const left = Math.min(vw - halfEst - 12, Math.max(halfEst + 12, center))
      const top = placeBelow ? rect.bottom + 8 : rect.top - 8
      setPos({
        top,
        left,
        transform: placeBelow ? 'translate(-50%, 0)' : 'translate(-50%, -100%)',
      })
    }
    update()
    const rafId = window.requestAnimationFrame(update)
    return () => window.cancelAnimationFrame(rafId)
  }, [open, content, placement])

  useEffect(() => {
    if (!open || !content) return
    const dismiss = () => setOpen(false)
    let armed = false
    const timer = window.setTimeout(() => {
      armed = true
    }, 60)
    const onScroll = () => {
      if (armed) dismiss()
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') dismiss()
    }
    window.addEventListener('scroll', onScroll, true)
    window.addEventListener('resize', dismiss)
    window.addEventListener('blur', dismiss)
    window.addEventListener('keydown', onKey)
    return () => {
      window.clearTimeout(timer)
      window.removeEventListener('scroll', onScroll, true)
      window.removeEventListener('resize', dismiss)
      window.removeEventListener('blur', dismiss)
      window.removeEventListener('keydown', onKey)
    }
  }, [open, content])

  if (!content) return <>{children}</>

  return (
    <span
      ref={wrapRef}
      className={`tooltip-wrap ${wrapClassName}`.trim()}
      aria-describedby={open ? tipId : undefined}
      onMouseEnter={() => {
        clearHoverTimer()
        hoverTimerRef.current = window.setTimeout(() => {
          hoverTimerRef.current = null
          setOpen(true)
        }, 350)
      }}
      onMouseLeave={hideNow}
      onMouseDown={hideNow}
      onClick={hideNow}
      onFocus={(e) => {
        if (e.target instanceof HTMLElement && e.target.matches(':focus-visible')) {
          clearHoverTimer()
          setOpen(true)
        }
      }}
      onBlur={hideNow}
    >
      {children}
      {open &&
        pos &&
        typeof document !== 'undefined' &&
        createPortal(
          <span
            ref={tipRef}
            id={tipId}
            role="tooltip"
            className="tooltip-portal"
            style={{
              top: pos.top,
              left: pos.left,
              transform: pos.transform,
            }}
          >
            {content}
          </span>,
          document.body,
        )}
    </span>
  )
}

export function Alert({
  tone = 'warn',
  title,
  children,
  action,
}: {
  tone?: 'warn' | 'bad' | 'info' | 'good'
  title?: string
  children: ReactNode
  action?: ReactNode
}) {
  const Icon = tone === 'bad' ? AlertCircle : tone === 'warn' ? AlertTriangle : tone === 'good' ? CheckCircle2 : Info
  return (
    <div className={`page-banner-alert tone-${tone}`} role={tone === 'bad' ? 'alert' : 'status'}>
      <span className="inline-icon" aria-hidden="true" style={{ marginBlockStart: 2 }}>
        <Icon size={16} />
      </span>
      <div style={{ flex: 1, minWidth: 0 }}>
        {title ? <strong style={{ display: 'block', marginBlockEnd: 2 }}>{title}</strong> : null}
        {children}
      </div>
      {action}
    </div>
  )
}

export function InlineAlert({
  message,
  tone = 'bad',
  id,
}: {
  message?: string | null
  tone?: 'bad' | 'warn'
  id?: string
}) {
  if (!message) return null
  const Icon = tone === 'warn' ? AlertTriangle : AlertCircle
  return (
    <p id={id} className={`inline-alert tone-${tone}`} role="alert">
      <span className="inline-icon" aria-hidden="true" style={{ marginBlockStart: 1 }}>
        <Icon size={14} />
      </span>
      <span>{message}</span>
    </p>
  )
}

export function EmptyState({
  icon,
  title,
  description,
  action,
}: {
  icon?: ReactNode
  title: string
  description?: string
  action?: ReactNode
}) {
  return (
    <div className="empty-state">
      {icon && <div className="empty-state-icon" aria-hidden="true">{icon}</div>}
      <h3>{title}</h3>
      {description && <p style={{ maxWidth: 440, fontSize: 'var(--fs-caption)' }}>{description}</p>}
      {action && <div style={{ marginBlockStart: 8 }}>{action}</div>}
    </div>
  )
}
