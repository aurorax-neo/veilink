import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { Search, X } from 'lucide-react'
import { acquireModalLock, isTopOverlayLayer, pushOverlayLayer, trapTabWithinContainer } from './Overlays'

export interface CommandEntry {
  id: string
  group: string
  label: string
  hint?: string
  icon?: ReactNode
  onSelect: () => void
}

export function CommandPalette({
  open,
  onClose,
  commands,
  placeholder = '输入页面、节点、映射或命令…',
}: {
  open: boolean
  onClose: () => void
  commands: CommandEntry[]
  placeholder?: string
}) {
  const [query, setQuery] = useState('')
  const [activeIndex, setActiveIndex] = useState(0)
  const boxRef = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  const listRef = useRef<HTMLDivElement>(null)
  const openerRef = useRef<HTMLElement | null>(null)
  const onCloseRef = useRef(onClose)
  const queryRef = useRef(query)
  const filteredRef = useRef<CommandEntry[]>([])
  const activeIdxRef = useRef(0)
  onCloseRef.current = onClose
  queryRef.current = query

  useEffect(() => {
    if (!open) {
      setQuery('')
      setActiveIndex(0)
    }
  }, [open])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) {
      const byGroup = new Map<string, CommandEntry[]>()
      for (const cmd of commands) {
        const bucket = byGroup.get(cmd.group)
        if (!bucket) byGroup.set(cmd.group, [cmd])
        else if (bucket.length < 8) bucket.push(cmd)
      }
      const balanced: CommandEntry[] = []
      for (const bucket of byGroup.values()) {
        balanced.push(...bucket)
      }
      return balanced.slice(0, 32)
    }
    return commands.filter((c) => `${c.group} ${c.label} ${c.hint || ''}`.toLowerCase().includes(q)).slice(0, 40)
  }, [commands, query])
  filteredRef.current = filtered
  activeIdxRef.current = activeIndex

  useEffect(() => {
    setActiveIndex(0)
  }, [query])

  useEffect(() => {
    if (!open || activeIndex < 0 || !listRef.current) return
    const item = listRef.current.children[activeIndex] as HTMLElement | undefined
    item?.scrollIntoView({ block: 'nearest' })
  }, [open, activeIndex])

  useEffect(() => {
    if (!open) return
    openerRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null
    const releaseLock = acquireModalLock()
    const layer = pushOverlayLayer(false, () => boxRef.current)
    const rafId = window.requestAnimationFrame(() => {
      if (isTopOverlayLayer(layer.id)) {
        inputRef.current?.focus({ preventScroll: true })
      }
    })
    const onKey = (e: KeyboardEvent) => {
      if (e.defaultPrevented || !isTopOverlayLayer(layer.id)) return
      const list = filteredRef.current
      if (e.key === 'Escape') {
        e.preventDefault()
        e.stopPropagation()
        if (queryRef.current.length > 0) { setQuery(''); return }
        onCloseRef.current()
      } else if (e.key === 'Tab') {
        trapTabWithinContainer(e, boxRef.current)
      } else if (e.key === 'ArrowDown') {
        e.preventDefault()
        setActiveIndex((i) => (list.length ? (i + 1) % list.length : 0))
      } else if (e.key === 'ArrowUp') {
        e.preventDefault()
        setActiveIndex((i) => (list.length ? (i - 1 + list.length) % list.length : 0))
      } else if (e.key === 'Enter' && list[activeIdxRef.current] && !e.isComposing) {
        e.preventDefault()
        list[activeIdxRef.current].onSelect()
        onCloseRef.current()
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

  if (!open) return null

  return createPortal(
    <div
      className="overlay-backdrop"
      style={{ alignItems: 'flex-start', paddingTop: '12vh' }}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose()
      }}
    >
      <div ref={boxRef} tabIndex={-1} className="cmdk-box" role="dialog" aria-modal="true" aria-label="快速命令面板">
        <div className="cmdk-input-wrap">
          <Search size={17} style={{ color: 'var(--text-muted)', flexShrink: 0 }} />
          <input
            ref={inputRef}
            type="search"
            className="cmdk-input"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={placeholder}
          />
          {query.length > 0 && (
            <button
              type="button"
              className="icon-btn icon-btn-inline"
              aria-label="清空关键词"
              onClick={() => {
                setQuery('')
                inputRef.current?.focus()
              }}
            >
              <X size={14} />
            </button>
          )}
          <span className="cmdk-kbd">ESC</span>
        </div>
        <div ref={listRef} className="cmdk-results" role="listbox">
          {filtered.length === 0 ? (
            <div style={{ padding: '24px 12px', textAlign: 'center', color: 'var(--text-muted)', fontSize: 'var(--fs-body)' }}>
              没有找到匹配的页面或对象
            </div>
          ) : (
            filtered.map((cmd, idx) => (
              <button
                key={cmd.id}
                type="button"
                role="option"
                aria-selected={idx === activeIndex}
                className="select-option"
                style={{
                  background: idx === activeIndex ? 'var(--surface-3)' : undefined,
                  padding: '8px 12px',
                }}
                onMouseEnter={() => setActiveIndex(idx)}
                onClick={() => {
                  cmd.onSelect()
                  onClose()
                }}
              >
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                  <span style={{ color: 'var(--text-muted)' }}>{cmd.icon}</span>
                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{cmd.label}</span>
                </span>
                <span style={{ fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', flexShrink: 0 }}>
                  {cmd.hint || cmd.group}
                </span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>,
    document.body,
  )
}
