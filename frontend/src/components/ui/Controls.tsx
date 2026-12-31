import { useEffect, useId, useLayoutEffect, useRef, useState, type CSSProperties, type KeyboardEvent as ReactKeyboardEvent, type MouseEvent as ReactMouseEvent, type PointerEvent, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { Check, ChevronDown, Copy, Eye, EyeOff, Minus, PanelRightOpen, Search, X } from 'lucide-react'
import { copyText, triggerHaptic } from '../../format'

export interface OptionItem<T extends string = string> {
  value: T
  label: string
  disabled?: boolean
}

export interface PageTabItem<T extends string = string> {
  value: T
  label: string
  count?: number
  disabled?: boolean
}

function preventMultiClickSelect(e: ReactMouseEvent) {
  if (e.detail > 1) e.preventDefault()
}

function isClippedByScrollParent(el: HTMLElement | null): boolean {
  if (!el || typeof window === 'undefined') return false
  const rect = el.getBoundingClientRect()
  let cur = el.parentElement
  while (cur && cur !== document.body && cur !== document.documentElement) {
    const cs = window.getComputedStyle(cur)
    if (/(auto|scroll|hidden)/.test(`${cs.overflow}${cs.overflowY}`)) {
      const pr = cur.getBoundingClientRect()
      if (rect.bottom < pr.top + 4 || rect.top > pr.bottom - 4) return true
    }
    cur = cur.parentElement
  }
  return false
}

/* ============================================================================
   PageHeaderActions — Zero-CLS Portal into #page-header-slot via useLayoutEffect
   ============================================================================ */
export function PageHeaderActions({ children }: { children: ReactNode }) {
  const [slot, setSlot] = useState<HTMLElement | null>(() =>
    typeof document !== 'undefined' ? document.getElementById('page-header-slot') : null,
  )
  useLayoutEffect(() => {
    if (!slot && typeof document !== 'undefined') {
      const target = document.getElementById('page-header-slot')
      if (target) setSlot(target)
    }
  }, [slot])
  if (!slot) return null
  return createPortal(children, slot)
}

/* ============================================================================
   PageTabBar — Underline tabs for page-level views or 5+ status segments
   ============================================================================ */
export function PageTabBar<T extends string>({
  value,
  options,
  onChange,
  ariaLabel,
}: {
  value: T
  options: readonly PageTabItem<T>[]
  onChange: (next: T) => void
  ariaLabel: string
}) {
  return (
    <div className="page-tab-bar" role="tablist" aria-label={ariaLabel}>
      {options.map((opt) => (
        <button
          key={opt.value}
          type="button"
          role="tab"
          className="page-tab-btn"
          aria-selected={value === opt.value}
          disabled={opt.disabled}
          onMouseDown={preventMultiClickSelect}
          onClick={() => {
            triggerHaptic(8)
            onChange(opt.value)
          }}
        >
          <span>{opt.label}</span>
          {typeof opt.count === 'number' && <span className="page-tab-count">{opt.count}</span>}
        </button>
      ))}
    </div>
  )
}

/* ============================================================================
   Segmented Control — Strictly for 2–4 mutually exclusive options
   ============================================================================ */
export function Segmented<T extends string>({
  value,
  options,
  onChange,
  ariaLabel,
  disabled = false,
}: {
  value: T
  options: readonly OptionItem<T>[]
  onChange: (next: T) => void
  ariaLabel: string
  disabled?: boolean
}) {
  return (
    <div className="segmented" role="group" aria-label={ariaLabel}>
      {options.map((opt) => (
        <button
          key={opt.value}
          type="button"
          className="segmented-btn"
          aria-pressed={value === opt.value}
          disabled={disabled || opt.disabled}
          onMouseDown={preventMultiClickSelect}
          onClick={() => {
            triggerHaptic(8)
            onChange(opt.value)
          }}
        >
          {opt.label}
        </button>
      ))}
    </div>
  )
}

/* ============================================================================
   Switch — Immediate-effect boolean toggle (NEVER inside save-button forms)
   ============================================================================ */
export function Switch({
  checked,
  onChange,
  label,
  ariaLabel,
  disabled = false,
}: {
  checked: boolean
  onChange: (next: boolean) => void
  label: string
  ariaLabel?: string
  disabled?: boolean
}) {
  return (
    <label className="switch-row" style={{ opacity: disabled ? 0.5 : 1 }}>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={ariaLabel || label || undefined}
        disabled={disabled}
        className="switch-track"
        data-checked={checked ? 'true' : 'false'}
        onClick={() => {
          triggerHaptic(10)
          onChange(!checked)
        }}
      >
        <span className="switch-thumb" />
      </button>
      {label && <span style={{ fontSize: 'var(--fs-body)', color: 'var(--text-primary)' }}>{label}</span>}
    </label>
  )
}

/* ============================================================================
   SearchInput — Toolbar search input with explicit Clear (×) & Esc-to-clear
   ============================================================================ */
export function SearchInput({
  value,
  onChange,
  placeholder,
  ariaLabel,
  className = 'toolbar-search',
  style,
}: {
  value: string
  onChange: (next: string) => void
  placeholder?: string
  ariaLabel: string
  className?: string
  style?: CSSProperties
}) {
  const inputRef = useRef<HTMLInputElement>(null)
  return (
    <div className={className} style={style}>
      <Search size={15} className="toolbar-search-icon" />
      <input
        ref={inputRef}
        type="search"
        value={value}
        aria-label={ariaLabel}
        placeholder={placeholder}
        style={value ? { paddingInlineEnd: 34 } : undefined}
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === 'Escape' && value.length > 0) {
            e.preventDefault()
            e.stopPropagation()
            onChange('')
          }
        }}
      />
      {value.length > 0 && (
        <button
          type="button"
          className="icon-btn icon-btn-inline toolbar-search-clear"
          aria-label="清空搜索"
          onClick={() => {
            onChange('')
            inputRef.current?.focus()
          }}
        >
          <X size={14} />
        </button>
      )}
    </div>
  )
}

/* ============================================================================
   Checkbox — Form-bound boolean & multi-select (supports indeterminate)
   ============================================================================ */
export function Checkbox({
  checked,
  indeterminate = false,
  onChange,
  label,
  disabled = false,
  id,
}: {
  checked: boolean
  indeterminate?: boolean
  onChange: (next: boolean) => void
  label: ReactNode
  disabled?: boolean
  id?: string
}) {
  const autoId = useId()
  const inputId = id || autoId
  const inputRef = useRef<HTMLInputElement>(null)

  useEffect(() => {
    if (inputRef.current) {
      inputRef.current.indeterminate = Boolean(indeterminate)
    }
  }, [indeterminate])

  const state = indeterminate ? 'indeterminate' : checked ? 'checked' : 'unchecked'

  return (
    <label
      htmlFor={inputId}
      className={`checkbox-row ${disabled ? 'is-disabled' : ''}`.trim()}
      onMouseDown={preventMultiClickSelect}
    >
      <input
        ref={inputRef}
        id={inputId}
        type="checkbox"
        className="checkbox-native"
        checked={checked}
        disabled={disabled}
        onChange={(e) => {
          triggerHaptic(8)
          onChange(e.target.checked)
        }}
      />
      <span className="checkbox-box" data-state={state} aria-hidden="true">
        {indeterminate ? <Minus size={12} strokeWidth={2.6} /> : checked ? <Check size={12} strokeWidth={2.6} /> : null}
      </span>
      <span>{label}</span>
    </label>
  )
}

/* ============================================================================
   Select — Visible input border, >8 options auto-search, full keyboard nav
   ============================================================================ */
export function Select<T extends string>({
  id,
  value,
  options,
  onChange,
  placeholder = '请选择',
  searchPlaceholder = '搜索选项…',
  disabled = false,
  searchable,
  ariaLabel,
}: {
  id?: string
  value: T
  options: readonly OptionItem<T>[]
  onChange: (next: T) => void
  placeholder?: string
  searchPlaceholder?: string
  disabled?: boolean
  searchable?: boolean
  ariaLabel?: string
}) {
  const [open, setOpen] = useState(false)
  const [pos, setPos] = useState<{ top: number; left: number; width: number; openUp: boolean; listMaxHeight: number } | null>(null)
  const [query, setQuery] = useState('')
  const [activeIndex, setActiveIndex] = useState(-1)
  const rootRef = useRef<HTMLDivElement>(null)
  const triggerRef = useRef<HTMLButtonElement>(null)
  const popRef = useRef<HTMLDivElement>(null)
  const listRef = useRef<HTMLDivElement>(null)
  const autoSearch = searchable ?? options.length > 8

  const selected = options.find((opt) => opt.value === value)
  const filtered = query.trim()
    ? options.filter((opt) => opt.label.toLowerCase().includes(query.trim().toLowerCase()))
    : options

  const findNextEnabled = (start: number, step: 1 | -1): number => {
    if (filtered.length === 0) return -1
    let idx = start
    for (let i = 0; i < filtered.length; i++) {
      idx = (idx + step + filtered.length) % filtered.length
      if (!filtered[idx]?.disabled) return idx
    }
    return -1
  }

  const findFirstEnabled = (): number => filtered.findIndex((o) => !o.disabled)
  const findLastEnabled = (): number => {
    for (let i = filtered.length - 1; i >= 0; i--) {
      if (!filtered[i]?.disabled) return i
    }
    return -1
  }

  useEffect(() => {
    if (!open) {
      setQuery('')
      setPos(null)
      setActiveIndex(-1)
      return
    }
    const selIdx = filtered.findIndex((o) => o.value === value && !o.disabled)
    setActiveIndex(selIdx >= 0 ? selIdx : findFirstEnabled())
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, query])

  useEffect(() => {
    if (!open || activeIndex < 0 || !listRef.current) return
    const item = listRef.current.children[activeIndex] as HTMLElement | undefined
    item?.scrollIntoView?.({ block: 'nearest' })
  }, [open, activeIndex])

  useEffect(() => {
    if (!open) return
    const updatePos = (evt?: Event) => {
      if (evt && popRef.current && evt.target instanceof Node && popRef.current.contains(evt.target)) {
        return
      }
      if (isClippedByScrollParent(rootRef.current)) {
        setOpen(false)
        return
      }
      const rect = rootRef.current?.getBoundingClientRect()
      if (!rect) return
      const vw = window.innerWidth
      const vh = window.innerHeight
      const popWidth = Math.min(Math.max(rect.width, 180), Math.max(180, vw - 24))
      const spaceBelow = vh - rect.bottom - 14
      const spaceAbove = rect.top - 14
      const openUp = spaceBelow < 230 && spaceAbove > spaceBelow
      const avail = Math.max(80, openUp ? spaceAbove : spaceBelow)
      const chromeH = autoSearch ? (vw <= 768 ? 64 : 54) : 14
      const listMaxHeight = Math.min(264, Math.max(48, Math.floor(avail - chromeH)))
      const top = openUp ? rect.top - 6 : rect.bottom + 6
      const isRtl = document.documentElement.dir === 'rtl'
      const rawLeft = isRtl ? rect.right - popWidth : rect.left
      const left = Math.min(vw - popWidth - 12, Math.max(12, rawLeft))
      setPos({ top, left, width: popWidth, openUp, listMaxHeight })
    }
    updatePos()
    const onDocDown = (e: MouseEvent) => {
      const target = e.target as Node
      if (rootRef.current?.contains(target) || popRef.current?.contains(target)) return
      setOpen(false)
    }
    const onCapEsc = (e: globalThis.KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault()
        e.stopPropagation()
        e.stopImmediatePropagation()
        setOpen(false)
        triggerRef.current?.focus()
      }
    }
    document.addEventListener('mousedown', onDocDown)
    window.addEventListener('keydown', onCapEsc, true)
    window.addEventListener('resize', updatePos)
    window.addEventListener('scroll', updatePos, true)
    return () => {
      document.removeEventListener('mousedown', onDocDown)
      window.removeEventListener('keydown', onCapEsc, true)
      window.removeEventListener('resize', updatePos)
      window.removeEventListener('scroll', updatePos, true)
    }
  }, [open, autoSearch])

  const commitActive = () => {
    const item = filtered[activeIndex]
    if (item && !item.disabled) {
      onChange(item.value)
      setOpen(false)
      triggerRef.current?.focus()
    }
  }

  const handleNavKeyDown = (e: ReactKeyboardEvent) => {
    if (e.key === 'Escape') {
      if (!open) return
      e.preventDefault()
      e.stopPropagation()
      e.nativeEvent.stopImmediatePropagation?.()
      setOpen(false)
      triggerRef.current?.focus()
      return
    }
    if (!open) {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Enter' || e.key === ' ') {
        e.preventDefault()
        setOpen(true)
      }
      return
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      setActiveIndex((cur) => findNextEnabled(cur < 0 ? -1 : cur, 1))
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      setActiveIndex((cur) => findNextEnabled(cur < 0 ? 0 : cur, -1))
    } else if (e.key === 'Home') {
      e.preventDefault()
      setActiveIndex(findFirstEnabled())
    } else if (e.key === 'End') {
      e.preventDefault()
      setActiveIndex(findLastEnabled())
    } else if (e.key === 'Enter') {
      e.preventDefault()
      commitActive()
    }
  }

  return (
    <div ref={rootRef} className="select-root">
      <button
        ref={triggerRef}
        id={id}
        type="button"
        className="select-trigger"
        disabled={disabled}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label={ariaLabel}
        onKeyDown={handleNavKeyDown}
        onClick={() => setOpen((v) => !v)}
      >
        <span className="select-trigger-text" style={{ color: selected ? 'var(--text-primary)' : 'var(--text-muted)' }}>
          {selected ? selected.label : placeholder}
        </span>
        <ChevronDown size={15} style={{ flexShrink: 0, color: 'var(--text-muted)' }} />
      </button>

      {open &&
        pos &&
        createPortal(
          <div
            ref={popRef}
            className="select-popover"
            onKeyDown={handleNavKeyDown}
            style={{
              position: 'fixed',
              inset: 'auto',
              top: pos.top,
              left: pos.left,
              width: pos.width,
              minWidth: pos.width,
              transform: pos.openUp ? 'translateY(-100%)' : undefined,
            }}
          >
            {autoSearch && (
              <div style={{ position: 'relative' }}>
                <Search
                  size={13}
                  style={{ position: 'absolute', insetInlineStart: 10, insetBlockStart: 10, color: 'var(--text-muted)', pointerEvents: 'none' }}
                />
                <input
                  type="search"
                  className="select-search"
                  style={{ paddingInlineStart: 30 }}
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder={searchPlaceholder}
                  autoFocus
                />
              </div>
            )}
            <div
              ref={listRef}
              className="select-list"
              role="listbox"
              aria-label={ariaLabel || placeholder}
              style={{ maxHeight: pos.listMaxHeight }}
            >
              {filtered.length === 0 ? (
                <div style={{ padding: '12px 10px', fontSize: 'var(--fs-caption)', color: 'var(--text-muted)', textAlign: 'center' }}>
                  无匹配项
                </div>
              ) : (
                filtered.map((opt, idx) => (
                  <button
                    key={opt.value}
                    type="button"
                    role="option"
                    className={`select-option ${idx === activeIndex ? 'is-active' : ''}`.trim()}
                    disabled={opt.disabled}
                    aria-selected={opt.value === value}
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => {
                      onChange(opt.value)
                      setOpen(false)
                      triggerRef.current?.focus()
                    }}
                  >
                    <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{opt.label}</span>
                    {opt.value === value && <Check size={14} style={{ flexShrink: 0 }} />}
                  </button>
                ))
              )}
            </div>
          </div>,
          document.body,
        )}
    </div>
  )
}

/* ============================================================================
   Dropdown — Portal-rendered command menu with keyboard navigation
   ============================================================================ */
export interface DropdownItem {
  id: string
  label: string
  icon?: ReactNode
  danger?: boolean
  disabled?: boolean
  separatorBefore?: boolean
  onSelect: () => void
}

export function Dropdown({
  trigger,
  items,
  align = 'end',
  menuLabel = '操作菜单',
}: {
  trigger: (open: boolean, toggle: () => void) => ReactNode
  items: DropdownItem[]
  align?: 'start' | 'end'
  menuLabel?: string
}) {
  const [open, setOpen] = useState(false)
  const [pos, setPos] = useState<{ top: number; left: number; openUp: boolean; maxHeight: number } | null>(null)
  const [activeIndex, setActiveIndex] = useState(-1)
  const rootRef = useRef<HTMLDivElement>(null)
  const menuRef = useRef<HTMLDivElement>(null)
  const itemsRef = useRef(items)
  const activeIndexRef = useRef(activeIndex)
  itemsRef.current = items
  activeIndexRef.current = activeIndex

  const findNext = (start: number, step: 1 | -1): number => {
    const list = itemsRef.current
    if (list.length === 0) return -1
    let idx = start
    for (let i = 0; i < list.length; i++) {
      idx = (idx + step + list.length) % list.length
      if (!list[idx]?.disabled) return idx
    }
    return -1
  }

  useEffect(() => {
    if (!open) {
      setPos(null)
      setActiveIndex(-1)
      return
    }
    setActiveIndex(itemsRef.current.findIndex((item) => !item.disabled))
  }, [open])

  useEffect(() => {
    if (!open) return
    const updatePos = (evt?: Event) => {
      if (evt && menuRef.current && evt.target instanceof Node && menuRef.current.contains(evt.target)) {
        return
      }
      if (isClippedByScrollParent(rootRef.current)) {
        setOpen(false)
        return
      }
      const rect = rootRef.current?.getBoundingClientRect()
      if (!rect) return
      const estW = Math.min(220, window.innerWidth - 24)
      const isRtl = document.documentElement.dir === 'rtl'
      const alignRight = isRtl ? align === 'start' : align === 'end'
      const spaceBelow = window.innerHeight - rect.bottom - 14
      const spaceAbove = rect.top - 14
      const openUp = spaceBelow < 200 && spaceAbove > spaceBelow
      const avail = Math.max(80, openUp ? spaceAbove : spaceBelow)
      const maxHeight = Math.min(320, Math.floor(avail))
      const top = openUp ? rect.top - 6 : rect.bottom + 6
      const rawLeft = alignRight ? rect.right - estW : rect.left
      const left = Math.min(window.innerWidth - estW - 12, Math.max(12, rawLeft))
      setPos({ top, left, openUp, maxHeight })
    }
    updatePos()
    const onDocDown = (e: MouseEvent) => {
      const target = e.target as Node
      if (rootRef.current?.contains(target) || menuRef.current?.contains(target)) return
      setOpen(false)
    }
    const onKey = (e: KeyboardEvent) => {
      const list = itemsRef.current
      if (e.key === 'Escape') {
        e.preventDefault()
        e.stopPropagation()
        e.stopImmediatePropagation()
        setOpen(false)
        const triggerBtn = rootRef.current?.querySelector('button')
        triggerBtn?.focus()
      } else if (e.key === 'ArrowDown') {
        e.preventDefault()
        setActiveIndex((cur) => findNext(cur < 0 ? -1 : cur, 1))
      } else if (e.key === 'ArrowUp') {
        e.preventDefault()
        setActiveIndex((cur) => findNext(cur < 0 ? 0 : cur, -1))
      } else if (e.key === 'Home') {
        e.preventDefault()
        setActiveIndex(list.findIndex((i) => !i.disabled))
      } else if (e.key === 'End') {
        e.preventDefault()
        for (let i = list.length - 1; i >= 0; i--) {
          if (!list[i]?.disabled) {
            setActiveIndex(i)
            break
          }
        }
      } else if (e.key === 'Enter' && activeIndexRef.current >= 0) {
        const chosen = list[activeIndexRef.current]
        if (chosen && !chosen.disabled) {
          e.preventDefault()
          triggerHaptic(10)
          setOpen(false)
          chosen.onSelect()
        }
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
  }, [open, align])

  return (
    <div ref={rootRef} className="dropdown-root">
      {trigger(open, () => setOpen((v) => !v))}
      {open &&
        pos &&
        createPortal(
          <div
            ref={menuRef}
            className="dropdown-menu"
            style={{
              position: 'fixed',
              inset: 'auto',
              top: pos.top,
              left: pos.left,
              minWidth: 188,
              maxWidth: 'min(280px, calc(100vw - 24px))',
              maxHeight: pos.maxHeight,
              overflowY: 'auto',
              overscrollBehaviorY: 'contain',
              transform: pos.openUp ? 'translateY(-100%)' : undefined,
            }}
            role="menu"
            aria-label={menuLabel}
          >
            {items.map((item, idx) => (
              <div key={item.id}>
                {item.separatorBefore && <div className="dropdown-sep" role="separator" />}
                <button
                  type="button"
                  role="menuitem"
                  className={`dropdown-item ${item.danger ? 'is-danger' : ''} ${idx === activeIndex ? 'is-active' : ''}`.trim()}
                  disabled={item.disabled}
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={() => {
                    triggerHaptic(10)
                    setOpen(false)
                    item.onSelect()
                  }}
                >
                  {item.icon}
                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{item.label}</span>
                </button>
              </div>
            ))}
          </div>,
          document.body,
        )}
    </div>
  )
}

/* ============================================================================
   Collapsible — Pure CSS Grid 0fr -> 1fr
   ============================================================================ */
export function Collapsible({
  title,
  badge,
  defaultOpen = false,
  children,
}: {
  title: string
  badge?: ReactNode
  defaultOpen?: boolean
  children: ReactNode
}) {
  const [open, setOpen] = useState(defaultOpen)
  return (
    <div className="collapsible-card">
      <button
        type="button"
        className="collapsible-trigger"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
      >
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
          <span>{title}</span>
          {badge}
        </span>
        <ChevronDown size={16} className="collapsible-chevron" data-open={open ? 'true' : 'false'} />
      </button>
      <div className="collapsible" data-open={open ? 'true' : 'false'}>
        <div className="collapsible-inner">
          <div className="collapsible-content">{children}</div>
        </div>
      </div>
    </div>
  )
}

/* ============================================================================
   SecretField — Masked input/textarea + bounce copy (2.5s auto-fade)
   ============================================================================ */
export function SecretField({
  id,
  label,
  value,
  onChange,
  multiline = false,
  required = false,
  readonly = false,
  actions,
}: {
  id?: string
  label: string
  value: string
  onChange: (next: string) => void
  multiline?: boolean
  required?: boolean
  readonly?: boolean
  actions?: ReactNode
}) {
  const autoId = useId()
  const fieldId = id || autoId
  const [revealed, setRevealed] = useState(false)
  const [copied, setCopied] = useState(false)
  const [copyFailed, setCopyFailed] = useState(false)
  const timerRef = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)

  useEffect(() => {
    if (!value) setRevealed(false)
  }, [value])

  useEffect(() => () => { if (timerRef.current) clearTimeout(timerRef.current) }, [])

  const doCopy = async () => {
    try {
      await copyText(value)
      triggerHaptic(12)
      setCopied(true)
      setCopyFailed(false)
      if (timerRef.current) clearTimeout(timerRef.current)
      timerRef.current = setTimeout(() => {
        setCopied(false)
      }, 2200)
    } catch {
      setCopyFailed(true)
      if (timerRef.current) clearTimeout(timerRef.current)
      timerRef.current = setTimeout(() => {
        setCopyFailed(false)
      }, 2500)
    }
  }

  return (
    <div className="field">
      <div className="field-label" style={{ flexWrap: 'wrap', rowGap: 6 }}>
        <label htmlFor={fieldId} style={{ flexShrink: 0 }}>{label}</label>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', marginInlineStart: 'auto' }}>
          {actions}
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            aria-pressed={revealed}
            onClick={() => setRevealed((v) => !v)}
          >
            {revealed ? <EyeOff size={14} /> : <Eye size={14} />}
            <span>{revealed ? '隐藏' : '显示'}</span>
          </button>
          <button
            type="button"
            className={`btn btn-sm btn-ghost ${copied ? 'copy-bounce' : ''}`}
            disabled={!value}
            onClick={doCopy}
          >
            {copied ? <Check size={14} style={{ color: 'var(--good)' }} /> : <Copy size={14} />}
            <span>{copied ? '已复制' : copyFailed ? '复制失败' : '复制'}</span>
          </button>
        </div>
      </div>

      {multiline && revealed ? (
        <textarea
          id={fieldId}
          className="mono ltr-force"
          rows={3}
          value={value}
          readOnly={readonly}
          required={required}
          spellCheck={false}
          autoComplete="off"
          onChange={(e) => onChange(e.target.value)}
        />
      ) : (
        <input
          id={fieldId}
          className="mono ltr-force"
          type={revealed ? 'text' : 'password'}
          value={value}
          readOnly={readonly || multiline}
          required={required}
          spellCheck={false}
          autoComplete="off"
          onChange={(e) => onChange(e.target.value)}
        />
      )}
      {multiline && !readonly && !revealed && (
        <span className="field-help">点击「显示」后可直接粘贴或编辑私钥 PEM。</span>
      )}
    </div>
  )
}

/* ============================================================================
   SplitPane — Transparent drag shield, Esc restore, 50/50 double-click, 80% collapse
   ============================================================================ */
export function SplitPane({
  start,
  end,
  defaultRatio = 62,
  showEnd = true,
  restoreEndLabel = '展开详情面板',
}: {
  start: ReactNode
  end: ReactNode
  defaultRatio?: number
  showEnd?: boolean
  restoreEndLabel?: string
}) {
  const [ratio, setRatio] = useState(defaultRatio)
  const [collapsed, setCollapsed] = useState<'none' | 'start' | 'end'>('none')
  const [dragging, setDragging] = useState(false)
  const preDragRatioRef = useRef(defaultRatio)
  const containerRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!dragging) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault()
        setRatio(preDragRatioRef.current)
        setCollapsed('none')
        setDragging(false)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [dragging])

  const onDividerDown = (e: PointerEvent<HTMLDivElement>) => {
    e.preventDefault()
    preDragRatioRef.current = ratio
    setDragging(true)
    e.currentTarget.setPointerCapture?.(e.pointerId)
  }

  const onDividerMove = (e: PointerEvent<HTMLDivElement>) => {
    if (!dragging || !containerRef.current) return
    const rect = containerRef.current.getBoundingClientRect()
    const isRtl = document.documentElement.dir === 'rtl'
    const rawPct = isRtl
      ? ((rect.right - e.clientX) / rect.width) * 100
      : ((e.clientX - rect.left) / rect.width) * 100
    if (rawPct > 80) {
      setCollapsed('end')
      return
    }
    if (rawPct < 20) {
      setCollapsed('start')
      return
    }
    setCollapsed('none')
    setRatio(Math.min(80, Math.max(20, rawPct)))
  }

  const onDividerUp = () => {
    if (dragging) setDragging(false)
  }

  if (!showEnd) {
    return <div className="panel">{start}</div>
  }

  return (
    <div ref={containerRef} className="split-pane">
      {dragging && <div className="split-drag-shield" aria-hidden="true" />}

      {collapsed !== 'start' && (
        <div
          className="split-pane-start"
          style={{ width: collapsed === 'end' ? '100%' : `${ratio}%` }}
        >
          {collapsed === 'end' && (
            <div style={{ padding: '8px 14px', display: 'flex', justifyContent: 'flex-end', borderBlockEnd: 'var(--hairline-width) solid var(--line-hairline)' }}>
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                onClick={() => {
                  setCollapsed('none')
                  setRatio(defaultRatio)
                }}
              >
                <PanelRightOpen size={14} />
                <span>{restoreEndLabel}</span>
              </button>
            </div>
          )}
          {start}
        </div>
      )}

      {collapsed === 'none' && (
        <div
          className={`split-divider ${dragging ? 'is-dragging' : ''}`}
          role="separator"
          aria-orientation="vertical"
          aria-label="拖动调整分栏比例（双击重置 50/50，拖动中按 Esc 取消）"
          title="拖动调整宽度 · 双击 50/50 · 按 Esc 恢复 · 拖过 80% 自动收起"
          onPointerDown={onDividerDown}
          onPointerMove={onDividerMove}
          onPointerUp={onDividerUp}
          onPointerCancel={onDividerUp}
          onDoubleClick={() => {
            setRatio(50)
            setCollapsed('none')
          }}
        />
      )}

      {collapsed !== 'end' && (
        <div
          className="split-pane-end"
          style={{ width: collapsed === 'start' ? '100%' : `${100 - ratio}%` }}
        >
          {collapsed === 'start' && (
            <div style={{ padding: '8px 14px', display: 'flex', justifyContent: 'flex-start', borderBlockEnd: 'var(--hairline-width) solid var(--line-hairline)' }}>
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                onClick={() => {
                  setCollapsed('none')
                  setRatio(defaultRatio)
                }}
              >
                <span>恢复列表视图</span>
              </button>
            </div>
          )}
          {end}
        </div>
      )}
    </div>
  )
}
