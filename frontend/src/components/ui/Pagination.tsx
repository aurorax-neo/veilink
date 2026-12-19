import { useEffect, useMemo, useState, type RefObject } from 'react'
import { ArrowDown, ArrowUp, ArrowUpDown, ChevronLeft, ChevronRight } from 'lucide-react'
import { useConsole } from '../../context/ConsoleContext'
import type { SortDir } from '../../lib/tableSort'
import { Select } from './Controls'

export const PAGE_SIZE_OPTIONS = [10, 20, 50, 100] as const
export type PageSizeOption = (typeof PAGE_SIZE_OPTIONS)[number]

export interface PaginationProps {
  total: number
  page: number
  pageSize: number
  onPageChange: (nextPage: number) => void
  onPageSizeChange: (nextSize: number) => void
  scrollTargetRef?: RefObject<HTMLElement | null>
  compact?: boolean
}

function buildPageRange(current: number, totalPages: number): Array<number | 'ellipsis'> {
  if (totalPages <= 7) {
    return Array.from({ length: totalPages }, (_, i) => i + 1)
  }
  const items: Array<number | 'ellipsis'> = [1]
  const start = Math.max(2, current - 1)
  const end = Math.min(totalPages - 1, current + 1)
  if (start > 2) items.push('ellipsis')
  for (let p = start; p <= end; p++) items.push(p)
  if (end < totalPages - 1) items.push('ellipsis')
  items.push(totalPages)
  return items
}

export function Pagination({
  total,
  page,
  pageSize,
  onPageChange,
  onPageSizeChange,
  scrollTargetRef,
  compact = false,
}: PaginationProps) {
  const { dict } = useConsole()
  const totalPages = Math.max(1, Math.ceil(total / Math.max(1, pageSize)))
  const safePage = Math.min(Math.max(1, page), totalPages)
  const [jumpInput, setJumpInput] = useState(String(safePage))

  useEffect(() => {
    setJumpInput(String(safePage))
  }, [safePage])

  const sizeOptions = useMemo(
    () =>
      PAGE_SIZE_OPTIONS.map((sz) => ({
        value: String(sz),
        label: `${sz} ${dict.pagination.perPage}`,
      })),
    [dict.pagination.perPage],
  )

  const pageItems = useMemo(() => buildPageRange(safePage, totalPages), [safePage, totalPages])

  const goTo = (next: number) => {
    const clamped = Math.min(Math.max(1, Math.floor(next)), totalPages)
    if (clamped !== safePage) {
      onPageChange(clamped)
      const target = scrollTargetRef?.current || document.getElementById('main')
      if (target) {
        target.scrollTo({ top: 0, behavior: 'smooth' })
      }
    } else {
      setJumpInput(String(safePage))
    }
  }

  const commitJump = () => {
    const parsed = Number.parseInt(jumpInput.replace(/[^\d]/g, ''), 10)
    if (Number.isFinite(parsed) && parsed >= 1) {
      goTo(parsed)
    } else {
      setJumpInput(String(safePage))
    }
  }

  const preventMultiClickSelect = (e: React.MouseEvent) => {
    if (e.detail > 1) e.preventDefault()
  }

  if (total === 0) return null

  return (
    <nav className="pagination-bar" aria-label={dict.pagination.page}>
      <div className="pagination-group">
        <span className="tabular">{dict.pagination.total.replace('{n}', String(total))}</span>
        <div className="pagination-size-select" style={{ width: 108 }}>
          <Select
            value={String(pageSize)}
            options={sizeOptions}
            searchable={false}
            ariaLabel={dict.pagination.perPage}
            onChange={(val) => {
              const nextSize = Number(val)
              if (Number.isFinite(nextSize) && nextSize > 0) {
                onPageSizeChange(nextSize)
              }
            }}
          />
        </div>
      </div>

      <div className="pagination-group">
        <button
          type="button"
          className="pagination-btn"
          aria-label={dict.pagination.prev}
          disabled={safePage <= 1}
          onMouseDown={preventMultiClickSelect}
          onClick={() => goTo(safePage - 1)}
        >
          <ChevronLeft size={14} className="rtl-flip" />
        </button>

        {pageItems.map((item, idx) =>
          item === 'ellipsis' ? (
            <span key={`e-${idx}`} style={{ padding: '0 4px', color: 'var(--text-muted)' }}>
              …
            </span>
          ) : (
            <button
              key={item}
              type="button"
              className="pagination-btn"
              aria-current={item === safePage ? 'page' : undefined}
              onMouseDown={preventMultiClickSelect}
              onClick={() => goTo(item)}
            >
              {item}
            </button>
          ),
        )}

        <button
          type="button"
          className="pagination-btn"
          aria-label={dict.pagination.next}
          disabled={safePage >= totalPages}
          onMouseDown={preventMultiClickSelect}
          onClick={() => goTo(safePage + 1)}
        >
          <ChevronRight size={14} className="rtl-flip" />
        </button>

        {!compact && totalPages > 1 && (
          <label className="pagination-group" style={{ marginInlineStart: 6 }}>
            <span>{dict.pagination.jumpTo}</span>
            <input
              type="text"
              inputMode="numeric"
              pattern="[0-9]*"
              className="pagination-jump tabular ltr-force"
              aria-label={dict.pagination.jumpTo}
              value={jumpInput}
              onChange={(e) => setJumpInput(e.target.value.replace(/[^\d]/g, ''))}
              onBlur={commitJump}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault()
                  commitJump()
                }
              }}
            />
            <span>{dict.pagination.page}</span>
          </label>
        )}
      </div>
    </nav>
  )
}

export function SortHeaderButton({
  label,
  activeDir,
  onClick,
}: {
  label: string
  activeDir: SortDir
  onClick: () => void
}) {
  return (
    <button
      type="button"
      className="th-sort-btn"
      data-active={activeDir ? 'true' : 'false'}
      onMouseDown={(e) => {
        if (e.detail > 1) e.preventDefault()
      }}
      onClick={onClick}
    >
      <span>{label}</span>
      {activeDir === 'asc' ? (
        <ArrowUp size={13} />
      ) : activeDir === 'desc' ? (
        <ArrowDown size={13} />
      ) : (
        <ArrowUpDown size={12} style={{ opacity: 0.45 }} />
      )}
    </button>
  )
}
