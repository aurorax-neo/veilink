import { useEffect, useMemo, useState } from 'react'
import { Calendar, Check, Copy, FileClock, RotateCcw, Search } from 'lucide-react'
import { useConsole } from '../context/ConsoleContext'
import { actionLabel, actionTone, copyText, formatTime, relativeAge, serverNowMs, triggerHaptic } from '../format'
import { computeAuditRange, type AuditTimePreset } from '../lib/auditTime'
import type { Audit, PageId } from '../types'
import { Badge, EmptyState } from '../components/ui/Badge'
import { PageHeaderActions, SearchInput, Segmented } from '../components/ui/Controls'
import { Pagination } from '../components/ui/Pagination'
import { SkeletonTable } from '../components/ui/Skeleton'

type AuditCategory = 'all' | 'node' | 'mapping'

export function AuditView() {
  const { audit, nodes, mappings, loaded, loading, error, navigate, toast, dict } = useConsole()
  const [category, setCategory] = useState<AuditCategory>(() => {
    try {
      const saved = globalThis.sessionStorage?.getItem('veilink_audit_category') || globalThis.localStorage?.getItem('veilink_audit_category')
      if (saved === 'all' || saved === 'node' || saved === 'mapping') return saved
    } catch { /* ignore */ }
    return 'all'
  })
  const [timePreset, setTimePreset] = useState<AuditTimePreset>('all')
  const [query, setQuery] = useState('')
  const [pageIndex, setPageIndex] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [now, setNow] = useState(() => serverNowMs())
  const [copiedKey, setCopiedKey] = useState('')

  useEffect(() => {
    const timer = window.setInterval(() => setNow(serverNowMs()), 10000)
    return () => window.clearInterval(timer)
  }, [])

  useEffect(() => {
    setPageIndex(1)
  }, [category, timePreset, query, pageSize])

  const renderNow = Math.max(now, serverNowMs())
  const rangeInfo = useMemo(() => computeAuditRange(timePreset, renderNow), [timePreset, renderNow])

  const changeCategory = (next: AuditCategory) => {
    setCategory(next)
    try {
      globalThis.sessionStorage?.setItem('veilink_audit_category', next)
      globalThis.localStorage?.setItem('veilink_audit_category', next)
    } catch { /* ignore */ }
  }

  const counts = useMemo(() => {
    let node = 0
    let mapping = 0
    for (const item of audit) {
      if (item.action.startsWith('node.')) node += 1
      else if (item.action.startsWith('mapping.')) mapping += 1
    }
    return { all: audit.length, node, mapping }
  }, [audit])

  const resolveTarget = (item: Audit): { kind: string; name: string; page: PageId | null } => {
    if (item.action.startsWith('node.')) {
      const n = nodes.find((x) => x.id === item.object)
      if (n) {
        return {
          kind: dict.pages.nodes.title,
          name: n.name,
          page: 'nodes',
        }
      }
      return { kind: dict.pages.nodes.title, name: '', page: null }
    }
    if (item.action.startsWith('mapping.')) {
      const m = mappings.find((x) => x.id === item.object)
      if (m) return { kind: '端口映射', name: m.name, page: 'proxies' }
      return { kind: '端口映射', name: '', page: null }
    }
    return { kind: '控制平面', name: '', page: null }
  }

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase()
    return audit.filter((item) => {
      if (category === 'node' && !item.action.startsWith('node.')) return false
      if (category === 'mapping' && !item.action.startsWith('mapping.')) return false
      if (rangeInfo.fromSec !== null && item.at < rangeInfo.fromSec) return false
      if (!q) return true
      const target = resolveTarget(item)
      return [item.action, actionLabel(item.action), item.object, target.name, target.kind].join(' ').toLowerCase().includes(q)
    })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [audit, category, rangeInfo.fromSec, query, nodes, mappings])

  const totalPages = Math.max(1, Math.ceil(rows.length / pageSize))
  const safePage = Math.min(pageIndex, totalPages)
  const pageRows = useMemo(
    () => rows.slice((safePage - 1) * pageSize, safePage * pageSize),
    [rows, safePage, pageSize],
  )

  const handleCopyId = async (id: string, key: string) => {
    try {
      await copyText(id)
      triggerHaptic(10)
      setCopiedKey(key)
      toast('已复制到剪贴板。', false, 'copy-ok')
      window.setTimeout(() => setCopiedKey((curr) => (curr === key ? '' : curr)), 2500)
    } catch {
      toast('复制失败。', true)
    }
  }

  if (!loaded && loading) return <div className="panel"><SkeletonTable rows={6} cols={3} /></div>
  if (!loaded) return <div className="panel"><EmptyState title="加载失败" description={error} /></div>

  const hasActiveFilters = Boolean(query.trim() || category !== 'all' || timePreset !== 'all')

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      {hasActiveFilters && (
        <PageHeaderActions>
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            onClick={() => {
              setQuery('')
              changeCategory('all')
              setTimePreset('all')
            }}
          >
            <RotateCcw size={13} />
            <span>{dict.common.reset}</span>
          </button>
        </PageHeaderActions>
      )}

      <div className="toolbar">
        <Segmented<AuditCategory>
          ariaLabel="审计分类"
          value={category}
          onChange={changeCategory}
          options={[
            { value: 'all', label: `${dict.audit.catAll} (${counts.all})` },
            { value: 'node', label: `${dict.audit.catNode} (${counts.node})` },
            { value: 'mapping', label: `${dict.audit.catMapping} (${counts.mapping})` },
          ]}
        />

        <Segmented<AuditTimePreset>
          ariaLabel="审计时间区间"
          value={timePreset}
          onChange={setTimePreset}
          options={[
            { value: 'all', label: dict.audit.rangeAll },
            { value: 'today', label: dict.audit.rangeToday },
            { value: '7d', label: dict.audit.rangeLast7 },
            { value: '30d', label: dict.audit.rangeLast30 },
          ]}
        />

        <SearchInput
          value={query}
          onChange={setQuery}
          ariaLabel="搜索审计"
          placeholder={dict.audit.searchPlaceholder}
        />
      </div>

      {rangeInfo.label && (
        <div className="cell-sub" style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
          <Calendar size={13} />
          <span className="tabular">{rangeInfo.label}（Asia/Shanghai）</span>
        </div>
      )}

      <section className="panel">
        <header className="panel-head">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <FileClock size={15} style={{ color: 'var(--accent-strong)' }} />
            <h2>管理写操作时间线</h2>
          </div>
          <span className="cell-sub tabular">
            {rows.length === audit.length ? `共 ${rows.length} 条` : `匹配 ${rows.length} / ${audit.length} 条`}
          </span>
        </header>

        {rows.length === 0 ? (
          audit.length > 0 && hasActiveFilters ? (
            <EmptyState
              icon={<Search size={20} />}
              title="未找到匹配的审计记录"
              description="当前分类、时间区间或搜索关键字下没有符合条件的审计事件。"
              action={
                <button
                  type="button"
                  className="btn btn-sm btn-soft"
                  onClick={() => {
                    setQuery('')
                    changeCategory('all')
                    setTimePreset('all')
                  }}
                >
                  <span>清除筛选</span>
                </button>
              }
            />
          ) : (
            <EmptyState icon={<FileClock size={20} />} title="暂无记录" />
          )
        ) : (
          <>
            <ol className="audit-list">
              {(() => {
                const seen = new Map<string, number>()
                return pageRows.map((item) => {
                  const target = resolveTarget(item)
                  const sig = `${item.at}-${item.action}-${item.object}`
                  const occ = (seen.get(sig) || 0) + 1
                  seen.set(sig, occ)
                  const itemKey = `${sig}#${occ}`
                  return (
                    <li key={itemKey} className="audit-item">
                      <div>
                        <time className="tabular ltr-force" style={{ fontSize: 'var(--fs-caption)', display: 'block' }}>
                          {formatTime(item.at * 1000)}
                        </time>
                        <span className="cell-sub tabular">{relativeAge(item.at, renderNow)}</span>
                      </div>

                      <div className="cell-inline-nowrap" style={{ gap: 6 }}>
                        <Badge text={actionLabel(item.action)} tone={actionTone(item.action)} className="badge-sm" />
                        <Badge text={target.kind} className="badge-sm" />
                      </div>

                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0, width: '100%' }}>
                        {target.name && target.page && (
                          <button
                            type="button"
                            className="btn btn-sm btn-ghost"
                            style={{ minHeight: 28, padding: '0 8px', color: 'var(--accent-strong)' }}
                            onClick={() => navigate(target.page!, { inspect: item.object })}
                          >
                            {target.name}
                          </button>
                        )}
                        {item.object && (
                          <>
                            <code className="cell-sub ltr-force" style={{ fontSize: 'var(--fs-caption)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={item.object}>
                              {item.object}
                            </code>
                            <button
                              type="button"
                              className={`btn btn-sm btn-ghost ${copiedKey === itemKey ? 'copy-bounce' : ''}`}
                              style={{ minHeight: 28, padding: '0 8px', flexShrink: 0 }}
                              onClick={() => void handleCopyId(item.object, itemKey)}
                            >
                              {copiedKey === itemKey ? <Check size={12} style={{ color: 'var(--good)' }} /> : <Copy size={12} />}
                              <span>{copiedKey === itemKey ? dict.common.copied : dict.common.copy}</span>
                            </button>
                          </>
                        )}
                      </div>
                    </li>
                  )
                })
              })()}
            </ol>

            <Pagination
              total={rows.length}
              page={safePage}
              pageSize={pageSize}
              onPageChange={setPageIndex}
              onPageSizeChange={setPageSize}
            />
          </>
        )}
      </section>
    </div>
  )
}
