import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { ArrowUp, Download, FileJson, FileSpreadsheet, FileText, Pause, Play, RotateCcw, Search, Terminal } from 'lucide-react'
import { api } from '../api'
import { useConsole } from '../context/ConsoleContext'
import { byNameAndId, formatTime, isOfflineNode, logLevelTone, nodeName, serverNowMs } from '../format'
import { formatLogsCsv, formatLogsJson, formatLogsPlain, triggerTextDownload } from '../lib/logExport'
import { askNodes, nodeBaseline, nodeChanged, registerPageRefresh, waitForReports } from '../pageRefresh'
import { stream } from '../stream'
import type { LogEntry } from '../types'
import { Alert, Badge, EmptyState } from '../components/ui/Badge'
import { Dropdown, PageHeaderActions, SearchInput, Segmented, Select } from '../components/ui/Controls'
import { Pagination } from '../components/ui/Pagination'
import { SkeletonTable } from '../components/ui/Skeleton'

type LogSource = 'all' | 'master' | 'node'
type LogLevel = '' | 'INFO' | 'WARN' | 'ERROR'

function logEntryKey(e: LogEntry): string {
  return `${e.at}|${e.source}|${e.node_id || ''}|${e.level}|${e.message}`
}

export function LogsView() {
  const { nodes, reloadNode, streamState, toast, dict } = useConsole()

  const [source, setSource] = useState<LogSource>(() => {
    try {
      const s = globalThis.sessionStorage?.getItem('veilink_logs_source') || globalThis.localStorage?.getItem('veilink_logs_source')
      if (s === 'all' || s === 'master' || s === 'node') return s
    } catch { /* ignore */ }
    return 'all'
  })
  const [nodeId, setNodeId] = useState('')
  const [level, setLevel] = useState<LogLevel>(() => {
    try {
      const l = globalThis.sessionStorage?.getItem('veilink_logs_level') ?? globalThis.localStorage?.getItem('veilink_logs_level')
      if (l === '' || l === 'INFO' || l === 'WARN' || l === 'ERROR') return l
    } catch { /* ignore */ }
    return ''
  })
  const [query, setQuery] = useState('')
  const [logs, setLogs] = useState<LogEntry[]>([])
  const [pendingLogs, setPendingLogs] = useState<LogEntry[] | null>(null)
  const [pendingNewCount, setPendingNewCount] = useState(0)
  const [pageIndex, setPageIndex] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [liveFollow, setLiveFollow] = useState(true)
  const [showJumpLatest, setShowJumpLatest] = useState(false)
  const [freshKeys, setFreshKeys] = useState<Set<string>>(() => new Set())

  const listRef = useRef<HTMLDivElement>(null)
  const seenKeysRef = useRef<Set<string>>(new Set())
  const initializedRef = useRef(false)
  const scrolledAwayRef = useRef(false)
  const liveFollowRef = useRef(liveFollow)
  const pageIndexRef = useRef(pageIndex)
  const reqIdRef = useRef(0)
  const activeRef = useRef(true)
  const nodesRef = useRef(nodes)
  nodesRef.current = nodes
  pageIndexRef.current = pageIndex
  liveFollowRef.current = liveFollow

  const sortedNodes = useMemo(() => [...nodes].sort(byNameAndId), [nodes])

  const sourceLabel = useCallback(
    (entry: LogEntry) => {
      if (entry.source === 'master') return 'Master'
      if (!entry.node_id) return entry.source || '节点'
      const role = nodes.find((n) => n.id === entry.node_id)?.role
      return `${role === 'server' ? 'Server' : role === 'client' ? 'Client' : '节点'} · ${nodeName(nodes, entry.node_id)}`
    },
    [nodes],
  )

  const fetchLogs = useCallback(
    async (opts?: { silent?: boolean }) => {
      const ticket = ++reqIdRef.current
      setError('')
      if (!opts?.silent) setLoading(true)
      try {
        const params = new URLSearchParams()
        if (source !== 'all') params.set('source', source)
        if (source === 'node' && nodeId) params.set('node_id', nodeId)
        if (level) params.set('level', level)
        params.set('limit', '500')
        const res = await api<LogEntry[]>(`/logs?${params.toString()}`)
        if (ticket === reqIdRef.current && activeRef.current) {
          const next = res || []
          const newlyArrived = new Set<string>()
          if (initializedRef.current) {
            for (const e of next) {
              const k = logEntryKey(e)
              if (!seenKeysRef.current.has(k)) newlyArrived.add(k)
            }
          }

          // Buffer incoming silent SSE/polled logs when paused, on Page 2+, or scrolled away from top
          if (initializedRef.current && opts?.silent && (!liveFollowRef.current || pageIndexRef.current > 1 || scrolledAwayRef.current)) {
            if (newlyArrived.size > 0) {
              setPendingLogs(next)
              setPendingNewCount(newlyArrived.size)
            }
            return
          }

          if (initializedRef.current && opts?.silent) {
            setFreshKeys(newlyArrived)
          } else {
            setFreshKeys(new Set())
            initializedRef.current = true
          }
          seenKeysRef.current = new Set(next.map(logEntryKey))
          setPendingLogs(null)
          setPendingNewCount(0)
          setLogs(next)
          if (!scrolledAwayRef.current && listRef.current) {
            listRef.current.scrollTop = 0
          }
        }
      } catch (err) {
        if (ticket === reqIdRef.current && activeRef.current) {
          setError(err instanceof Error ? err.message : '加载日志失败')
        }
      } finally {
        if (ticket === reqIdRef.current && !opts?.silent) setLoading(false)
      }
    },
    [source, nodeId, level],
  )

  useEffect(() => {
    setPageIndex(1)
    scrolledAwayRef.current = false
    setShowJumpLatest(false)
  }, [source, nodeId, level, query, pageSize])

  useEffect(() => {
    activeRef.current = true
    let logTimer: ReturnType<typeof setTimeout> | undefined
    let lastLogFetch = 0
    void fetchLogs()
    const offLog = stream.on('log', () => {
      if (!activeRef.current || logTimer) return
      const delay = Math.max(350, 1200 - (Date.now() - lastLogFetch))
      logTimer = window.setTimeout(() => {
        logTimer = undefined
        lastLogFetch = Date.now()
        if (activeRef.current) void fetchLogs({ silent: true })
      }, delay)
    })
    const unregister = registerPageRefresh(async () => {
      await fetchLogs()
      if (!activeRef.current || source === 'master') return
      const targetNodes = (source === 'node' && nodeId ? nodesRef.current.filter((n) => n.id === nodeId) : nodesRef.current).filter(
        (n) => !n.revoked && !isOfflineNode(n),
      )
      const baseline = new Map(targetNodes.map((n) => [n.id, nodeBaseline(n)]))
      const connected = await askNodes(targetNodes.map((n) => n.id))
      await waitForReports(
        async () => {
          if (!activeRef.current) return
          await Promise.all(connected.map((id) => reloadNode(id).catch(() => {})))
          if (activeRef.current) await fetchLogs({ silent: true })
        },
        () => activeRef.current && connected.some((id) => !nodeChanged(nodesRef.current.find((n) => n.id === id), baseline.get(id)!)),
      )
    })
    return () => {
      activeRef.current = false
      if (logTimer) clearTimeout(logTimer)
      offLog()
      unregister()
    }
  }, [fetchLogs, source, nodeId, reloadNode])

  useEffect(() => {
    if (!liveFollow) return
    const intervalMs = streamState === 'connected' ? 20_000 : 8_000
    const timer = window.setInterval(() => void fetchLogs({ silent: true }), intervalMs)
    return () => window.clearInterval(timer)
  }, [liveFollow, streamState, fetchLogs])

  const changeSource = (next: LogSource) => {
    setSource(next)
    try {
      globalThis.sessionStorage?.setItem('veilink_logs_source', next)
      globalThis.localStorage?.setItem('veilink_logs_source', next)
    } catch { /* ignore */ }
  }

  const changeLevel = (next: LogLevel) => {
    setLevel(next)
    try {
      globalThis.sessionStorage?.setItem('veilink_logs_level', next)
      globalThis.localStorage?.setItem('veilink_logs_level', next)
    } catch { /* ignore */ }
  }

  const handleScroll = () => {
    const el = listRef.current
    if (!el) return
    if (el.scrollTop <= 32) {
      scrolledAwayRef.current = false
      setShowJumpLatest(false)
    } else {
      scrolledAwayRef.current = true
      if (el.scrollTop > 96) setShowJumpLatest(true)
    }
  }

  const jumpLatest = () => {
    scrolledAwayRef.current = false
    setShowJumpLatest(false)
    if (pendingLogs) {
      const newlyArrived = new Set<string>()
      for (const e of pendingLogs) {
        const k = logEntryKey(e)
        if (!seenKeysRef.current.has(k)) newlyArrived.add(k)
      }
      seenKeysRef.current = new Set(pendingLogs.map(logEntryKey))
      setFreshKeys(newlyArrived)
      setLogs(pendingLogs)
      setPendingLogs(null)
      setPendingNewCount(0)
    }
    setPageIndex(1)
    if (listRef.current) listRef.current.scrollTo({ top: 0, behavior: 'smooth' })
  }

  const toggleLiveFollow = () => {
    if (liveFollow) {
      liveFollowRef.current = false
      setLiveFollow(false)
    } else {
      liveFollowRef.current = true
      setLiveFollow(true)
      jumpLatest()
    }
  }

  const clearFilters = () => {
    changeSource('all')
    setNodeId('')
    changeLevel('')
    setQuery('')
    scrolledAwayRef.current = false
    setShowJumpLatest(false)
  }

  const filteredLogs = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return logs
    return logs.filter((entry) => [entry.message, entry.level, entry.source, sourceLabel(entry)].join(' ').toLowerCase().includes(q))
  }, [logs, query, sourceLabel])

  useEffect(() => {
    if (filteredLogs.length === 0) {
      scrolledAwayRef.current = false
      setShowJumpLatest(false)
    }
  }, [filteredLogs.length])

  const totalPages = Math.max(1, Math.ceil(filteredLogs.length / pageSize))
  const safePage = Math.min(pageIndex, totalPages)
  const pageLogs = useMemo(
    () => filteredLogs.slice((safePage - 1) * pageSize, safePage * pageSize),
    [filteredLogs, safePage, pageSize],
  )

  const handleExport = (kind: 'log' | 'json' | 'csv') => {
    if (filteredLogs.length === 0) {
      toast('当前筛选结果为空，无可导出日志。', true)
      return
    }
    const stamp = formatTime(serverNowMs()).replace(/[/:\s]/g, '-')
    if (kind === 'log') {
      triggerTextDownload(`veilink-logs-${stamp}.log`, formatLogsPlain(filteredLogs, sourceLabel), 'text/plain;charset=utf-8')
    } else if (kind === 'json') {
      triggerTextDownload(`veilink-logs-${stamp}.json`, formatLogsJson(filteredLogs), 'application/json;charset=utf-8')
    } else {
      triggerTextDownload(`veilink-logs-${stamp}.csv`, formatLogsCsv(filteredLogs, sourceLabel), 'text/csv;charset=utf-8')
    }
    toast(`已导出 ${filteredLogs.length} 条日志（.${kind}）。`)
  }

  const hasActiveFilters = source !== 'all' || Boolean(nodeId) || level !== '' || query.trim().length > 0

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      <PageHeaderActions>
        {hasActiveFilters && (
          <button type="button" className="btn btn-sm btn-ghost" onClick={clearFilters}>
            <RotateCcw size={13} />
            <span>清除筛选</span>
          </button>
        )}
        <Dropdown
          menuLabel={dict.logs.exportLogs}
          trigger={(_open, toggle) => (
            <button type="button" className="btn btn-sm" disabled={filteredLogs.length === 0} onClick={toggle}>
              <Download size={14} />
              <span>{dict.logs.exportLogs}</span>
            </button>
          )}
          items={[
            {
              id: 'exp-log',
              label: '导出纯文本（.log）',
              icon: <FileText size={14} />,
              onSelect: () => handleExport('log'),
            },
            {
              id: 'exp-json',
              label: '导出结构化 JSON（.json）',
              icon: <FileJson size={14} />,
              onSelect: () => handleExport('json'),
            },
            {
              id: 'exp-csv',
              label: '导出表格 CSV（.csv）',
              icon: <FileSpreadsheet size={14} />,
              onSelect: () => handleExport('csv'),
            },
          ]}
        />
        <button
          type="button"
          className={`btn btn-sm ${liveFollow ? 'is-active' : ''}`.trim()}
          aria-pressed={liveFollow}
          onClick={toggleLiveFollow}
        >
          {liveFollow ? <Pause size={14} /> : <Play size={14} />}
          <span>{liveFollow ? '暂停实时流' : '实时跟随'}</span>
        </button>
      </PageHeaderActions>

      <div className="toolbar">
        <Segmented<LogSource>
          ariaLabel="日志来源"
          value={source}
          onChange={changeSource}
          options={[
            { value: 'all', label: dict.logs.sourceAll },
            { value: 'master', label: dict.logs.sourceMaster },
            { value: 'node', label: dict.logs.sourceNode },
          ]}
        />

        {source === 'node' && (
          <div style={{ minWidth: 190, flex: '0 1 220px' }}>
            <Select
              ariaLabel="选择节点"
              value={nodeId}
              onChange={setNodeId}
              options={[{ value: '', label: '全部节点' }, ...sortedNodes.map((n) => ({ value: n.id, label: n.name }))]}
            />
          </div>
        )}

        <Segmented<LogLevel>
          ariaLabel="日志级别"
          value={level}
          onChange={changeLevel}
          options={[
            { value: '', label: dict.common.all },
            { value: 'INFO', label: 'INFO' },
            { value: 'WARN', label: 'WARN' },
            { value: 'ERROR', label: 'ERROR' },
          ]}
        />

        <SearchInput
          value={query}
          onChange={setQuery}
          ariaLabel="搜索日志"
          placeholder={dict.logs.searchPlaceholder}
        />
      </div>

      {error && <Alert tone="bad">{error}</Alert>}

      <section className="panel">
        <header className="panel-head">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <Terminal size={15} style={{ color: 'var(--accent-strong)' }} />
            <h2>实时内存事件流</h2>
            {!liveFollow && <Badge text="已暂停跟随" tone="warn" className="badge-sm" />}
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            {(pendingNewCount > 0 || showJumpLatest) && (
              <button type="button" className="btn btn-sm btn-primary" style={{ minHeight: 28 }} onClick={jumpLatest}>
                <ArrowUp size={13} />
                <span>
                  {pendingNewCount > 0
                    ? dict.logs.pendingNew.replace('{n}', String(pendingNewCount))
                    : dict.common.jumpToLatest}
                </span>
              </button>
            )}
            <span className="cell-sub tabular">
              {filteredLogs.length} / {logs.length}
            </span>
          </div>
        </header>

        {loading && logs.length === 0 ? (
          <SkeletonTable rows={8} cols={4} />
        ) : filteredLogs.length === 0 ? (
          hasActiveFilters ? (
            <EmptyState
              icon={<Search size={20} />}
              title="未找到匹配的日志"
              description="当前来源、级别或搜索关键字下没有符合条件的内存事件。"
              action={
                <button type="button" className="btn btn-sm btn-soft" onClick={clearFilters}>
                  <span>清除筛选</span>
                </button>
              }
            />
          ) : (
            <EmptyState icon={<Terminal size={20} />} title={dict.logs.emptyTitle} />
          )
        ) : (
          <>
            <div ref={listRef} className="log-viewport" onScroll={handleScroll}>
              {(() => {
                const dupCounts = new Map<string, number>()
                return pageLogs.map((entry, idx) => {
                  const sig = logEntryKey(entry)
                  const occ = (dupCounts.get(sig) || 0) + 1
                  dupCounts.set(sig, occ)
                  const animateNew = safePage === 1 && freshKeys.has(sig) && idx < 6
                  return (
                    <div
                      key={`${sig}#${occ}`}
                      className={`log-row ${animateNew ? 'stream-reveal' : ''}`.trim()}
                      style={animateNew ? ({ '--stagger-index': idx } as React.CSSProperties) : undefined}
                    >
                      <time
                        className="cell-sub tabular ltr-force"
                        dateTime={entry.at ? new Date(entry.at * 1000).toISOString() : undefined}
                      >
                        {entry.at ? formatTime(entry.at * 1000) : '时间未知'}
                      </time>
                      <div>
                        <Badge text={entry.level || 'INFO'} tone={logLevelTone(entry.level)} className="badge-sm" />
                      </div>
                      <div style={{ minWidth: 0 }}>
                        {entry.source && (
                          <Badge
                            text={sourceLabel(entry)}
                            title={sourceLabel(entry)}
                            className="badge-sm badge-truncate"
                          />
                        )}
                      </div>
                      <span className="log-msg">{entry.message}</span>
                    </div>
                  )
                })
              })()}
            </div>

            <Pagination
              total={filteredLogs.length}
              page={safePage}
              pageSize={pageSize}
              onPageChange={(next) => {
                setPageIndex(next)
                if (next === 1 && pendingLogs) {
                  seenKeysRef.current = new Set(pendingLogs.map(logEntryKey))
                  setLogs(pendingLogs)
                  setPendingLogs(null)
                  setPendingNewCount(0)
                }
              }}
              onPageSizeChange={setPageSize}
              scrollTargetRef={listRef}
            />
          </>
        )}
      </section>
    </div>
  )
}
