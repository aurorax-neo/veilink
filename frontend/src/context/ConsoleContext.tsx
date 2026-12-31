import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { api, ApiError, checkApiCompatibility, clearSessionToken, getVersionInfo, setSessionToken, setUnauthorized, type VersionInfo } from '../api'
import { applyNodeTelemetryPatch, serverNowMs } from '../format'
import { applyLocaleToDocument, getDict, readStoredLocale, type Dict } from '../i18n'
import { startReleaseWatcher } from '../lib/releaseCheck'
import { buildRouteUrl, parseRoute, type RouteState } from '../lib/router'
import { runPageRefresh } from '../pageRefresh'
import { stream, type StreamState } from '../stream'
import type { Audit, AuthStatusResponse, AuthUser, LocaleCode, Mapping, MappingStatus, Node, PageId, ThemeMode, TrafficRow } from '../types'
import { ConfirmModal } from '../components/ui/Overlays'
import { ToastRegion, type SnackbarItem, type ToastItem } from '../components/ui/ToastRegion'

export interface NavigateOptions {
  tab?: string
  inspect?: string
  create?: boolean
  replace?: boolean
}

export interface ConsoleState {
  phase: 'boot' | 'setup' | 'login' | 'app'
  page: PageId
  routeTab: string
  inspectId: string
  createRequested: boolean
  navigate: (next: PageId, opts?: NavigateOptions) => void
  consumeCreateRequest: () => void
  setRouteTab: (tab: string) => void
  setInspectId: (id: string) => void

  currentUser: AuthUser | null
  secretFileHint: string
  authError: string
  authBusy: boolean
  completeSetup: (installSecret: string, email: string, password: string) => Promise<void>
  submitLogin: (email: string, password: string) => Promise<void>
  logout: () => Promise<void>
  requestLogout: () => void
  refreshAccount: () => Promise<void>

  nodes: Node[]
  mappings: Mapping[]
  mappingStatuses: Record<string, MappingStatus>
  statusError: string
  audit: Audit[]
  traffic: TrafficRow[]
  trafficLoaded: boolean
  trafficError: string
  lastSyncedAt: number

  loading: boolean
  refreshing: boolean
  loaded: boolean
  error: string

  software: VersionInfo | null
  versionError: boolean
  versionWarning: string
  reloadVersion: () => Promise<void>
  updateAvailable: boolean
  dismissUpdateAvailable: () => void

  streamState: StreamState

  theme: ThemeMode
  toggleTheme: () => void
  locale: LocaleCode
  setLocale: (next: LocaleCode) => void
  dict: Dict

  tourOpen: boolean
  setTourOpen: (open: boolean) => void
  notificationsOpen: boolean
  setNotificationsOpen: (open: boolean) => void

  reload: (options?: { silent?: boolean }) => Promise<void>
  reloadNode: (id: string) => Promise<void>
  upsertNode: (node: Node) => void
  removeNodeLocal: (id: string) => void
  upsertMapping: (mapping: Mapping) => void
  removeMappingLocal: (id: string) => void
  refreshMappingStatuses: () => Promise<void>
  triggerPageRefresh: () => Promise<void>

  toast: (text: string, bad?: boolean, key?: string) => void
  showSnackbar: (text: string, onUndo: () => void | Promise<void>, undoLabel?: string) => void
}

const ConsoleCtx = createContext<ConsoleState | null>(null)

export function useConsole(): ConsoleState {
  const ctx = useContext(ConsoleCtx)
  if (!ctx) throw new Error('useConsole must be used inside ConsoleProvider')
  return ctx
}

function readInitialRoute(): RouteState {
  if (typeof window === 'undefined') return { page: 'dashboard', tab: '', inspect: '' }
  const parsed = parseRoute(window.location.pathname, window.location.search, window.location.hash)
  if (parsed.needsReplace) {
    try {
      window.history.replaceState(null, '', parsed.normalizedUrl)
    } catch { /* ignore history restrictions */ }
  }
  try {
    globalThis.sessionStorage?.setItem('veilink_page', parsed.state.page)
  } catch { /* ignore */ }
  return parsed.state
}

export function ConsoleProvider({ children }: { children: ReactNode }) {
  const [phase, setPhase] = useState<'boot' | 'setup' | 'login' | 'app'>('boot')
  const [route, setRoute] = useState<RouteState>(() => readInitialRoute())
  const page = route.page
  const routeTab = route.tab
  const inspectId = route.inspect
  const createRequested = Boolean(route.create)

  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null)
  const [secretFileHint, setSecretFileHint] = useState('/data/.install_secret')
  const [authError, setAuthError] = useState('')
  const [authBusy, setAuthBusy] = useState(false)

  const [nodes, setNodes] = useState<Node[]>([])
  const [mappings, setMappings] = useState<Mapping[]>([])
  const [mappingStatuses, setMappingStatuses] = useState<Record<string, MappingStatus>>({})
  const [statusError, setStatusError] = useState('')
  const [audit, setAudit] = useState<Audit[]>([])
  const [traffic, setTraffic] = useState<TrafficRow[]>([])
  const [trafficLoaded, setTrafficLoaded] = useState(false)
  const [trafficError, setTrafficError] = useState('')
  const [lastSyncedAt, setLastSyncedAt] = useState<number>(() => serverNowMs())

  const [loading, setLoading] = useState(false)
  const [refreshing, setRefreshing] = useState(false)
  const [loaded, setLoaded] = useState(false)
  const [error, setError] = useState('')

  const [software, setSoftware] = useState<VersionInfo | null>(null)
  const [versionError, setVersionError] = useState(false)
  const [versionWarning, setVersionWarning] = useState('')
  const [updateAvailable, setUpdateAvailable] = useState(false)

  const [streamState, setStreamState] = useState<StreamState>('disconnected')
  const [tourOpen, setTourOpen] = useState(false)
  const [notificationsOpen, setNotificationsOpen] = useState(false)
  const [logoutConfirmOpen, setLogoutConfirmOpen] = useState(false)

  const [theme, setTheme] = useState<ThemeMode>(() => {
    try {
      const saved = globalThis.localStorage?.getItem('veilink_theme')
      if (saved === 'light' || saved === 'dark') return saved
    } catch { /* ignore */ }
    return 'dark'
  })

  const [locale, setLocaleState] = useState<LocaleCode>(() => readStoredLocale())
  const dict = useMemo(() => getDict(locale), [locale])

  const [toasts, setToasts] = useState<ToastItem[]>([])
  const [snackbar, setSnackbar] = useState<SnackbarItem | null>(null)

  const genRef = useRef(0)
  const statusGenRef = useRef(0)
  const toastIdRef = useRef(0)
  const toastTimersRef = useRef<Map<number, { dueAt: number; remainingMs: number; timer?: ReturnType<typeof setTimeout> }>>(new Map())
  const toastsPausedRef = useRef(false)
  const snackbarTimerRef = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)
  const loadingRef = useRef(false)
  const refreshingRef = useRef(false)
  const liveBusyRef = useRef(false)
  const lastNodesSyncAtRef = useRef(0)
  const lastTunnelSyncAtRef = useRef(0)
  const lastStatsSyncAtRef = useRef(0)
  const lastAuditSyncAtRef = useRef(0)
  const pageSyncAtRef = useRef(0)
  const scheduleLiveRef = useRef<(kind: 'state' | 'stats' | 'full', minIntervalMs?: number) => void>(() => {})
  const phaseRef = useRef(phase)
  const pageRef = useRef(page)
  const routeRef = useRef(route)
  const streamStateRef = useRef(streamState)
  phaseRef.current = phase
  pageRef.current = page
  routeRef.current = route
  streamStateRef.current = streamState
  loadingRef.current = loading
  refreshingRef.current = refreshing

  const dismissToast = useCallback((id: number) => {
    const entry = toastTimersRef.current.get(id)
    if (entry?.timer !== undefined) {
      clearTimeout(entry.timer)
    }
    toastTimersRef.current.delete(id)
    setToasts((prev) => {
      const next = prev.filter((item) => item.id !== id)
      if (next.length === 0) toastsPausedRef.current = false
      return next
    })
  }, [])

  const scheduleToastExpiry = useCallback((id: number, ttlMs: number) => {
    const prevEntry = toastTimersRef.current.get(id)
    if (prevEntry?.timer !== undefined) clearTimeout(prevEntry.timer)
    if (toastsPausedRef.current) {
      toastTimersRef.current.set(id, { dueAt: 0, remainingMs: ttlMs })
      return
    }
    const timer = window.setTimeout(() => {
      toastTimersRef.current.delete(id)
      setToasts((curr) => curr.filter((item) => item.id !== id))
    }, ttlMs)
    toastTimersRef.current.set(id, { dueAt: Date.now() + ttlMs, remainingMs: ttlMs, timer })
  }, [])

  const setToastsPaused = useCallback((paused: boolean) => {
    if (toastsPausedRef.current === paused) return
    toastsPausedRef.current = paused
    const nowMs = Date.now()
    for (const [id, entry] of toastTimersRef.current.entries()) {
      if (paused) {
        if (entry.timer !== undefined) clearTimeout(entry.timer)
        const rem = entry.dueAt > 0 ? Math.max(1200, entry.dueAt - nowMs) : entry.remainingMs
        toastTimersRef.current.set(id, { dueAt: 0, remainingMs: rem })
      } else {
        const ttl = Math.max(1200, entry.remainingMs || 2500)
        const timer = window.setTimeout(() => {
          toastTimersRef.current.delete(id)
          setToasts((curr) => curr.filter((item) => item.id !== id))
        }, ttl)
        toastTimersRef.current.set(id, { dueAt: nowMs + ttl, remainingMs: ttl, timer })
      }
    }
  }, [])

  const dismissToastByKey = useCallback((targetKey: string) => {
    setToasts((prev) => {
      let changed = false
      const next = prev.filter((item) => {
        if (item.key !== targetKey) return true
        changed = true
        const entry = toastTimersRef.current.get(item.id)
        if (entry?.timer !== undefined) clearTimeout(entry.timer)
        toastTimersRef.current.delete(item.id)
        return false
      })
      if (!changed) return prev
      if (next.length === 0) toastsPausedRef.current = false
      return next
    })
  }, [])

  const toast = useCallback((text: string, bad = false, key?: string) => {
    const clean = text?.trim()
    if (!clean) return
    const ttlMs = bad ? 5600 : 3200
    setToasts((prev) => {
      const matchIdx = prev.findIndex((item) => (key ? item.key === key : item.text === clean && Boolean(item.bad) === bad))
      if (matchIdx !== -1) {
        const existing = prev[matchIdx]
        scheduleToastExpiry(existing.id, ttlMs)
        const updated: ToastItem = { ...existing, text: clean, bad, ...(key ? { key } : {}) }
        const next = [...prev]
        next[matchIdx] = updated
        return next
      }

      const id = ++toastIdRef.current
      const evicted = prev.length >= 2 ? prev.slice(0, prev.length - 1) : []
      for (const old of evicted) {
        const oldEntry = toastTimersRef.current.get(old.id)
        if (oldEntry?.timer !== undefined) clearTimeout(oldEntry.timer)
        toastTimersRef.current.delete(old.id)
      }
      scheduleToastExpiry(id, ttlMs)
      return [...prev.slice(-1), { id, text: clean, bad, ...(key ? { key } : {}) }]
    })
  }, [scheduleToastExpiry])

  const dismissSnackbar = useCallback(() => {
    if (snackbarTimerRef.current) clearTimeout(snackbarTimerRef.current)
    snackbarTimerRef.current = undefined
    setSnackbar(null)
  }, [])

  const showSnackbar = useCallback((text: string, onUndo: () => void | Promise<void>, undoLabel?: string) => {
    if (snackbarTimerRef.current) clearTimeout(snackbarTimerRef.current)
    const id = ++toastIdRef.current
    setSnackbar({ id, text, onUndo, undoLabel })
    snackbarTimerRef.current = window.setTimeout(() => {
      setSnackbar((curr) => (curr?.id === id ? null : curr))
    }, 6500)
  }, [])

  const dismissUpdateAvailable = useCallback(() => {
    setUpdateAvailable(false)
  }, [])

  useEffect(() => {
    document.documentElement.dataset.theme = theme
    try { globalThis.localStorage?.setItem('veilink_theme', theme) } catch { /* ignore */ }
  }, [theme])

  useEffect(() => {
    applyLocaleToDocument(locale)
  }, [locale])

  useEffect(() => {
    return startReleaseWatcher(() => {
      setUpdateAvailable(true)
    })
  }, [])

  const toggleTheme = useCallback(() => {
    setTheme((t) => (t === 'dark' ? 'light' : 'dark'))
  }, [])

  const setLocale = useCallback((next: LocaleCode) => {
    setLocaleState(next)
  }, [])

  const reloadVersion = useCallback(async () => {
    setVersionError(false)
    try {
      const info = await getVersionInfo()
      setSoftware(info)
    } catch {
      setVersionError(true)
    }
  }, [])

  const refreshAccount = useCallback(async () => {
    try {
      const me = await api<AuthUser>('/auth/me')
      setCurrentUser(me)
    } catch { /* ignore */ }
  }, [])

  const refreshMappingStatuses = useCallback(async () => {
    const ticket = ++statusGenRef.current
    setStatusError('')
    try {
      const res = await api<Record<string, MappingStatus>>('/mappings/status')
      if (ticket !== statusGenRef.current || phaseRef.current !== 'app') return
      if (!res || typeof res !== 'object' || Array.isArray(res)) throw new Error('状态格式无效')
      lastTunnelSyncAtRef.current = Date.now()
      setLastSyncedAt(serverNowMs())
      setMappingStatuses(res)
    } catch {
      if (ticket === statusGenRef.current && phaseRef.current === 'app') {
        setMappingStatuses({})
        setStatusError('映射隧道状态读取失败，可点击刷新重试。')
      }
    }
  }, [])

  const loadTraffic = useCallback(async (ticket: number) => {
    try {
      const rows = await api<TrafficRow[] | null>('/traffic')
      if (ticket !== genRef.current) return
      if (rows !== null && !Array.isArray(rows)) throw new Error('流量数据格式不正确')
      lastStatsSyncAtRef.current = Date.now()
      setLastSyncedAt(serverNowMs())
      setTraffic(rows || [])
      setTrafficLoaded(true)
      setTrafficError('')
    } catch (reason) {
      if (ticket !== genRef.current) return
      setTrafficError(reason instanceof Error ? reason.message : '流量读取失败')
    }
  }, [])

  const upsertNode = useCallback((saved: Node) => {
    setNodes((prev) => {
      const idx = prev.findIndex((n) => n.id === saved.id)
      if (idx === -1) return [...prev, saved]
      const next = [...prev]
      next[idx] = {
        ...(prev[idx].telemetry ? { telemetry: prev[idx].telemetry } : {}),
        ...(prev[idx].software_version ? { software_version: prev[idx].software_version } : {}),
        ...(prev[idx].software_commit ? { software_commit: prev[idx].software_commit } : {}),
        ...saved,
      }
      return next
    })
  }, [])

  const removeNodeLocal = useCallback((id: string) => {
    setNodes((prev) => prev.filter((n) => n.id !== id))
  }, [])

  const upsertMapping = useCallback((saved: Mapping) => {
    setMappings((prev) => {
      const idx = prev.findIndex((m) => m.id === saved.id)
      if (idx === -1) return [...prev, saved]
      const next = [...prev]
      next[idx] = saved
      return next
    })
  }, [])

  const removeMappingLocal = useCallback((id: string) => {
    setMappings((prev) => prev.filter((m) => m.id !== id))
  }, [])

  const reloadNode = useCallback(async (id: string) => {
    const ticket = genRef.current
    const list = await api<Node[] | null>('/nodes')
    if (ticket !== genRef.current || phaseRef.current !== 'app') return
    if (!Array.isArray(list)) throw new ApiError('节点数据格式不正确。', 200)
    lastNodesSyncAtRef.current = Date.now()
    setLastSyncedAt(serverNowMs())
    const updated = list.find((n) => n.id === id)
    if (!updated) throw new ApiError('节点已不存在，请刷新列表。', 404)
    setNodes(list)
  }, [])

  const reload = useCallback(
    async (options?: { silent?: boolean }) => {
      if (options?.silent && loadingRef.current) return
      const ticket = ++genRef.current
      if (!options?.silent) setLoading(true)
      try {
        if (options?.silent) {
          const curPage = pageRef.current
          const needStatus = curPage === 'dashboard' || curPage === 'topology' || curPage === 'proxies' || curPage === 'nodes'
          const needTraffic = curPage === 'dashboard' || curPage === 'topology' || curPage === 'proxies'
          const needAudit = curPage === 'audit' || curPage === 'dashboard'
          const [fetchedNodes, fetchedMappings, fetchedAudit] = await Promise.all([
            api<Node[] | null>('/nodes'),
            api<Mapping[] | null>('/mappings'),
            needAudit ? api<Audit[] | null>('/audit').catch(() => null) : Promise.resolve(undefined),
          ])
          if (ticket !== genRef.current) return
          if (fetchedNodes !== null && !Array.isArray(fetchedNodes)) throw new ApiError('API 数据格式不正确。', 200)
          if (fetchedMappings !== null && !Array.isArray(fetchedMappings)) throw new ApiError('API 数据格式不正确。', 200)
          lastNodesSyncAtRef.current = Date.now()
          setLastSyncedAt(serverNowMs())
          setNodes(fetchedNodes || [])
          setMappings(fetchedMappings || [])
          if (needAudit && Array.isArray(fetchedAudit)) {
            setAudit(fetchedAudit)
          }
          await Promise.all([
            needTraffic ? loadTraffic(ticket) : Promise.resolve(),
            needStatus ? refreshMappingStatuses() : Promise.resolve(),
          ])
          return
        }
        const [fetchedNodes, fetchedMappings, fetchedAudit] = await Promise.all([
          api<Node[] | null>('/nodes'),
          api<Mapping[] | null>('/mappings'),
          api<Audit[] | null>('/audit'),
        ])
        if (ticket !== genRef.current) return
        if (![fetchedNodes, fetchedMappings, fetchedAudit].every((x) => x === null || Array.isArray(x))) {
          throw new ApiError('API 数据格式不正确。', 200)
        }
        lastNodesSyncAtRef.current = Date.now()
        setLastSyncedAt(serverNowMs())
        setNodes(fetchedNodes || [])
        setMappings(fetchedMappings || [])
        setAudit(fetchedAudit || [])
        await Promise.all([loadTraffic(ticket), refreshMappingStatuses()])
        if (ticket !== genRef.current) return
        setLoaded(true)
        setError('')
      } catch (reason) {
        if (ticket !== genRef.current || options?.silent) return
        const msg = reason instanceof Error ? reason.message : '请求失败'
        setError(msg)
        toast(msg, true)
        throw reason
      } finally {
        if (ticket === genRef.current && !options?.silent) setLoading(false)
      }
    },
    [loadTraffic, refreshMappingStatuses, toast],
  )

  const resetAll = useCallback(() => {
    genRef.current += 1
    statusGenRef.current += 1
    lastNodesSyncAtRef.current = 0
    lastTunnelSyncAtRef.current = 0
    lastStatsSyncAtRef.current = 0
    setCurrentUser(null)
    setNodes([])
    setMappings([])
    setMappingStatuses({})
    setAudit([])
    setTraffic([])
    setTrafficLoaded(false)
    setTrafficError('')
    setStatusError('')
    setLoaded(false)
    setLoading(false)
    setRefreshing(false)
    setError('')
    dismissSnackbar()
  }, [dismissSnackbar])

  const syncPageData = useCallback((next: PageId) => {
    const nowMs = Date.now()
    if (next === 'audit') {
      if (nowMs - lastAuditSyncAtRef.current < 500) return
      lastAuditSyncAtRef.current = nowMs
      const ticket = genRef.current
      void api<Audit[] | null>('/audit')
        .then((rows) => {
          if (ticket === genRef.current && phaseRef.current === 'app' && Array.isArray(rows)) {
            setAudit(rows)
          }
        })
        .catch(() => {})
      return
    }
    if (nowMs - pageSyncAtRef.current < 1_000) return
    if (next === 'dashboard' || next === 'topology' || next === 'proxies') {
      if (nowMs - Math.min(lastNodesSyncAtRef.current, lastTunnelSyncAtRef.current, lastStatsSyncAtRef.current) > 3_000) {
        pageSyncAtRef.current = nowMs
        scheduleLiveRef.current('full', 0)
      }
    } else if (next === 'nodes') {
      if (nowMs - lastNodesSyncAtRef.current > 3_000) {
        pageSyncAtRef.current = nowMs
        scheduleLiveRef.current('state', 0)
      }
    }
  }, [])

  const applyRouteHistory = useCallback((next: RouteState, replace = false, resetScroll = true, inspectPushed = false) => {
    const prevPage = routeRef.current.page
    const nextUrl = buildRouteUrl(next.page, { tab: next.tab, inspect: next.inspect, create: next.create })
    const currUrl = `${window.location.pathname}${window.location.search}${window.location.hash}`

    setRoute(next)
    routeRef.current = next
    pageRef.current = next.page
    try {
      globalThis.sessionStorage?.setItem('veilink_page', next.page)
    } catch { /* ignore */ }

    if (currUrl !== nextUrl) {
      try {
        if (replace) {
          window.history.replaceState(null, '', nextUrl)
        } else {
          window.history.pushState(inspectPushed ? { veilinkInspectPush: true } : null, '', nextUrl)
        }
      } catch { /* ignore */ }
    }

    if (resetScroll && prevPage !== next.page) {
      const stage = document.getElementById('main')
      if (stage) stage.scrollTop = 0
    }
    if (prevPage !== next.page) {
      syncPageData(next.page)
    }
  }, [syncPageData])

  const navigate = useCallback((next: PageId, opts?: NavigateOptions) => {
    const nextState: RouteState = {
      page: next,
      tab: opts?.tab?.trim() || '',
      inspect: opts?.inspect?.trim() || '',
      ...(opts?.create ? { create: true } : {}),
    }
    setNotificationsOpen(false)
    applyRouteHistory(nextState, Boolean(opts?.replace), true)
  }, [applyRouteHistory])

  const consumeCreateRequest = useCallback(() => {
    const cur = routeRef.current
    if (!cur.create) return
    applyRouteHistory({ page: cur.page, tab: cur.tab, inspect: cur.inspect }, true, false)
  }, [applyRouteHistory])

  const setRouteTab = useCallback((tab: string) => {
    const cur = routeRef.current
    const clean = tab.trim()
    if (cur.tab === clean) return
    applyRouteHistory({ ...cur, tab: clean }, false, false)
  }, [applyRouteHistory])

  const setInspectId = useCallback((id: string) => {
    const cur = routeRef.current
    const clean = id.trim()
    if (cur.inspect === clean) return
    if (!clean && cur.inspect && typeof window !== 'undefined' && window.history?.state?.veilinkInspectPush) {
      const next = { ...cur, inspect: '' }
      setRoute(next)
      routeRef.current = next
      try {
        window.history.back()
      } catch {
        applyRouteHistory(next, true, false)
      }
      return
    }
    const shouldPush = !cur.inspect && Boolean(clean)
    applyRouteHistory({ ...cur, inspect: clean }, !shouldPush, false)
    if (shouldPush && typeof window !== 'undefined') {
      try {
        window.history.replaceState({ veilinkInspectPush: true }, '', buildRouteUrl(cur.page, { tab: cur.tab, inspect: clean }))
      } catch { /* ignore */ }
    }
  }, [applyRouteHistory])

  const enterApp = useCallback(
    async (user?: AuthUser | null) => {
      if (user) setCurrentUser(user)
      setPhase('app')
      setAuthError('')
      dismissToastByKey('auth-notice')
      void reloadVersion()
      if (!user) void refreshAccount()
      if (typeof EventSource !== 'undefined') {
        void stream.connect(['node', 'tunnel', 'stats', 'log', 'telemetry']).catch(() => {})
      }
      try {
        await reload()
      } catch { /* error shown in view */ }
    },
    [dismissToastByKey, reload, reloadVersion, refreshAccount],
  )

  const completeSetup = useCallback(
    async (installSecret: string, email: string, password: string) => {
      setAuthBusy(true)
      setAuthError('')
      try {
        const res = await api<{ ok: boolean; token: string; user: AuthUser }>('/auth/setup', 'POST', {
          install_secret: installSecret.trim(),
          email: email.trim(),
          password,
        })
        if (res.token) setSessionToken(res.token)
        await enterApp(res.user)
        toast('管理员账户已初始化，公开注册已永久锁定。')
      } catch (reason) {
        const msg = reason instanceof Error ? reason.message : '初始化失败'
        setAuthError(msg)
        toast(msg, true, 'auth-notice')
      } finally {
        setAuthBusy(false)
      }
    },
    [dismissToastByKey, enterApp, toast],
  )

  const submitLogin = useCallback(
    async (email: string, password: string) => {
      setAuthBusy(true)
      setAuthError('')
      try {
        const res = await api<{ ok: boolean; token: string; user: AuthUser }>('/auth/login', 'POST', {
          email: email.trim(),
          password,
        })
        if (res.token) setSessionToken(res.token)
        await enterApp(res.user)
      } catch (reason) {
        if (reason instanceof ApiError && reason.status === 409) {
          setPhase('setup')
          setAuthError('')
          dismissToastByKey('auth-notice')
        } else {
          const msg = reason instanceof Error ? reason.message : '登录失败'
          setAuthError(msg)
          toast(msg, true, 'auth-notice')
        }
      } finally {
        setAuthBusy(false)
      }
    },
    [dismissToastByKey, enterApp, toast],
  )

  const logout = useCallback(async () => {
    setLogoutConfirmOpen(false)
    try {
      await api('/auth/logout', 'POST', {})
    } catch { /* ignore network errors during logout */ }
    stream.disconnect()
    clearSessionToken()
    resetAll()
    setPhase('login')
    document.title = `${dict.controlPlane} · ${dict.appName}`
  }, [dict.appName, dict.controlPlane, resetAll])

  const requestLogout = useCallback(() => {
    setLogoutConfirmOpen(true)
  }, [])

  const triggerPageRefresh = useCallback(async () => {
    if (loadingRef.current || refreshingRef.current) return
    setRefreshing(true)
    try {
      await reload()
      await runPageRefresh()
      if (pageRef.current !== 'nodes') {
        toast('页面状态已同步刷新。', false, 'page-refresh')
      }
    } catch { /* desk shows error */ } finally {
      setRefreshing(false)
    }
  }, [reload, toast])

  useEffect(() => {
    if (phase === 'app') {
      document.title = `${dict.pages[page].title} · ${dict.appName}`
    } else if (phase === 'setup') {
      document.title = `${dict.setup.title} · ${dict.appName}`
    } else {
      document.title = `${dict.controlPlane} · ${dict.appName}`
    }
  }, [phase, page, dict])

  useEffect(() => {
    setUnauthorized(() => {
      stream.disconnect()
      clearSessionToken()
      resetAll()
      setPhase('login')
      const msg = '登录会话已过期，请重新输入管理员邮箱与密码。'
      setAuthError(msg)
      toast(msg, true, 'auth-notice')
    })

    const onPopState = () => {
      const parsed = parseRoute(window.location.pathname, window.location.search, window.location.hash)
      if (parsed.needsReplace) {
        try {
          window.history.replaceState(null, '', parsed.normalizedUrl)
        } catch { /* ignore */ }
      }
      const prevPage = routeRef.current.page
      setNotificationsOpen(false)
      setLogoutConfirmOpen(false)
      setRoute(parsed.state)
      routeRef.current = parsed.state
      pageRef.current = parsed.state.page
      if (prevPage !== parsed.state.page) {
        const stage = document.getElementById('main')
        if (stage) stage.scrollTop = 0
        syncPageData(parsed.state.page)
      }
    }

    let pendingState = false
    let pendingStats = false
    let coalesceTimer: ReturnType<typeof setTimeout> | undefined
    let coalesceDueAt = 0

    const flushLive = async () => {
      if (phaseRef.current !== 'app') {
        pendingState = false
        pendingStats = false
        return
      }
      if (document.visibilityState === 'hidden') {
        return
      }
      if (loadingRef.current || refreshingRef.current || liveBusyRef.current) {
        if (!coalesceTimer) {
          coalesceTimer = window.setTimeout(() => {
            coalesceTimer = undefined
            void flushLive()
          }, 180)
        }
        return
      }
      const doState = pendingState
      const doStats = pendingStats
      pendingState = false
      pendingStats = false
      if (!doState && !doStats) return

      liveBusyRef.current = true
      const ticket = genRef.current
      const curPage = pageRef.current
      const needStatus = curPage === 'dashboard' || curPage === 'topology' || curPage === 'proxies' || curPage === 'nodes'
      const needTraffic = curPage === 'dashboard' || curPage === 'topology' || curPage === 'proxies'
      try {
        const tasks: Array<Promise<unknown>> = []
        if (doState) {
          tasks.push(
            api<Node[] | null>('/nodes').then((list) => {
              if (ticket === genRef.current && phaseRef.current === 'app' && Array.isArray(list)) {
                lastNodesSyncAtRef.current = Date.now()
                setLastSyncedAt(serverNowMs())
                setNodes(list)
              }
            }),
          )
          if (needStatus) {
            tasks.push(
              api<Mapping[] | null>('/mappings').then((list) => {
                if (ticket === genRef.current && phaseRef.current === 'app' && Array.isArray(list)) {
                  setMappings(list)
                }
              }),
            )
            tasks.push(refreshMappingStatuses())
          }
          if (curPage === 'audit') {
            tasks.push(
              api<Audit[] | null>('/audit').then((rows) => {
                if (ticket === genRef.current && phaseRef.current === 'app' && Array.isArray(rows)) {
                  setAudit(rows)
                }
              }),
            )
          }
        }
        if (doStats && needTraffic) {
          tasks.push(loadTraffic(ticket))
        }
        await Promise.all(tasks)
      } catch { /* ignore background sync errors */ } finally {
        liveBusyRef.current = false
        if ((pendingState || pendingStats) && !coalesceTimer && phaseRef.current === 'app' && (document.visibilityState as string) !== 'hidden') {
          coalesceTimer = window.setTimeout(() => {
            coalesceTimer = undefined
            void flushLive()
          }, 150)
        }
      }
    }

    const scheduleLive = (kind: 'state' | 'stats' | 'full', minIntervalMs = 150) => {
      if (phaseRef.current !== 'app') return
      if (kind === 'full') {
        pendingState = true
        pendingStats = true
      } else if (kind === 'state') {
        pendingState = true
      } else if (kind === 'stats') {
        pendingStats = true
      }
      if (document.visibilityState === 'hidden') return
      const refAt =
        kind === 'stats'
          ? lastStatsSyncAtRef.current
          : kind === 'state'
            ? lastNodesSyncAtRef.current
            : Math.min(lastNodesSyncAtRef.current, lastTunnelSyncAtRef.current)
      const elapsed = Date.now() - refAt
      const delay = minIntervalMs <= 0 ? 0 : Math.max(80, minIntervalMs - elapsed)
      if (delay === 0) {
        if (coalesceTimer) {
          clearTimeout(coalesceTimer)
          coalesceTimer = undefined
        }
        void flushLive()
        return
      }
      const dueAt = Date.now() + delay
      if (coalesceTimer) {
        if (dueAt >= coalesceDueAt) return
        clearTimeout(coalesceTimer)
      }
      coalesceDueAt = dueAt
      coalesceTimer = window.setTimeout(() => {
        coalesceTimer = undefined
        void flushLive()
      }, delay)
    }
    scheduleLiveRef.current = scheduleLive

    let lastWakeAt = 0
    const onWake = () => {
      if (document.visibilityState !== 'visible') return
      const nowMs = Date.now()
      if (nowMs - lastWakeAt < 1_000) return
      lastWakeAt = nowMs
      scheduleLive('full', 0)
    }

    window.addEventListener('popstate', onPopState)
    window.addEventListener('hashchange', onPopState)
    window.addEventListener('focus', onWake)
    window.addEventListener('pageshow', onWake)
    document.addEventListener('visibilitychange', onWake)
    const timer = window.setInterval(() => {
      const nowMs = Date.now()
      const stateIntervalMs = streamStateRef.current === 'connected' ? 18_000 : 10_000
      if (nowMs - lastNodesSyncAtRef.current >= stateIntervalMs - 500) {
        const wantFull = (pageRef.current === 'dashboard' || pageRef.current === 'topology' || pageRef.current === 'proxies') && nowMs - lastStatsSyncAtRef.current >= 25_000
        scheduleLive(wantFull ? 'full' : 'state', 0)
      }
    }, 5_000)
    const offState = stream.onState((next) => {
      const prev = streamStateRef.current
      setStreamState(next)
      if (next === 'connected' && prev !== 'connected' && Date.now() - lastNodesSyncAtRef.current > 2_000) {
        scheduleLive('full', 0)
      }
    })
    const offNode = stream.on('node', () => { scheduleLive('state', 150) })
    const offTunnel = stream.on('tunnel', () => { scheduleLive('state', 150) })
    const offStats = stream.on('stats', () => { scheduleLive('stats', 3000) })
    const offTelemetry = stream.on('telemetry', (payload) => {
      if (phaseRef.current !== 'app') return
      setNodes((prev) => applyNodeTelemetryPatch(prev, payload))
    })

    void (async () => {
      try {
        await checkApiCompatibility()
        setVersionWarning('')
      } catch (reason) {
        setVersionWarning(reason instanceof Error ? reason.message : '版本检查失败')
      }
      try {
        const st = await api<AuthStatusResponse>('/auth/status')
        if (st.secret_file_hint) setSecretFileHint(st.secret_file_hint)
        if (!st.installed) {
          clearSessionToken()
          setPhase('setup')
          return
        }
        if (st.authenticated && st.user) {
          await enterApp(st.user)
          return
        }
        setPhase('login')
      } catch {
        setPhase('login')
      }
    })()

    return () => {
      window.removeEventListener('popstate', onPopState)
      window.removeEventListener('hashchange', onPopState)
      window.removeEventListener('focus', onWake)
      window.removeEventListener('pageshow', onWake)
      document.removeEventListener('visibilitychange', onWake)
      window.clearInterval(timer)
      if (coalesceTimer) clearTimeout(coalesceTimer)
      for (const entry of toastTimersRef.current.values()) {
        if (entry.timer !== undefined) clearTimeout(entry.timer)
      }
      toastTimersRef.current.clear()
      if (snackbarTimerRef.current !== undefined) clearTimeout(snackbarTimerRef.current)
      offState()
      offNode()
      offTunnel()
      offStats()
      offTelemetry()
      stream.disconnect()
    }
  }, [enterApp, loadTraffic, refreshMappingStatuses, reload, resetAll, syncPageData, toast])

  const value: ConsoleState = {
    phase,
    page,
    routeTab,
    inspectId,
    createRequested,
    navigate,
    consumeCreateRequest,
    setRouteTab,
    setInspectId,
    currentUser,
    secretFileHint,
    authError,
    authBusy,
    completeSetup,
    submitLogin,
    logout,
    requestLogout,
    refreshAccount,
    nodes,
    mappings,
    mappingStatuses,
    statusError,
    audit,
    traffic,
    trafficLoaded,
    trafficError,
    lastSyncedAt,
    loading,
    refreshing,
    loaded,
    error,
    software,
    versionError,
    versionWarning,
    reloadVersion,
    updateAvailable,
    dismissUpdateAvailable,
    streamState,
    theme,
    toggleTheme,
    locale,
    setLocale,
    dict,
    tourOpen,
    setTourOpen,
    notificationsOpen,
    setNotificationsOpen,
    reload,
    reloadNode,
    upsertNode,
    removeNodeLocal,
    upsertMapping,
    removeMappingLocal,
    refreshMappingStatuses,
    triggerPageRefresh,
    toast,
    showSnackbar,
  }

  return (
    <ConsoleCtx.Provider value={value}>
      {children}
      <ConfirmModal
        open={logoutConfirmOpen && phase === 'app'}
        onClose={() => setLogoutConfirmOpen(false)}
        title={dict.common.signOutConfirm}
        description={currentUser?.email || undefined}
        cancelLabel={dict.common.cancel}
        confirmLabel={dict.common.signOut}
        danger
        onConfirm={async () => {
          await logout()
        }}
      />
      <ToastRegion
        toasts={toasts}
        snackbar={snackbar}
        onDismissToast={dismissToast}
        onDismissSnackbar={dismissSnackbar}
        onPauseChange={setToastsPaused}
      />
    </ConsoleCtx.Provider>
  )
}
