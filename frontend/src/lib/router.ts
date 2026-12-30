import { PAGE_IDS, type PageId } from '../types'

export interface RouteState {
  page: PageId
  tab: string
  inspect: string
  create?: boolean
}

export interface ParsedRoute {
  state: RouteState
  normalizedUrl: string
  needsReplace: boolean
}

const VALID_PAGES = new Set<string>(PAGE_IDS)

interface CandidateMatch {
  page: PageId
  defaultTab?: string
  fromLegacyAlias?: boolean
}

function normalizePageCandidate(raw: string): CandidateMatch | null {
  const cleaned = raw.replace(/^\/+|\/+$/g, '').split('/')[0] || ''
  if (cleaned === 'servers') return { page: 'nodes', defaultTab: 'inbound', fromLegacyAlias: true }
  if (cleaned === 'clients') return { page: 'nodes', defaultTab: 'outbound', fromLegacyAlias: true }
  if (VALID_PAGES.has(cleaned)) return { page: cleaned as PageId }
  return null
}

export function buildRouteUrl(page: PageId, opts?: { tab?: string; inspect?: string; create?: boolean }): string {
  const params = new URLSearchParams()
  const tab = opts?.tab?.trim() || ''
  const inspect = opts?.inspect?.trim() || ''
  if (tab) params.set('tab', tab)
  if (inspect) params.set('inspect', inspect)
  if (opts?.create) params.set('create', '1')
  const qs = params.toString()
  return qs ? `/${page}?${qs}` : `/${page}`
}

export function parseRoute(pathname: string, search: string, hash: string): ParsedRoute {
  const rawPath = pathname || '/'
  const rawSearch = search || ''
  const rawHash = hash || ''

  let matched: CandidateMatch | null = null
  let querySource = rawSearch
  let fromLegacyHash = false

  // Legacy Hash fallback: `/#/proxies?inspect=1` -> `/proxies?inspect=1`
  if (rawHash.startsWith('#/')) {
    const hashBody = rawHash.slice(2)
    const qIdx = hashBody.indexOf('?')
    const hashPath = qIdx >= 0 ? hashBody.slice(0, qIdx) : hashBody
    const hashQuery = qIdx >= 0 ? hashBody.slice(qIdx) : ''
    const hashMatch = normalizePageCandidate(hashPath)
    if (hashMatch) {
      matched = hashMatch
      if (!querySource && hashQuery) querySource = hashQuery
      fromLegacyHash = true
    }
  }

  if (!matched) {
    matched = normalizePageCandidate(rawPath)
  }

  let fallbackApplied = false
  const page: PageId = matched ? matched.page : ((fallbackApplied = true), 'dashboard')

  const params = new URLSearchParams(querySource)
  const tab = (params.get('tab') || '').trim() || matched?.defaultTab || ''
  const inspect = (params.get('inspect') || '').trim()
  const create = params.get('create') === '1'
  const state: RouteState = create ? { page, tab, inspect, create: true } : { page, tab, inspect }
  const normalizedUrl = buildRouteUrl(page, { tab, inspect, create })
  const currentUrl = `${rawPath}${rawSearch}${rawHash}`
  const needsReplace = fromLegacyHash || Boolean(matched?.fromLegacyAlias) || fallbackApplied || currentUrl !== normalizedUrl

  return { state, normalizedUrl, needsReplace }
}
