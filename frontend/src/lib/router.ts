import { PAGE_IDS, type PageId } from '../types'

export interface RouteState {
  page: PageId
  tab: string
  inspect: string
}

export interface ParsedRoute {
  state: RouteState
  normalizedUrl: string
  needsReplace: boolean
}

const VALID_PAGES = new Set<string>(PAGE_IDS)

function normalizePageCandidate(raw: string): PageId | null {
  const cleaned = raw.replace(/^\/+|\/+$/g, '').split('/')[0] || ''
  if (VALID_PAGES.has(cleaned)) return cleaned as PageId
  return null
}

export function buildRouteUrl(page: PageId, opts?: { tab?: string; inspect?: string }): string {
  const params = new URLSearchParams()
  const tab = opts?.tab?.trim() || ''
  const inspect = opts?.inspect?.trim() || ''
  if (tab) params.set('tab', tab)
  if (inspect) params.set('inspect', inspect)
  const qs = params.toString()
  return qs ? `/${page}?${qs}` : `/${page}`
}

export function parseRoute(pathname: string, search: string, hash: string): ParsedRoute {
  const rawPath = pathname || '/'
  const rawSearch = search || ''
  const rawHash = hash || ''

  let page: PageId | null = null
  let querySource = rawSearch
  let fromLegacyHash = false

  // Legacy Hash fallback: `/#/proxies?inspect=1` -> `/proxies?inspect=1`
  if (rawHash.startsWith('#/')) {
    const hashBody = rawHash.slice(2)
    const qIdx = hashBody.indexOf('?')
    const hashPath = qIdx >= 0 ? hashBody.slice(0, qIdx) : hashBody
    const hashQuery = qIdx >= 0 ? hashBody.slice(qIdx) : ''
    const hashPage = normalizePageCandidate(hashPath)
    if (hashPage) {
      page = hashPage
      if (!querySource && hashQuery) querySource = hashQuery
      fromLegacyHash = true
    }
  }

  if (!page) {
    page = normalizePageCandidate(rawPath)
  }

  let fallbackApplied = false
  if (!page) {
    page = 'dashboard'
    fallbackApplied = true
  }

  const params = new URLSearchParams(querySource)
  const tab = (params.get('tab') || '').trim()
  const inspect = (params.get('inspect') || '').trim()
  const state: RouteState = { page, tab, inspect }
  const normalizedUrl = buildRouteUrl(page, { tab, inspect })
  const currentUrl = `${rawPath}${rawSearch}${rawHash}`
  const needsReplace = fromLegacyHash || fallbackApplied || currentUrl !== normalizedUrl

  return { state, normalizedUrl, needsReplace }
}
