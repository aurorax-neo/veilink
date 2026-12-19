const ENTRY_SCRIPT_RE = /<script\b[^>]*\btype=["']module["'][^>]*\bsrc=["']([^"']+)["'][^>]*>/i
const ENTRY_SCRIPT_ALT_RE = /<script\b[^>]*\bsrc=["']([^"']+)["'][^>]*\btype=["']module["'][^>]*>/i

export function extractEntryAssetSrc(html: string): string | null {
  if (!html) return null
  const match = html.match(ENTRY_SCRIPT_RE) || html.match(ENTRY_SCRIPT_ALT_RE)
  return match?.[1]?.trim() || null
}

export function hasEntryAssetChanged(currentSrc: string | null, latestHtml: string): boolean {
  if (!currentSrc) return false
  const latestSrc = extractEntryAssetSrc(latestHtml)
  if (!latestSrc) return false
  return latestSrc !== currentSrc
}

function detectCurrentEntrySrc(): string | null {
  if (typeof document === 'undefined') return null
  const scripts = document.querySelectorAll('script[type="module"][src]')
  for (const el of Array.from(scripts)) {
    const src = el.getAttribute('src')?.trim()
    if (src && src.includes('/assets/')) return src
  }
  return null
}

export function startReleaseWatcher(onUpdateAvailable: () => void): () => void {
  if (typeof window === 'undefined' || typeof fetch === 'undefined') return () => {}

  const currentSrc = detectCurrentEntrySrc()
  let notified = false
  let lastCheckAt = 0
  let inFlight = false

  const notifyOnce = () => {
    if (notified) return
    notified = true
    onUpdateAvailable()
  }

  const check = async (force = false) => {
    if (notified || inFlight || !currentSrc) return
    const now = Date.now()
    if (!force && now - lastCheckAt < 60_000) return
    lastCheckAt = now
    inFlight = true
    try {
      const resp = await fetch('/', { cache: 'no-store', credentials: 'same-origin' })
      if (!resp.ok) return
      const html = await resp.text()
      if (hasEntryAssetChanged(currentSrc, html)) {
        notifyOnce()
      }
    } catch {
      /* ignore transient network errors */
    } finally {
      inFlight = false
    }
  }

  const onFocus = () => {
    if (document.visibilityState === 'visible') {
      void check(false)
    }
  }

  const onPreloadError = (e: Event) => {
    e.preventDefault?.()
    notifyOnce()
  }

  window.addEventListener('focus', onFocus)
  document.addEventListener('visibilitychange', onFocus)
  window.addEventListener('vite:preloadError', onPreloadError)
  const intervalId = window.setInterval(() => {
    if (document.visibilityState === 'visible') {
      void check(true)
    }
  }, 5 * 60_000)

  return () => {
    window.removeEventListener('focus', onFocus)
    document.removeEventListener('visibilitychange', onFocus)
    window.removeEventListener('vite:preloadError', onPreloadError)
    window.clearInterval(intervalId)
  }
}
