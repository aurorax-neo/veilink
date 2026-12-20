import { formatTime } from '../format'
import type { LogEntry } from '../types'

const FORMULA_PREFIX_RE = /^[=+\-@\t\r]/

function escapeCsvCell(raw: string): string {
  const str = String(raw ?? '')
  const safe = FORMULA_PREFIX_RE.test(str) ? `'${str}` : str
  if (safe !== str || /[",\n\r]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`
  }
  return safe
}

export function formatLogsPlain(rows: readonly LogEntry[], labelOf: (e: LogEntry) => string): string {
  return rows
    .map((entry) => {
      const ts = entry.at ? formatTime(entry.at * 1000) : ''
      const lvl = (entry.level || 'INFO').toUpperCase()
      const src = labelOf(entry)
      return `[${ts}] ${lvl} [${src}] ${entry.message || ''}`
    })
    .join('\n')
}

export function formatLogsJson(rows: readonly LogEntry[]): string {
  return JSON.stringify(rows, null, 2)
}

export function formatLogsCsv(rows: readonly LogEntry[], labelOf: (e: LogEntry) => string): string {
  const header = ['time', 'level', 'source', 'message'].join(',')
  const body = rows.map((entry) => {
    const ts = entry.at ? formatTime(entry.at * 1000) : ''
    const lvl = (entry.level || 'INFO').toUpperCase()
    const src = labelOf(entry)
    return [ts, lvl, src, entry.message || ''].map(escapeCsvCell).join(',')
  })
  return `\uFEFF${[header, ...body].join('\r\n')}\r\n`
}

export function triggerTextDownload(filename: string, content: string, mime: string): void {
  if (typeof document === 'undefined' || typeof Blob === 'undefined') return
  const blob = new Blob([content], { type: mime })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  globalThis.setTimeout(() => URL.revokeObjectURL(url), 1000)
}
