export type AuditTimePreset = 'all' | 'today' | '7d' | '30d'

const SHANGHAI_OFFSET_MS = 8 * 60 * 60 * 1000
const DAY_MS = 24 * 60 * 60 * 1000

function pad2(n: number): string {
  return n < 10 ? `0${n}` : String(n)
}

function shanghaiDayInfo(ms: number): { dateStr: string; dayStartUtcMs: number } {
  const shifted = new Date(ms + SHANGHAI_OFFSET_MS)
  const y = shifted.getUTCFullYear()
  const m = shifted.getUTCMonth() + 1
  const d = shifted.getUTCDate()
  const dateStr = `${y}-${pad2(m)}-${pad2(d)}`
  const dayStartUtcMs = Date.UTC(y, m - 1, d) - SHANGHAI_OFFSET_MS
  return { dateStr, dayStartUtcMs }
}

export function computeAuditRange(preset: AuditTimePreset, nowMs: number): { fromSec: number | null; label: string } {
  if (preset === 'all') {
    return { fromSec: null, label: '' }
  }
  const today = shanghaiDayInfo(nowMs)
  if (preset === 'today') {
    return {
      fromSec: Math.floor(today.dayStartUtcMs / 1000),
      label: `${today.dateStr}（今天）`,
    }
  }
  const spanDays = preset === '7d' ? 7 : 30
  const start = shanghaiDayInfo(today.dayStartUtcMs - (spanDays - 1) * DAY_MS)
  return {
    fromSec: Math.floor(start.dayStartUtcMs / 1000),
    label: `${start.dateStr} 至 ${today.dateStr}，含今天共 ${spanDays} 天`,
  }
}
