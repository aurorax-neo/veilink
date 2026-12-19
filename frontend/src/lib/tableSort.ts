export type SortDir = 'desc' | 'asc' | null

export interface SortState<K extends string = string> {
  key: K | null
  dir: SortDir
}

export function cycleSort<K extends string>(curr: SortState<K>, key: K): SortState<K> {
  if (curr.key !== key || curr.dir === null) {
    return { key, dir: 'desc' }
  }
  if (curr.dir === 'desc') {
    return { key, dir: 'asc' }
  }
  return { key: null, dir: null }
}

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/

function parseIpv4Number(raw: string): number | null {
  const m = raw.trim().match(IPV4_RE)
  if (!m) return null
  const octets = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])]
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null
  return ((octets[0] * 256 + octets[1]) * 256 + octets[2]) * 256 + octets[3]
}

export function compareIpv4(a: string, b: string): number {
  const aNum = parseIpv4Number(a)
  const bNum = parseIpv4Number(b)
  if (aNum !== null && bNum !== null) return aNum - bNum
  if (aNum !== null) return -1
  if (bNum !== null) return 1
  return a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' })
}

function isEmptySortValue(v: unknown): boolean {
  if (v === null || v === undefined) return true
  if (typeof v === 'string') return v.trim().length === 0
  if (typeof v === 'number') return Number.isNaN(v)
  return false
}

/**
 * Compares potentially null/empty values while returning +/-Infinity sentinels
 * so `sortRows` always pins empty values to the bottom regardless of asc/desc.
 */
export function compareNullable<V>(
  a: V | null | undefined,
  b: V | null | undefined,
  compare: (x: V, y: V) => number,
): number {
  const aEmpty = isEmptySortValue(a)
  const bEmpty = isEmptySortValue(b)
  if (aEmpty && bEmpty) return 0
  if (aEmpty) return Infinity
  if (bEmpty) return -Infinity
  return compare(a as V, b as V)
}

export function sortRows<T, K extends string>(
  rows: readonly T[],
  state: SortState<K>,
  comparators: Record<K, (a: T, b: T) => number>,
  fallback: (a: T, b: T) => number,
): T[] {
  const copy = [...rows]
  if (!state.key || !state.dir) {
    return copy.sort(fallback)
  }
  const cmp = comparators[state.key]
  if (!cmp) {
    return copy.sort(fallback)
  }
  const dirSign = state.dir === 'desc' ? -1 : 1
  return copy.sort((a, b) => {
    const raw = cmp(a, b)
    if (raw === Infinity) return 1
    if (raw === -Infinity) return -1
    const directed = raw * dirSign
    if (directed !== 0) return directed
    return fallback(a, b)
  })
}
