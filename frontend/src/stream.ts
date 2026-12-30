// frontend/src/stream.ts — SSE 订阅与连接状态管理
import { api, buildUrl } from './api'

export type StreamState = 'disconnected' | 'connecting' | 'connected' | 'reconnecting'
type EventHandler = (data: unknown) => void
type StateHandler = (state: StreamState) => void

const RECONNECT_DELAYS_MS = [1500, 3000, 6000, 12000, 15000]

export class VeilinkStream {
  private es: EventSource | null = null
  private handlers = new Map<string, Set<EventHandler>>()
  private stateHandlers = new Set<StateHandler>()
  private state: StreamState = 'disconnected'
  private types?: string[]
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null
  private reconnectAttempt = 0
  private active = false
  private generation = 0

  getState(): StreamState {
    return this.state
  }

  private setState(next: StreamState) {
    if (this.state === next) return
    this.state = next
    this.stateHandlers.forEach((fn) => {
      try { fn(next) } catch { /* ignore */ }
    })
  }

  onState(fn: StateHandler): () => void {
    this.stateHandlers.add(fn)
    fn(this.state)
    return () => { this.stateHandlers.delete(fn) }
  }

  private scheduleReconnect(gen: number) {
    if (!this.active || gen !== this.generation || this.reconnectTimer !== null) return
    this.setState('reconnecting')
    const idx = Math.min(this.reconnectAttempt, RECONNECT_DELAYS_MS.length - 1)
    const delay = RECONNECT_DELAYS_MS[idx]
    this.reconnectAttempt += 1
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null
      if (!this.active || gen !== this.generation) return
      void this.connect(this.types)
    }, delay)
  }

  async connect(types?: string[]) {
    this.clearReconnect()
    this.es?.close()
    this.es = null
    this.types = types ? [...types] : undefined
    this.active = true
    const gen = ++this.generation
    this.setState(this.state === 'reconnecting' ? 'reconnecting' : 'connecting')

    let token = ''
    try {
      const res = await api<{ token: string }>('/stream/token', 'POST')
      token = res.token
    } catch {
      if (this.active && gen === this.generation) {
        this.scheduleReconnect(gen)
      }
      return
    }
    if (!this.active || gen !== this.generation) return

    const params = new URLSearchParams({ token })
    if (this.types?.length) params.set('types', this.types.join(','))
    const url = buildUrl(`/api/v1/stream?${params}`)
    const es = new EventSource(url)
    this.es = es

    const markConnected = () => {
      if (this.es === es && this.active) {
        this.reconnectAttempt = 0
        this.setState('connected')
      }
    }

    es.addEventListener('hello', markConnected)
    es.onopen = markConnected

    es.onmessage = (e) => this.dispatch('message', e.data)
    for (const type of ['log', 'node', 'tunnel', 'stats', 'telemetry']) {
      es.addEventListener(type, (e: MessageEvent) => {
        try {
          this.dispatch(type, JSON.parse(e.data))
        } catch { /* ignore malformed payload */ }
      })
    }

    es.onerror = () => {
      if (this.es === es) {
        es.close()
        this.es = null
      }
      this.scheduleReconnect(gen)
    }
  }

  on(type: string, fn: EventHandler): () => void {
    if (!this.handlers.has(type)) this.handlers.set(type, new Set())
    this.handlers.get(type)!.add(fn)
    return () => { this.handlers.get(type)?.delete(fn) }
  }

  private dispatch(type: string, data: unknown) {
    this.handlers.get(type)?.forEach((fn) => {
      try { fn(data) } catch (e) { console.error(e) }
    })
  }

  private clearReconnect() {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer)
      this.reconnectTimer = null
    }
  }

  disconnect() {
    this.active = false
    this.generation++
    this.reconnectAttempt = 0
    this.clearReconnect()
    this.es?.close()
    this.es = null
    this.setState('disconnected')
  }
}

export const stream = new VeilinkStream()
;(globalThis as Record<string, unknown>).__veilinkStream = stream
