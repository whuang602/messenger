import { buildWsUrl } from './api'
import type { ServerWsMessage, SocketStatus } from './types'

export interface SocketCallbacks {
  onStatus: (status: SocketStatus) => void
  onFrame: (frame: ServerWsMessage) => void
}

/**
 * Resilient WebSocket client for `/ws` with automatic exponential-backoff reconnect
 * and periodic application-level pings.
 */
export class MessengerSocket {
  private readonly baseUrl: string
  private readonly token: string
  private readonly callbacks: SocketCallbacks
  private ws: WebSocket | null = null
  private closedManually = false
  private reconnectAttempt = 0
  private reconnectTimer: number | null = null
  private pingTimer: number | null = null

  constructor(baseUrl: string, token: string, callbacks: SocketCallbacks) {
    this.baseUrl = baseUrl
    this.token = token
    this.callbacks = callbacks
  }

  connect(): void {
    this.closedManually = false
    this.openSocket()
  }

  close(): void {
    this.closedManually = true
    this.clearTimers()
    if (this.ws) {
      this.ws.onopen = null
      this.ws.onmessage = null
      this.ws.onerror = null
      this.ws.onclose = null
      if (
        this.ws.readyState === WebSocket.OPEN ||
        this.ws.readyState === WebSocket.CONNECTING
      ) {
        this.ws.close(1000, 'client_logout')
      }
      this.ws = null
    }
    this.callbacks.onStatus('disconnected')
  }

  isOpen(): boolean {
    return this.ws !== null && this.ws.readyState === WebSocket.OPEN
  }

  sendMessage(payload: {
    client_msg_id: string
    conversation_id?: string
    recipient_id?: string
    body: string
    content_type?: string
  }): boolean {
    if (!this.isOpen() || !this.ws) return false
    this.ws.send(
      JSON.stringify({
        type: 'send_message',
        ...payload,
      }),
    )
    return true
  }

  private openSocket(): void {
    this.clearTimers()
    this.callbacks.onStatus(this.reconnectAttempt > 0 ? 'reconnecting' : 'connecting')

    const url = buildWsUrl(this.baseUrl, this.token)
    const ws = new WebSocket(url)
    this.ws = ws

    ws.onopen = () => {
      this.reconnectAttempt = 0
      this.callbacks.onStatus('connected')
      this.pingTimer = window.setInterval(() => {
        if (this.ws && this.ws.readyState === WebSocket.OPEN) {
          this.ws.send(JSON.stringify({ type: 'ping' }))
        }
      }, 25_000)
    }

    ws.onmessage = (event) => {
      if (typeof event.data !== 'string') return
      try {
        const frame = JSON.parse(event.data) as ServerWsMessage
        this.callbacks.onFrame(frame)
      } catch {
        // Ignore malformed frames
      }
    }

    ws.onerror = () => {
      // onclose handles reconnect
    }

    ws.onclose = () => {
      this.clearTimers()
      this.ws = null
      if (this.closedManually) {
        this.callbacks.onStatus('disconnected')
        return
      }
      this.callbacks.onStatus('reconnecting')
      const delay = Math.min(1000 * 2 ** this.reconnectAttempt, 15_000)
      this.reconnectAttempt += 1
      this.reconnectTimer = window.setTimeout(() => {
        if (!this.closedManually) {
          this.openSocket()
        }
      }, delay)
    }
  }

  private clearTimers(): void {
    if (this.reconnectTimer !== null) {
      window.clearTimeout(this.reconnectTimer)
      this.reconnectTimer = null
    }
    if (this.pingTimer !== null) {
      window.clearInterval(this.pingTimer)
      this.pingTimer = null
    }
  }
}
