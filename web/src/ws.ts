import { MessengerApi, buildWsUrl, stripClientOnlyMessageFields } from './api.ts'
import type { ServerWsMessage, SocketStatus } from './types.ts'

export interface SocketCallbacks {
  onStatus: (status: SocketStatus) => void
  onFrame: (frame: ServerWsMessage) => void
  /**
   * Fired whenever the socket goes away. `wasManual` is true for `close()`; for unexpected drops
   * `attempt` is the 1-based reconnect attempt about to be scheduled, so the owner can probe the
   * session (e.g. `GET /users/me`) and call `close()` on a 401 instead of reconnecting forever.
   */
  onDisconnect?: (wasManual: boolean, attempt: number) => void
}

export interface SocketOptions {
  /** First reconnect delay (default 1s), doubled per attempt. */
  baseDelayMs?: number
  /** Reconnect delay cap (default 15s). */
  maxDelayMs?: number
  /** Symmetric jitter ratio applied to each delay (default 0.2 = ±20%). */
  jitterRatio?: number
  /** Application-level ping interval (default 25s). */
  pingIntervalMs?: number
  /** Close and reconnect when nothing (not even a pong) arrives for this long (default 60s). */
  activityTimeoutMs?: number
  /** Abort a hung /ws-ticket request after this long (default 15s) and retry with backoff. */
  ticketTimeoutMs?: number
  /** Random source in [0, 1) for jitter; injectable for tests. */
  random?: () => number
  /** Fetches a short-lived single-use WS ticket; defaults to POST /api/v1/auth/ws-ticket. */
  fetchTicket?: (signal?: AbortSignal) => Promise<string>
}

const WS_CONNECTING = 0
const WS_OPEN = 1

type Timer = ReturnType<typeof setTimeout>

/** Computes the reconnect delay for a 1-based attempt: exponential from `base`, ±jitter, capped at `max`. */
export function reconnectDelay(
  attempt: number,
  baseDelayMs = 1000,
  maxDelayMs = 15_000,
  jitterRatio = 0.2,
  random: () => number = Math.random,
): number {
  const exp = Math.min(baseDelayMs * 2 ** Math.max(0, attempt - 1), maxDelayMs)
  const jitter = exp * jitterRatio * (random() * 2 - 1)
  return Math.round(Math.min(maxDelayMs, Math.max(0, exp + jitter)))
}

/**
 * Resilient WebSocket client for `/ws` with exponential-backoff (+jitter) reconnect,
 * periodic application-level pings and a dead-socket activity timeout.
 */
export class MessengerSocket {
  private readonly baseUrl: string
  private readonly callbacks: SocketCallbacks
  private readonly opts: Required<SocketOptions>
  private ws: WebSocket | null = null
  private closedManually = false
  private reconnectAttempt = 0
  private reconnectTimer: Timer | null = null
  private pingTimer: ReturnType<typeof setInterval> | null = null
  private activityTimer: Timer | null = null
  private ticketTimer: Timer | null = null
  private openSeq = 0
  private ticketAbort: AbortController | null = null

  constructor(
    baseUrl: string,
    token: string | null,
    callbacks: SocketCallbacks,
    options: SocketOptions = {},
  ) {
    this.baseUrl = baseUrl
    this.callbacks = callbacks
    const api = new MessengerApi(baseUrl)
    this.opts = {
      baseDelayMs: options.baseDelayMs ?? 1000,
      maxDelayMs: options.maxDelayMs ?? 15_000,
      jitterRatio: options.jitterRatio ?? 0.2,
      pingIntervalMs: options.pingIntervalMs ?? 25_000,
      activityTimeoutMs: options.activityTimeoutMs ?? 60_000,
      ticketTimeoutMs: options.ticketTimeoutMs ?? 15_000,
      random: options.random ?? Math.random,
      fetchTicket:
        options.fetchTicket ??
        (async (signal?: AbortSignal) => {
          const res = await api.createWsTicket(token, signal)
          return res.ticket
        }),
    }
  }

  /** Opens the socket. No-op while already open or connecting; skips any pending backoff wait. */
  connect(): void {
    if (
      this.ticketAbort !== null ||
      (this.ws &&
        (this.ws.readyState === WS_CONNECTING || this.ws.readyState === WS_OPEN))
    ) {
      return
    }
    this.closedManually = false
    this.openSocket()
  }

  /** Closes permanently (until `connect()`), sending `reason` in the close frame. */
  close(reason = 'client_close'): void {
    const hadSocket =
      this.ws !== null || this.reconnectTimer !== null || this.ticketAbort !== null
    this.closedManually = true
    this.openSeq += 1
    this.abortTicketFetch()
    this.clearTimers()
    this.detachAndClose(1000, reason)
    this.callbacks.onStatus('disconnected')
    if (hadSocket) {
      this.callbacks.onDisconnect?.(true, this.reconnectAttempt)
    }
    this.reconnectAttempt = 0
  }

  isOpen(): boolean {
    return this.ws !== null && this.ws.readyState === WS_OPEN
  }

  /** Sends a chat message frame. Returns false (caller should fall back to HTTP) if not sent. */
  sendMessage(payload: {
    client_msg_id: string
    conversation_id?: string
    recipient_id?: string
    body: string
    content_type?: string
    attachment_id?: string
  }): boolean {
    if (!this.isOpen() || !this.ws) return false
    try {
      this.ws.send(
        JSON.stringify({
          type: 'send_message',
          ...payload,
        }),
      )
      return true
    } catch {
      return false
    }
  }

  /** Sends a read-cursor advancement frame over the open WebSocket. */
  sendMarkRead(conversationId: string, seq: number): boolean {
    if (!this.isOpen() || !this.ws) return false
    try {
      this.ws.send(
        JSON.stringify({
          type: 'mark_read',
          conversation_id: conversationId,
          seq,
        }),
      )
      return true
    } catch {
      return false
    }
  }

  private openSocket(): void {
    this.clearTimers()
    this.abortTicketFetch()
    const seq = ++this.openSeq
    this.callbacks.onStatus(this.reconnectAttempt > 0 ? 'reconnecting' : 'connecting')

    const ctrl = new AbortController()
    this.ticketAbort = ctrl
    this.ticketTimer = setTimeout(() => {
      this.ticketTimer = null
      if (this.ticketAbort !== ctrl || this.closedManually || seq !== this.openSeq) return
      this.ticketAbort = null
      ctrl.abort()
      this.ws = null
      this.handleUnexpectedClose()
    }, this.opts.ticketTimeoutMs)

    void this.opts
      .fetchTicket(ctrl.signal)
      .then(
        (ticket) => {
          this.clearTicketTimer()
          if (this.ticketAbort === ctrl) {
            this.ticketAbort = null
          }
          if (this.closedManually || seq !== this.openSeq || ctrl.signal.aborted) return
          this.openWebSocketWithTicket(ticket)
        },
        () => {
          this.clearTicketTimer()
          const wasActive = this.ticketAbort === ctrl
          if (wasActive) {
            this.ticketAbort = null
          }
          if (this.closedManually || seq !== this.openSeq || !wasActive) return
          this.ws = null
          this.handleUnexpectedClose()
        },
      )
  }

  private openWebSocketWithTicket(ticket: string): void {
    let ws: WebSocket
    try {
      ws = new WebSocket(buildWsUrl(this.baseUrl, ticket))
    } catch {
      // Invalid URL / mixed-content SecurityError: treat like a failed connection attempt.
      this.ws = null
      this.handleUnexpectedClose()
      return
    }
    this.ws = ws
    // Also bounds a handshake that never completes.
    this.resetActivityTimer()

    ws.onopen = () => {
      if (this.ws !== ws) return
      this.reconnectAttempt = 0
      this.resetActivityTimer()
      this.callbacks.onStatus('connected')
      this.pingTimer = setInterval(() => {
        if (this.ws === ws && ws.readyState === WS_OPEN) {
          try {
            ws.send(JSON.stringify({ type: 'ping' }))
          } catch {
            // onclose / activity timeout will recover
          }
        }
      }, this.opts.pingIntervalMs)
    }

    ws.onmessage = (event: MessageEvent) => {
      if (this.ws !== ws) return
      this.resetActivityTimer()
      if (typeof event.data !== 'string') return
      let frame: ServerWsMessage
      try {
        frame = JSON.parse(event.data) as ServerWsMessage
      } catch {
        return // Ignore malformed frames
      }
      // Strip any untrusted server-injected client-only fields (`e2ee`, `local_status`, `local_error`).
      if (frame && typeof frame === 'object') {
        if ((frame.type === 'message' || frame.type === 'message_ack') && frame.message) {
          stripClientOnlyMessageFields(frame.message as unknown as Record<string, unknown>)
        } else if (
          frame.type === 'conversation_updated' &&
          frame.conversation?.last_message
        ) {
          stripClientOnlyMessageFields(
            frame.conversation.last_message as unknown as Record<string, unknown>,
          )
        }
      }
      this.callbacks.onFrame(frame)
    }

    ws.onerror = () => {
      // onclose handles reconnect
    }

    ws.onclose = () => {
      if (this.ws !== ws) return
      this.ws = null
      this.handleUnexpectedClose()
    }
  }

  private abortTicketFetch(): void {
    this.clearTicketTimer()
    if (this.ticketAbort !== null) {
      this.ticketAbort.abort()
      this.ticketAbort = null
    }
  }

  private clearTicketTimer(): void {
    if (this.ticketTimer !== null) {
      clearTimeout(this.ticketTimer)
      this.ticketTimer = null
    }
  }

  private handleUnexpectedClose(): void {
    this.clearTimers()
    if (this.closedManually) {
      this.callbacks.onStatus('disconnected')
      return
    }
    this.reconnectAttempt += 1
    const attempt = this.reconnectAttempt
    this.callbacks.onStatus('reconnecting')
    this.callbacks.onDisconnect?.(false, attempt)
    // The owner may have called close() from onDisconnect.
    if (this.closedManually) return
    const delay = reconnectDelay(
      attempt,
      this.opts.baseDelayMs,
      this.opts.maxDelayMs,
      this.opts.jitterRatio,
      this.opts.random,
    )
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null
      if (!this.closedManually) {
        this.openSocket()
      }
    }, delay)
  }

  private resetActivityTimer(): void {
    if (this.activityTimer !== null) clearTimeout(this.activityTimer)
    this.activityTimer = setTimeout(() => {
      this.activityTimer = null
      if (this.closedManually || !this.ws) return
      // Half-open / silent socket: drop it and go through the normal reconnect path.
      this.detachAndClose(4000, 'activity_timeout')
      this.handleUnexpectedClose()
    }, this.opts.activityTimeoutMs)
  }

  private detachAndClose(code: number, reason: string): void {
    const ws = this.ws
    this.ws = null
    if (!ws) return
    ws.onopen = null
    ws.onmessage = null
    ws.onerror = null
    ws.onclose = null
    if (ws.readyState === WS_OPEN || ws.readyState === WS_CONNECTING) {
      try {
        ws.close(code, reason)
      } catch {
        // Already closing / invalid state; nothing else to do.
      }
    }
  }

  private clearTimers(): void {
    this.clearTicketTimer()
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer)
      this.reconnectTimer = null
    }
    if (this.pingTimer !== null) {
      clearInterval(this.pingTimer)
      this.pingTimer = null
    }
    if (this.activityTimer !== null) {
      clearTimeout(this.activityTimer)
      this.activityTimer = null
    }
  }
}
