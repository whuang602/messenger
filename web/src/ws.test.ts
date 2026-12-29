import assert from 'node:assert/strict'
import { afterEach, beforeEach, describe, it, mock } from 'node:test'
import type { SocketStatus } from './types.ts'
import { MessengerSocket, reconnectDelay } from './ws.ts'

class MockWebSocket {
  static instances: MockWebSocket[] = []
  readyState = 0
  sent: string[] = []
  closedWith: { code?: number; reason?: string } | null = null
  throwOnSend = false
  onopen: (() => void) | null = null
  onmessage: ((e: { data: unknown }) => void) | null = null
  onerror: (() => void) | null = null
  onclose: (() => void) | null = null
  readonly url: string

  constructor(url: string) {
    this.url = url
    MockWebSocket.instances.push(this)
  }
  send(data: string): void {
    if (this.throwOnSend) throw new Error('InvalidStateError')
    this.sent.push(data)
  }
  close(code?: number, reason?: string): void {
    this.closedWith = { code, reason }
    this.readyState = 3
  }
  // Test helpers
  open(): void {
    this.readyState = 1
    this.onopen?.()
  }
  receive(frame: unknown): void {
    this.onmessage?.({ data: JSON.stringify(frame) })
  }
  drop(): void {
    this.readyState = 3
    this.onclose?.()
  }
}

const g = globalThis as unknown as { WebSocket?: unknown }
let realWebSocket: unknown

async function flushMicrotasks(): Promise<void> {
  await Promise.resolve()
  await Promise.resolve()
}

function makeSocket(
  opts: {
    random?: () => number
    fetchTicket?: (signal?: AbortSignal) => Promise<string>
    ticketTimeoutMs?: number
  } = {},
) {
  const statuses: SocketStatus[] = []
  const frames: unknown[] = []
  const disconnects: Array<[boolean, number]> = []
  let ticketCounter = 0
  const sock = new MessengerSocket(
    'http://h:8080',
    'tok',
    {
      onStatus: (s) => statuses.push(s),
      onFrame: (f) => frames.push(f),
      onDisconnect: (manual, attempt) => disconnects.push([manual, attempt]),
    },
    {
      random: opts.random ?? (() => 0.5),
      ticketTimeoutMs: opts.ticketTimeoutMs,
      fetchTicket: opts.fetchTicket ?? (async () => `tkt-${++ticketCounter}`),
    },
  )
  return { sock, statuses, frames, disconnects }
}

beforeEach(() => {
  realWebSocket = g.WebSocket
  g.WebSocket = MockWebSocket
  MockWebSocket.instances = []
  mock.timers.enable({ apis: ['setTimeout', 'setInterval'] })
})

afterEach(() => {
  mock.timers.reset()
  g.WebSocket = realWebSocket
})

describe('reconnectDelay', () => {
  it('grows exponentially from 1s and caps at 15s', () => {
    const mid = () => 0.5 // zero jitter
    assert.equal(reconnectDelay(1, 1000, 15_000, 0.2, mid), 1000)
    assert.equal(reconnectDelay(2, 1000, 15_000, 0.2, mid), 2000)
    assert.equal(reconnectDelay(4, 1000, 15_000, 0.2, mid), 8000)
    assert.equal(reconnectDelay(10, 1000, 15_000, 0.2, mid), 15_000)
  })

  it('applies ±20% jitter', () => {
    assert.equal(reconnectDelay(2, 1000, 15_000, 0.2, () => 0), 1600)
    assert.equal(reconnectDelay(2, 1000, 15_000, 0.2, () => 0.999999), 2400)
  })
})

describe('MessengerSocket', () => {
  it('connects once using a single-use ticket, ignoring duplicate connect() calls', async () => {
    const { sock, statuses } = makeSocket()
    sock.connect()
    sock.connect()
    await flushMicrotasks()
    assert.equal(MockWebSocket.instances.length, 1)
    assert.equal(MockWebSocket.instances[0].url, 'ws://h:8080/ws?ticket=tkt-1')
    MockWebSocket.instances[0].open()
    sock.connect()
    await flushMicrotasks()
    assert.equal(MockWebSocket.instances.length, 1)
    assert.deepEqual(statuses, ['connecting', 'connected'])
  })

  it('delivers parsed frames and ignores malformed ones', async () => {
    const { sock, frames } = makeSocket()
    sock.connect()
    await flushMicrotasks()
    const ws = MockWebSocket.instances[0]
    ws.open()
    ws.receive({ type: 'pong' })
    ws.onmessage?.({ data: '{not json' })
    assert.deepEqual(frames, [{ type: 'pong' }])
  })

  it('returns false from sendMessage when closed or when send throws', async () => {
    const { sock } = makeSocket()
    assert.equal(sock.sendMessage({ client_msg_id: 'x', body: 'hi' }), false)
    sock.connect()
    await flushMicrotasks()
    const ws = MockWebSocket.instances[0]
    ws.open()
    assert.equal(sock.sendMessage({ client_msg_id: 'x', body: 'hi' }), true)
    assert.equal(JSON.parse(ws.sent[0]).type, 'send_message')
    ws.throwOnSend = true
    assert.equal(sock.sendMessage({ client_msg_id: 'y', body: 'hi' }), false)
  })

  it('reconnects with fresh tickets, backoff, and reports attempts via onDisconnect', async () => {
    const { sock, statuses, disconnects } = makeSocket()
    sock.connect()
    await flushMicrotasks()
    MockWebSocket.instances[0].open()
    MockWebSocket.instances[0].drop()
    assert.deepEqual(disconnects, [[false, 1]])
    assert.equal(statuses.at(-1), 'reconnecting')

    mock.timers.tick(999)
    await flushMicrotasks()
    assert.equal(MockWebSocket.instances.length, 1)
    mock.timers.tick(1)
    await flushMicrotasks()
    assert.equal(MockWebSocket.instances.length, 2)
    assert.equal(MockWebSocket.instances[1].url, 'ws://h:8080/ws?ticket=tkt-2')

    MockWebSocket.instances[1].drop()
    assert.deepEqual(disconnects.at(-1), [false, 2])
    mock.timers.tick(2000)
    await flushMicrotasks()
    assert.equal(MockWebSocket.instances.length, 3)
    assert.equal(MockWebSocket.instances[2].url, 'ws://h:8080/ws?ticket=tkt-3')

    // A successful open resets the attempt counter.
    MockWebSocket.instances[2].open()
    MockWebSocket.instances[2].drop()
    assert.deepEqual(disconnects.at(-1), [false, 1])
  })

  it('stops reconnecting when onDisconnect closes the socket', async () => {
    const statuses: SocketStatus[] = []
    const sock: MessengerSocket = new MessengerSocket(
      'http://h',
      'tok',
      {
        onStatus: (s) => statuses.push(s),
        onFrame: () => {},
        onDisconnect: (manual) => {
          if (!manual) sock.close('session_invalid')
        },
      },
      { random: () => 0.5, fetchTicket: async () => 'tkt-1' },
    )
    sock.connect()
    await flushMicrotasks()
    MockWebSocket.instances[0].drop()
    mock.timers.tick(60_000)
    await flushMicrotasks()
    assert.equal(MockWebSocket.instances.length, 1)
    assert.equal(statuses.at(-1), 'disconnected')
  })

  it('close(reason) sends the reason and prevents reconnects', async () => {
    const { sock, disconnects, statuses } = makeSocket()
    sock.connect()
    await flushMicrotasks()
    const ws = MockWebSocket.instances[0]
    ws.open()
    sock.close('client_logout')
    assert.deepEqual(ws.closedWith, { code: 1000, reason: 'client_logout' })
    assert.deepEqual(disconnects, [[true, 0]])
    assert.equal(statuses.at(-1), 'disconnected')
    mock.timers.tick(60_000)
    await flushMicrotasks()
    assert.equal(MockWebSocket.instances.length, 1)
  })

  it('defaults the close reason to client_close', async () => {
    const { sock } = makeSocket()
    sock.connect()
    await flushMicrotasks()
    const ws = MockWebSocket.instances[0]
    sock.close()
    assert.deepEqual(ws.closedWith, { code: 1000, reason: 'client_close' })
  })

  it('pings every 25s and drops a silent socket after 60s', async () => {
    const { sock, disconnects } = makeSocket()
    sock.connect()
    await flushMicrotasks()
    const ws = MockWebSocket.instances[0]
    ws.open()
    mock.timers.tick(25_000)
    assert.deepEqual(ws.sent.map((s) => JSON.parse(s).type), ['ping'])
    ws.receive({ type: 'pong' }) // activity at t=25s
    mock.timers.tick(59_999)
    assert.equal(ws.closedWith, null)
    mock.timers.tick(1)
    assert.deepEqual(ws.closedWith, { code: 4000, reason: 'activity_timeout' })
    assert.deepEqual(disconnects, [[false, 1]])
    mock.timers.tick(1000)
    await flushMicrotasks()
    assert.equal(MockWebSocket.instances.length, 2)
  })

  it('survives a throwing WebSocket constructor by scheduling a retry', async () => {
    g.WebSocket = class {
      constructor() {
        throw new Error('SecurityError')
      }
    }
    const { sock, disconnects } = makeSocket()
    assert.doesNotThrow(() => sock.connect())
    await flushMicrotasks()
    assert.deepEqual(disconnects, [[false, 1]])
    sock.close()
  })

  it('triggers onDisconnect and reconnect backoff when ticket fetch fails', async () => {
    let calls = 0
    const { sock, disconnects } = makeSocket({
      fetchTicket: async () => {
        calls += 1
        if (calls === 1) throw new Error('network error')
        return 'tkt-recovered'
      },
    })
    sock.connect()
    await flushMicrotasks()
    assert.deepEqual(disconnects, [[false, 1]])
    assert.equal(MockWebSocket.instances.length, 0)
    mock.timers.tick(1000)
    await flushMicrotasks()
    assert.equal(MockWebSocket.instances.length, 1)
    assert.equal(MockWebSocket.instances[0].url, 'ws://h:8080/ws?ticket=tkt-recovered')
    sock.close()
  })

  it('aborts a hung ticket fetch after ticketTimeoutMs and retries with backoff', async () => {
    let calls = 0
    let firstAborted = false
    const { sock, disconnects } = makeSocket({
      fetchTicket: (signal) => {
        calls += 1
        if (calls === 1) {
          return new Promise<string>((_, reject) => {
            signal?.addEventListener('abort', () => {
              firstAborted = true
              reject(new DOMException('Aborted', 'AbortError'))
            })
          })
        }
        return Promise.resolve('tkt-after-timeout')
      },
    })

    sock.connect()
    await flushMicrotasks()
    assert.equal(calls, 1)
    assert.equal(firstAborted, false)
    assert.equal(MockWebSocket.instances.length, 0)

    // Still pending just before the default 15s ticket timeout.
    mock.timers.tick(14_999)
    await flushMicrotasks()
    assert.equal(firstAborted, false)
    assert.deepEqual(disconnects, [])

    // At 15s, the hung request is aborted once and enters normal reconnect backoff.
    mock.timers.tick(1)
    await flushMicrotasks()
    assert.equal(firstAborted, true)
    assert.deepEqual(disconnects, [[false, 1]])
    assert.equal(MockWebSocket.instances.length, 0)

    // After 1s reconnect backoff, a fresh ticket fetch succeeds and opens the socket.
    mock.timers.tick(1000)
    await flushMicrotasks()
    assert.equal(calls, 2)
    assert.equal(MockWebSocket.instances.length, 1)
    assert.equal(MockWebSocket.instances[0].url, 'ws://h:8080/ws?ticket=tkt-after-timeout')
    sock.close()
  })

  it('mints WS tickets via cookie auth (credentials: include, no Bearer header) when token is null', async () => {
    const realFetch = globalThis.fetch
    const realWindow = (globalThis as { window?: unknown }).window
    const fetchCalls: Array<{ url: string; init: RequestInit }> = []
    ;(globalThis as { window?: unknown }).window = {
      location: { protocol: 'https:', host: 'chat.example.com', origin: 'https://chat.example.com' },
    }
    globalThis.fetch = (async (url: string, init: RequestInit) => {
      fetchCalls.push({ url, init })
      return {
        status: 200,
        ok: true,
        text: async () => JSON.stringify({ ticket: 'cookie-ticket-42', expires_in_seconds: 30 }),
      } as unknown as Response
    }) as typeof fetch

    try {
      const sock = new MessengerSocket('', null, {
        onStatus: () => {},
        onFrame: () => {},
      })
      sock.connect()
      await flushMicrotasks()
      await flushMicrotasks()
      await flushMicrotasks()

      assert.equal(fetchCalls.length, 1)
      assert.equal(fetchCalls[0].url, '/api/v1/auth/ws-ticket')
      assert.equal(fetchCalls[0].init.method, 'POST')
      assert.equal(fetchCalls[0].init.credentials, 'include')
      assert.equal(
        (fetchCalls[0].init.headers as Record<string, string>).Authorization,
        undefined,
      )
      assert.equal(MockWebSocket.instances.length, 1)
      assert.equal(
        MockWebSocket.instances[0].url,
        'wss://chat.example.com/ws?ticket=cookie-ticket-42',
      )
      sock.close()
    } finally {
      globalThis.fetch = realFetch
      if (realWindow === undefined) {
        delete (globalThis as { window?: unknown }).window
      } else {
        ;(globalThis as { window?: unknown }).window = realWindow
      }
    }
  })
})
