import assert from 'node:assert/strict'
import { afterEach, describe, it } from 'node:test'
import { ApiClientError } from '../api.ts'
import type { Conversation, Message } from '../types.ts'
import {
  LEGACY_STORAGE_SESSION,
  STORAGE_SERVER_URL,
  applyLatestMessage,
  createTabId,
  errorMessage,
  isUnauthorized,
  omitKey,
  parseAuthSyncEvent,
  purgeLegacyStoredSession,
  readStoredServerUrl,
} from './helpers.ts'

function makeStorage(initial: Record<string, string> = {}): Storage {
  const map = new Map(Object.entries(initial))
  return {
    get length() {
      return map.size
    },
    clear() {
      map.clear()
    },
    getItem(key: string) {
      return map.get(key) ?? null
    },
    key(index: number) {
      return Array.from(map.keys())[index] ?? null
    },
    removeItem(key: string) {
      map.delete(key)
    },
    setItem(key: string, value: string) {
      map.set(key, value)
    },
  }
}

function makeConv(partial: Partial<Conversation> & { id: string }): Conversation {
  return {
    kind: 'direct',
    direct_key: 'u1:u2',
    members: ['u1', 'u2'],
    last_seq: 0,
    created_at: '2026-01-01T00:00:00Z',
    ...partial,
  }
}

function makeMsg(partial: Partial<Message> & { id: string; seq: number }): Message {
  return {
    conversation_id: 'c1',
    sender_id: 'u1',
    recipient_id: 'u2',
    content_type: 'text/plain',
    body: 'hello',
    created_at: '2026-01-01T00:00:00Z',
    delivered_at: null,
    ...partial,
  }
}

const originalWindow = (globalThis as { window?: unknown }).window

afterEach(() => {
  if (originalWindow === undefined) {
    delete (globalThis as { window?: unknown }).window
  } else {
    ;(globalThis as { window?: unknown }).window = originalWindow
  }
})

describe('hooks/helpers', () => {
  it('purges legacy messenger.session tokens from localStorage and sessionStorage without touching server URL', () => {
    const localStorage = makeStorage({
      [LEGACY_STORAGE_SESSION]: JSON.stringify({ token: 'old-secret-token' }),
      [STORAGE_SERVER_URL]: 'https://a.example.com///',
    })
    const sessionStorage = makeStorage({
      [LEGACY_STORAGE_SESSION]: JSON.stringify({ token: 'old-session-token' }),
    })
    ;(globalThis as { window?: unknown }).window = { localStorage, sessionStorage }

    assert.equal(readStoredServerUrl(), 'https://a.example.com')
    purgeLegacyStoredSession()
    assert.equal(localStorage.getItem(LEGACY_STORAGE_SESSION), null)
    assert.equal(sessionStorage.getItem(LEGACY_STORAGE_SESSION), null)
    assert.equal(readStoredServerUrl(), 'https://a.example.com')
  })

  it('parses valid non-secret cross-tab auth sync events from strings and objects and rejects malformed input', () => {
    const loginEvent = {
      kind: 'login' as const,
      serverUrl: '',
      senderId: 'tab-1',
      ts: 1700000000000,
    }
    const logoutEvent = {
      kind: 'logout' as const,
      serverUrl: 'https://chat.example.com',
      senderId: 'tab-2',
      ts: 1700000000100,
    }
    const rotatingEvent = {
      kind: 'session_rotating' as const,
      serverUrl: '',
      senderId: 'tab-3',
      ts: 1700000000150,
    }
    const rotatedEvent = {
      kind: 'session_rotated' as const,
      serverUrl: '',
      senderId: 'tab-3',
      ts: 1700000000200,
    }
    const abortedEvent = {
      kind: 'session_rotation_aborted' as const,
      serverUrl: '',
      senderId: 'tab-3',
      ts: 1700000000250,
    }

    assert.deepEqual(parseAuthSyncEvent(loginEvent), loginEvent)
    assert.deepEqual(parseAuthSyncEvent(JSON.stringify(logoutEvent)), logoutEvent)
    assert.deepEqual(parseAuthSyncEvent(JSON.stringify(rotatingEvent)), rotatingEvent)
    assert.deepEqual(parseAuthSyncEvent(JSON.stringify(rotatedEvent)), rotatedEvent)
    assert.deepEqual(parseAuthSyncEvent(JSON.stringify(abortedEvent)), abortedEvent)

    // Strips any unexpected extra properties so secrets are never propagated.
    assert.deepEqual(
      parseAuthSyncEvent({ ...loginEvent, token: 'should-be-dropped' }),
      loginEvent,
    )
    assert.deepEqual(
      parseAuthSyncEvent({ ...rotatingEvent, token: 'should-be-dropped' }),
      rotatingEvent,
    )

    assert.equal(parseAuthSyncEvent(null), null)
    assert.equal(parseAuthSyncEvent(''), null)
    assert.equal(parseAuthSyncEvent('{not-json'), null)
    assert.equal(parseAuthSyncEvent({ ...loginEvent, kind: 'unknown' }), null)
    assert.equal(parseAuthSyncEvent({ ...loginEvent, senderId: '' }), null)
    assert.equal(parseAuthSyncEvent({ ...loginEvent, serverUrl: 42 }), null)
    assert.equal(parseAuthSyncEvent({ ...loginEvent, ts: Number.NaN }), null)
  })

  it('creates unique non-empty tab identifiers', () => {
    const a = createTabId()
    const b = createTabId()
    assert.ok(a.length > 0)
    assert.notEqual(a, b)
  })

  it('omits keys without cloning when absent', () => {
    const input = { a: 1, b: 2 }
    assert.equal(omitKey(input, 'c'), input)
    assert.deepEqual(omitKey(input, 'a'), { b: 2 })
  })

  it('updates conversation last_seq and last_message monotonically without clobbering newer ones', () => {
    const m1 = makeMsg({ id: 'm1', conversation_id: 'c1', seq: 5, body: 'fifth' })
    const m2 = makeMsg({ id: 'm2', conversation_id: 'c1', seq: 6, body: 'sixth' })
    const mOlder = makeMsg({ id: 'm0', conversation_id: 'c1', seq: 4, body: 'fourth' })
    const list = [makeConv({ id: 'c1', last_seq: 5, last_message: m1 }), makeConv({ id: 'c2' })]

    assert.equal(applyLatestMessage(list, mOlder), list)

    const updated = applyLatestMessage(list, m2)
    assert.notEqual(updated, list)
    assert.equal(updated[0].last_seq, 6)
    assert.equal(updated[0].last_message?.id, 'm2')
    assert.equal(updated[1], list[1])
  })

  it('detects 401 ApiClientError and formats fallback errors', () => {
    assert.equal(isUnauthorized(new ApiClientError(401, 'unauthorized', 'expired')), true)
    assert.equal(isUnauthorized(new ApiClientError(403, 'forbidden', 'denied')), false)
    assert.equal(isUnauthorized(new Error('nope')), false)
    assert.equal(errorMessage(new Error('boom'), 'fallback'), 'boom')
    assert.equal(errorMessage(null, 'fallback'), 'fallback')
  })
})
