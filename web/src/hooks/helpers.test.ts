import assert from 'node:assert/strict'
import { afterEach, describe, it } from 'node:test'
import { ApiClientError } from '../api.ts'
import type { Conversation, Message } from '../types.ts'
import {
  STORAGE_SERVER_URL,
  STORAGE_SESSION,
  applyLatestMessage,
  errorMessage,
  isUnauthorized,
  loadSavedSession,
  omitKey,
  parseSession,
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
  it('parses valid sessions and rejects malformed or incomplete JSON', () => {
    const valid = {
      token: 'tok-1',
      user: { id: 'u1', username: 'alice', created_at: '2026-01-01T00:00:00Z' },
      serverUrl: 'https://chat.example.com',
    }
    assert.deepEqual(parseSession(JSON.stringify(valid)), valid)
    assert.equal(parseSession(null), null)
    assert.equal(parseSession('{not-json'), null)
    assert.equal(parseSession(JSON.stringify({ ...valid, token: '' })), null)
    assert.equal(parseSession(JSON.stringify({ ...valid, user: { username: 'alice' } })), null)
    assert.equal(parseSession(JSON.stringify({ ...valid, serverUrl: 42 })), null)
  })

  it('loads saved session only when serverUrl matches and discards mismatched entries', () => {
    const saved = {
      token: 'tok-1',
      user: { id: 'u1', username: 'alice', created_at: '2026-01-01T00:00:00Z' },
      serverUrl: 'https://a.example.com',
    }
    const localStorage = makeStorage({
      [STORAGE_SESSION]: JSON.stringify(saved),
      [STORAGE_SERVER_URL]: 'https://a.example.com///',
    })
    ;(globalThis as { window?: unknown }).window = { localStorage }

    assert.equal(readStoredServerUrl(), 'https://a.example.com')
    assert.deepEqual(loadSavedSession('https://a.example.com'), saved)
    assert.equal(loadSavedSession('https://b.example.com'), null)
    assert.equal(localStorage.getItem(STORAGE_SESSION), null)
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
