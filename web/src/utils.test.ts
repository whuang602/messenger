import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { UiMessage } from './types.ts'
import {
  ADMIN_TOKEN_STORAGE_KEY,
  formatBytes,
  hasOlderMessages,
  initialsFor,
  mergeMessages,
  persistedSeqBounds,
  safeStorageGet,
  safeStorageRemove,
  safeStorageSet,
  utf8ByteLength,
} from './utils.ts'

function msg(partial: Partial<UiMessage> & { id: string; seq: number }): UiMessage {
  return {
    conversation_id: 'c1',
    sender_id: 'u1',
    recipient_id: 'u2',
    content_type: 'text/plain',
    body: 'hi',
    created_at: '2026-01-01T00:00:00Z',
    delivered_at: null,
    ...partial,
  }
}

class MemoryStorage {
  private data = new Map<string, string>()
  throwing = false
  getItem(key: string): string | null {
    if (this.throwing) throw new Error('SecurityError')
    return this.data.get(key) ?? null
  }
  setItem(key: string, value: string): void {
    if (this.throwing) throw new Error('QuotaExceededError')
    this.data.set(key, value)
  }
  removeItem(key: string): void {
    if (this.throwing) throw new Error('SecurityError')
    this.data.delete(key)
  }
}

describe('safeStorage helpers', () => {
  it('round-trips values', () => {
    const s = new MemoryStorage() as unknown as Storage
    safeStorageSet(s, 'k', 'v')
    assert.equal(safeStorageGet(s, 'k'), 'v')
    safeStorageRemove(s, 'k')
    assert.equal(safeStorageGet(s, 'k'), null)
  })

  it('never throws when storage is unavailable', () => {
    const mem = new MemoryStorage()
    mem.throwing = true
    const s = mem as unknown as Storage
    assert.doesNotThrow(() => safeStorageSet(s, 'k', 'v'))
    assert.doesNotThrow(() => safeStorageRemove(s, 'k'))
    assert.equal(safeStorageGet(s, 'k'), null)
  })

  it('exposes the admin token key', () => {
    assert.equal(ADMIN_TOKEN_STORAGE_KEY, 'messenger.admin_token')
  })
})

describe('mergeMessages', () => {
  it('replaces an optimistic row with its ack by client_msg_id', () => {
    const optimistic = msg({ id: 'optimistic:x', seq: 0, client_msg_id: 'x', local_status: 'sending' })
    const merged = mergeMessages([optimistic], [msg({ id: 'm1', seq: 1, client_msg_id: 'x' })])
    assert.deepEqual(
      merged.map((m) => [m.id, m.local_status]),
      [['m1', undefined]],
    )
  })

  it('preserves delivered_at when a later copy lacks it', () => {
    const merged = mergeMessages(
      [msg({ id: 'm1', seq: 1, delivered_at: '2026-01-01T00:00:05Z' })],
      [msg({ id: 'm1', seq: 1, delivered_at: null })],
    )
    assert.equal(merged[0].delivered_at, '2026-01-01T00:00:05Z')
  })

  it('orders by seq, de-duplicates and keeps pending rows last', () => {
    const merged = mergeMessages(
      [msg({ id: 'p', seq: 0, client_msg_id: 'p' }), msg({ id: 'm3', seq: 3 })],
      [msg({ id: 'm1', seq: 1 }), msg({ id: 'm3', seq: 3 }), msg({ id: 'm2', seq: 2 })],
    )
    assert.deepEqual(
      merged.map((m) => m.id),
      ['m1', 'm2', 'm3', 'p'],
    )
  })

  it('tie-breaks equal seq by parsed timestamp, not string order', () => {
    const merged = mergeMessages(
      [],
      [
        msg({ id: 'b', seq: 0, created_at: '2026-01-01T00:00:00.5Z' }),
        msg({ id: 'a', seq: 0, created_at: '2026-01-01T00:00:00Z' }),
      ],
    )
    assert.deepEqual(
      merged.map((m) => m.id),
      ['a', 'b'],
    )
  })
})

describe('history bounds', () => {
  it('ignores optimistic rows', () => {
    assert.equal(persistedSeqBounds([msg({ id: 'p', seq: 0 })]), null)
    assert.deepEqual(
      persistedSeqBounds([msg({ id: 'a', seq: 7 }), msg({ id: 'b', seq: 3 }), msg({ id: 'p', seq: 0 })]),
      { oldest: 3, newest: 7 },
    )
  })

  it('hides Load Older once seq 1 or the server floor is reached', () => {
    assert.equal(hasOlderMessages([msg({ id: 'a', seq: 1 }), msg({ id: 'b', seq: 60 })], undefined), false)
    assert.equal(hasOlderMessages([msg({ id: 'b', seq: 60 })], undefined), true)
    assert.equal(hasOlderMessages([msg({ id: 'b', seq: 60 })], 60), false)
    assert.equal(hasOlderMessages([], undefined), false)
  })
})

describe('text helpers', () => {
  it('counts UTF-8 bytes', () => {
    assert.equal(utf8ByteLength('a'), 1)
    assert.equal(utf8ByteLength('é'), 2)
    assert.equal(utf8ByteLength('😀'), 4)
  })

  it('derives initials', () => {
    assert.equal(initialsFor('alice'), 'AL')
    assert.equal(initialsFor('bob.smith'), 'BS')
    assert.equal(initialsFor('  '), '?')
  })

  it('formats bytes', () => {
    assert.equal(formatBytes(null), '—')
    assert.equal(formatBytes(512), '512 B')
    assert.equal(formatBytes(2048), '2.0 KB')
    assert.equal(formatBytes(3 * 1024 * 1024), '3.00 MB')
  })
})
