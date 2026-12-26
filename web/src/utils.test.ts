import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { UiMessage } from './types.ts'
import {
  ADMIN_TOKEN_STORAGE_KEY,
  formatBytes,
  formatConversationPreview,
  formatDateDivider,
  formatRelativeDate,
  hasOlderMessages,
  initialsFor,
  isSameCalendarDay,
  mergeMessages,
  persistedSeqBounds,
  safeStorageGet,
  safeStorageRemove,
  safeStorageSet,
  shouldGroupWithPrevious,
  shouldLoadInitialHistoryPage,
  shouldShowMessageMeta,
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

  it('loads the initial history page even when offline WS frames arrived first', () => {
    const pushedOffline = [msg({ id: 'm4', seq: 4 }), msg({ id: 'm5', seq: 5 })]
    assert.equal(shouldLoadInitialHistoryPage(pushedOffline, false), true)
    assert.equal(shouldLoadInitialHistoryPage(pushedOffline, true), false)
    assert.equal(shouldLoadInitialHistoryPage([], true), true)
    assert.equal(shouldLoadInitialHistoryPage([msg({ id: 'opt', seq: 0 })], true), true)
  })
})

describe('date dividers and message grouping', () => {
  it('compares local calendar days accurately', () => {
    assert.equal(
      isSameCalendarDay(new Date(2026, 5, 10, 9, 0), new Date(2026, 5, 10, 23, 59)),
      true,
    )
    assert.equal(
      isSameCalendarDay(new Date(2026, 5, 10, 23, 59), new Date(2026, 5, 11, 0, 1)),
      false,
    )
  })

  it('labels Today, Yesterday, and older dates cleanly', () => {
    const now = new Date(2026, 11, 25, 14, 0, 0)
    const todayIso = new Date(2026, 11, 25, 9, 30, 0).toISOString()
    const yesterdayIso = new Date(2026, 11, 24, 18, 0, 0).toISOString()
    const olderSameYear = new Date(2026, 10, 3, 12, 0, 0).toISOString()
    const priorYear = new Date(2025, 6, 4, 12, 0, 0).toISOString()

    assert.equal(formatDateDivider(todayIso, now), 'Today')
    assert.equal(formatDateDivider(yesterdayIso, now), 'Yesterday')
    assert.equal(formatRelativeDate(yesterdayIso, now), 'Yesterday')
    assert.ok(formatDateDivider(olderSameYear, now).length > 0)
    assert.match(formatDateDivider(priorYear, now), /2025/)
    assert.equal(formatDateDivider('not-a-date', now), '')
  })

  it('groups consecutive same-sender messages within 5 minutes on the same day', () => {
    const t0 = new Date(2026, 5, 10, 12, 0, 0).toISOString()
    const t2m = new Date(2026, 5, 10, 12, 2, 0).toISOString()
    const t10m = new Date(2026, 5, 10, 12, 10, 0).toISOString()
    const m1 = msg({ id: 'm1', seq: 1, sender_id: 'u1', created_at: t0 })
    const m2 = msg({ id: 'm2', seq: 2, sender_id: 'u1', created_at: t2m })
    const m3 = msg({ id: 'm3', seq: 3, sender_id: 'u2', created_at: t2m })
    const m4 = msg({ id: 'm4', seq: 4, sender_id: 'u1', created_at: t10m })
    const failed = msg({ id: 'm5', seq: 0, sender_id: 'u1', created_at: t2m, local_status: 'failed' })

    assert.equal(shouldGroupWithPrevious(null, m1), false)
    assert.equal(shouldGroupWithPrevious(m1, m2), true)
    assert.equal(shouldGroupWithPrevious(m1, m3), false)
    assert.equal(shouldGroupWithPrevious(m1, m4), false)
    assert.equal(shouldGroupWithPrevious(m1, failed), false)
    assert.equal(shouldGroupWithPrevious(failed, m2), false)
  })

  it('shows metadata on group tails, sending rows, and failed rows', () => {
    const t0 = new Date(2026, 5, 10, 12, 0, 0).toISOString()
    const t1m = new Date(2026, 5, 10, 12, 1, 0).toISOString()
    const m1 = msg({ id: 'm1', seq: 1, sender_id: 'u1', created_at: t0 })
    const m2 = msg({ id: 'm2', seq: 2, sender_id: 'u1', created_at: t1m })
    const sending = msg({ id: 's1', seq: 0, sender_id: 'u1', created_at: t0, local_status: 'sending' })

    assert.equal(shouldShowMessageMeta(m1, m2), false)
    assert.equal(shouldShowMessageMeta(m2, null), true)
    assert.equal(shouldShowMessageMeta(sending, m2), true)
  })

  it('prioritizes non-empty drafts over last message in conversation previews', () => {
    const last = msg({ id: 'm1', seq: 1, sender_id: 'u1', body: 'hello\nworld' })
    assert.deepEqual(formatConversationPreview('  draft\ntext ', last, 'u1', 1), {
      isDraft: true,
      text: 'draft text',
    })
    assert.deepEqual(formatConversationPreview('   ', last, 'u1', 1), {
      isDraft: false,
      text: 'You: hello world',
    })
    assert.deepEqual(formatConversationPreview(undefined, last, 'u2', 1), {
      isDraft: false,
      text: 'hello world',
    })
    assert.deepEqual(formatConversationPreview(undefined, null, 'u1', 3), {
      isDraft: false,
      text: '3 messages',
    })
    assert.deepEqual(formatConversationPreview(undefined, null, 'u1', 0), {
      isDraft: false,
      text: 'No messages yet',
    })

    const imageOnly = msg({
      id: 'm2',
      seq: 2,
      sender_id: 'u1',
      content_type: 'image/png',
      body: '',
      attachment: {
        id: 'att1',
        conversation_id: 'c1',
        uploader_id: 'u1',
        content_type: 'image/png',
        filename: 'diagram.png',
        byte_size: 4096,
        sha256: 'abc',
        created_at: '2026-01-01T00:00:00Z',
      },
    })
    assert.deepEqual(formatConversationPreview(undefined, imageOnly, 'u1', 2), {
      isDraft: false,
      text: 'You: Image: diagram.png',
    })
    assert.deepEqual(
      formatConversationPreview(undefined, { ...imageOnly, body: 'Look at this' }, 'u2', 2),
      {
        isDraft: false,
        text: 'Image · Look at this',
      },
    )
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
