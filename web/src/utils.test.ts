import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { Conversation, UiMessage, User } from './types.ts'
import {
  ADMIN_TOKEN_STORAGE_KEY,
  MAX_GROUP_MEMBERS,
  MAX_GROUP_NAME_BYTES,
  MAX_GROUP_NAME_CHARS,
  MAX_GROUP_SELECTABLE_PEERS,
  describeUserAgent,
  formatBytes,
  formatConversationPreview,
  formatDateDivider,
  formatRelativeDate,
  formatSessionTimestamp,
  formatUserError,
  formatWsError,
  groupNameFor,
  hasOlderMessages,
  initialsFor,
  isGroupConversation,
  isSameCalendarDay,
  matchesConversationQuery,
  mergeMessages,
  mergeRefreshedConversations,
  persistedSeqBounds,
  safeStorageGet,
  safeStorageRemove,
  safeStorageSet,
  shouldGroupWithPrevious,
  shouldLoadInitialHistoryPage,
  shouldShowMessageMeta,
  upsertConversation,
  utf8ByteLength,
  validateGroupName,
  validateNewPassword,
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
    assert.equal(initialsFor('Core Engineering'), 'CE')
    assert.equal(initialsFor('  '), '?')
  })

  it('formats bytes', () => {
    assert.equal(formatBytes(null), '—')
    assert.equal(formatBytes(512), '512 B')
    assert.equal(formatBytes(2048), '2.0 KB')
    assert.equal(formatBytes(3 * 1024 * 1024), '3.00 MB')
  })
})

describe('group conversation helpers', () => {
  const usersById: Record<string, User> = {
    u1: { id: 'u1', username: 'alice', created_at: '2026-01-01T00:00:00Z' },
    u2: { id: 'u2', username: 'bob', created_at: '2026-01-01T00:00:00Z' },
    u3: { id: 'u3', username: 'charlie', created_at: '2026-01-01T00:00:00Z' },
  }

  const groupConv: Conversation = {
    id: 'g1',
    kind: 'group',
    name: 'Core Engineering',
    creator_id: 'u1',
    direct_key: null,
    members: ['u1', 'u2', 'u3'],
    last_seq: 5,
    created_at: '2026-01-01T00:00:00Z',
  }

  const directConv: Conversation = {
    id: 'd1',
    kind: 'direct',
    direct_key: 'u1:u2',
    members: ['u1', 'u2'],
    last_seq: 2,
    created_at: '2026-01-01T00:00:00Z',
  }

  it('resolves group display names and falls back cleanly when unnamed', () => {
    assert.equal(isGroupConversation(groupConv), true)
    assert.equal(isGroupConversation(directConv), false)
    assert.equal(groupNameFor(groupConv), 'Core Engineering')
    assert.equal(groupNameFor({ ...groupConv, name: '   ' }), 'Group chat')
  })

  it('prefixes group last-message previews with @sender or You', () => {
    const fromBob = msg({ id: 'm1', conversation_id: 'g1', seq: 1, sender_id: 'u2', body: 'Ship it!' })
    const fromMe = msg({ id: 'm2', conversation_id: 'g1', seq: 2, sender_id: 'u1', body: 'On it' })

    assert.deepEqual(
      formatConversationPreview(undefined, fromBob, 'u1', 1, { kind: 'group', usersById }),
      { isDraft: false, text: '@bob: Ship it!' },
    )
    assert.deepEqual(
      formatConversationPreview(undefined, fromMe, 'u1', 2, { kind: 'group', usersById }),
      { isDraft: false, text: 'You: On it' },
    )
    assert.deepEqual(
      formatConversationPreview('WIP reply', fromBob, 'u1', 1, { kind: 'group', usersById }),
      { isDraft: true, text: 'WIP reply' },
    )
    // 1-1 DM previews from peer stay unprefixed
    assert.deepEqual(
      formatConversationPreview(undefined, fromBob, 'u1', 1, { kind: 'direct', usersById }),
      { isDraft: false, text: 'Ship it!' },
    )
  })

  it('matches group names, member usernames, message bodies, and drafts in search', () => {
    const last = msg({ id: 'm1', conversation_id: 'g1', seq: 1, sender_id: 'u2', body: 'deploy checklist' })
    assert.equal(matchesConversationQuery(groupConv, 'core', 'u1', usersById, last, undefined), true)
    assert.equal(matchesConversationQuery(groupConv, 'charlie', 'u1', usersById, last, undefined), true)
    assert.equal(matchesConversationQuery(groupConv, '@bob', 'u1', usersById, last, undefined), true)
    assert.equal(matchesConversationQuery(groupConv, 'checklist', 'u1', usersById, last, undefined), true)
    assert.equal(matchesConversationQuery(groupConv, 'draft note', 'u1', usersById, last, 'my draft note'), true)
    assert.equal(matchesConversationQuery(groupConv, 'nonexistent', 'u1', usersById, last, undefined), false)
    assert.equal(matchesConversationQuery(directConv, '@bob', 'u1', usersById, null, undefined), true)
    assert.equal(matchesConversationQuery(directConv, 'charlie', 'u1', usersById, null, undefined), false)
  })

  it('upserts conversation updates while preserving existing read state and last_message', () => {
    const existingLast = msg({ id: 'm5', conversation_id: 'g1', seq: 5, sender_id: 'u2', body: 'latest' })
    const initial: Conversation[] = [
      {
        ...groupConv,
        last_read_seq: 3,
        unread_count: 2,
        last_message: existingLast,
      },
    ]

    // WS conversation_updated payload omits summary fields (last_read_seq, unread_count, last_message)
    const renamedUpdate: Conversation = {
      id: 'g1',
      kind: 'group',
      name: 'Platform Core',
      creator_id: 'u1',
      direct_key: null,
      members: ['u1', 'u2', 'u3', 'u4'],
      last_seq: 5,
      created_at: '2026-01-01T00:00:00Z',
    }
    const merged = upsertConversation(initial, renamedUpdate)
    assert.equal(merged.length, 1)
    assert.equal(merged[0].name, 'Platform Core')
    assert.deepEqual(merged[0].members, ['u1', 'u2', 'u3', 'u4'])
    assert.equal(merged[0].last_read_seq, 3)
    assert.equal(merged[0].unread_count, 2)
    assert.deepEqual(merged[0].last_message, existingLast)

    // Inserting a brand-new group prepends it
    const secondGroup: Conversation = {
      id: 'g2',
      kind: 'group',
      name: 'Design',
      creator_id: 'u2',
      direct_key: null,
      members: ['u1', 'u2'],
      last_seq: 0,
      created_at: '2026-01-02T00:00:00Z',
    }
    const inserted = upsertConversation(merged, secondGroup)
    assert.deepEqual(
      inserted.map((c) => c.id),
      ['g2', 'g1'],
    )
  })

  it('validates group names against both 64-char and 128-UTF-8-byte limits and exposes 63-peer cap', () => {
    assert.equal(MAX_GROUP_NAME_CHARS, 64)
    assert.equal(MAX_GROUP_NAME_BYTES, 128)
    assert.equal(MAX_GROUP_MEMBERS, 64)
    assert.equal(MAX_GROUP_SELECTABLE_PEERS, 63)

    const empty = validateGroupName('   ')
    assert.equal(empty.valid, false)
    assert.equal(empty.tooShort, true)

    const okAscii = validateGroupName(`  ${'a'.repeat(64)}  `)
    assert.equal(okAscii.valid, true)
    assert.equal(okAscii.charCount, 64)
    assert.equal(okAscii.byteLength, 64)

    const tooManyChars = validateGroupName('a'.repeat(65))
    assert.equal(tooManyChars.valid, false)
    assert.equal(tooManyChars.tooManyChars, true)
    assert.equal(tooManyChars.tooManyBytes, false)

    // 42 CJK chars = 126 UTF-8 bytes (valid); 43 CJK chars = 129 UTF-8 bytes (rejected)
    const okCjk = validateGroupName('漢'.repeat(42))
    assert.equal(okCjk.valid, true)
    assert.equal(okCjk.charCount, 42)
    assert.equal(okCjk.byteLength, 126)

    const tooManyBytesCjk = validateGroupName('漢'.repeat(43))
    assert.equal(tooManyBytesCjk.valid, false)
    assert.equal(tooManyBytesCjk.tooManyChars, false)
    assert.equal(tooManyBytesCjk.tooManyBytes, true)
    assert.match(tooManyBytesCjk.error ?? '', /128 UTF-8 bytes/)

    // 32 4-byte emoji = 128 UTF-8 bytes (valid); 33 = 132 bytes (rejected)
    const okEmoji = validateGroupName('😀'.repeat(32))
    assert.equal(okEmoji.valid, true)
    assert.equal(okEmoji.charCount, 32)
    assert.equal(okEmoji.byteLength, 128)

    const tooManyBytesEmoji = validateGroupName('😀'.repeat(33))
    assert.equal(tooManyBytesEmoji.valid, false)
    assert.equal(tooManyBytesEmoji.tooManyBytes, true)
  })

  it('merges refreshed conversations without letting stale snapshots clobber newer mutations or removals', () => {
    const lastFromServer = msg({ id: 'm5', conversation_id: 'g1', seq: 5, sender_id: 'u2', body: 'hi' })
    const staleFetched: Conversation[] = [
      { ...groupConv, name: 'Old Name', last_message: lastFromServer, unread_count: 2, last_read_seq: 3 },
      directConv,
    ]

    // Fast path: no concurrent mutation -> server snapshot wins cleanly
    const clean = mergeRefreshedConversations([], staleFetched, {
      snapshotGen: 4,
      currentGen: 4,
      mutatedAtGen: new Map(),
      removedAtGen: new Map(),
    })
    assert.deepEqual(
      clean.map((c) => [c.id, c.name]),
      [
        ['g1', 'Old Name'],
        ['d1', undefined],
      ],
    )

    // Stale snapshot while g1 was renamed locally, g2 was created locally, and d1 was left/removed
    const newGroup: Conversation = {
      id: 'g2',
      kind: 'group',
      name: 'Brand New',
      creator_id: 'u1',
      direct_key: null,
      members: ['u1', 'u2'],
      last_seq: 0,
      created_at: '2026-01-03T00:00:00Z',
    }
    const renamedLocal: Conversation = {
      ...groupConv,
      name: 'Renamed Group',
      members: ['u1', 'u2', 'u3', 'u4'],
    }
    const merged = mergeRefreshedConversations([newGroup, renamedLocal], staleFetched, {
      snapshotGen: 4,
      currentGen: 7,
      mutatedAtGen: new Map([
        ['g1', 5],
        ['g2', 6],
      ]),
      removedAtGen: new Map([['d1', 7]]),
    })
    assert.deepEqual(
      merged.map((c) => c.id),
      ['g2', 'g1'],
    )
    // Preserves newer rename & members while backfilling missing server summary fields
    assert.equal(merged[1].name, 'Renamed Group')
    assert.deepEqual(merged[1].members, ['u1', 'u2', 'u3', 'u4'])
    assert.deepEqual(merged[1].last_message, lastFromServer)
    assert.equal(merged[1].unread_count, 2)
    assert.equal(merged[1].last_read_seq, 3)
  })

  it('preserves and updates share_history_with_new_members during conversation upserts', () => {
    const initial: Conversation[] = [
      { ...groupConv, share_history_with_new_members: true },
    ]
    // Partial update without share_history_with_new_members keeps existing value
    const afterPartial = upsertConversation(initial, { ...groupConv, name: 'Renamed' })
    assert.equal(afterPartial[0].share_history_with_new_members, true)

    // Explicit toggle update overrides existing value
    const afterToggle = upsertConversation(afterPartial, {
      ...groupConv,
      name: 'Renamed',
      share_history_with_new_members: false,
    })
    assert.equal(afterToggle[0].share_history_with_new_members, false)
  })

  it('merges equal-seq last_message updates, monotonic last_seq/last_read_seq, and preferred unread_count', () => {
    const olderMsg = msg({ id: 'm5', seq: 5, body: 'initial body' })
    const updatedSameSeqMsg = msg({
      id: 'm5',
      seq: 5,
      body: 'updated body',
      delivered_at: '2026-01-01T12:00:05Z',
    })
    const existing: Conversation[] = [
      {
        ...groupConv,
        last_seq: 10,
        last_read_seq: 4,
        unread_count: 6,
        last_message: olderMsg,
      },
    ]

    // Equal-seq incoming message replaces older copy; higher last_seq stays monotonic;
    // incoming last_read_seq advances; incoming unread_count overrides existing count.
    const merged = upsertConversation(existing, {
      ...groupConv,
      last_seq: 5,
      last_read_seq: 7,
      unread_count: 3,
      last_message: updatedSameSeqMsg,
    })
    assert.equal(merged[0].last_seq, 10)
    assert.equal(merged[0].last_read_seq, 7)
    assert.equal(merged[0].unread_count, 3)
    assert.deepEqual(merged[0].last_message, updatedSameSeqMsg)
  })
})

describe('error formatting helpers', () => {
  it('formats 429 rate-limit and 507 storage-quota errors into friendly messages', () => {
    assert.match(
      formatUserError({ status: 429, code: 'rate_limited', message: 'too fast' }, 'fallback'),
      /wait a moment/i,
    )
    assert.match(
      formatUserError({ status: 507, code: 'storage_quota_exceeded', message: 'quota' }, 'fallback'),
      /storage quota/i,
    )
    assert.equal(formatUserError(new Error('Custom failure'), 'fallback'), 'Custom failure')
    assert.equal(formatUserError(null, 'Fallback message'), 'Fallback message')
  })

  it('formats WebSocket error frames cleanly', () => {
    assert.match(formatWsError('rate_limited', 'slow down'), /too quickly/i)
    assert.match(formatWsError('storage_quota_exceeded', 'full'), /storage quota/i)
    assert.equal(formatWsError('forbidden', 'Not a member'), 'Not a member')
    assert.equal(formatWsError('unknown', ''), 'Request failed.')
  })
})

describe('security display and password validation helpers', () => {
  it('validates new passwords against length, byte cap, blank, and NUL rules', () => {
    assert.equal(validateNewPassword('correct-horse-battery'), null)
    assert.match(validateNewPassword('short') ?? '', /at least 8/i)
    assert.match(validateNewPassword('        ') ?? '', /blank/i)
    assert.match(validateNewPassword('a'.repeat(129)) ?? '', /at most 128/i)
    assert.match(validateNewPassword('pass\0word123') ?? '', /NUL/i)
  })

  it('describes browser and CLI user agents cleanly', () => {
    assert.deepEqual(describeUserAgent(null), { label: 'Unknown device', detail: null })
    assert.deepEqual(describeUserAgent('   '), { label: 'Unknown device', detail: null })
    assert.deepEqual(describeUserAgent('messenger-cli/0.1.0'), {
      label: 'messenger-cli/0.1.0',
      detail: null,
    })

    const chromeMac =
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36'
    assert.deepEqual(describeUserAgent(chromeMac), {
      label: 'Chrome on macOS',
      detail: chromeMac,
    })

    const firefoxLinux = 'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0'
    assert.deepEqual(describeUserAgent(firefoxLinux), {
      label: 'Firefox on Linux',
      detail: firefoxLinux,
    })
  })

  it('formats session timestamps cleanly for recent, today, yesterday, and invalid inputs', () => {
    const now = new Date('2026-12-29T12:00:00Z')
    assert.equal(formatSessionTimestamp('2026-12-29T11:59:45Z', now), 'Just now')
    assert.equal(formatSessionTimestamp('2026-12-29T11:45:00Z', now), '15m ago')
    assert.match(formatSessionTimestamp('2026-12-29T08:00:00Z', now), /^Today,/)
    assert.equal(formatSessionTimestamp('not-a-date', now), '—')
  })
})

describe('E2EE preview, search, and state merge helpers', () => {
  it('never leaks raw JSON ciphertext in previews or search and renders decrypted E2EE text', () => {
    const rawCiphertext = '{"v":1,"epoch":1,"sender_device_id":"d1","nonce":"AAAA","ct":"SECRETJSON"}'
    const lockedMsg: UiMessage = {
      id: 'm1',
      conversation_id: 'c1',
      seq: 1,
      sender_id: 'bob',
      recipient_id: 'alice',
      content_type: 'application/x-e2ee-v1',
      body: rawCiphertext,
      created_at: '2026-12-31T00:00:00Z',
      delivered_at: null,
    }
    const conv: Conversation = {
      id: 'c1',
      kind: 'direct',
      direct_key: 'alice:bob',
      members: ['alice', 'bob'],
      last_seq: 1,
      current_e2ee_epoch: 1,
      created_at: '2026-12-31T00:00:00Z',
    }
    const users = {
      alice: { id: 'alice', username: 'alice', created_at: '2026-12-31T00:00:00Z' },
      bob: { id: 'bob', username: 'bob', created_at: '2026-12-31T00:00:00Z' },
    }

    assert.equal(
      formatConversationPreview(undefined, lockedMsg, 'alice', 1, { kind: 'direct', usersById: users }).text,
      'Encrypted message',
    )
    assert.equal(matchesConversationQuery(conv, 'SECRETJSON', 'alice', users, lockedMsg, undefined), false)

    const decryptedMsg: UiMessage = {
      ...lockedMsg,
      e2ee: {
        status: 'decrypted',
        epoch: 1,
        senderDeviceId: 'd1',
        text: 'Meet at 5pm',
        senderVerified: true,
      },
    }
    assert.equal(
      formatConversationPreview(undefined, decryptedMsg, 'alice', 1, { kind: 'direct', usersById: users }).text,
      'Meet at 5pm',
    )
    assert.equal(matchesConversationQuery(conv, '5pm', 'alice', users, decryptedMsg, undefined), true)
  })

  it('merges current_e2ee_epoch monotonically and preserves optimistic decrypted e2ee view on ack', () => {
    const c1: Conversation = {
      id: 'c1',
      kind: 'direct',
      direct_key: 'a:b',
      members: ['a', 'b'],
      last_seq: 2,
      current_e2ee_epoch: 3,
      created_at: '2026-12-31T00:00:00Z',
    }
    const stale: Conversation = { ...c1, current_e2ee_epoch: 1 }
    assert.equal(upsertConversation([c1], stale)[0].current_e2ee_epoch, 3)

    const optimistic: UiMessage = {
      id: 'optimistic:cid-1',
      client_msg_id: 'cid-1',
      conversation_id: 'c1',
      seq: 0,
      sender_id: 'a',
      recipient_id: 'b',
      content_type: 'application/x-e2ee-v1',
      body: '{"v":1}',
      e2ee: { status: 'decrypted', epoch: 3, senderDeviceId: 'd1', text: 'hello', senderVerified: true },
      local_status: 'sending',
      created_at: '2026-12-31T00:00:00Z',
      delivered_at: null,
    }
    const acked: UiMessage = {
      id: 'real-msg-1',
      client_msg_id: 'cid-1',
      conversation_id: 'c1',
      seq: 5,
      sender_id: 'a',
      recipient_id: 'b',
      content_type: 'application/x-e2ee-v1',
      body: '{"v":1}',
      created_at: '2026-12-31T00:00:01Z',
      delivered_at: null,
    }
    const merged = mergeMessages([optimistic], [acked])
    assert.equal(merged.length, 1)
    assert.equal(merged[0].id, 'real-msg-1')
    assert.equal(merged[0].e2ee?.text, 'hello')
  })
})
