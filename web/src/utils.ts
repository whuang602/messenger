import type { Conversation, ConversationKind, UiMessage, User } from './types'

/** sessionStorage key for the DB-parity admin token, stored as `{ origin, token }` JSON. */
export const ADMIN_TOKEN_STORAGE_KEY = 'messenger.admin_token'

/** Reads from Web Storage, returning `null` when storage is unavailable or throws (privacy modes, sandboxed frames). */
export function safeStorageGet(storage: Storage, key: string): string | null {
  try {
    return storage.getItem(key)
  } catch {
    return null
  }
}

/** Writes to Web Storage, ignoring quota-exceeded / restricted-storage errors. */
export function safeStorageSet(storage: Storage, key: string, value: string): void {
  try {
    storage.setItem(key, value)
  } catch {
    // Storage full or unavailable; state stays in memory only.
  }
}

/** Removes a Web Storage key, ignoring restricted-storage errors. */
export function safeStorageRemove(storage: Storage, key: string): void {
  try {
    storage.removeItem(key)
  } catch {
    // Storage unavailable; nothing to remove.
  }
}

const AVATAR_PALETTE = [
  { bg: 'var(--avatar-0-bg)', fg: 'var(--avatar-0-fg)' },
  { bg: 'var(--avatar-1-bg)', fg: 'var(--avatar-1-fg)' },
  { bg: 'var(--avatar-2-bg)', fg: 'var(--avatar-2-fg)' },
  { bg: 'var(--avatar-3-bg)', fg: 'var(--avatar-3-fg)' },
  { bg: 'var(--avatar-4-bg)', fg: 'var(--avatar-4-fg)' },
  { bg: 'var(--avatar-5-bg)', fg: 'var(--avatar-5-fg)' },
]

export function avatarTone(seed: string): { bg: string; fg: string } {
  let hash = 0
  for (let i = 0; i < seed.length; i += 1) {
    hash = (hash * 31 + seed.charCodeAt(i)) >>> 0
  }
  return AVATAR_PALETTE[hash % AVATAR_PALETTE.length]
}

export function initialsFor(name: string): string {
  const cleaned = name.trim()
  if (!cleaned) return '?'
  const parts = cleaned.split(/[\s._-]+/).filter(Boolean)
  if (parts.length >= 2) {
    return (parts[0][0] + parts[1][0]).toUpperCase()
  }
  return cleaned.slice(0, 2).toUpperCase()
}

export function utf8ByteLength(text: string): number {
  let bytes = 0
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i)
    if (code < 0x80) {
      bytes += 1
    } else if (code < 0x800) {
      bytes += 2
    } else if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 < text.length) {
        const next = text.charCodeAt(i + 1)
        if (next >= 0xdc00 && next <= 0xdfff) {
          bytes += 4
          i += 1
          continue
        }
      }
      // Unpaired high surrogate encodes as U+FFFD (3 bytes) in TextEncoder.
      bytes += 3
    } else {
      // BMP non-ASCII or unpaired low surrogate (encodes as U+FFFD = 3 bytes).
      bytes += 3
    }
  }
  return bytes
}

export const MAX_GROUP_NAME_CHARS = 64
export const MAX_GROUP_NAME_BYTES = 128
export const MAX_GROUP_MEMBERS = 64
export const MAX_GROUP_SELECTABLE_PEERS = MAX_GROUP_MEMBERS - 1

export interface GroupNameValidation {
  trimmed: string
  charCount: number
  byteLength: number
  tooShort: boolean
  tooManyChars: boolean
  tooManyBytes: boolean
  valid: boolean
  error: string | null
}

/** Validates a group name against the server's 1–64 Unicode scalar and <=128 UTF-8 byte limits. */
export function validateGroupName(raw: string): GroupNameValidation {
  const trimmed = raw.trim()
  const charCount = Array.from(trimmed).length
  const byteLength = utf8ByteLength(trimmed)
  const tooShort = charCount < 1
  const tooManyChars = charCount > MAX_GROUP_NAME_CHARS
  const tooManyBytes = byteLength > MAX_GROUP_NAME_BYTES
  let error: string | null = null
  if (tooShort) {
    error = `Enter a group name (1–${MAX_GROUP_NAME_CHARS} characters).`
  } else if (tooManyChars) {
    error = `Group name must be at most ${MAX_GROUP_NAME_CHARS} characters.`
  } else if (tooManyBytes) {
    error = `Group name must be at most ${MAX_GROUP_NAME_BYTES} UTF-8 bytes (${byteLength}/${MAX_GROUP_NAME_BYTES}).`
  }
  return {
    trimmed,
    charCount,
    byteLength,
    tooShort,
    tooManyChars,
    tooManyBytes,
    valid: !tooShort && !tooManyChars && !tooManyBytes,
    error,
  }
}

const TIME_SHORT_FMT = new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit' })
const MONTH_DAY_FMT = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric' })
const MONTH_DAY_YEAR_FMT = new Intl.DateTimeFormat(undefined, {
  month: 'short',
  day: 'numeric',
  year: 'numeric',
})
const WEEKDAY_MONTH_DAY_FMT = new Intl.DateTimeFormat(undefined, {
  weekday: 'short',
  month: 'short',
  day: 'numeric',
})

export interface ParsedTimestamp {
  valid: boolean
  ms: number
  year: number
  month: number
  day: number
  timeShort: string
}

const PARSED_TS_CACHE_CAP = 2048
const parsedTsCache = new Map<string, ParsedTimestamp>()

/** Parses an ISO timestamp once and caches its local calendar components and short time label. */
export function parseMessageTimestamp(iso: string): ParsedTimestamp {
  const cached = parsedTsCache.get(iso)
  if (cached !== undefined) return cached
  const date = new Date(iso)
  const ms = date.getTime()
  const entry: ParsedTimestamp = Number.isNaN(ms)
    ? { valid: false, ms: Number.NaN, year: 0, month: 0, day: 0, timeShort: '' }
    : {
        valid: true,
        ms,
        year: date.getFullYear(),
        month: date.getMonth(),
        day: date.getDate(),
        timeShort: TIME_SHORT_FMT.format(date),
      }
  if (parsedTsCache.size >= PARSED_TS_CACHE_CAP) {
    const oldest = parsedTsCache.keys().next().value
    if (oldest !== undefined) parsedTsCache.delete(oldest)
  }
  parsedTsCache.set(iso, entry)
  return entry
}

export function formatTimeShort(iso: string): string {
  return parseMessageTimestamp(iso).timeShort
}

export function isSameCalendarDay(a: Date, b: Date): boolean {
  return (
    a.getFullYear() === b.getFullYear() &&
    a.getMonth() === b.getMonth() &&
    a.getDate() === b.getDate()
  )
}

export interface CalendarReference {
  year: number
  month: number
  day: number
  yestYear: number
  yestMonth: number
  yestDay: number
}

export function makeCalendarReference(now: Date = new Date()): CalendarReference {
  const year = now.getFullYear()
  const month = now.getMonth()
  const day = now.getDate()
  const yest = new Date(year, month, day - 1)
  return {
    year,
    month,
    day,
    yestYear: yest.getFullYear(),
    yestMonth: yest.getMonth(),
    yestDay: yest.getDate(),
  }
}

export function formatRelativeDateRef(iso: string, ref: CalendarReference): string {
  const parsed = parseMessageTimestamp(iso)
  if (!parsed.valid) return ''
  if (parsed.year === ref.year && parsed.month === ref.month && parsed.day === ref.day) {
    return parsed.timeShort
  }
  if (
    parsed.year === ref.yestYear &&
    parsed.month === ref.yestMonth &&
    parsed.day === ref.yestDay
  ) {
    return 'Yesterday'
  }
  if (parsed.year === ref.year) {
    return MONTH_DAY_FMT.format(parsed.ms)
  }
  return MONTH_DAY_YEAR_FMT.format(parsed.ms)
}

export function formatRelativeDate(iso: string, now: Date = new Date()): string {
  const parsed = parseMessageTimestamp(iso)
  if (!parsed.valid) return ''
  const nowYear = now.getFullYear()
  const nowMonth = now.getMonth()
  const nowDay = now.getDate()
  if (parsed.year === nowYear && parsed.month === nowMonth && parsed.day === nowDay) {
    return parsed.timeShort
  }
  const yesterday = new Date(nowYear, nowMonth, nowDay - 1)
  if (
    parsed.year === yesterday.getFullYear() &&
    parsed.month === yesterday.getMonth() &&
    parsed.day === yesterday.getDate()
  ) {
    return 'Yesterday'
  }
  if (parsed.year === nowYear) {
    return MONTH_DAY_FMT.format(parsed.ms)
  }
  return MONTH_DAY_YEAR_FMT.format(parsed.ms)
}

export function formatDateDividerRef(iso: string, ref: CalendarReference): string {
  const parsed = parseMessageTimestamp(iso)
  if (!parsed.valid) return ''
  if (parsed.year === ref.year && parsed.month === ref.month && parsed.day === ref.day) {
    return 'Today'
  }
  if (
    parsed.year === ref.yestYear &&
    parsed.month === ref.yestMonth &&
    parsed.day === ref.yestDay
  ) {
    return 'Yesterday'
  }
  if (parsed.year === ref.year) {
    return WEEKDAY_MONTH_DAY_FMT.format(parsed.ms)
  }
  return MONTH_DAY_YEAR_FMT.format(parsed.ms)
}

export function formatDateDivider(iso: string, now: Date = new Date()): string {
  const parsed = parseMessageTimestamp(iso)
  if (!parsed.valid) return ''
  const nowYear = now.getFullYear()
  const nowMonth = now.getMonth()
  const nowDay = now.getDate()
  if (parsed.year === nowYear && parsed.month === nowMonth && parsed.day === nowDay) {
    return 'Today'
  }
  const yesterday = new Date(nowYear, nowMonth, nowDay - 1)
  if (
    parsed.year === yesterday.getFullYear() &&
    parsed.month === yesterday.getMonth() &&
    parsed.day === yesterday.getDate()
  ) {
    return 'Yesterday'
  }
  if (parsed.year === nowYear) {
    return WEEKDAY_MONTH_DAY_FMT.format(parsed.ms)
  }
  return MONTH_DAY_YEAR_FMT.format(parsed.ms)
}

/** Fast descending lexicographical comparison for RFC 3339 UTC ISO timestamps (avoids ICU collation). */
export function compareIsoDesc(a: string, b: string): number {
  return b > a ? 1 : b < a ? -1 : 0
}

export const MESSAGE_GROUP_WINDOW_MS = 5 * 60 * 1000

/**
 * Returns true when `curr` should visually tighten into the same sender burst as `prev`:
 * same sender, same calendar day, within `windowMs`, and neither row failed.
 */
export function shouldGroupWithPrevious(
  prev: UiMessage | null,
  curr: UiMessage,
  windowMs: number = MESSAGE_GROUP_WINDOW_MS,
): boolean {
  if (!prev) return false
  if (prev.sender_id !== curr.sender_id) return false
  if (prev.local_status === 'failed' || curr.local_status === 'failed') return false
  const prevTs = parseMessageTimestamp(prev.created_at)
  const currTs = parseMessageTimestamp(curr.created_at)
  if (!prevTs.valid || !currTs.valid) return false
  if (prevTs.year !== currTs.year || prevTs.month !== currTs.month || prevTs.day !== currTs.day) {
    return false
  }
  const delta = currTs.ms - prevTs.ms
  return delta >= 0 && delta <= windowMs
}

/**
 * Shows the timestamp / receipt footer at the tail of a grouped burst or whenever
 * a message is still sending or failed.
 */
export function shouldShowMessageMeta(
  curr: UiMessage,
  next: UiMessage | null,
  windowMs: number = MESSAGE_GROUP_WINDOW_MS,
): boolean {
  if (curr.local_status === 'sending' || curr.local_status === 'failed') return true
  if (!next) return true
  return !shouldGroupWithPrevious(curr, next, windowMs)
}

export function formatConversationPreview(
  draft: string | undefined,
  lastMsg: UiMessage | null,
  meId: string,
  lastSeq: number,
  options?: {
    kind?: ConversationKind
    usersById?: Record<string, User>
  },
): { isDraft: boolean; text: string } {
  const trimmedDraft = draft?.trim() ?? ''
  if (trimmedDraft) {
    return { isDraft: true, text: trimmedDraft.replace(/\s+/g, ' ') }
  }
  if (lastMsg) {
    const cleanBody = lastMsg.body.replace(/\s+/g, ' ').trim()
    let prefix = ''
    if (lastMsg.sender_id === meId) {
      prefix = 'You: '
    } else if (options?.kind === 'group') {
      prefix = `@${usernameFor(lastMsg.sender_id, options.usersById ?? {})}: `
    }
    if (lastMsg.attachment) {
      const label = cleanBody ? `Image · ${cleanBody}` : `Image: ${lastMsg.attachment.filename}`
      return { isDraft: false, text: `${prefix}${label}` }
    }
    return {
      isDraft: false,
      text: `${prefix}${cleanBody}`,
    }
  }
  if (lastSeq > 0) {
    return {
      isDraft: false,
      text: `${lastSeq} ${lastSeq === 1 ? 'message' : 'messages'}`,
    }
  }
  return { isDraft: false, text: 'No messages yet' }
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined) return '—'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

export function isGroupConversation(conv: Conversation): boolean {
  return conv.kind === 'group'
}

export function usernameFor(userId: string, usersById: Record<string, User>): string {
  return usersById[userId]?.username ?? userId.slice(0, 8)
}

export function peerIdFor(conv: Conversation, meId: string): string | null {
  return conv.members.find((id) => id !== meId) ?? null
}

export function peerNameFor(
  conv: Conversation,
  meId: string,
  usersById: Record<string, User>,
): string {
  const peerId = peerIdFor(conv, meId)
  if (!peerId) return 'Direct chat'
  return usernameFor(peerId, usersById)
}

export function groupNameFor(conv: Conversation): string {
  const trimmed = conv.name?.trim()
  return trimmed ? trimmed : 'Group chat'
}

/**
 * Matches a conversation against a sidebar search query across group names,
 * member/peer usernames (with or without leading `@`), last message body, and draft text.
 */
export function matchesConversationQuery(
  conv: Conversation,
  query: string,
  meId: string,
  usersById: Record<string, User>,
  lastMsg: UiMessage | null,
  draft: string | undefined,
): boolean {
  const q = query.trim().toLowerCase()
  if (!q) return true

  if (conv.kind === 'group') {
    if (groupNameFor(conv).toLowerCase().includes(q)) return true
    for (const memberId of conv.members) {
      const uname = usernameFor(memberId, usersById).toLowerCase()
      if (uname.includes(q) || `@${uname}`.includes(q)) return true
    }
  } else {
    const peer = peerNameFor(conv, meId, usersById).toLowerCase()
    if (peer.includes(q) || `@${peer}`.includes(q)) return true
  }

  if (lastMsg?.body.toLowerCase().includes(q)) return true
  if (draft?.toLowerCase().includes(q)) return true
  return false
}

/**
 * Merges `preferred` conversation fields over `base`, preserving monotonic `last_seq`,
 * `last_read_seq`, highest-seq `last_message`, and optional metadata when omitted.
 */
function mergeConversationFields(base: Conversation, preferred: Conversation): Conversation {
  const lastMessage =
    base.last_message && preferred.last_message
      ? preferred.last_message.seq >= base.last_message.seq
        ? preferred.last_message
        : base.last_message
      : (preferred.last_message ?? base.last_message)

  return {
    ...base,
    ...preferred,
    share_history_with_new_members:
      preferred.share_history_with_new_members !== undefined
        ? preferred.share_history_with_new_members
        : base.share_history_with_new_members,
    last_seq: Math.max(base.last_seq, preferred.last_seq),
    last_read_seq:
      preferred.last_read_seq !== undefined && base.last_read_seq !== undefined
        ? Math.max(base.last_read_seq, preferred.last_read_seq)
        : (base.last_read_seq ?? preferred.last_read_seq),
    unread_count:
      preferred.unread_count !== undefined ? preferred.unread_count : base.unread_count,
    last_message: lastMessage,
  }
}

/**
 * Upserts a conversation (e.g., from a WS `conversation_updated` event or REST mutation)
 * while preserving client-known `last_read_seq`, `unread_count`, and `last_message` when
 * omitted by the incoming payload.
 */
export function upsertConversation(list: Conversation[], incoming: Conversation): Conversation[] {
  const idx = list.findIndex((c) => c.id === incoming.id)
  if (idx === -1) {
    return [incoming, ...list]
  }
  const next = [...list]
  next[idx] = mergeConversationFields(list[idx], incoming)
  return next
}

export interface RefreshMergeState {
  snapshotGen: number
  currentGen: number
  mutatedAtGen: ReadonlyMap<string, number>
  removedAtGen: ReadonlyMap<string, number>
}

/**
 * Merges a freshly fetched `listConversations` snapshot into the live client conversation list
 * without letting a stale in-flight response overwrite newer REST mutations, removals, or WS events.
 */
export function mergeRefreshedConversations(
  current: readonly Conversation[],
  fetched: readonly Conversation[],
  state: RefreshMergeState,
): Conversation[] {
  if (state.currentGen === state.snapshotGen) {
    return [...fetched]
  }

  const currentById = new Map<string, Conversation>()
  for (const c of current) {
    currentById.set(c.id, c)
  }

  const seenIds = new Set<string>()
  const merged: Conversation[] = []

  for (const serverConv of fetched) {
    const removedGen = state.removedAtGen.get(serverConv.id) ?? 0
    if (removedGen > state.snapshotGen) {
      continue
    }

    seenIds.add(serverConv.id)
    const mutatedGen = state.mutatedAtGen.get(serverConv.id) ?? 0
    const localConv = currentById.get(serverConv.id)
    if (mutatedGen > state.snapshotGen && localConv) {
      merged.push(mergeConversationFields(serverConv, localConv))
    } else {
      merged.push(serverConv)
    }
  }

  const newerOnly: Conversation[] = []
  for (const localConv of current) {
    if (seenIds.has(localConv.id)) continue
    const removedGen = state.removedAtGen.get(localConv.id) ?? 0
    const mutatedGen = state.mutatedAtGen.get(localConv.id) ?? 0
    if (mutatedGen > state.snapshotGen && removedGen <= state.snapshotGen) {
      newerOnly.push(localConv)
    }
  }

  return newerOnly.length > 0 ? [...newerOnly, ...merged] : merged
}

function compareMessages(a: UiMessage, b: UiMessage): number {
  const aPending = a.seq <= 0
  const bPending = b.seq <= 0
  if (aPending !== bPending) return aPending ? 1 : -1
  if (a.seq !== b.seq) return a.seq - b.seq
  return timestampOf(a.created_at) - timestampOf(b.created_at)
}

function mergeTwoMessages(prev: UiMessage, msg: UiMessage): UiMessage {
  return {
    ...prev,
    ...msg,
    delivered_at: msg.delivered_at ?? prev.delivered_at,
    local_status: msg.local_status,
    local_error: msg.local_error,
  }
}

/** Merges server messages into an existing list, resolving optimistic entries and keeping seq order. */
export function mergeMessages(existing: UiMessage[], incoming: UiMessage[]): UiMessage[] {
  if (incoming.length === 0) return existing
  if (existing.length === 0 && incoming.length === 1) return [incoming[0]]

  // Hot path: single incoming live WS frame, optimistic append, or ack replacement.
  if (incoming.length === 1) {
    const msg = incoming[0]
    let idIdx = -1
    let clientIdx = -1
    for (let i = existing.length - 1; i >= 0; i -= 1) {
      const cur = existing[i]
      if (idIdx === -1 && cur.id === msg.id) idIdx = i
      if (clientIdx === -1 && msg.client_msg_id && cur.client_msg_id === msg.client_msg_id) {
        clientIdx = i
      }
      if (idIdx !== -1 && (!msg.client_msg_id || clientIdx !== -1)) break
    }

    if (idIdx === -1 && clientIdx === -1) {
      // Brand-new message: check if it appends cleanly at the tail (99% of live WS & optimistic sends).
      const last = existing[existing.length - 1]
      if (compareMessages(last, msg) <= 0) {
        const next = existing.slice()
        next.push(msg)
        return next
      }
      // Binary-search insertion position to preserve sorted order without allocating Maps or sorting.
      let lo = 0
      let hi = existing.length
      while (lo < hi) {
        const mid = (lo + hi) >>> 1
        if (compareMessages(existing[mid], msg) <= 0) lo = mid + 1
        else hi = mid
      }
      const next = existing.slice()
      next.splice(lo, 0, msg)
      return next
    }

    // In-place update or optimistic -> ack replacement when existing ordering remains valid.
    if (clientIdx !== -1 && idIdx === -1) {
      // Optimistic row replaced by server ack with a different id.
      const prevOk = clientIdx === 0 || compareMessages(existing[clientIdx - 1], msg) <= 0
      const nextOk =
        clientIdx + 1 === existing.length || compareMessages(msg, existing[clientIdx + 1]) <= 0
      if (prevOk && nextOk) {
        const next = existing.slice()
        next[clientIdx] = msg
        return next
      }
    } else if (idIdx !== -1 && (clientIdx === -1 || clientIdx === idIdx)) {
      const merged = mergeTwoMessages(existing[idIdx], msg)
      const prevOk = idIdx === 0 || compareMessages(existing[idIdx - 1], merged) <= 0
      const nextOk =
        idIdx + 1 === existing.length || compareMessages(merged, existing[idIdx + 1]) <= 0
      if (prevOk && nextOk) {
        const next = existing.slice()
        next[idIdx] = merged
        return next
      }
    }
  }

  const byId = new Map<string, UiMessage>()
  const byClientId = new Map<string, string>()

  for (const msg of existing) {
    byId.set(msg.id, msg)
    if (msg.client_msg_id) {
      byClientId.set(msg.client_msg_id, msg.id)
    }
  }

  for (const msg of incoming) {
    if (msg.client_msg_id && byClientId.has(msg.client_msg_id)) {
      const oldTempId = byClientId.get(msg.client_msg_id)!
      if (oldTempId !== msg.id) {
        byId.delete(oldTempId)
      }
    }

    const prev = byId.get(msg.id)
    if (prev) {
      byId.set(msg.id, mergeTwoMessages(prev, msg))
    } else {
      byId.set(msg.id, msg)
    }

    if (msg.client_msg_id) {
      byClientId.set(msg.client_msg_id, msg.id)
    }
  }

  return Array.from(byId.values()).sort(compareMessages)
}

function timestampOf(iso: string): number {
  const parsed = parseMessageTimestamp(iso)
  return parsed.valid ? parsed.ms : 0
}

/** Returns the lowest and highest server-assigned seq in a list (ignoring optimistic `seq <= 0` entries). */
export function persistedSeqBounds(
  messages: readonly UiMessage[],
): { oldest: number; newest: number } | null {
  let oldest = Number.POSITIVE_INFINITY
  let newest = 0
  for (const m of messages) {
    if (m.seq <= 0) continue
    if (m.seq < oldest) oldest = m.seq
    if (m.seq > newest) newest = m.seq
  }
  return newest > 0 ? { oldest, newest } : null
}

/**
 * Caps persisted (`seq > 0`) messages in a sorted conversation list to the newest
 * `maxPersisted` entries while preserving all local/optimistic (`seq <= 0`) rows.
 * Returns the original array reference unchanged when already within the cap.
 */
export function capConversationMessages(
  messages: UiMessage[],
  maxPersisted: number,
): { messages: UiMessage[]; trimmed: boolean } {
  if (maxPersisted <= 0 || messages.length <= maxPersisted) {
    return { messages, trimmed: false }
  }
  let persistedCount = 0
  for (const m of messages) {
    if (m.seq > 0) persistedCount += 1
  }
  if (persistedCount <= maxPersisted) {
    return { messages, trimmed: false }
  }
  let toDrop = persistedCount - maxPersisted
  const kept: UiMessage[] = []
  for (const m of messages) {
    if (m.seq > 0 && toDrop > 0) {
      toDrop -= 1
      continue
    }
    kept.push(m)
  }
  return { messages: kept, trimmed: true }
}

/**
 * Whether older history may exist before the oldest loaded message.
 * `floorSeq` is the lowest seq the server has confirmed has nothing older before it
 * (from a `before_seq` page that returned `has_more: false`).
 */
export function hasOlderMessages(
  messages: readonly UiMessage[],
  floorSeq: number | undefined,
): boolean {
  const bounds = persistedSeqBounds(messages)
  if (!bounds) return false
  if (bounds.oldest <= 1) return false
  if (floorSeq !== undefined && bounds.oldest <= floorSeq) return false
  return true
}

/**
 * Returns true when opening/syncing a conversation must fetch the full newest history page
 * (`before_seq=MAX`) rather than only paging forward with `after_seq`.
 *
 * Offline/live WebSocket frames can populate `messages` for an unopened conversation before its
 * initial history page has ever been fetched; checking `initialHistoryLoaded` ensures those
 * pushed frames do not hide older messages behind "Load older messages".
 */
export function shouldLoadInitialHistoryPage(
  messages: readonly UiMessage[],
  initialHistoryLoaded: boolean,
): boolean {
  return !initialHistoryLoaded || persistedSeqBounds(messages) === null
}

export function generateClientMsgId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID()
  }
  return `msg-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`
}

/**
 * Formats an API or runtime error into a clear user-facing message, mapping
 * rate-limit (429 / `rate_limited`) and attachment storage-quota (507) responses
 * to actionable guidance.
 */
export function formatUserError(err: unknown, fallback: string): string {
  if (typeof err === 'object' && err !== null) {
    const status =
      'status' in err && typeof (err as { status?: unknown }).status === 'number'
        ? (err as { status: number }).status
        : undefined
    const code =
      'code' in err && typeof (err as { code?: unknown }).code === 'string'
        ? (err as { code: string }).code
        : undefined
    if (status === 507 || code === 'storage_quota_exceeded' || code === 'insufficient_storage') {
      return 'Server attachment storage quota has been reached. Try a smaller image or contact the server administrator.'
    }
    if (status === 429 || code === 'rate_limited' || code === 'too_many_requests') {
      return 'Too many requests — please wait a moment and try again.'
    }
  }
  return err instanceof Error && err.message ? err.message : fallback
}

/** Formats a server WebSocket error frame into a friendly message. */
export function formatWsError(code: string, message: string): string {
  if (code === 'rate_limited' || code === 'too_many_requests') {
    return 'You are sending messages too quickly. Please wait a moment and try again.'
  }
  if (code === 'storage_quota_exceeded' || code === 'insufficient_storage') {
    return 'Server attachment storage quota has been reached. Try a smaller image or contact the server administrator.'
  }
  return message || 'Request failed.'
}

export const MIN_PASSWORD_LEN = 8
export const MAX_PASSWORD_LEN = 128

/** Validates a new password against the server's length, byte-bound, NUL, and non-blank rules. */
export function validateNewPassword(password: string): string | null {
  if (password.includes('\0')) {
    return 'Password must not contain NUL bytes.'
  }
  const bytes = utf8ByteLength(password)
  if (bytes < MIN_PASSWORD_LEN) {
    return `Password must be at least ${MIN_PASSWORD_LEN} characters.`
  }
  if (bytes > MAX_PASSWORD_LEN) {
    return `Password must be at most ${MAX_PASSWORD_LEN} bytes.`
  }
  if (password.trim().length === 0) {
    return 'Password must not be blank.'
  }
  return null
}

/**
 * Turns a sanitized server `user_agent` string into a concise primary device/client label
 * plus an optional raw detail line for power users.
 */
export function describeUserAgent(userAgent: string | null | undefined): {
  label: string
  detail: string | null
} {
  const raw = userAgent?.trim() ?? ''
  if (!raw) {
    return { label: 'Unknown device', detail: null }
  }

  // Non-browser clients (CLI, curl, custom agents) read best verbatim.
  if (!raw.startsWith('Mozilla/')) {
    return { label: raw, detail: null }
  }

  let browser = 'Web browser'
  if (/Edg\//i.test(raw)) browser = 'Edge'
  else if (/OPR\//i.test(raw)) browser = 'Opera'
  else if (/Firefox\//i.test(raw)) browser = 'Firefox'
  else if (/Chrome\//i.test(raw) || /CriOS\//i.test(raw)) browser = 'Chrome'
  else if (/Safari\//i.test(raw)) browser = 'Safari'

  let os = ''
  if (/iPhone|iPad|iPod/i.test(raw)) os = 'iOS'
  else if (/Android/i.test(raw)) os = 'Android'
  else if (/Mac OS X|Macintosh/i.test(raw)) os = 'macOS'
  else if (/Windows/i.test(raw)) os = 'Windows'
  else if (/CrOS/i.test(raw)) os = 'ChromeOS'
  else if (/Linux/i.test(raw)) os = 'Linux'

  const label = os ? `${browser} on ${os}` : browser
  return { label, detail: raw }
}

/** Concise human-friendly timestamp for session created/last-seen metadata. */
export function formatSessionTimestamp(iso: string, now: Date = new Date()): string {
  const parsed = parseMessageTimestamp(iso)
  if (!parsed.valid) return '—'

  const diffMs = now.getTime() - parsed.ms
  if (diffMs >= 0 && diffMs < 60_000) {
    return 'Just now'
  }
  if (diffMs >= 60_000 && diffMs < 60 * 60_000) {
    return `${Math.floor(diffMs / 60_000)}m ago`
  }
  const nowYear = now.getFullYear()
  const nowMonth = now.getMonth()
  const nowDay = now.getDate()
  if (parsed.year === nowYear && parsed.month === nowMonth && parsed.day === nowDay) {
    return `Today, ${parsed.timeShort}`
  }
  const yesterday = new Date(nowYear, nowMonth, nowDay - 1)
  if (
    parsed.year === yesterday.getFullYear() &&
    parsed.month === yesterday.getMonth() &&
    parsed.day === yesterday.getDate()
  ) {
    return `Yesterday, ${parsed.timeShort}`
  }
  if (parsed.year === nowYear) {
    return `${MONTH_DAY_FMT.format(parsed.ms)}, ${parsed.timeShort}`
  }
  return MONTH_DAY_YEAR_FMT.format(parsed.ms)
}
