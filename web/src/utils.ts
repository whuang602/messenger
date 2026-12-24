import type { Conversation, UiMessage, User } from './types'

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
  { bg: 'hsl(166, 36%, 90%)', fg: 'hsl(168, 72%, 22%)' },
  { bg: 'hsl(204, 42%, 91%)', fg: 'hsl(206, 68%, 26%)' },
  { bg: 'hsl(28, 52%, 91%)', fg: 'hsl(24, 68%, 28%)' },
  { bg: 'hsl(345, 38%, 92%)', fg: 'hsl(345, 58%, 30%)' },
  { bg: 'hsl(92, 32%, 90%)', fg: 'hsl(100, 52%, 24%)' },
  { bg: 'hsl(42, 48%, 90%)', fg: 'hsl(36, 68%, 26%)' },
]

export function avatarTone(seed: string): { bg: string; fg: string } {
  let hash = 0
  for (let i = 0; i < seed.length; i += 1) {
    hash = (hash * 31 + seed.charCodeAt(i)) >>> 0
  }
  return AVATAR_PALETTE[hash % AVATAR_PALETTE.length]
}

export function initialsFor(username: string): string {
  const cleaned = username.trim()
  if (!cleaned) return '?'
  const parts = cleaned.split(/[._-]+/).filter(Boolean)
  if (parts.length >= 2) {
    return (parts[0][0] + parts[1][0]).toUpperCase()
  }
  return cleaned.slice(0, 2).toUpperCase()
}

export function utf8ByteLength(text: string): number {
  return new TextEncoder().encode(text).length
}

export function formatTimeShort(iso: string): string {
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return ''
  return date.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })
}

export function formatRelativeDate(iso: string): string {
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return ''
  const now = new Date()
  const sameDay =
    date.getFullYear() === now.getFullYear() &&
    date.getMonth() === now.getMonth() &&
    date.getDate() === now.getDate()
  if (sameDay) {
    return formatTimeShort(iso)
  }
  return date.toLocaleDateString([], { month: 'short', day: 'numeric' })
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined) return '—'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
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
  return usersById[peerId]?.username ?? peerId.slice(0, 8)
}

/** Merges server messages into an existing list, resolving optimistic entries and keeping seq order. */
export function mergeMessages(existing: UiMessage[], incoming: UiMessage[]): UiMessage[] {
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
      byId.set(msg.id, {
        ...prev,
        ...msg,
        delivered_at: msg.delivered_at ?? prev.delivered_at,
        local_status: msg.local_status,
        local_error: msg.local_error,
      })
    } else {
      byId.set(msg.id, msg)
    }

    if (msg.client_msg_id) {
      byClientId.set(msg.client_msg_id, msg.id)
    }
  }

  return Array.from(byId.values()).sort((a, b) => {
    const aPending = a.seq <= 0
    const bPending = b.seq <= 0
    if (aPending !== bPending) return aPending ? 1 : -1
    if (a.seq !== b.seq) return a.seq - b.seq
    return timestampOf(a.created_at) - timestampOf(b.created_at)
  })
}

function timestampOf(iso: string): number {
  const ms = Date.parse(iso)
  return Number.isNaN(ms) ? 0 : ms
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

export function generateClientMsgId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID()
  }
  return `msg-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`
}
