import { ApiClientError, normalizeBaseUrl } from '../api.ts'
import type { Conversation, Message, User } from '../types.ts'
import { formatUserError, safeStorageGet, safeStorageRemove, safeStorageSet } from '../utils.ts'

export const STORAGE_SERVER_URL = 'messenger.server_url'
export const STORAGE_SESSION = 'messenger.session'

/** Matches the single-pane breakpoint in index.css. */
export const MOBILE_LAYOUT_QUERY = '(max-width: 780px)'

export interface SavedSession {
  token: string
  user: User
  /** Normalized server base URL this token was issued by; the token is never sent elsewhere. */
  serverUrl: string
}

export type StorageKind = 'localStorage' | 'sessionStorage'

/** Resolves a Web Storage area; merely touching `window.localStorage` can throw in sandboxed contexts. */
export function storageArea(kind: StorageKind): Storage | null {
  try {
    return window[kind]
  } catch {
    return null
  }
}

export function storeGet(kind: StorageKind, key: string): string | null {
  const area = storageArea(kind)
  return area ? safeStorageGet(area, key) : null
}

export function storeSet(kind: StorageKind, key: string, value: string): void {
  const area = storageArea(kind)
  if (area) safeStorageSet(area, key, value)
}

export function storeRemove(kind: StorageKind, key: string): void {
  const area = storageArea(kind)
  if (area) safeStorageRemove(area, key)
}

export function readStoredServerUrl(): string {
  return normalizeBaseUrl(storeGet('localStorage', STORAGE_SERVER_URL) ?? '')
}

export function parseSession(raw: string | null): SavedSession | null {
  if (!raw) return null
  try {
    const parsed = JSON.parse(raw) as Partial<SavedSession> | null
    if (
      parsed &&
      typeof parsed.token === 'string' &&
      parsed.token &&
      parsed.user?.id &&
      typeof parsed.serverUrl === 'string'
    ) {
      return parsed as SavedSession
    }
  } catch {
    // Ignore corrupted storage
  }
  return null
}

/** Loads the saved session only if it was issued by `serverUrl`; otherwise discards it. */
export function loadSavedSession(serverUrl: string): SavedSession | null {
  const raw = storeGet('localStorage', STORAGE_SESSION)
  const parsed = parseSession(raw)
  if (parsed && parsed.serverUrl === serverUrl) return parsed
  if (raw !== null) storeRemove('localStorage', STORAGE_SESSION)
  return null
}

export function isMobileLayout(): boolean {
  return typeof window !== 'undefined' && typeof window.matchMedia === 'function'
    ? window.matchMedia(MOBILE_LAYOUT_QUERY).matches
    : false
}

export function isUnauthorized(err: unknown): boolean {
  return err instanceof ApiClientError && err.status === 401
}

export function errorMessage(err: unknown, fallback: string): string {
  return formatUserError(err, fallback)
}

export function omitKey<T>(record: Record<string, T>, key: string): Record<string, T> {
  if (!(key in record)) return record
  const next = { ...record }
  delete next[key]
  return next
}

export function applyLatestMessage(list: Conversation[], msg: Message): Conversation[] {
  let changed = false
  const next = list.map((c) => {
    if (c.id !== msg.conversation_id) return c
    const nextSeq = Math.max(c.last_seq, msg.seq)
    const shouldReplaceLast = !c.last_message || msg.seq >= c.last_message.seq
    if (nextSeq === c.last_seq && !shouldReplaceLast) return c
    changed = true
    return {
      ...c,
      last_seq: nextSeq,
      last_message: shouldReplaceLast ? msg : c.last_message,
    }
  })
  return changed ? next : list
}
