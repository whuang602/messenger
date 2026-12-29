import { ApiClientError, normalizeBaseUrl } from '../api.ts'
import type { Conversation, Message, User } from '../types.ts'
import { formatUserError, safeStorageGet, safeStorageRemove, safeStorageSet } from '../utils.ts'

export const STORAGE_SERVER_URL = 'messenger.server_url'
/** Legacy key removed on startup so previously persisted tokens never linger in Web Storage. */
export const LEGACY_STORAGE_SESSION = 'messenger.session'
/** BroadcastChannel name for non-secret cross-tab auth synchronization. */
export const AUTH_BROADCAST_CHANNEL = 'messenger-auth'
/** Non-secret localStorage event key carrying only `{ kind, serverUrl, senderId, ts }`. */
export const STORAGE_AUTH_SYNC = 'messenger.auth_sync'

/** Bounded grace window during which sibling tabs defer WS disconnect 401 probes while another tab rotates the session cookie. */
export const ROTATION_GRACE_WINDOW_MS = 10_000

/** Matches the single-pane breakpoint in index.css. */
export const MOBILE_LAYOUT_QUERY = '(max-width: 780px)'

export interface ActiveSession {
  /**
   * Optional in-memory bearer token used ONLY when explicitly targeting a cross-origin server URL.
   * Always `null` in default same-origin HttpOnly cookie mode, and NEVER written to Web Storage.
   */
  token: string | null
  user: User
  /** Normalized server base URL this session belongs to. */
  serverUrl: string
  /** Local monotonic revision bumped on login / user switch to distinguish session instances. */
  revision: number
}

export interface ChangePasswordResult {
  revoked_sessions: number
  session_rotated: boolean
  /** Fresh active bearer token after rotation (`null` in same-origin cookie mode or after sign-out). */
  token: string | null
}

export type AuthSyncEventKind =
  | 'login'
  | 'logout'
  | 'session_rotating'
  | 'session_rotated'
  | 'session_rotation_aborted'

export interface AuthSyncEvent {
  kind: AuthSyncEventKind
  serverUrl: string
  senderId: string
  ts: number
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

/** Purges any legacy `messenger.session` token key left behind in Web Storage. */
export function purgeLegacyStoredSession(): void {
  storeRemove('localStorage', LEGACY_STORAGE_SESSION)
  storeRemove('sessionStorage', LEGACY_STORAGE_SESSION)
}

/** Creates an opaque per-tab identifier used only to ignore self-echoed cross-tab sync events. */
export function createTabId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID()
  }
  return `tab-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`
}

/** Parses a non-secret cross-tab auth sync payload from BroadcastChannel or a StorageEvent value. */
export function parseAuthSyncEvent(raw: unknown): AuthSyncEvent | null {
  let obj: unknown = raw
  if (typeof raw === 'string') {
    if (!raw) return null
    try {
      obj = JSON.parse(raw)
    } catch {
      return null
    }
  }
  if (!obj || typeof obj !== 'object') return null
  const candidate = obj as Partial<AuthSyncEvent>
  if (
    candidate.kind !== 'login' &&
    candidate.kind !== 'logout' &&
    candidate.kind !== 'session_rotating' &&
    candidate.kind !== 'session_rotated' &&
    candidate.kind !== 'session_rotation_aborted'
  ) {
    return null
  }
  if (typeof candidate.serverUrl !== 'string') return null
  if (typeof candidate.senderId !== 'string' || !candidate.senderId) return null
  if (typeof candidate.ts !== 'number' || !Number.isFinite(candidate.ts)) return null
  return {
    kind: candidate.kind,
    serverUrl: candidate.serverUrl,
    senderId: candidate.senderId,
    ts: candidate.ts,
  }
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

export type PasswordChangeErrorTarget =
  | { kind: 'current_password'; message: string }
  | { kind: 'unauthorized' }
  | { kind: 'form'; message: string }

/**
 * Classifies a `POST /api/v1/auth/change-password` error so SecurityModal shows an inline
 * field error for `invalid_current_password` (403), defers silently on `401` (handled as
 * session invalidation by `useSession`), and renders a form-level alert for other failures.
 */
export function classifyPasswordChangeError(err: unknown): PasswordChangeErrorTarget {
  if (err instanceof ApiClientError && err.code === 'invalid_current_password') {
    return { kind: 'current_password', message: 'Current password is incorrect.' }
  }
  if (isUnauthorized(err)) {
    return { kind: 'unauthorized' }
  }
  return { kind: 'form', message: formatUserError(err, 'Could not update password.') }
}

export interface PasswordChangeFlowParams {
  onChangePassword: () => Promise<ChangePasswordResult>
  keepCurrentSession: boolean
  clearPasswordForm: () => void
  isMounted: () => boolean
  onSuccessMessage: (res: ChangePasswordResult) => void
  onRefreshSessions: (freshToken: string | null) => void
}

/**
 * Coordinates SecurityModal's password-change submission so secret inputs are cleared
 * defensively on BOTH `keepCurrentSession` success paths and post-rotation session
 * refreshes always use the fresh rotated token (never a stale closed-over bearer token).
 */
export async function runPasswordChangeFlow({
  onChangePassword,
  keepCurrentSession,
  clearPasswordForm,
  isMounted,
  onSuccessMessage,
  onRefreshSessions,
}: PasswordChangeFlowParams): Promise<ChangePasswordResult> {
  const res = await onChangePassword()
  clearPasswordForm()
  if (!isMounted() || !keepCurrentSession) {
    return res
  }
  onSuccessMessage(res)
  onRefreshSessions(res.token)
  return res
}
