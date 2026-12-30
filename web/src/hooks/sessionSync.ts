import { ApiClientError, MessengerApi } from '../api.ts'
import type { ChangePasswordResponse, User } from '../types.ts'
import {
  ROTATION_GRACE_WINDOW_MS,
  isUnauthorized,
  purgeLegacyStoredSession,
} from './helpers.ts'
import type {
  ActiveSession,
  AuthSyncEvent,
  AuthSyncEventKind,
  ChangePasswordResult,
} from './helpers.ts'

const MAX_HANDLED_SYNC_KEYS = 64

export interface ExecutePasswordChangeParams {
  current: ActiveSession
  currentPassword: string
  newPassword: string
  keepCurrentSession: boolean
  usesCookieAuth: boolean
  changePassword: (
    currentPassword: string,
    newPassword: string,
    keepCurrentSession: boolean,
    opts: { token: string | null; signal: AbortSignal },
  ) => Promise<ChangePasswordResponse>
  getEpoch: () => number
  getSignal: () => AbortSignal
  setSuppressDisconnectProbe: (suppressed: boolean) => void
  broadcastAuthEvent: (kind: AuthSyncEventKind, serverUrl: string) => void
  onRotatedToken: (updated: ActiveSession) => void
  onReconnectWs: () => void
  onClearSession: (opts: { reason?: string; broadcast?: boolean }) => void
  onHandleAuthError: (err: unknown, epoch: number) => boolean
}

/**
 * Executes a password change while coordinating sibling same-origin tabs via
 * `session_rotating` -> `session_rotated` / `session_rotation_aborted` and returning
 * the fresh active bearer token (`null` in cookie mode or after sign-out).
 */
export async function executePasswordChange({
  current,
  currentPassword,
  newPassword,
  keepCurrentSession,
  usesCookieAuth,
  changePassword,
  getEpoch,
  getSignal,
  setSuppressDisconnectProbe,
  broadcastAuthEvent,
  onRotatedToken,
  onReconnectWs,
  onClearSession,
  onHandleAuthError,
}: ExecutePasswordChangeParams): Promise<ChangePasswordResult> {
  const epoch = getEpoch()
  if (keepCurrentSession) {
    setSuppressDisconnectProbe(true)
    broadcastAuthEvent('session_rotating', current.serverUrl)
  }
  try {
    const res = await changePassword(currentPassword, newPassword, keepCurrentSession, {
      token: current.token,
      signal: getSignal(),
    })
    if (epoch !== getEpoch()) {
      if (keepCurrentSession) {
        broadcastAuthEvent('session_rotation_aborted', current.serverUrl)
      }
      return {
        revoked_sessions: res.revoked_sessions,
        session_rotated: res.session_rotated,
        token: null,
      }
    }

    if (keepCurrentSession) {
      const nextToken = usesCookieAuth ? null : (res.token ?? current.token)
      if (!usesCookieAuth && res.token) {
        onRotatedToken({ ...current, token: res.token })
      }
      // Smoothly reconnect the WebSocket using a fresh single-use ticket under the rotated session.
      onReconnectWs()
      broadcastAuthEvent('session_rotated', current.serverUrl)
      return {
        revoked_sessions: res.revoked_sessions,
        session_rotated: res.session_rotated,
        token: nextToken,
      }
    }

    onClearSession({ reason: 'password_changed', broadcast: true })
    return {
      revoked_sessions: res.revoked_sessions,
      session_rotated: res.session_rotated,
      token: null,
    }
  } catch (err) {
    const isInvalidCurrentPassword =
      err instanceof ApiClientError && err.code === 'invalid_current_password'
    const isSessionUnauthorized = isUnauthorized(err) && !isInvalidCurrentPassword
    const willLogout = isSessionUnauthorized && epoch === getEpoch()
    if (isSessionUnauthorized) {
      onHandleAuthError(err, epoch)
    }
    if (keepCurrentSession && !willLogout) {
      broadcastAuthEvent('session_rotation_aborted', current.serverUrl)
    }
    throw err
  } finally {
    setSuppressDisconnectProbe(false)
  }
}

export interface HydrateCookieSessionParams {
  serverUrl: string
  signal: AbortSignal
  createApi?: (serverUrl: string) => MessengerApi
  isStale: () => boolean
  hasSession: () => boolean
  onAdoptUser: (user: User, serverUrl: string) => void
  onFinishHydrating: () => void
}

/**
 * Probes `GET /api/v1/users/me` using the HttpOnly cookie on same-origin server URLs.
 * Always purges any legacy `messenger.session` entry from Web Storage, and skips the
 * cookie probe when targeting a cross-origin server (`!probeApi.usesCookieAuth()`).
 */
export async function hydrateCookieSession({
  serverUrl,
  signal,
  createApi = (url) => new MessengerApi(url),
  isStale,
  hasSession,
  onAdoptUser,
  onFinishHydrating,
}: HydrateCookieSessionParams): Promise<boolean> {
  purgeLegacyStoredSession()
  const probeApi = createApi(serverUrl)
  if (!probeApi.usesCookieAuth()) {
    if (!signal.aborted && !isStale()) {
      onFinishHydrating()
    }
    return false
  }

  try {
    const user = await probeApi.getMe(null, signal)
    if (signal.aborted || isStale()) return false
    if (!hasSession()) {
      onAdoptUser(user, serverUrl)
      return true
    }
    onFinishHydrating()
    return false
  } catch {
    if (signal.aborted || isStale()) return false
    onFinishHydrating()
    return false
  }
}

export interface ProcessAuthSyncEventParams {
  event: AuthSyncEvent | null
  tabId: string
  serverUrl: string
  handledSyncKeys: Set<string>
  hasSession: boolean
  usesCookieAuth: boolean
  now?: () => number
  setRotationGraceUntil: (until: number) => void
  onClearSession: (opts: { reason?: string; broadcast?: boolean }) => void
  onRemoteLogin: (serverUrl: string) => void
  onRemoteSessionRotated: (serverUrl: string) => void
  onRemoteRotationAborted: () => void
}

/** Processes a deduplicated non-secret cross-tab auth sync event from a sibling tab. */
export function processAuthSyncEvent({
  event,
  tabId,
  serverUrl,
  handledSyncKeys,
  hasSession,
  usesCookieAuth,
  now = Date.now,
  setRotationGraceUntil,
  onClearSession,
  onRemoteLogin,
  onRemoteSessionRotated,
  onRemoteRotationAborted,
}: ProcessAuthSyncEventParams): AuthSyncEventKind | 'ignored' {
  if (!event) return 'ignored'
  if (event.senderId === tabId) return 'ignored'
  if (event.serverUrl !== serverUrl) return 'ignored'

  const dedupeKey = `${event.senderId}:${event.ts}:${event.kind}`
  if (handledSyncKeys.has(dedupeKey)) return 'ignored'
  handledSyncKeys.add(dedupeKey)
  if (handledSyncKeys.size > MAX_HANDLED_SYNC_KEYS) {
    const oldest = handledSyncKeys.values().next().value
    if (oldest !== undefined) handledSyncKeys.delete(oldest)
  }

  if (event.kind === 'logout') {
    setRotationGraceUntil(0)
    if (hasSession) {
      onClearSession({ reason: 'remote_logout', broadcast: false })
    }
    return 'logout'
  }

  if (!usesCookieAuth) {
    return 'ignored'
  }

  if (event.kind === 'login') {
    setRotationGraceUntil(0)
    onRemoteLogin(event.serverUrl)
    return 'login'
  }

  if (event.kind === 'session_rotating') {
    if (!hasSession) return 'ignored'
    setRotationGraceUntil(now() + ROTATION_GRACE_WINDOW_MS)
    return 'session_rotating'
  }

  if (event.kind === 'session_rotated') {
    setRotationGraceUntil(0)
    if (!hasSession) return 'ignored'
    onRemoteSessionRotated(event.serverUrl)
    return 'session_rotated'
  }

  if (event.kind === 'session_rotation_aborted') {
    setRotationGraceUntil(0)
    if (!hasSession) return 'ignored'
    onRemoteRotationAborted()
    return 'session_rotation_aborted'
  }

  return 'ignored'
}
