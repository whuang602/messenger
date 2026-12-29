import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { RefObject } from 'react'
import { ApiClientError, MessengerApi, isAbortError, normalizeBaseUrl } from '../api.ts'
import type { AuthResponse, ChangePasswordResponse, User } from '../types.ts'
import { ADMIN_TOKEN_STORAGE_KEY } from '../utils.ts'
import type { MessengerSocket } from '../ws.ts'
import {
  AUTH_BROADCAST_CHANNEL,
  ROTATION_GRACE_WINDOW_MS,
  STORAGE_AUTH_SYNC,
  STORAGE_SERVER_URL,
  createTabId,
  isUnauthorized,
  parseAuthSyncEvent,
  purgeLegacyStoredSession,
  readStoredServerUrl,
  storageArea,
  storeRemove,
  storeSet,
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

export interface UseSessionOptions {
  socketRef: RefObject<MessengerSocket | null>
  onResetSessionStateRef: RefObject<() => void>
}

export interface SessionController {
  serverUrl: string
  serverUrlRef: RefObject<string>
  session: ActiveSession | null
  sessionRef: RefObject<ActiveSession | null>
  /** Optional in-memory bearer token (always `null` in same-origin HttpOnly cookie mode). */
  sessionToken: string | null
  /** Non-null stable identifier whenever a session is active, even in cookie mode. */
  sessionKey: string | null
  /** Incremented when the active session rotates (e.g. password change) so WS reconnects cleanly. */
  wsReconnectNonce: number
  /** True while startup `GET /api/v1/users/me` hydration is in flight. */
  hydrating: boolean
  /** Suppresses WS disconnect 401 probing while a password-rotation cookie swap is in flight. */
  suppressDisconnectProbeRef: RefObject<boolean>
  /** Epoch ms until which sibling-tab WS disconnect probes defer while another tab rotates the cookie (`0` when inactive). */
  rotationGraceUntilRef: RefObject<number>
  /** Incremented when a sibling tab broadcasts `session_rotation_aborted` so deferred WS probes can immediately re-check. */
  rotationAbortedNonce: number
  api: MessengerApi
  sessionEpochRef: RefObject<number>
  sessionAbortRef: RefObject<AbortController>
  notice: string | null
  showNotice: (message: string) => void
  dismissNotice: () => void
  updateSessionUser: (user: User) => void
  clearSession: (opts?: { reason?: string; broadcast?: boolean }) => void
  adoptSession: (next: ActiveSession) => void
  handleAuthError: (err: unknown, epoch: number) => boolean
  handleServerUrlChange: (url: string) => void
  handleAuthenticated: (auth: AuthResponse, requestUrl: string) => void
  handleLogout: () => Promise<void>
  handleSessionRevoked: (reason?: string) => void
  handleChangePassword: (
    currentPassword: string,
    newPassword: string,
    keepCurrentSession: boolean,
  ) => Promise<ChangePasswordResult>
}

export function useSession({
  socketRef,
  onResetSessionStateRef,
}: UseSessionOptions): SessionController {
  const [initialServerUrl] = useState(() => {
    purgeLegacyStoredSession()
    return readStoredServerUrl()
  })
  const [serverUrl, setServerUrl] = useState<string>(initialServerUrl)
  const [session, setSession] = useState<ActiveSession | null>(null)
  const [hydrating, setHydrating] = useState<boolean>(() =>
    new MessengerApi(initialServerUrl).usesCookieAuth(),
  )
  const [wsReconnectNonce, setWsReconnectNonce] = useState<number>(0)
  const [rotationAbortedNonce, setRotationAbortedNonce] = useState<number>(0)
  const [notice, setNotice] = useState<string | null>(null)

  // Synchronously-maintained mirrors of state, read from async callbacks and WS handlers.
  const sessionRef = useRef<ActiveSession | null>(null)
  const serverUrlRef = useRef<string>(initialServerUrl)

  /** Bumped on every login / logout / session switch; async results from older epochs are dropped. */
  const sessionEpochRef = useRef(0)
  /** Aborted on every epoch change so in-flight requests of a previous session are cancelled. */
  const sessionAbortRef = useRef<AbortController>(new AbortController())
  const hydrationAbortRef = useRef<AbortController | null>(null)
  const syncProbeAbortRef = useRef<AbortController | null>(null)
  const suppressDisconnectProbeRef = useRef<boolean>(false)
  const rotationGraceUntilRef = useRef<number>(0)
  const noticeTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const revisionCounterRef = useRef<number>(0)
  const tabIdRef = useRef<string>(createTabId())
  const lastBroadcastTsRef = useRef<number>(0)
  const broadcastChannelRef = useRef<BroadcastChannel | null>(null)
  const handledSyncKeysRef = useRef<Set<string>>(new Set())

  const sessionToken = session?.token ?? null
  const sessionKey = session ? `${session.serverUrl}:${session.user.id}:${session.revision}` : null

  useEffect(() => {
    sessionRef.current = session
  }, [session])
  useEffect(() => {
    serverUrlRef.current = serverUrl
  }, [serverUrl])

  const api = useMemo(() => new MessengerApi(serverUrl), [serverUrl])
  const apiRef = useRef<MessengerApi>(api)
  useEffect(() => {
    apiRef.current = api
  }, [api])

  /** Broadcasts a non-secret auth event across tabs via BroadcastChannel + localStorage fallback. */
  const broadcastAuthEvent = useCallback((kind: AuthSyncEventKind, targetServerUrl: string) => {
    const ts = Math.max(Date.now(), lastBroadcastTsRef.current + 1)
    lastBroadcastTsRef.current = ts
    const event: AuthSyncEvent = {
      kind,
      serverUrl: targetServerUrl,
      senderId: tabIdRef.current,
      ts,
    }
    try {
      broadcastChannelRef.current?.postMessage(event)
    } catch {
      // BroadcastChannel closed or unavailable; localStorage fallback below still runs.
    }
    // Never write any token or user secret to localStorage — only kind, serverUrl, senderId, ts.
    storeSet('localStorage', STORAGE_AUTH_SYNC, JSON.stringify(event))
  }, [])

  /** Starts a new session epoch: cancels all in-flight work of the previous one. */
  const beginEpoch = useCallback(() => {
    sessionEpochRef.current += 1
    sessionAbortRef.current.abort()
    sessionAbortRef.current = new AbortController()
  }, [])

  const dismissNotice = useCallback(() => {
    if (noticeTimerRef.current !== null) {
      clearTimeout(noticeTimerRef.current)
      noticeTimerRef.current = null
    }
    setNotice(null)
  }, [])

  const showNotice = useCallback((message: string) => {
    if (noticeTimerRef.current !== null) {
      clearTimeout(noticeTimerRef.current)
    }
    setNotice(message)
    noticeTimerRef.current = setTimeout(() => {
      noticeTimerRef.current = null
      setNotice(null)
    }, 5_000)
  }, [])

  const updateSessionUser = useCallback((user: User) => {
    setSession((prev) => {
      if (!prev || prev.user.id !== user.id) return prev
      const next: ActiveSession = { ...prev, user }
      sessionRef.current = next
      return next
    })
  }, [])

  /** Signs out locally and optionally notifies sibling tabs. */
  const clearSession = useCallback(
    (opts: { reason?: string; broadcast?: boolean } = {}) => {
      const targetUrl = sessionRef.current?.serverUrl ?? serverUrlRef.current
      rotationGraceUntilRef.current = 0
      beginEpoch()
      socketRef.current?.close(opts.reason ?? 'session_cleared')
      socketRef.current = null
      purgeLegacyStoredSession()
      storeRemove('sessionStorage', ADMIN_TOKEN_STORAGE_KEY)
      sessionRef.current = null
      dismissNotice()
      onResetSessionStateRef.current()
      setSession(null)
      setHydrating(false)
      if (opts.broadcast) {
        broadcastAuthEvent('logout', targetUrl)
      }
    },
    [beginEpoch, broadcastAuthEvent, dismissNotice, onResetSessionStateRef, socketRef],
  )

  /** Switches to an authenticated session, discarding all previous-session state. */
  const adoptSession = useCallback(
    (next: ActiveSession) => {
      rotationGraceUntilRef.current = 0
      beginEpoch()
      socketRef.current?.close('session_changed')
      socketRef.current = null
      storeRemove('sessionStorage', ADMIN_TOKEN_STORAGE_KEY)
      sessionRef.current = next
      dismissNotice()
      onResetSessionStateRef.current()
      setSession(next)
      setHydrating(false)
    },
    [beginEpoch, dismissNotice, onResetSessionStateRef, socketRef],
  )

  /**
   * Common error handling for authenticated calls made in `epoch`.
   * Returns true when the error was fully handled (stale epoch, abort, or 401 -> signed out).
   */
  const handleAuthError = useCallback(
    (err: unknown, epoch: number): boolean => {
      if (epoch !== sessionEpochRef.current) return true
      if (isAbortError(err)) return true
      if (isUnauthorized(err)) {
        clearSession({ reason: 'session_invalid', broadcast: true })
        return true
      }
      return false
    },
    [clearSession],
  )

  const handleServerUrlChange = useCallback(
    (url: string) => {
      const normalized = normalizeBaseUrl(url)
      serverUrlRef.current = normalized
      setServerUrl(normalized)
      storeSet('localStorage', STORAGE_SERVER_URL, normalized)
      // Never let an admin token issued by one server follow us to another.
      storeRemove('sessionStorage', ADMIN_TOKEN_STORAGE_KEY)
      const current = sessionRef.current
      if (current && current.serverUrl !== normalized) {
        clearSession({ reason: 'server_changed', broadcast: false })
      }
    },
    [clearSession],
  )

  const handleAuthenticated = useCallback(
    (auth: AuthResponse, requestUrl: string) => {
      if (requestUrl !== serverUrlRef.current) return
      hydrationAbortRef.current?.abort()
      hydrationAbortRef.current = null
      const next: ActiveSession = {
        // In same-origin cookie mode, never hold a raw token in JavaScript memory.
        token: apiRef.current.usesCookieAuth() ? null : (auth.token ?? null),
        user: auth.user,
        serverUrl: requestUrl,
        revision: ++revisionCounterRef.current,
      }
      adoptSession(next)
      broadcastAuthEvent('login', requestUrl)
    },
    [adoptSession, broadcastAuthEvent],
  )

  const handleLogout = useCallback(async () => {
    const current = sessionRef.current
    const currentApi = apiRef.current
    socketRef.current?.close('client_logout')
    socketRef.current = null
    if (current) {
      const controller = new AbortController()
      const timer = setTimeout(() => controller.abort(), 5_000)
      try {
        await currentApi.logout(current.token, controller.signal)
      } catch {
        // Always clear local session even if server is unreachable or already revoked.
      } finally {
        clearTimeout(timer)
      }
    }
    clearSession({ reason: 'client_logout', broadcast: true })
  }, [clearSession, socketRef])

  const handleSessionRevoked = useCallback(
    (reason = 'session_revoked') => {
      clearSession({ reason, broadcast: true })
    },
    [clearSession],
  )

  const handleChangePassword = useCallback(
    async (
      currentPassword: string,
      newPassword: string,
      keepCurrentSession: boolean,
    ): Promise<ChangePasswordResult> => {
      const current = sessionRef.current
      if (!current) {
        throw new Error('You must be signed in to change your password.')
      }
      const currentApi = apiRef.current
      return executePasswordChange({
        current,
        currentPassword,
        newPassword,
        keepCurrentSession,
        usesCookieAuth: currentApi.usesCookieAuth(),
        changePassword: (curPwd, nextPwd, keepCurrent, opts) =>
          currentApi.changePassword(curPwd, nextPwd, keepCurrent, opts),
        getEpoch: () => sessionEpochRef.current,
        getSignal: () => sessionAbortRef.current.signal,
        setSuppressDisconnectProbe: (suppressed) => {
          suppressDisconnectProbeRef.current = suppressed
        },
        broadcastAuthEvent,
        onRotatedToken: (updated) => {
          sessionRef.current = updated
          setSession(updated)
        },
        onReconnectWs: () => setWsReconnectNonce((n) => n + 1),
        onClearSession: clearSession,
        onHandleAuthError: handleAuthError,
      })
    },
    [broadcastAuthEvent, clearSession, handleAuthError],
  )

  // Startup (and serverUrl-change) session hydration via cookie-authenticated GET /api/v1/users/me
  // (skipped for cross-origin server URLs where cookies are not sent).
  useEffect(() => {
    const controller = new AbortController()
    hydrationAbortRef.current?.abort()
    hydrationAbortRef.current = controller
    const targetUrl = serverUrl

    void hydrateCookieSession({
      serverUrl: targetUrl,
      signal: controller.signal,
      isStale: () => targetUrl !== serverUrlRef.current,
      hasSession: () => sessionRef.current !== null,
      onAdoptUser: (user, adoptedUrl) => {
        adoptSession({
          token: null,
          user,
          serverUrl: adoptedUrl,
          revision: ++revisionCounterRef.current,
        })
      },
      onFinishHydrating: () => {
        setHydrating(false)
      },
    })

    return () => {
      controller.abort()
      if (hydrationAbortRef.current === controller) {
        hydrationAbortRef.current = null
      }
    }
  }, [adoptSession, serverUrl])

  // Cross-tab sync via BroadcastChannel('messenger-auth') + non-secret localStorage fallback.
  useEffect(() => {
    const handleSyncEvent = (event: AuthSyncEvent | null) => {
      processAuthSyncEvent({
        event,
        tabId: tabIdRef.current,
        serverUrl: serverUrlRef.current,
        handledSyncKeys: handledSyncKeysRef.current,
        hasSession: sessionRef.current !== null,
        usesCookieAuth: apiRef.current.usesCookieAuth(),
        setRotationGraceUntil: (until) => {
          rotationGraceUntilRef.current = until
        },
        onClearSession: clearSession,
        onRemoteLogin: (targetServerUrl) => {
          syncProbeAbortRef.current?.abort()
          const controller = new AbortController()
          syncProbeAbortRef.current = controller
          void apiRef.current
            .getMe(null, controller.signal)
            .then((user) => {
              if (controller.signal.aborted || targetServerUrl !== serverUrlRef.current) return
              const current = sessionRef.current
              if (!current || current.user.id !== user.id) {
                adoptSession({
                  token: null,
                  user,
                  serverUrl: targetServerUrl,
                  revision: ++revisionCounterRef.current,
                })
              } else {
                updateSessionUser(user)
                setWsReconnectNonce((n) => n + 1)
              }
            })
            .catch((err: unknown) => {
              if (controller.signal.aborted || isAbortError(err)) return
              if (isUnauthorized(err) && sessionRef.current) {
                clearSession({ reason: 'remote_auth_invalid', broadcast: false })
              }
            })
        },
        onRemoteSessionRotated: (targetServerUrl) => {
          syncProbeAbortRef.current?.abort()
          const controller = new AbortController()
          syncProbeAbortRef.current = controller
          void apiRef.current
            .getMe(null, controller.signal)
            .then((user) => {
              if (
                controller.signal.aborted ||
                targetServerUrl !== serverUrlRef.current ||
                !sessionRef.current
              ) {
                return
              }
              updateSessionUser(user)
              setWsReconnectNonce((n) => n + 1)
            })
            .catch((err: unknown) => {
              if (controller.signal.aborted || isAbortError(err)) return
              if (isUnauthorized(err) && sessionRef.current) {
                clearSession({ reason: 'remote_session_revoked', broadcast: false })
              }
            })
        },
        onRemoteRotationAborted: () => {
          setRotationAbortedNonce((n) => n + 1)
        },
      })
    }

    let channel: BroadcastChannel | null = null
    if (typeof BroadcastChannel === 'function') {
      try {
        channel = new BroadcastChannel(AUTH_BROADCAST_CHANNEL)
        broadcastChannelRef.current = channel
        channel.onmessage = (msg: MessageEvent) => {
          handleSyncEvent(parseAuthSyncEvent(msg.data))
        }
      } catch {
        channel = null
        broadcastChannelRef.current = null
      }
    }

    const onStorage = (e: StorageEvent) => {
      if (e.storageArea !== null && e.storageArea !== storageArea('localStorage')) return

      if (e.key === STORAGE_SERVER_URL) {
        const nextUrl = normalizeBaseUrl(e.newValue ?? '')
        if (nextUrl === serverUrlRef.current) return
        serverUrlRef.current = nextUrl
        setServerUrl(nextUrl)
        storeRemove('sessionStorage', ADMIN_TOKEN_STORAGE_KEY)
        const current = sessionRef.current
        if (current && current.serverUrl !== nextUrl) {
          clearSession({ reason: 'server_changed', broadcast: false })
        }
        return
      }

      if (e.key === STORAGE_AUTH_SYNC) {
        handleSyncEvent(parseAuthSyncEvent(e.newValue))
      }
    }
    window.addEventListener('storage', onStorage)

    return () => {
      window.removeEventListener('storage', onStorage)
      syncProbeAbortRef.current?.abort()
      syncProbeAbortRef.current = null
      if (channel) {
        channel.onmessage = null
        channel.close()
        if (broadcastChannelRef.current === channel) {
          broadcastChannelRef.current = null
        }
      }
    }
  }, [adoptSession, clearSession, updateSessionUser])

  // Clear pending notice timer on unmount.
  useEffect(
    () => () => {
      if (noticeTimerRef.current !== null) {
        clearTimeout(noticeTimerRef.current)
        noticeTimerRef.current = null
      }
    },
    [],
  )

  return {
    serverUrl,
    serverUrlRef,
    session,
    sessionRef,
    sessionToken,
    sessionKey,
    wsReconnectNonce,
    hydrating,
    suppressDisconnectProbeRef,
    rotationGraceUntilRef,
    rotationAbortedNonce,
    api,
    sessionEpochRef,
    sessionAbortRef,
    notice,
    showNotice,
    dismissNotice,
    updateSessionUser,
    clearSession,
    adoptSession,
    handleAuthError,
    handleServerUrlChange,
    handleAuthenticated,
    handleLogout,
    handleSessionRevoked,
    handleChangePassword,
  }
}
