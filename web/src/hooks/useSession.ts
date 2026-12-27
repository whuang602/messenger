import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { RefObject } from 'react'
import { MessengerApi, isAbortError, normalizeBaseUrl } from '../api'
import type { AuthResponse, User } from '../types'
import { ADMIN_TOKEN_STORAGE_KEY } from '../utils'
import type { MessengerSocket } from '../ws'
import {
  STORAGE_SERVER_URL,
  STORAGE_SESSION,
  isUnauthorized,
  loadSavedSession,
  parseSession,
  readStoredServerUrl,
  storageArea,
  storeGet,
  storeRemove,
  storeSet,
} from './helpers'
import type { SavedSession } from './helpers'

export interface UseSessionOptions {
  socketRef: RefObject<MessengerSocket | null>
  onResetSessionStateRef: RefObject<() => void>
}

export interface SessionController {
  serverUrl: string
  serverUrlRef: RefObject<string>
  session: SavedSession | null
  sessionRef: RefObject<SavedSession | null>
  sessionToken: string | null
  api: MessengerApi
  sessionEpochRef: RefObject<number>
  sessionAbortRef: RefObject<AbortController>
  notice: string | null
  showNotice: (message: string) => void
  dismissNotice: () => void
  updateSessionUser: (token: string, user: User) => void
  clearSession: (opts?: { reason?: string; removeStored?: boolean }) => void
  adoptSession: (next: SavedSession) => void
  handleAuthError: (err: unknown, epoch: number) => boolean
  handleServerUrlChange: (url: string) => void
  handleAuthenticated: (auth: AuthResponse, requestUrl: string) => void
  handleLogout: () => void
}

export function useSession({
  socketRef,
  onResetSessionStateRef,
}: UseSessionOptions): SessionController {
  const [initial] = useState(() => {
    const url = readStoredServerUrl()
    return { serverUrl: url, session: loadSavedSession(url) }
  })
  const [serverUrl, setServerUrl] = useState<string>(initial.serverUrl)
  const [session, setSession] = useState<SavedSession | null>(initial.session)
  const [notice, setNotice] = useState<string | null>(null)

  // Synchronously-maintained mirrors of state, read from async callbacks and WS handlers.
  const sessionRef = useRef<SavedSession | null>(initial.session)
  const serverUrlRef = useRef<string>(initial.serverUrl)

  /** Bumped on every login / logout / session switch; async results from older epochs are dropped. */
  const sessionEpochRef = useRef(0)
  /** Aborted on every epoch change so in-flight requests of a previous session are cancelled. */
  const sessionAbortRef = useRef<AbortController>(new AbortController())
  const noticeTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)

  const sessionToken = session?.token ?? null

  useEffect(() => {
    sessionRef.current = session
  }, [session])
  useEffect(() => {
    serverUrlRef.current = serverUrl
  }, [serverUrl])

  const api = useMemo(() => new MessengerApi(serverUrl), [serverUrl])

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

  const updateSessionUser = useCallback((token: string, user: User) => {
    setSession((prev) => (prev && prev.token === token ? { ...prev, user } : prev))
  }, [])

  /**
   * Signs out locally. `removeStored: false` is used when another tab already changed storage,
   * so we never delete a session that tab just wrote.
   */
  const clearSession = useCallback(
    (opts: { reason?: string; removeStored?: boolean } = {}) => {
      beginEpoch()
      socketRef.current?.close(opts.reason ?? 'session_cleared')
      socketRef.current = null
      if (opts.removeStored !== false) {
        storeRemove('localStorage', STORAGE_SESSION)
      }
      storeRemove('sessionStorage', ADMIN_TOKEN_STORAGE_KEY)
      sessionRef.current = null
      dismissNotice()
      onResetSessionStateRef.current()
      setSession(null)
    },
    [beginEpoch, dismissNotice, onResetSessionStateRef, socketRef],
  )

  /** Switches to a (different) authenticated session, discarding all previous-session state. */
  const adoptSession = useCallback(
    (next: SavedSession) => {
      beginEpoch()
      socketRef.current?.close('session_changed')
      socketRef.current = null
      storeRemove('sessionStorage', ADMIN_TOKEN_STORAGE_KEY)
      sessionRef.current = next
      dismissNotice()
      onResetSessionStateRef.current()
      setSession(next)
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
        clearSession({ reason: 'session_invalid' })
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
      // Never let an admin token (or session) issued by one server follow us to another.
      storeRemove('sessionStorage', ADMIN_TOKEN_STORAGE_KEY)
      const storedSession = parseSession(storeGet('localStorage', STORAGE_SESSION))
      if (storedSession && storedSession.serverUrl !== normalized) {
        storeRemove('localStorage', STORAGE_SESSION)
      }
      const current = sessionRef.current
      if (current && current.serverUrl !== normalized) {
        clearSession({ reason: 'server_changed' })
      }
    },
    [clearSession],
  )

  const handleAuthenticated = useCallback(
    (auth: AuthResponse, requestUrl: string) => {
      if (requestUrl !== serverUrlRef.current) return
      const saved: SavedSession = {
        token: auth.token,
        user: auth.user,
        serverUrl: requestUrl,
      }
      storeSet('localStorage', STORAGE_SESSION, JSON.stringify(saved))
      adoptSession(saved)
    },
    [adoptSession],
  )

  const handleLogout = useCallback(() => {
    const token = sessionRef.current?.token
    const currentApi = api
    clearSession({ reason: 'client_logout' })
    if (token) {
      const controller = new AbortController()
      const timer = setTimeout(() => controller.abort(), 5_000)
      void currentApi
        .logout(token, controller.signal)
        .catch(() => {
          // Local session is already cleared; ignore unreachable/revoked server errors.
        })
        .finally(() => clearTimeout(timer))
    }
  }, [api, clearSession])

  // Cross-tab sync: logout, login-as-someone-else and server URL changes in other tabs.
  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.storageArea !== null && e.storageArea !== storageArea('localStorage')) return

      if (e.key === null) {
        // localStorage.clear() in another tab.
        if (sessionRef.current) clearSession({ reason: 'storage_cleared', removeStored: false })
        return
      }

      if (e.key === STORAGE_SERVER_URL) {
        const nextUrl = normalizeBaseUrl(e.newValue ?? '')
        if (nextUrl === serverUrlRef.current) return
        serverUrlRef.current = nextUrl
        setServerUrl(nextUrl)
        storeRemove('sessionStorage', ADMIN_TOKEN_STORAGE_KEY)
        const storedSession = parseSession(storeGet('localStorage', STORAGE_SESSION))
        if (storedSession && storedSession.serverUrl !== nextUrl) {
          storeRemove('localStorage', STORAGE_SESSION)
        }
        const current = sessionRef.current
        if (current && current.serverUrl !== nextUrl) {
          clearSession({ reason: 'server_changed', removeStored: false })
        }
        return
      }

      if (e.key === STORAGE_SESSION) {
        const next = parseSession(e.newValue)
        const current = sessionRef.current
        if (!next || next.serverUrl !== serverUrlRef.current) {
          if (current) clearSession({ reason: 'remote_logout', removeStored: false })
          return
        }
        if (current?.token === next.token) return
        adoptSession(next)
      }
    }
    window.addEventListener('storage', onStorage)
    return () => window.removeEventListener('storage', onStorage)
  }, [adoptSession, clearSession])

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
  }
}
