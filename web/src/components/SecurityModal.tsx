import { useCallback, useEffect, useRef, useState } from 'react'
import { ApiClientError, isAbortError, type MessengerApi } from '../api'
import type { ChangePasswordResult } from '../hooks/helpers'
import { useDialogFocusTrap } from '../hooks/useDialogFocusTrap'
import type { SessionInfo, User } from '../types'
import { formatUserError } from '../utils'
import { CloseIcon } from './Icons'
import { ActiveSessionsSection } from './security/ActiveSessionsSection'
import { ChangePasswordSection } from './security/ChangePasswordSection'
import { E2eeSecuritySection } from './security/E2eeSecuritySection'
import type { E2eeController } from '../hooks/useE2ee'

export interface SecurityModalProps {
  me: User
  usersById: Record<string, User>
  api: MessengerApi
  sessionToken: string | null
  e2ee: E2eeController
  onOpenE2eeSetup: (mode?: 'auto' | 'reset') => void
  onChangePassword: (
    currentPassword: string,
    newPassword: string,
    keepCurrentSession: boolean,
  ) => Promise<ChangePasswordResult>
  onSessionRevoked: (reason?: string) => void
  onClose: () => void
}

export function SecurityModal({
  me,
  usersById,
  api,
  sessionToken,
  e2ee,
  onOpenE2eeSetup,
  onChangePassword,
  onSessionRevoked,
  onClose,
}: SecurityModalProps) {
  const [sessions, setSessions] = useState<SessionInfo[]>([])
  const [loadingSessions, setLoadingSessions] = useState(true)
  const [sessionsError, setSessionsError] = useState<string | null>(null)
  const [sessionsStatus, setSessionsStatus] = useState<string | null>(null)
  const [revokingId, setRevokingId] = useState<string | null>(null)
  const [bulkAction, setBulkAction] = useState<'others' | 'all' | null>(null)
  const [changingPassword, setChangingPassword] = useState(false)

  const dialogRef = useRef<HTMLDivElement | null>(null)
  const closeBtnRef = useRef<HTMLButtonElement | null>(null)
  const mountedRef = useRef(true)
  const sessionsAbortRef = useRef<AbortController | null>(null)
  const sessionTokenRef = useRef<string | null>(sessionToken)
  const preloadedSessionsRef = useRef<{ api: MessengerApi; token: string | null } | null>(null)
  const busyRef = useRef(false)

  const busy = changingPassword || bulkAction !== null || revokingId !== null

  useEffect(() => {
    busyRef.current = busy
  }, [busy])

  useEffect(() => {
    sessionTokenRef.current = sessionToken
  }, [sessionToken])

  const loadSessions = useCallback(
    async (overrideToken?: string | null) => {
      const tokenToUse = overrideToken !== undefined ? overrideToken : sessionTokenRef.current
      sessionsAbortRef.current?.abort()
      const controller = new AbortController()
      sessionsAbortRef.current = controller
      setLoadingSessions(true)
      setSessionsError(null)
      try {
        const list = await api.listSessions({ token: tokenToUse, signal: controller.signal })
        if (!mountedRef.current || controller.signal.aborted) return
        setSessions(list)
        setSessionsError(null)
      } catch (err) {
        if (!mountedRef.current || controller.signal.aborted || isAbortError(err)) return
        if (err instanceof ApiClientError && err.status === 401) {
          onSessionRevoked('session_invalid')
          return
        }
        setSessionsError(formatUserError(err, 'Could not load active sessions.'))
      } finally {
        if (mountedRef.current && sessionsAbortRef.current === controller) {
          setLoadingSessions(false)
        }
      }
    },
    [api, onSessionRevoked],
  )

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      sessionsAbortRef.current?.abort()
      sessionsAbortRef.current = null
    }
  }, [])

  useEffect(() => {
    const preloaded = preloadedSessionsRef.current
    if (preloaded && preloaded.api === api && preloaded.token === sessionToken) {
      preloadedSessionsRef.current = null
      return
    }
    preloadedSessionsRef.current = null
    void loadSessions(sessionToken)
  }, [api, loadSessions, sessionToken])

  useDialogFocusTrap({
    open: true,
    containerRef: dialogRef,
    initialFocusRef: closeBtnRef,
    onClose,
    canClose: () => !busyRef.current,
  })

  async function handleRevokeSession(session: SessionInfo) {
    if (busy) return
    setRevokingId(session.id)
    setSessionsError(null)
    setSessionsStatus(null)
    try {
      const res = await api.revokeSession(session.id, { token: sessionTokenRef.current })
      if (!mountedRef.current) return
      if (session.is_current || res.revoked_current) {
        onSessionRevoked('current_session_revoked')
        return
      }
      setSessions((prev) => prev.filter((item) => item.id !== session.id))
      setSessionsStatus('Session revoked.')
    } catch (err) {
      if (!mountedRef.current || isAbortError(err)) return
      if (err instanceof ApiClientError && err.status === 401) {
        onSessionRevoked('session_invalid')
        return
      }
      setSessionsError(formatUserError(err, 'Could not revoke session.'))
    } finally {
      if (mountedRef.current) {
        setRevokingId(null)
      }
    }
  }

  async function handleLogoutAll(keepCurrent: boolean) {
    if (busy) return
    setBulkAction(keepCurrent ? 'others' : 'all')
    setSessionsError(null)
    setSessionsStatus(null)
    try {
      const res = await api.logoutAll(keepCurrent, { token: sessionTokenRef.current })
      if (!mountedRef.current) return
      if (!keepCurrent) {
        onSessionRevoked('logout_all')
        return
      }
      setSessions((prev) => prev.filter((item) => item.is_current))
      setSessionsStatus(
        res.revoked_sessions === 0
          ? 'No other active sessions to sign out.'
          : `Signed out ${res.revoked_sessions} other ${res.revoked_sessions === 1 ? 'session' : 'sessions'}.`,
      )
      void loadSessions()
    } catch (err) {
      if (!mountedRef.current || isAbortError(err)) return
      if (err instanceof ApiClientError && err.status === 401) {
        onSessionRevoked('session_invalid')
        return
      }
      setSessionsError(
        formatUserError(
          err,
          keepCurrent ? 'Could not sign out other devices.' : 'Could not sign out everywhere.',
        ),
      )
    } finally {
      if (mountedRef.current) {
        setBulkAction(null)
      }
    }
  }

  function handleAbortSessionsFetch() {
    if (sessionsAbortRef.current) {
      sessionsAbortRef.current.abort()
      sessionsAbortRef.current = null
      setLoadingSessions(false)
    }
  }

  function handleRefreshSessionsAfterPasswordChange(freshToken: string | null) {
    if (freshToken !== sessionTokenRef.current) {
      sessionTokenRef.current = freshToken
      preloadedSessionsRef.current = { api, token: freshToken }
    }
    void loadSessions(freshToken)
  }

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy) onClose()
      }}
    >
      <div
        ref={dialogRef}
        id="security-modal"
        className="modal modal-security"
        role="dialog"
        aria-modal="true"
        aria-labelledby="security-modal-title"
      >
        <div className="modal-header">
          <div>
            <h2 id="security-modal-title">Security</h2>
            <p className="modal-subtitle">
              Manage end-to-end encryption, active sessions, and password for @{me.username}.
            </p>
          </div>
          <button
            ref={closeBtnRef}
            id="close-security-modal-btn"
            type="button"
            className="icon-btn"
            aria-label="Close security dialog"
            disabled={busy}
            onClick={onClose}
          >
            <CloseIcon />
          </button>
        </div>

        <div className="modal-body security-modal-body">
          <E2eeSecuritySection
            me={me}
            usersById={usersById}
            e2ee={e2ee}
            busy={busy}
            onOpenSetup={(mode) => {
              onClose()
              onOpenE2eeSetup(mode)
            }}
          />

          <div className="security-divider" />

          <ActiveSessionsSection
            sessions={sessions}
            loadingSessions={loadingSessions}
            sessionsError={sessionsError}
            sessionsStatus={sessionsStatus}
            revokingId={revokingId}
            bulkAction={bulkAction}
            busy={busy}
            onRefresh={() => {
              setSessionsStatus(null)
              void loadSessions()
            }}
            onRevokeSession={handleRevokeSession}
            onLogoutAll={handleLogoutAll}
          />

          <div className="security-divider" />

          <ChangePasswordSection
            username={me.username}
            busy={busy}
            changingPassword={changingPassword}
            mountedRef={mountedRef}
            onChangingChange={setChangingPassword}
            onAbortSessionsFetch={handleAbortSessionsFetch}
            onChangePassword={onChangePassword}
            onRefreshSessions={handleRefreshSessionsAfterPasswordChange}
          />
        </div>
      </div>
    </div>
  )
}
