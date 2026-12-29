import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import { ApiClientError, isAbortError } from '../api'
import type { MessengerApi } from '../api'
import { classifyPasswordChangeError, runPasswordChangeFlow } from '../hooks/helpers'
import type { ChangePasswordResult } from '../hooks/helpers'
import type { SessionInfo, User } from '../types'
import {
  describeUserAgent,
  formatSessionTimestamp,
  formatUserError,
  validateNewPassword,
} from '../utils'

const FOCUSABLE =
  'a[href]:not([hidden]):not([tabindex="-1"]), button:not([disabled]):not([hidden]):not([tabindex="-1"]), input:not([disabled]):not([hidden]):not([tabindex="-1"]), textarea:not([disabled]):not([hidden]):not([tabindex="-1"]), select:not([disabled]):not([hidden]):not([tabindex="-1"]), [tabindex]:not([tabindex="-1"]):not([hidden])'

export interface SecurityModalProps {
  me: User
  username: string
  api: MessengerApi
  sessionToken: string | null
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
  username,
  api,
  sessionToken,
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

  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [keepCurrentSession, setKeepCurrentSession] = useState(true)
  const [showCurrentPassword, setShowCurrentPassword] = useState(false)
  const [showNewPassword, setShowNewPassword] = useState(false)
  const [changingPassword, setChangingPassword] = useState(false)
  const [currentPasswordError, setCurrentPasswordError] = useState<string | null>(null)
  const [newPasswordError, setNewPasswordError] = useState<string | null>(null)
  const [confirmPasswordError, setConfirmPasswordError] = useState<string | null>(null)
  const [passwordError, setPasswordError] = useState<string | null>(null)
  const [passwordSuccess, setPasswordSuccess] = useState<string | null>(null)

  const dialogRef = useRef<HTMLDivElement | null>(null)
  const closeBtnRef = useRef<HTMLButtonElement | null>(null)
  const mountedRef = useRef(true)
  const sessionsAbortRef = useRef<AbortController | null>(null)
  const sessionTokenRef = useRef<string | null>(sessionToken)
  const preloadedSessionsRef = useRef<{ api: MessengerApi; token: string | null } | null>(null)
  const onCloseRef = useRef(onClose)
  const busyRef = useRef(false)

  const busy = changingPassword || bulkAction !== null || revokingId !== null

  useEffect(() => {
    onCloseRef.current = onClose
  }, [onClose])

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

  // Focus close button on mount, trap Tab, close on Escape, restore opener focus on unmount.
  useEffect(() => {
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null
    closeBtnRef.current?.focus()

    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape' && !e.isComposing) {
        if (busyRef.current) return
        e.preventDefault()
        onCloseRef.current()
        return
      }
      if (e.key !== 'Tab') return
      const root = dialogRef.current
      if (!root) return
      const items = Array.from(root.querySelectorAll<HTMLElement>(FOCUSABLE))
      if (items.length === 0) {
        e.preventDefault()
        return
      }
      const first = items[0]
      const last = items[items.length - 1]
      if (!first || !last) return
      const active = document.activeElement
      if (e.shiftKey && active === first) {
        e.preventDefault()
        last.focus()
      } else if (!e.shiftKey && active === last) {
        e.preventDefault()
        first.focus()
      } else if (!root.contains(active)) {
        e.preventDefault()
        first.focus()
      }
    }

    document.addEventListener('keydown', onKeyDown)
    return () => {
      document.removeEventListener('keydown', onKeyDown)
      if (opener && opener.isConnected) opener.focus()
    }
  }, [])

  const otherSessionsCount = sessions.filter((s) => !s.is_current).length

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

  async function handleSubmitPassword(e: FormEvent) {
    e.preventDefault()
    if (busy) return

    setPasswordError(null)
    setPasswordSuccess(null)

    if (currentPassword.length === 0) {
      setCurrentPasswordError('Enter your current password.')
      document.getElementById('security-current-password')?.focus()
      return
    }
    setCurrentPasswordError(null)

    const newPwdErr = validateNewPassword(newPassword)
    if (newPwdErr) {
      setNewPasswordError(newPwdErr)
      document.getElementById('security-new-password')?.focus()
      return
    }
    setNewPasswordError(null)

    if (confirmPassword !== newPassword) {
      setConfirmPasswordError('New password and confirmation do not match.')
      document.getElementById('security-confirm-password')?.focus()
      return
    }
    setConfirmPasswordError(null)

    setChangingPassword(true)
    if (sessionsAbortRef.current) {
      sessionsAbortRef.current.abort()
      sessionsAbortRef.current = null
      setLoadingSessions(false)
    }
    try {
      await runPasswordChangeFlow({
        onChangePassword: () => onChangePassword(currentPassword, newPassword, keepCurrentSession),
        keepCurrentSession,
        clearPasswordForm: () => {
          setCurrentPassword('')
          setNewPassword('')
          setConfirmPassword('')
          setShowCurrentPassword(false)
          setShowNewPassword(false)
        },
        isMounted: () => mountedRef.current,
        onSuccessMessage: (res) => {
          const otherRevoked = Math.max(0, res.revoked_sessions - (res.session_rotated ? 1 : 0))
          setPasswordSuccess(
            otherRevoked > 0
              ? `Password updated. Signed out ${otherRevoked} other ${otherRevoked === 1 ? 'session' : 'sessions'} and refreshed this device.`
              : 'Password updated and this session was refreshed.',
          )
        },
        onRefreshSessions: (freshToken) => {
          if (freshToken !== sessionTokenRef.current) {
            sessionTokenRef.current = freshToken
            preloadedSessionsRef.current = { api, token: freshToken }
          }
          void loadSessions(freshToken)
        },
      })
    } catch (err) {
      if (!mountedRef.current || isAbortError(err)) return
      const outcome = classifyPasswordChangeError(err)
      if (outcome.kind === 'current_password') {
        setCurrentPasswordError(outcome.message)
        document.getElementById('security-current-password')?.focus()
        return
      }
      if (outcome.kind === 'unauthorized') {
        return
      }
      setPasswordError(outcome.message)
    } finally {
      if (mountedRef.current) {
        setChangingPassword(false)
      }
    }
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
              Manage active sessions and password for @{me.username}.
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
            <svg
              width="18"
              height="18"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2.2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="M18 6L6 18M6 6l12 12" />
            </svg>
          </button>
        </div>

        <div className="modal-body security-modal-body">
          <section className="security-section" aria-labelledby="security-sessions-heading">
            <div className="security-section-head">
              <h3 id="security-sessions-heading" className="group-section-title">
                Active Sessions {!loadingSessions ? `(${sessions.length})` : ''}
              </h3>
              <button
                id="security-refresh-sessions-btn"
                type="button"
                className="btn btn-ghost compact-btn"
                disabled={loadingSessions || busy}
                onClick={() => {
                  setSessionsStatus(null)
                  void loadSessions()
                }}
              >
                {loadingSessions ? 'Refreshing…' : 'Refresh'}
              </button>
            </div>

            {sessionsError && (
              <div className="alert alert-error" role="alert">
                {sessionsError}
              </div>
            )}

            {sessionsStatus && (
              <div className="alert alert-ok" role="status">
                {sessionsStatus}
              </div>
            )}

            {loadingSessions && sessions.length === 0 ? (
              <div className="security-sessions-empty" role="status">
                Loading active sessions…
              </div>
            ) : sessions.length === 0 ? (
              <div className="security-sessions-empty">No active sessions found.</div>
            ) : (
              <ul className="security-session-list" aria-label="Active sessions">
                {sessions.map((s) => {
                  const ua = describeUserAgent(s.user_agent)
                  const isRevoking = revokingId === s.id
                  return (
                    <li
                      key={s.id}
                      className={`security-session-card ${s.is_current ? 'current' : ''}`}
                    >
                      <div className="security-session-main">
                        <div className="security-session-title-row">
                          <span className="security-session-device" title={s.user_agent ?? undefined}>
                            {ua.label}
                          </span>
                          {s.is_current && (
                            <span className="security-current-badge">Current</span>
                          )}
                        </div>
                        {ua.detail && (
                          <div className="security-session-ua" title={ua.detail}>
                            {ua.detail}
                          </div>
                        )}
                        <div className="security-session-times">
                          <span>Signed in {formatSessionTimestamp(s.created_at)}</span>
                          <span aria-hidden="true">·</span>
                          <span>Last seen {formatSessionTimestamp(s.last_seen_at)}</span>
                        </div>
                      </div>
                      <button
                        type="button"
                        className="btn btn-ghost btn-danger-text compact-btn security-revoke-btn"
                        disabled={busy}
                        aria-label={
                          s.is_current
                            ? `Revoke current session (${ua.label})`
                            : `Revoke session (${ua.label})`
                        }
                        onClick={() => void handleRevokeSession(s)}
                      >
                        {isRevoking ? 'Revoking…' : 'Revoke'}
                      </button>
                    </li>
                  )
                })}
              </ul>
            )}

            <div className="security-session-actions">
              <button
                id="logout-other-devices-btn"
                type="button"
                className="btn btn-secondary"
                disabled={busy || loadingSessions || otherSessionsCount === 0}
                onClick={() => void handleLogoutAll(true)}
              >
                {bulkAction === 'others' ? 'Signing out…' : 'Log out other devices'}
              </button>
              <button
                id="logout-everywhere-btn"
                type="button"
                className="btn btn-danger-outline"
                disabled={busy}
                onClick={() => void handleLogoutAll(false)}
              >
                {bulkAction === 'all' ? 'Signing out…' : 'Log out everywhere'}
              </button>
            </div>
          </section>

          <div className="security-divider" />

          <section className="security-section" aria-labelledby="security-password-heading">
            <h3 id="security-password-heading" className="group-section-title">
              Change Password
            </h3>

            <form
              id="change-password-form"
              className="security-password-form"
              onSubmit={(e) => void handleSubmitPassword(e)}
              noValidate
            >
              <input
                type="text"
                autoComplete="username"
                value={username}
                readOnly
                hidden
                aria-hidden="true"
                tabIndex={-1}
              />

              {passwordError && (
                <div className="alert alert-error" role="alert">
                  {passwordError}
                </div>
              )}

              {passwordSuccess && (
                <div className="alert alert-ok" role="status">
                  {passwordSuccess}
                </div>
              )}

              <div className="field">
                <label htmlFor="security-current-password">Current password</label>
                <div className="input-password-wrap">
                  <input
                    id="security-current-password"
                    className="input input-with-toggle"
                    type={showCurrentPassword ? 'text' : 'password'}
                    autoComplete="current-password"
                    placeholder="Enter current password"
                    value={currentPassword}
                    disabled={busy}
                    aria-invalid={currentPasswordError ? true : undefined}
                    aria-describedby={
                      currentPasswordError ? 'security-current-password-error' : undefined
                    }
                    onChange={(e) => {
                      setCurrentPassword(e.target.value)
                      if (currentPasswordError) setCurrentPasswordError(null)
                      if (passwordError) setPasswordError(null)
                      if (passwordSuccess) setPasswordSuccess(null)
                    }}
                  />
                  <button
                    type="button"
                    className="input-toggle-btn"
                    disabled={busy}
                    aria-label={showCurrentPassword ? 'Hide current password' : 'Show current password'}
                    onClick={() => setShowCurrentPassword((v) => !v)}
                  >
                    {showCurrentPassword ? 'Hide' : 'Show'}
                  </button>
                </div>
                {currentPasswordError && (
                  <span id="security-current-password-error" className="field-error" role="alert">
                    {currentPasswordError}
                  </span>
                )}
              </div>

              <div className="field">
                <label htmlFor="security-new-password">New password</label>
                <div className="input-password-wrap">
                  <input
                    id="security-new-password"
                    className="input input-with-toggle"
                    type={showNewPassword ? 'text' : 'password'}
                    autoComplete="new-password"
                    placeholder="At least 8 characters"
                    value={newPassword}
                    disabled={busy}
                    aria-invalid={newPasswordError ? true : undefined}
                    aria-describedby={newPasswordError ? 'security-new-password-error' : undefined}
                    onChange={(e) => {
                      setNewPassword(e.target.value)
                      if (newPasswordError) setNewPasswordError(null)
                      if (confirmPasswordError) setConfirmPasswordError(null)
                      if (passwordError) setPasswordError(null)
                      if (passwordSuccess) setPasswordSuccess(null)
                    }}
                  />
                  <button
                    type="button"
                    className="input-toggle-btn"
                    disabled={busy}
                    aria-label={showNewPassword ? 'Hide new password' : 'Show new password'}
                    onClick={() => setShowNewPassword((v) => !v)}
                  >
                    {showNewPassword ? 'Hide' : 'Show'}
                  </button>
                </div>
                {newPasswordError && (
                  <span id="security-new-password-error" className="field-error" role="alert">
                    {newPasswordError}
                  </span>
                )}
              </div>

              <div className="field">
                <label htmlFor="security-confirm-password">Confirm new password</label>
                <input
                  id="security-confirm-password"
                  className="input"
                  type={showNewPassword ? 'text' : 'password'}
                  autoComplete="new-password"
                  placeholder="Re-enter new password"
                  value={confirmPassword}
                  disabled={busy}
                  aria-invalid={confirmPasswordError ? true : undefined}
                  aria-describedby={
                    confirmPasswordError ? 'security-confirm-password-error' : undefined
                  }
                  onChange={(e) => {
                    setConfirmPassword(e.target.value)
                    if (confirmPasswordError) setConfirmPasswordError(null)
                    if (passwordError) setPasswordError(null)
                    if (passwordSuccess) setPasswordSuccess(null)
                  }}
                />
                {confirmPasswordError && (
                  <span id="security-confirm-password-error" className="field-error" role="alert">
                    {confirmPasswordError}
                  </span>
                )}
              </div>

              <label className="checkbox-card" htmlFor="security-keep-current-session">
                <input
                  id="security-keep-current-session"
                  className="checkbox-input"
                  type="checkbox"
                  checked={keepCurrentSession}
                  disabled={busy}
                  aria-describedby="security-keep-current-hint"
                  onChange={(e) => {
                    setKeepCurrentSession(e.target.checked)
                    if (passwordError) setPasswordError(null)
                  }}
                />
                <span className="checkbox-copy">
                  <span className="checkbox-title">Stay signed in on this device</span>
                  <span id="security-keep-current-hint" className="field-hint">
                    {keepCurrentSession
                      ? 'Other devices will be signed out and this session will be refreshed.'
                      : 'All devices, including this one, will be signed out immediately.'}
                  </span>
                </span>
              </label>

              <div className="security-password-submit-row">
                <button
                  id="change-password-submit-btn"
                  type="submit"
                  className="btn btn-primary"
                  disabled={busy}
                >
                  {changingPassword ? 'Updating…' : 'Update password'}
                </button>
              </div>
            </form>
          </section>
        </div>
      </div>
    </div>
  )
}
