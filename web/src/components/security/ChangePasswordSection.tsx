import { useState, type FormEvent, type RefObject } from 'react'
import { isAbortError } from '../../api'
import {
  classifyPasswordChangeError,
  runPasswordChangeFlow,
  type ChangePasswordResult,
} from '../../hooks/helpers'
import { validateNewPassword } from '../../utils'

export interface ChangePasswordSectionProps {
  username: string
  busy: boolean
  changingPassword: boolean
  mountedRef: RefObject<boolean>
  onChangingChange: (changing: boolean) => void
  onAbortSessionsFetch: () => void
  onChangePassword: (
    currentPassword: string,
    newPassword: string,
    keepCurrentSession: boolean,
  ) => Promise<ChangePasswordResult>
  onRefreshSessions: (freshToken: string | null) => void
}

export function ChangePasswordSection({
  username,
  busy,
  changingPassword,
  mountedRef,
  onChangingChange,
  onAbortSessionsFetch,
  onChangePassword,
  onRefreshSessions,
}: ChangePasswordSectionProps) {
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [keepCurrentSession, setKeepCurrentSession] = useState(true)
  const [showCurrentPassword, setShowCurrentPassword] = useState(false)
  const [showNewPassword, setShowNewPassword] = useState(false)
  const [currentPasswordError, setCurrentPasswordError] = useState<string | null>(null)
  const [newPasswordError, setNewPasswordError] = useState<string | null>(null)
  const [confirmPasswordError, setConfirmPasswordError] = useState<string | null>(null)
  const [passwordError, setPasswordError] = useState<string | null>(null)
  const [passwordSuccess, setPasswordSuccess] = useState<string | null>(null)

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

    onChangingChange(true)
    onAbortSessionsFetch()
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
        onRefreshSessions,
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
        onChangingChange(false)
      }
    }
  }

  return (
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
  )
}
