import { useEffect, useRef, useState, type FormEvent } from 'react'
import { ApiClientError, MessengerApi } from '../api'
import type {
  AccentId,
  ResolvedTheme,
  ThemeMode,
  ThemeTransitionOrigin,
} from '../hooks/useAppearance'
import type { AuthResponse, HealthResponse } from '../types'
import { formatUserError } from '../utils'
import { SettingsPopover } from './SettingsPopover'

const USERNAME_RE = /^[a-zA-Z0-9_.-]{2,32}$/
const MIN_PASSWORD_LEN = 8

interface AuthViewProps {
  serverUrl: string
  themeMode: ThemeMode
  resolvedTheme: ResolvedTheme
  accent: AccentId
  onThemeModeChange: (mode: ThemeMode, origin?: ThemeTransitionOrigin) => void
  onAccentChange: (accent: AccentId) => void
  onServerUrlChange: (url: string) => void
  onAuthenticated: (auth: AuthResponse, requestUrl: string) => void
}

export function AuthView({
  serverUrl,
  themeMode,
  resolvedTheme,
  accent,
  onThemeModeChange,
  onAccentChange,
  onServerUrlChange,
  onAuthenticated,
}: AuthViewProps) {
  const [mode, setMode] = useState<'login' | 'register'>('login')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [inviteCode, setInviteCode] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [usernameError, setUsernameError] = useState<string | null>(null)
  const [passwordError, setPasswordError] = useState<string | null>(null)
  const [inviteCodeError, setInviteCodeError] = useState<string | null>(null)
  const usernameRef = useRef<HTMLInputElement | null>(null)

  // Only auto-focus on devices with a precise pointer; avoids popping the
  // on-screen keyboard (and layout jump) on touch devices.
  useEffect(() => {
    if (window.matchMedia('(pointer: fine)').matches) {
      usernameRef.current?.focus()
    }
  }, [])

  const [health, setHealth] = useState<HealthResponse | null>(null)
  const [healthError, setHealthError] = useState<string | null>(null)

  const registrationMode = health?.registration_mode
  const isInviteOnly = registrationMode === 'invite_only'
  const isRegistrationDisabled = registrationMode === 'disabled'
  const registerBlocked = mode === 'register' && isRegistrationDisabled

  useEffect(() => {
    let active = true
    const api = new MessengerApi(serverUrl)
    void api
      .health()
      .then((res) => {
        if (!active) return
        setHealth(res)
        setHealthError(null)
      })
      .catch((err: unknown) => {
        if (!active) return
        setHealth(null)
        setHealthError(err instanceof Error ? err.message : 'Unable to reach server')
      })
    return () => {
      active = false
    }
  }, [serverUrl])

  async function handleSubmit(e: FormEvent) {
    e.preventDefault()
    if (registerBlocked) return

    const trimmed = username.trim()
    if (!USERNAME_RE.test(trimmed)) {
      setUsernameError(
        trimmed
          ? 'Use 2–32 ASCII letters, digits, "_", "-" or ".".'
          : 'Enter a username to continue.',
      )
      setError(null)
      document.getElementById('auth-username')?.focus()
      return
    }
    setUsernameError(null)

    if (mode === 'register') {
      if (password.length < MIN_PASSWORD_LEN || password.trim().length === 0) {
        setPasswordError(`Password must be at least ${MIN_PASSWORD_LEN} characters.`)
        setError(null)
        document.getElementById('auth-password')?.focus()
        return
      }
      if (isInviteOnly && inviteCode.trim().length === 0) {
        setInviteCodeError('Enter an invite code to create an account.')
        setError(null)
        document.getElementById('auth-invite-code')?.focus()
        return
      }
    } else if (password.length === 0) {
      setPasswordError('Enter your password to sign in.')
      setError(null)
      document.getElementById('auth-password')?.focus()
      return
    }
    setPasswordError(null)
    setInviteCodeError(null)

    setSubmitting(true)
    setError(null)
    const requestUrl = serverUrl
    try {
      const api = new MessengerApi(requestUrl)
      const res =
        mode === 'register'
          ? await api.register(trimmed, password, isInviteOnly ? inviteCode.trim() : undefined)
          : await api.login(trimmed, password)
      setPassword('')
      setInviteCode('')
      onAuthenticated(res, requestUrl)
    } catch (err) {
      if (err instanceof ApiClientError) {
        if (err.status === 429 || err.code === 'rate_limited') {
          setError(formatUserError(err, 'Too many attempts — please wait a moment and try again.'))
        } else if (err.status === 409 && mode === 'register') {
          setError(`"${trimmed}" is already registered. Try signing in instead.`)
        } else if (err.status === 401 && mode === 'login') {
          setError('Invalid username or password.')
        } else if (err.status === 403 && mode === 'register') {
          setError(err.message || 'Registration is not allowed on this server.')
        } else {
          setError(formatUserError(err, 'Unexpected error while authenticating.'))
        }
      } else {
        setError('Unexpected error while authenticating.')
      }
    } finally {
      setSubmitting(false)
    }
  }

  function switchMode(nextMode: 'login' | 'register') {
    setMode(nextMode)
    setPassword('')
    if (nextMode === 'login') setInviteCode('')
    setShowPassword(false)
    setError(null)
    setUsernameError(null)
    setPasswordError(null)
    setInviteCodeError(null)
  }

  return (
    <main className="auth-page">
      <section className="auth-shell" aria-label="Sign in to Messenger">
        <div className="auth-brand">
          <div className="auth-logo" aria-hidden="true">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="currentColor">
              <path d="M12 3C6.48 3 2 6.86 2 11.6c0 2.55 1.29 4.84 3.35 6.42-.16 1.15-.63 2.15-1.26 2.95a.45.45 0 0 0 .37.73c1.82-.05 3.45-.72 4.62-1.45.93.24 1.91.37 2.92.37 5.52 0 10-3.86 10-8.62C22 6.86 17.52 3 12 3Z" />
            </svg>
          </div>
          <h1>Messenger</h1>
        </div>

        <div className="segmented" role="group" aria-label="Authentication mode">
          <button
            id="auth-tab-login"
            type="button"
            aria-pressed={mode === 'login'}
            className={mode === 'login' ? 'active' : ''}
            onClick={() => switchMode('login')}
          >
            Sign in
          </button>
          <button
            id="auth-tab-register"
            type="button"
            aria-pressed={mode === 'register'}
            className={mode === 'register' ? 'active' : ''}
            onClick={() => switchMode('register')}
          >
            Create account
          </button>
        </div>

        <form className="auth-form" onSubmit={handleSubmit}>
          {registerBlocked && (
            <div id="auth-registration-disabled" className="alert alert-warn" role="status">
              New account registration is disabled on this server. Sign in with an existing account.
            </div>
          )}

          <div className="field">
            <label htmlFor="auth-username">Username</label>
            <input
              id="auth-username"
              ref={usernameRef}
              className="input"
              type="text"
              autoComplete="username"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              placeholder="alex"
              value={username}
              onChange={(e) => {
                setUsername(e.target.value)
                if (usernameError) setUsernameError(null)
              }}
              disabled={submitting || registerBlocked}
              aria-invalid={usernameError ? true : undefined}
              aria-describedby={usernameError ? 'auth-username-error' : undefined}
            />
            {usernameError && (
              <span id="auth-username-error" className="field-error" role="alert">
                {usernameError}
              </span>
            )}
          </div>

          <div className="field">
            <label htmlFor="auth-password">Password</label>
            <div className="input-password-wrap">
              <input
                id="auth-password"
                className="input input-with-toggle"
                type={showPassword ? 'text' : 'password'}
                autoComplete={mode === 'register' ? 'new-password' : 'current-password'}
                placeholder={mode === 'register' ? 'At least 8 characters' : 'Password'}
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value)
                  if (passwordError) setPasswordError(null)
                }}
                disabled={submitting || registerBlocked}
                aria-invalid={passwordError ? true : undefined}
                aria-describedby={passwordError ? 'auth-password-error' : undefined}
              />
              <button
                type="button"
                className="input-toggle-btn"
                onClick={() => setShowPassword((prev) => !prev)}
                disabled={submitting || registerBlocked}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
              >
                {showPassword ? 'Hide' : 'Show'}
              </button>
            </div>
            {passwordError && (
              <span id="auth-password-error" className="field-error" role="alert">
                {passwordError}
              </span>
            )}
          </div>

          {mode === 'register' && isInviteOnly && (
            <div className="field">
              <label htmlFor="auth-invite-code">Invite code</label>
              <input
                id="auth-invite-code"
                className="input"
                type="text"
                autoComplete="off"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                placeholder="Enter invite code"
                value={inviteCode}
                onChange={(e) => {
                  setInviteCode(e.target.value)
                  if (inviteCodeError) setInviteCodeError(null)
                }}
                disabled={submitting}
                aria-invalid={inviteCodeError ? true : undefined}
                aria-describedby={inviteCodeError ? 'auth-invite-error' : undefined}
              />
              {inviteCodeError && (
                <span id="auth-invite-error" className="field-error" role="alert">
                  {inviteCodeError}
                </span>
              )}
            </div>
          )}

          {error && (
            <div className="alert alert-error" role="alert">
              {error}
            </div>
          )}

          <button
            id="auth-submit-btn"
            className="btn btn-primary auth-submit"
            type="submit"
            disabled={submitting || registerBlocked}
          >
            {submitting ? 'Connecting…' : mode === 'register' ? 'Create account' : 'Continue'}
          </button>
        </form>

        <div className="auth-meta-bar">
          <span className="server-status" role="status">
            <span
              aria-hidden="true"
              className={`status-dot ${
                health?.status === 'ok' ? 'ok' : health ? 'warn' : 'err'
              }`}
            />
            {health?.status === 'ok' ? (
              <span>Server online</span>
            ) : health ? (
              <span>Server degraded</span>
            ) : (
              <span>{healthError ? 'Server unreachable' : 'Checking server…'}</span>
            )}
          </span>

          <SettingsPopover
            variant="auth"
            align="up-right"
            themeMode={themeMode}
            resolvedTheme={resolvedTheme}
            accent={accent}
            serverUrl={serverUrl}
            disabled={submitting}
            onThemeModeChange={onThemeModeChange}
            onAccentChange={onAccentChange}
            onServerUrlChange={onServerUrlChange}
          />
        </div>
      </section>
    </main>
  )
}
