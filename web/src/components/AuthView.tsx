import { useEffect, useRef, useState, type FormEvent } from 'react'
import { ApiClientError, MessengerApi, validateBaseUrl } from '../api'
import type { AuthResponse, HealthResponse } from '../types'
import { formatUserError } from '../utils'

const USERNAME_RE = /^[a-zA-Z0-9_.-]{2,32}$/
const MIN_PASSWORD_LEN = 8

interface AuthViewProps {
  serverUrl: string
  onServerUrlChange: (url: string) => void
  onAuthenticated: (auth: AuthResponse, requestUrl: string) => void
}

export function AuthView({
  serverUrl,
  onServerUrlChange,
  onAuthenticated,
}: AuthViewProps) {
  const [mode, setMode] = useState<'login' | 'register'>('register')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [inviteCode, setInviteCode] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [usernameError, setUsernameError] = useState<string | null>(null)
  const [passwordError, setPasswordError] = useState<string | null>(null)
  const [inviteCodeError, setInviteCodeError] = useState<string | null>(null)
  const [serverError, setServerError] = useState<string | null>(null)
  const usernameRef = useRef<HTMLInputElement | null>(null)

  // Only auto-focus on devices with a precise pointer; avoids popping the
  // on-screen keyboard (and layout jump) on touch devices.
  useEffect(() => {
    if (window.matchMedia('(pointer: fine)').matches) {
      usernameRef.current?.focus()
    }
  }, [])

  const [editingServer, setEditingServer] = useState(false)
  const [serverDraft, setServerDraft] = useState(serverUrl)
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
        setHealthError(
          err instanceof Error ? err.message : 'Unable to reach server',
        )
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
          ? 'Username must be 2–32 characters: letters, digits, "_", "-" or ".".'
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

  function handleApplyServer(e: FormEvent) {
    e.preventDefault()
    if (submitting) return
    const result = validateBaseUrl(serverDraft)
    if (!result.ok) {
      setServerError(result.error)
      return
    }
    setServerError(null)
    onServerUrlChange(result.url)
    setEditingServer(false)
  }

  return (
    <main className="auth-page">
      <section className="auth-card" aria-label="Sign in to Messenger">
        <div className="auth-brand">
          <img src="./icon.svg" alt="" width={38} height={38} />
          <div>
            <h1>Messenger</h1>
            <p>Private real-time 1-1 messaging</p>
          </div>
        </div>

        <div className="segmented" role="group" aria-label="Authentication mode">
          <button
            id="auth-tab-register"
            type="button"
            aria-pressed={mode === 'register'}
            className={mode === 'register' ? 'active' : ''}
            onClick={() => {
              setMode('register')
              setPassword('')
              setShowPassword(false)
              setError(null)
              setUsernameError(null)
              setPasswordError(null)
              setInviteCodeError(null)
            }}
          >
            Create account
          </button>
          <button
            id="auth-tab-login"
            type="button"
            aria-pressed={mode === 'login'}
            className={mode === 'login' ? 'active' : ''}
            onClick={() => {
              setMode('login')
              setPassword('')
              setInviteCode('')
              setShowPassword(false)
              setError(null)
              setUsernameError(null)
              setPasswordError(null)
              setInviteCodeError(null)
            }}
          >
            Sign in
          </button>
        </div>

        <form className="auth-form" onSubmit={handleSubmit}>
          {registerBlocked && (
            <div id="auth-registration-disabled" className="alert alert-warn" role="status">
              New account registration is currently disabled by the server administrator. Sign in
              with an existing account instead.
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
              placeholder="e.g. alice"
              value={username}
              onChange={(e) => {
                setUsername(e.target.value)
                if (usernameError) setUsernameError(null)
              }}
              disabled={submitting || registerBlocked}
              aria-invalid={usernameError ? true : undefined}
              aria-describedby={
                usernameError ? 'auth-username-hint auth-username-error' : 'auth-username-hint'
              }
            />
            {usernameError && (
              <span id="auth-username-error" className="field-error" role="alert">
                {usernameError}
              </span>
            )}
            <span id="auth-username-hint" className="field-hint">
              2–32 ASCII letters, digits, <code>_</code>, <code>-</code>, or <code>.</code>
            </span>
          </div>

          <div className="field">
            <label htmlFor="auth-password">Password</label>
            <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
              <input
                id="auth-password"
                className="input"
                style={{ flex: 1 }}
                type={showPassword ? 'text' : 'password'}
                autoComplete={mode === 'register' ? 'new-password' : 'current-password'}
                placeholder={mode === 'register' ? 'At least 8 characters' : 'Enter your password'}
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value)
                  if (passwordError) setPasswordError(null)
                }}
                disabled={submitting || registerBlocked}
                aria-invalid={passwordError ? true : undefined}
                aria-describedby={
                  passwordError ? 'auth-password-hint auth-password-error' : 'auth-password-hint'
                }
              />
              <button
                type="button"
                className="btn btn-ghost"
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
            <span id="auth-password-hint" className="field-hint">
              {mode === 'register'
                ? 'At least 8 characters (stored hashed with Argon2id).'
                : 'Enter the password for your account.'}
            </span>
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
                aria-describedby={
                  inviteCodeError
                    ? 'auth-invite-hint auth-invite-error'
                    : 'auth-invite-hint'
                }
              />
              {inviteCodeError && (
                <span id="auth-invite-error" className="field-error" role="alert">
                  {inviteCodeError}
                </span>
              )}
              <span id="auth-invite-hint" className="field-hint">
                Required by this server to create a new account.
              </span>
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
            {submitting
              ? 'Connecting…'
              : mode === 'register'
                ? 'Create account & start chatting'
                : 'Sign in'}
          </button>
        </form>

        <div className="server-bar">
          <div className="server-bar-head">
            <span className="server-status" role="status">
              <span
                aria-hidden="true"
                className={`status-dot ${
                  health?.status === 'ok'
                    ? 'ok'
                    : health
                      ? 'warn'
                      : 'err'
                }`}
              />
              {health?.status === 'ok' ? (
                <span>
                  Server ready · {health.online_users}{' '}
                  online
                </span>
              ) : health ? (
                <span>Server degraded (Postgres {health.postgres})</span>
              ) : (
                <span>{healthError ? 'Server unreachable' : 'Checking server…'}</span>
              )}
            </span>

            <button
              id="toggle-server-url-btn"
              type="button"
              className="btn btn-ghost"
              aria-expanded={editingServer}
              aria-controls="server-config-form"
              onClick={() => {
                setServerDraft(serverUrl)
                setServerError(null)
                setEditingServer((v) => !v)
              }}
            >
              {editingServer ? 'Close' : 'Server URL'}
            </button>
          </div>

          {editingServer && (
            <form
              id="server-config-form"
              className="server-config-form"
              onSubmit={handleApplyServer}
              noValidate
            >
              <input
                id="server-url-input"
                className="input mono"
                type="text"
                inputMode="url"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                aria-label="Server URL"
                aria-invalid={serverError ? true : undefined}
                aria-describedby={serverError ? 'server-url-error' : undefined}
                placeholder="Same origin (leave empty) or http://localhost:8080"
                value={serverDraft}
                disabled={submitting}
                onChange={(e) => {
                  setServerDraft(e.target.value)
                  if (serverError) setServerError(null)
                }}
              />
              <button
                id="server-url-apply-btn"
                type="submit"
                className="btn btn-secondary"
                disabled={submitting}
              >
                Apply
              </button>
              {serverError && (
                <div id="server-url-error" className="field-error server-url-error" role="alert">
                  {serverError}
                </div>
              )}
            </form>
          )}
        </div>
      </section>

      <p className="auth-footnote">
        Tip: Open a second browser tab or private window to test live 1-1 delivery between two users.
      </p>
    </main>
  )
}
