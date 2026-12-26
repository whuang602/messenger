import { useEffect, useRef, useState, type FormEvent } from 'react'
import { ApiClientError, MessengerApi, validateBaseUrl } from '../api'
import type { AuthResponse, HealthResponse } from '../types'

const USERNAME_RE = /^[a-zA-Z0-9_.-]{2,32}$/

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
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [usernameError, setUsernameError] = useState<string | null>(null)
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
    setSubmitting(true)
    setError(null)
    const requestUrl = serverUrl
    try {
      const api = new MessengerApi(requestUrl)
      const res =
        mode === 'register'
          ? await api.register(trimmed)
          : await api.login(trimmed)
      onAuthenticated(res, requestUrl)
    } catch (err) {
      if (err instanceof ApiClientError) {
        if (err.status === 409 && mode === 'register') {
          setError(`"${trimmed}" is already registered. Try signing in instead.`)
        } else if (err.status === 404 && mode === 'login') {
          setError(`No account found for "${trimmed}". Create an account first.`)
        } else {
          setError(err.message)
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
              setError(null)
              setUsernameError(null)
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
              setError(null)
              setUsernameError(null)
            }}
          >
            Sign in
          </button>
        </div>

        <form className="auth-form" onSubmit={handleSubmit}>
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
              disabled={submitting}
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

          {error && (
            <div className="alert alert-error" role="alert">
              {error}
            </div>
          )}

          <button
            id="auth-submit-btn"
            className="btn btn-primary auth-submit"
            type="submit"
            disabled={submitting}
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
