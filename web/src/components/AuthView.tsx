import { useEffect, useState, type FormEvent } from 'react'
import { ApiClientError, MessengerApi, normalizeBaseUrl } from '../api'
import type { AuthResponse, HealthResponse } from '../types'

interface AuthViewProps {
  serverUrl: string
  onServerUrlChange: (url: string) => void
  onAuthenticated: (auth: AuthResponse) => void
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
    if (!trimmed) {
      setError('Enter a username to continue.')
      return
    }
    setSubmitting(true)
    setError(null)
    try {
      const api = new MessengerApi(serverUrl)
      const res =
        mode === 'register'
          ? await api.register(trimmed)
          : await api.login(trimmed)
      onAuthenticated(res)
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
    const normalized = normalizeBaseUrl(serverDraft)
    onServerUrlChange(normalized)
    setEditingServer(false)
  }

  return (
    <main className="auth-page">
      <section className="auth-card" aria-label="Sign in to Messenger">
        <div className="auth-brand">
          <img src="/icon.svg" alt="Messenger logo" />
          <div>
            <h1>Messenger</h1>
            <p>Real-time 1-1 chat · Rust + mirrored DB</p>
          </div>
        </div>

        <div className="segmented" role="tablist" aria-label="Authentication mode">
          <button
            id="auth-tab-register"
            type="button"
            role="tab"
            aria-selected={mode === 'register'}
            className={mode === 'register' ? 'active' : ''}
            onClick={() => {
              setMode('register')
              setError(null)
            }}
          >
            Create account
          </button>
          <button
            id="auth-tab-login"
            type="button"
            role="tab"
            aria-selected={mode === 'login'}
            className={mode === 'login' ? 'active' : ''}
            onClick={() => {
              setMode('login')
              setError(null)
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
              className="input"
              type="text"
              autoComplete="username"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              placeholder="e.g. alice"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              disabled={submitting}
              autoFocus
            />
            <span className="field-hint">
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
            <span className="server-status">
              <span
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
                  {health.online_users === 1 ? 'online' : 'online'}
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
              onClick={() => {
                setServerDraft(serverUrl)
                setEditingServer((v) => !v)
              }}
            >
              {editingServer ? 'Close' : 'Server URL'}
            </button>
          </div>

          {editingServer && (
            <form className="server-config-form" onSubmit={handleApplyServer}>
              <input
                id="server-url-input"
                className="input mono"
                type="url"
                placeholder="Same origin (leave empty) or http://localhost:8080"
                value={serverDraft}
                onChange={(e) => setServerDraft(e.target.value)}
              />
              <button
                id="server-url-apply-btn"
                type="submit"
                className="btn btn-secondary"
              >
                Apply
              </button>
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
