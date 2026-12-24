import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { ApiClientError, MessengerApi } from '../api'
import type { AuditReport, ValidationStats } from '../types'
import { formatBytes } from '../utils'

const ADMIN_TOKEN_STORAGE_KEY = 'messenger.admin_token'

interface ParityDrawerProps {
  open: boolean
  serverUrl: string
  onClose: () => void
}

export function ParityDrawer({ open, serverUrl, onClose }: ParityDrawerProps) {
  const [adminToken, setAdminToken] = useState<string>(
    () => sessionStorage.getItem(ADMIN_TOKEN_STORAGE_KEY) ?? '',
  )
  const [tokenDraft, setTokenDraft] = useState(adminToken)
  const [stats, setStats] = useState<ValidationStats | null>(null)
  const [audit, setAudit] = useState<AuditReport | null>(null)
  const [loadingStats, setLoadingStats] = useState(false)
  const [runningAudit, setRunningAudit] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const fetchStats = useCallback(
    async (tok: string) => {
      if (!tok.trim()) return
      setLoadingStats(true)
      setError(null)
      try {
        const api = new MessengerApi(serverUrl)
        const res = await api.getStorageValidation(tok.trim())
        setStats(res)
      } catch (err) {
        setStats(null)
        if (err instanceof ApiClientError) {
          setError(err.message)
        } else {
          setError('Failed to fetch storage validation metrics.')
        }
      } finally {
        setLoadingStats(false)
      }
    },
    [serverUrl],
  )

  useEffect(() => {
    if (!open || !adminToken.trim()) return
    let active = true
    const api = new MessengerApi(serverUrl)
    void api
      .getStorageValidation(adminToken.trim())
      .then((res) => {
        if (!active) return
        setStats(res)
        setError(null)
      })
      .catch((err: unknown) => {
        if (!active) return
        setStats(null)
        if (err instanceof ApiClientError) {
          setError(err.message)
        } else {
          setError('Failed to fetch storage validation metrics.')
        }
      })
    return () => {
      active = false
    }
  }, [open, adminToken, serverUrl])

  if (!open) return null

  function handleSaveToken(e: FormEvent) {
    e.preventDefault()
    const trimmed = tokenDraft.trim()
    setAdminToken(trimmed)
    if (trimmed) {
      sessionStorage.setItem(ADMIN_TOKEN_STORAGE_KEY, trimmed)
      void fetchStats(trimmed)
    } else {
      sessionStorage.removeItem(ADMIN_TOKEN_STORAGE_KEY)
      setStats(null)
      setAudit(null)
    }
  }

  async function handleRunAudit() {
    if (!adminToken.trim()) return
    setRunningAudit(true)
    setError(null)
    try {
      const api = new MessengerApi(serverUrl)
      const report = await api.runStorageAudit(adminToken.trim())
      setAudit(report)
      await fetchStats(adminToken.trim())
    } catch (err) {
      if (err instanceof ApiClientError) {
        setError(err.message)
      } else {
        setError('Audit failed.')
      }
    } finally {
      setRunningAudit(false)
    }
  }

  return (
    <div
      className="drawer-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label="Postgres and db-engine Parity Inspector"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose()
      }}
    >
      <div className="drawer">
        <header className="drawer-header">
          <div>
            <h2>Storage Parity Inspector</h2>
            <div style={{ fontSize: '12px', color: 'var(--ink-muted)' }}>
              PostgreSQL ↔ whuang602/database (db-engine)
            </div>
          </div>
          <button
            id="close-parity-drawer-btn"
            type="button"
            className="icon-btn"
            aria-label="Close inspector"
            onClick={onClose}
          >
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M18 6L6 18" />
              <path d="M6 6l12 12" />
            </svg>
          </button>
        </header>

        <div className="drawer-body">
          <form className="field" onSubmit={handleSaveToken}>
            <label htmlFor="admin-token-input">Admin Bearer Token</label>
            <div style={{ display: 'flex', gap: 8 }}>
              <input
                id="admin-token-input"
                className="input mono"
                type="password"
                placeholder="Matches server ADMIN_TOKEN"
                value={tokenDraft}
                onChange={(e) => setTokenDraft(e.target.value)}
              />
              <button
                id="save-admin-token-btn"
                type="submit"
                className="btn btn-primary"
              >
                Load
              </button>
            </div>
            <span className="field-hint">
              Stored in <code>sessionStorage</code> only. Start the server with{' '}
              <code>ADMIN_TOKEN=...</code> to enable inspection endpoints.
            </span>
          </form>

          {error && (
            <div className="alert alert-error" role="alert">
              {error}
            </div>
          )}

          {stats && (
            <>
              <div style={{ display: 'flex', gap: 8 }}>
                <button
                  id="refresh-validation-btn"
                  type="button"
                  className="btn btn-secondary"
                  style={{ flex: 1 }}
                  disabled={loadingStats}
                  onClick={() => void fetchStats(adminToken)}
                >
                  {loadingStats ? 'Refreshing…' : 'Refresh Stats'}
                </button>
                <button
                  id="run-audit-btn"
                  type="button"
                  className="btn btn-primary"
                  style={{ flex: 1 }}
                  disabled={runningAudit}
                  onClick={() => void handleRunAudit()}
                >
                  {runningAudit ? 'Auditing…' : 'Run 1-to-1 Audit'}
                </button>
              </div>

              <div className="metric-grid">
                <div className="metric-tile">
                  <div className="metric-label">Mirrored Writes</div>
                  <div className="metric-value">
                    {stats.writes_succeeded}/{stats.writes_attempted}
                  </div>
                  <div className="metric-sub">
                    {stats.write_errors} errors · mode: {stats.mirror_mode ?? 'sync'}
                  </div>
                </div>

                <div className="metric-tile">
                  <div className="metric-label">Read Parity</div>
                  <div className="metric-value">
                    {stats.reads_matched}/{stats.reads_checked}
                  </div>
                  <div className="metric-sub">
                    {stats.read_mismatches} mismatches · {stats.read_errors} errors
                  </div>
                </div>

                <div className="metric-tile">
                  <div className="metric-label">Avg Latency (ms)</div>
                  <div className="metric-value" style={{ fontSize: '15px' }}>
                    PG {stats.avg_postgres_write_ms.toFixed(2)} · DB{' '}
                    {stats.avg_custom_db_write_ms.toFixed(2)}
                  </div>
                  <div className="metric-sub">
                    Read: PG {stats.avg_postgres_read_ms.toFixed(2)} · DB{' '}
                    {stats.avg_custom_db_read_ms.toFixed(2)} ms
                  </div>
                </div>

                <div className="metric-tile">
                  <div className="metric-label">db-engine File</div>
                  <div className="metric-value">
                    {formatBytes(stats.custom_db_file_bytes)}
                  </div>
                  <div className="metric-sub">
                    Queue depth: {stats.custom_db_queue_depth ?? 0}
                  </div>
                </div>
              </div>
            </>
          )}

          {audit && (
            <div className="audit-box">
              <div
                className={`alert ${audit.in_sync ? 'alert-ok' : 'alert-error'}`}
              >
                <strong>
                  {audit.in_sync
                    ? '100% In Sync — Postgres and db-engine match 1-for-1'
                    : `${audit.discrepancies.length} discrepancy(ies) detected`}
                </strong>
              </div>
              <div className="mono" style={{ fontSize: '12.5px', color: 'var(--ink-secondary)' }}>
                users: {audit.users_checked} · sessions: {audit.sessions_checked} ·
                conversations: {audit.conversations_checked} · messages:{' '}
                {audit.messages_checked}
              </div>
              {audit.discrepancies.length > 0 && (
                <div className="discrepancy-list">
                  {audit.discrepancies.map((d, i) => (
                    <div key={`${d.entity_type}-${d.entity_id}-${i}`} className="discrepancy-item">
                      <strong className="mono">
                        {d.entity_type}:{d.entity_id}
                      </strong>{' '}
                      — {d.issue}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {stats && stats.recent_discrepancies.length > 0 && (
            <div className="field">
              <label>
                Recent Discrepancies ({stats.recent_discrepancies.length})
              </label>
              <div className="discrepancy-list">
                {stats.recent_discrepancies.map((ev, i) => (
                  <div key={`${ev.timestamp}-${i}`} className="discrepancy-item">
                    <div>
                      <strong className="mono">{ev.kind}</strong> on{' '}
                      <code className="mono">{ev.operation}</code> ({ev.key_or_id})
                    </div>
                    <div style={{ marginTop: 3 }}>{ev.details}</div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
