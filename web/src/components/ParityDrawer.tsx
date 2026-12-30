import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import { isAbortError, type MessengerApi } from '../api'
import { storeGet, storeRemove, storeSet } from '../hooks/helpers'
import { useDialogFocusTrap } from '../hooks/useDialogFocusTrap'
import type { AuditReport, ValidationStats } from '../types'
import { ADMIN_TOKEN_STORAGE_KEY, formatBytes, formatUserError } from '../utils'
import { CloseIcon } from './Icons'

/**
 * The admin token is stored together with the server origin it was entered for,
 * so a token typed for one server is never replayed to a different one.
 */
function readStoredToken(serverUrl: string): string {
  const raw = storeGet('sessionStorage', ADMIN_TOKEN_STORAGE_KEY)
  if (!raw) return ''
  try {
    const parsed: unknown = JSON.parse(raw)
    if (
      typeof parsed === 'object' &&
      parsed !== null &&
      'origin' in parsed &&
      'token' in parsed &&
      typeof parsed.origin === 'string' &&
      typeof parsed.token === 'string' &&
      parsed.origin === serverUrl
    ) {
      return parsed.token
    }
  } catch {
    // fall through: legacy/corrupt value is discarded below
  }
  storeRemove('sessionStorage', ADMIN_TOKEN_STORAGE_KEY)
  return ''
}

interface ParityDrawerProps {
  open: boolean
  api: MessengerApi
  serverUrl: string
  onClose: () => void
}

export function ParityDrawer({ open, api, serverUrl, onClose }: ParityDrawerProps) {
  const [adminToken, setAdminToken] = useState<string>(() => readStoredToken(serverUrl))
  const [tokenDraft, setTokenDraft] = useState(adminToken)
  const [stats, setStats] = useState<ValidationStats | null>(null)
  const [audit, setAudit] = useState<AuditReport | null>(null)
  const [loadingStats, setLoadingStats] = useState(false)
  const [runningAudit, setRunningAudit] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const mountedRef = useRef(true)
  const requestEpochRef = useRef(0)
  const statsAbortRef = useRef<AbortController | null>(null)
  const auditAbortRef = useRef<AbortController | null>(null)
  const drawerRef = useRef<HTMLDivElement | null>(null)
  const titleRef = useRef<HTMLHeadingElement | null>(null)
  const prevServerUrlRef = useRef(serverUrl)

  const abortAllRequests = useCallback(() => {
    requestEpochRef.current += 1
    statsAbortRef.current?.abort()
    statsAbortRef.current = null
    auditAbortRef.current?.abort()
    auditAbortRef.current = null
  }, [])

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      abortAllRequests()
    }
  }, [abortAllRequests])

  const fetchStats = useCallback(
    async (tok: string) => {
      const trimmed = tok.trim()
      if (!trimmed) return
      statsAbortRef.current?.abort()
      const controller = new AbortController()
      statsAbortRef.current = controller
      const epoch = requestEpochRef.current
      setLoadingStats(true)
      setError(null)
      try {
        const res = await api.getStorageValidation(trimmed, controller.signal)
        if (!mountedRef.current || epoch !== requestEpochRef.current || controller.signal.aborted) {
          return
        }
        setStats(res)
      } catch (err) {
        if (
          !mountedRef.current ||
          epoch !== requestEpochRef.current ||
          controller.signal.aborted ||
          isAbortError(err)
        ) {
          return
        }
        setStats(null)
        setError(formatUserError(err, 'Failed to fetch storage validation metrics.'))
      } finally {
        if (
          mountedRef.current &&
          epoch === requestEpochRef.current &&
          statsAbortRef.current === controller
        ) {
          statsAbortRef.current = null
          setLoadingStats(false)
        }
      }
    },
    [api],
  )

  // Switching servers must never carry a token, stats or audit across origins.
  useEffect(() => {
    if (prevServerUrlRef.current === serverUrl) return
    prevServerUrlRef.current = serverUrl
    abortAllRequests()
    const stored = readStoredToken(serverUrl)
    setAdminToken(stored)
    setTokenDraft(stored)
    setStats(null)
    setAudit(null)
    setError(null)
    setLoadingStats(false)
    setRunningAudit(false)
  }, [serverUrl, abortAllRequests])

  useDialogFocusTrap({
    open,
    containerRef: drawerRef,
    initialFocusRef: titleRef,
    onClose,
  })

  if (!open) return null

  function handleSaveToken(e: FormEvent) {
    e.preventDefault()
    const trimmed = tokenDraft.trim()
    setAdminToken(trimmed)
    if (trimmed) {
      storeSet(
        'sessionStorage',
        ADMIN_TOKEN_STORAGE_KEY,
        JSON.stringify({ origin: serverUrl, token: trimmed }),
      )
      void fetchStats(trimmed)
    } else {
      abortAllRequests()
      storeRemove('sessionStorage', ADMIN_TOKEN_STORAGE_KEY)
      setStats(null)
      setAudit(null)
      setError(null)
      setLoadingStats(false)
      setRunningAudit(false)
    }
  }

  async function handleRunAudit() {
    const trimmed = adminToken.trim()
    if (!trimmed) return
    auditAbortRef.current?.abort()
    const controller = new AbortController()
    auditAbortRef.current = controller
    const epoch = requestEpochRef.current
    setRunningAudit(true)
    setError(null)
    try {
      const report = await api.runStorageAudit(trimmed, controller.signal)
      if (!mountedRef.current || epoch !== requestEpochRef.current || controller.signal.aborted) {
        return
      }
      setAudit(report)
      await fetchStats(trimmed)
    } catch (err) {
      if (
        !mountedRef.current ||
        epoch !== requestEpochRef.current ||
        controller.signal.aborted ||
        isAbortError(err)
      ) {
        return
      }
      setError(formatUserError(err, 'Audit failed.'))
    } finally {
      if (
        mountedRef.current &&
        epoch === requestEpochRef.current &&
        auditAbortRef.current === controller
      ) {
        auditAbortRef.current = null
        setRunningAudit(false)
      }
    }
  }

  return (
    <div
      className="drawer-backdrop"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose()
      }}
    >
      <div
        className="drawer"
        ref={drawerRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="parity-drawer-title"
      >
        <header className="drawer-header">
          <div>
            <h2 id="parity-drawer-title" ref={titleRef} tabIndex={-1}>
              Storage Parity Inspector
            </h2>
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
            <CloseIcon />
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
                name="admin-token"
                autoComplete="off"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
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
              Kept in <code>sessionStorage</code> for this server only and sent only to it. Start the server with{' '}
              <code>ADMIN_TOKEN=...</code> to enable inspection endpoints.
            </span>
          </form>

          {error && (
            <div className="alert alert-error" role="alert">
              {error}
            </div>
          )}

          {adminToken.trim() && (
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
            </>
          )}

          {stats && (
            <>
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
                role="status"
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
                {audit.messages_checked} · attachments: {audit.attachments_checked ?? 0}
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
              <h3 className="drawer-subhead">
                Recent Discrepancies ({stats.recent_discrepancies.length})
              </h3>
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
