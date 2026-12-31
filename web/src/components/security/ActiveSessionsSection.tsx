import type { SessionInfo } from '../../types'
import { describeUserAgent, formatSessionTimestamp } from '../../utils'

export interface ActiveSessionsSectionProps {
  sessions: SessionInfo[]
  loadingSessions: boolean
  sessionsError: string | null
  sessionsStatus: string | null
  revokingId: string | null
  bulkAction: 'others' | 'all' | null
  busy: boolean
  onRefresh: () => void
  onRevokeSession: (session: SessionInfo) => Promise<void>
  onLogoutAll: (keepCurrent: boolean) => Promise<void>
}

export function ActiveSessionsSection({
  sessions,
  loadingSessions,
  sessionsError,
  sessionsStatus,
  revokingId,
  bulkAction,
  busy,
  onRefresh,
  onRevokeSession,
  onLogoutAll,
}: ActiveSessionsSectionProps) {
  const otherSessionsCount = sessions.filter((s) => !s.is_current).length

  return (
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
          onClick={onRefresh}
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
                    {s.is_current && <span className="security-current-badge">Current</span>}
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
                  onClick={() => void onRevokeSession(s)}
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
          onClick={() => void onLogoutAll(true)}
        >
          {bulkAction === 'others' ? 'Signing out…' : 'Log out other devices'}
        </button>
        <button
          id="logout-everywhere-btn"
          type="button"
          className="btn btn-danger-outline"
          disabled={busy}
          onClick={() => void onLogoutAll(false)}
        >
          {bulkAction === 'all' ? 'Signing out…' : 'Log out everywhere'}
        </button>
      </div>
    </section>
  )
}
