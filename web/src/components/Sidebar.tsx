import { useMemo, useState } from 'react'
import type { Conversation, SocketStatus, UiMessage, User } from '../types'
import {
  avatarTone,
  formatRelativeDate,
  initialsFor,
  peerNameFor,
} from '../utils'

interface SidebarProps {
  me: User
  socketStatus: SocketStatus
  users: User[]
  usersById: Record<string, User>
  conversations: Conversation[]
  selectedConvId: string | null
  messagesByConv: Record<string, UiMessage[]>
  unreadByConv: Record<string, number>
  onSelectConversation: (convId: string) => void
  onStartDirectChat: (peer: User) => Promise<void>
  onRefreshDirectory: () => Promise<void>
  onOpenParity: () => void
  onLogout: () => Promise<void>
}

export function Sidebar({
  me,
  socketStatus,
  users,
  usersById,
  conversations,
  selectedConvId,
  messagesByConv,
  unreadByConv,
  onSelectConversation,
  onStartDirectChat,
  onRefreshDirectory,
  onOpenParity,
  onLogout,
}: SidebarProps) {
  const [showDirectory, setShowDirectory] = useState(false)
  const [search, setSearch] = useState('')
  const [startingPeerId, setStartingPeerId] = useState<string | null>(null)
  const [loggingOut, setLoggingOut] = useState(false)
  const [directoryError, setDirectoryError] = useState<string | null>(null)

  const otherUsers = useMemo(() => {
    const q = search.trim().toLowerCase()
    return users.filter(
      (u) => u.id !== me.id && (!q || u.username.toLowerCase().includes(q)),
    )
  }, [users, me.id, search])

  const sortedConversations = useMemo(() => {
    return [...conversations].sort((a, b) => {
      const aMsgs = messagesByConv[a.id]
      const bMsgs = messagesByConv[b.id]
      const aTs = aMsgs?.at(-1)?.created_at ?? a.created_at
      const bTs = bMsgs?.at(-1)?.created_at ?? b.created_at
      return bTs.localeCompare(aTs)
    })
  }, [conversations, messagesByConv])

  const meTone = avatarTone(me.username)

  const statusLabel =
    socketStatus === 'connected'
      ? 'Connected'
      : socketStatus === 'reconnecting'
        ? 'Reconnecting…'
        : socketStatus === 'connecting'
          ? 'Connecting…'
          : 'Offline'

  const statusClass =
    socketStatus === 'connected'
      ? 'ok'
      : socketStatus === 'disconnected'
        ? 'err'
        : 'warn'

  async function handlePickUser(peer: User) {
    setStartingPeerId(peer.id)
    setDirectoryError(null)
    try {
      await onStartDirectChat(peer)
      setShowDirectory(false)
      setSearch('')
    } catch (err) {
      setDirectoryError(
        err instanceof Error && err.message
          ? err.message
          : `Could not open a chat with @${peer.username}.`,
      )
    } finally {
      setStartingPeerId(null)
    }
  }

  async function handleLogoutClick() {
    setLoggingOut(true)
    try {
      await onLogout()
    } finally {
      setLoggingOut(false)
    }
  }

  return (
    <aside className="sidebar" aria-label="Conversations and contacts">
      <header className="sidebar-header">
        <div className="sidebar-me">
          <div
            className="avatar avatar-md"
            style={{ background: meTone.bg, color: meTone.fg }}
            aria-hidden="true"
          >
            {initialsFor(me.username)}
          </div>
          <div className="sidebar-me-info">
            <div className="sidebar-me-name">@{me.username}</div>
            <div className="sidebar-me-conn" role="status">
              <span className={`status-dot ${statusClass}`} aria-hidden="true" />
              <span>{statusLabel}</span>
            </div>
          </div>
        </div>

        <div className="sidebar-actions">
          <button
            id="new-chat-toggle-btn"
            type="button"
            className="btn btn-primary"
            style={{ padding: '7px 11px', fontSize: '13px' }}
            aria-expanded={showDirectory}
            aria-controls="directory-panel"
            onClick={() => {
              const next = !showDirectory
              setDirectoryError(null)
              setShowDirectory(next)
              if (next) void onRefreshDirectory()
            }}
          >
            {showDirectory ? 'Close' : '+ New'}
          </button>
        </div>
      </header>

      {showDirectory && (
        <section id="directory-panel" className="directory-panel" aria-label="Start a direct chat">
          <div className="directory-head">
            <span>People ({otherUsers.length})</span>
            <button
              id="refresh-users-btn"
              type="button"
              className="btn btn-ghost"
              style={{ padding: '3px 7px', fontSize: '12px' }}
              onClick={() => void onRefreshDirectory()}
            >
              Refresh
            </button>
          </div>
          <input
            id="directory-search-input"
            className="input"
            type="search"
            aria-label="Filter users by username"
            placeholder="Filter by username…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            autoFocus
          />
          {directoryError && (
            <div className="alert alert-error" role="alert">
              {directoryError}
            </div>
          )}
          <div className="directory-list">
            {otherUsers.length === 0 ? (
              <div
                style={{
                  fontSize: '13px',
                  color: 'var(--ink-muted)',
                  padding: '8px 4px',
                }}
              >
                No other users registered yet. Register a second user in another tab to chat!
              </div>
            ) : (
              otherUsers.map((peer) => {
                const tone = avatarTone(peer.username)
                return (
                  <button
                    key={peer.id}
                    type="button"
                    className="directory-item"
                    disabled={startingPeerId === peer.id}
                    onClick={() => void handlePickUser(peer)}
                  >
                    <span className="directory-item-left">
                      <span
                        className="avatar avatar-sm"
                        style={{ background: tone.bg, color: tone.fg }}
                      >
                        {initialsFor(peer.username)}
                      </span>
                      <span className="directory-item-name">@{peer.username}</span>
                    </span>
                    <span className="directory-item-cta">
                      {startingPeerId === peer.id ? 'Opening…' : 'Message'}
                    </span>
                  </button>
                )
              })
            )}
          </div>
        </section>
      )}

      <h2 className="conv-section-label">Direct Messages</h2>

      <nav className="conv-list" aria-label="Direct message threads">
        {sortedConversations.length === 0 ? (
          <div className="conv-empty">
            <div>No conversations yet.</div>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => {
                setShowDirectory(true)
                void onRefreshDirectory()
              }}
            >
              Start a 1-1 chat
            </button>
          </div>
        ) : (
          sortedConversations.map((conv) => {
            const peerName = peerNameFor(conv, me.id, usersById)
            const tone = avatarTone(peerName)
            const msgs = messagesByConv[conv.id] ?? []
            const last = msgs.length > 0 ? msgs[msgs.length - 1] : null
            const unread = unreadByConv[conv.id] ?? 0
            const active = conv.id === selectedConvId

            const preview = last
              ? `${last.sender_id === me.id ? 'You: ' : ''}${last.body}`
              : conv.last_seq > 0
                ? `${conv.last_seq} ${conv.last_seq === 1 ? 'message' : 'messages'}`
                : 'No messages yet'

            return (
              <button
                key={conv.id}
                type="button"
                className={`conv-item ${active ? 'active' : ''}`}
                aria-current={active ? 'true' : undefined}
                onClick={() => onSelectConversation(conv.id)}
              >
                <span
                  className="avatar avatar-md"
                  style={{ background: tone.bg, color: tone.fg }}
                  aria-hidden="true"
                >
                  {initialsFor(peerName)}
                </span>
                <span className="conv-body">
                  <span className="conv-top">
                    <span className="conv-name">@{peerName}</span>
                    <span className="conv-time">
                      {formatRelativeDate(last?.created_at ?? conv.created_at)}
                    </span>
                  </span>
                  <span className="conv-bottom">
                    <span className="conv-preview">{preview}</span>
                    {unread > 0 && (
                      <span className="unread-badge">
                        {unread}
                        <span className="sr-only"> unread</span>
                      </span>
                    )}
                  </span>
                </span>
              </button>
            )
          })
        )}
      </nav>

      <footer className="sidebar-footer">
        <button
          id="open-parity-drawer-btn"
          type="button"
          className="btn btn-ghost"
          style={{ fontSize: '13px' }}
          onClick={onOpenParity}
        >
          DB Parity
        </button>
        <button
          id="logout-btn"
          type="button"
          className="btn btn-ghost"
          style={{ fontSize: '13px' }}
          disabled={loggingOut}
          onClick={() => void handleLogoutClick()}
        >
          {loggingOut ? 'Signing out…' : 'Sign out'}
        </button>
      </footer>
    </aside>
  )
}
