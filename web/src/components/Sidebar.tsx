import { useMemo, useRef, useState, type RefObject } from 'react'
import type { Conversation, SocketStatus, UiMessage, User } from '../types'
import {
  avatarTone,
  formatConversationPreview,
  formatRelativeDate,
  groupNameFor,
  initialsFor,
  isGroupConversation,
  matchesConversationQuery,
  peerNameFor,
} from '../utils'

const SEARCH_SHORTCUT =
  typeof navigator !== 'undefined' && /Mac|iPhone|iPad|iPod/i.test(navigator.userAgent)
    ? '⌘K'
    : 'Ctrl+K'

interface SidebarProps {
  me: User
  socketStatus: SocketStatus
  users: User[]
  usersById: Record<string, User>
  conversations: Conversation[]
  selectedConvId: string | null
  messagesByConv: Record<string, UiMessage[]>
  draftsByConv: Record<string, string>
  unreadByConv: Record<string, number>
  searchInputRef?: RefObject<HTMLInputElement | null>
  onSelectConversation: (convId: string) => void
  onStartDirectChat: (peer: User) => Promise<void>
  onOpenCreateGroup: () => void
  onRefreshDirectory: () => Promise<void>
  onOpenParity: () => void
  onLogout: () => void | Promise<void>
}

export function Sidebar({
  me,
  socketStatus,
  users,
  usersById,
  conversations,
  selectedConvId,
  messagesByConv,
  draftsByConv,
  unreadByConv,
  searchInputRef,
  onSelectConversation,
  onStartDirectChat,
  onOpenCreateGroup,
  onRefreshDirectory,
  onOpenParity,
  onLogout,
}: SidebarProps) {
  const [showDirectory, setShowDirectory] = useState(false)
  const [search, setSearch] = useState('')
  const [convQuery, setConvQuery] = useState('')
  const [startingPeerId, setStartingPeerId] = useState<string | null>(null)
  const [loggingOut, setLoggingOut] = useState(false)
  const [directoryError, setDirectoryError] = useState<string | null>(null)
  const newChatBtnRef = useRef<HTMLButtonElement | null>(null)

  const otherUsers = useMemo(() => {
    const q = search.trim().toLowerCase()
    return users.filter(
      (u) => u.id !== me.id && (!q || u.username.toLowerCase().includes(q)),
    )
  }, [users, me.id, search])

  const sortedConversations = useMemo(() => {
    return [...conversations].sort((a, b) => {
      const aLast = messagesByConv[a.id]?.at(-1) ?? a.last_message ?? null
      const bLast = messagesByConv[b.id]?.at(-1) ?? b.last_message ?? null
      const aTs = aLast?.created_at ?? a.created_at
      const bTs = bLast?.created_at ?? b.created_at
      return bTs.localeCompare(aTs)
    })
  }, [conversations, messagesByConv])

  const filteredConversations = useMemo(() => {
    if (!convQuery.trim()) return sortedConversations
    return sortedConversations.filter((conv) => {
      const last = messagesByConv[conv.id]?.at(-1) ?? conv.last_message ?? null
      return matchesConversationQuery(conv, convQuery, me.id, usersById, last, draftsByConv[conv.id])
    })
  }, [sortedConversations, convQuery, me.id, usersById, messagesByConv, draftsByConv])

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

  function closeDirectory() {
    setShowDirectory(false)
    setDirectoryError(null)
    requestAnimationFrame(() => newChatBtnRef.current?.focus())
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
            ref={newChatBtnRef}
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
        <section
          id="directory-panel"
          className="directory-panel"
          aria-label="Start a direct chat"
          onKeyDown={(e) => {
            if (e.key === 'Escape' && !e.nativeEvent.isComposing) {
              e.preventDefault()
              closeDirectory()
            }
          }}
        >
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
                {search.trim()
                  ? `No registered users match "${search.trim()}".`
                  : 'No other users registered yet. Register a second user in another tab to chat!'}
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

      {conversations.length > 0 && (
        <div className="sidebar-search-wrap">
          <div className="sidebar-search-box">
            <svg
              className="sidebar-search-icon"
              width="15"
              height="15"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2.1"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <circle cx="11" cy="11" r="8" />
              <path d="M21 21l-4.35-4.35" />
            </svg>
            <input
              id="conv-search-input"
              ref={searchInputRef}
              className="sidebar-search-input"
              type="search"
              aria-label="Search conversations"
              placeholder="Search chats…"
              value={convQuery}
              onChange={(e) => setConvQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Escape' && !e.nativeEvent.isComposing && convQuery) {
                  e.preventDefault()
                  setConvQuery('')
                }
              }}
            />
            {convQuery ? (
              <button
                type="button"
                className="sidebar-search-clear"
                aria-label="Clear search"
                onClick={() => {
                  setConvQuery('')
                  searchInputRef?.current?.focus()
                }}
              >
                ×
              </button>
            ) : (
              <kbd className="kbd-shortcut" aria-hidden="true">
                {SEARCH_SHORTCUT}
              </kbd>
            )}
          </div>
        </div>
      )}

      <div className="conv-section-head">
        <h2 className="conv-section-label">Conversations</h2>
        <button
          id="new-group-btn"
          type="button"
          className="btn btn-secondary sidebar-group-btn"
          onClick={onOpenCreateGroup}
        >
          + New Group
        </button>
      </div>

      <nav className="conv-list" aria-label="Conversations">
        {sortedConversations.length === 0 ? (
          <div className="conv-empty">
            <div>No conversations yet.</div>
            <div className="conv-empty-actions">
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
              <button
                type="button"
                className="btn btn-secondary"
                onClick={onOpenCreateGroup}
              >
                + New Group
              </button>
            </div>
          </div>
        ) : filteredConversations.length === 0 ? (
          <div className="conv-empty">
            <div>No conversations matching &ldquo;{convQuery.trim()}&rdquo;.</div>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => {
                setSearch(convQuery.trim())
                setConvQuery('')
                setShowDirectory(true)
                void onRefreshDirectory()
              }}
            >
              Search People
            </button>
          </div>
        ) : (
          filteredConversations.map((conv) => {
            const isGroup = isGroupConversation(conv)
            const title = isGroup ? groupNameFor(conv) : peerNameFor(conv, me.id, usersById)
            const tone = avatarTone(isGroup ? `group:${conv.id}:${title}` : title)
            const msgs = messagesByConv[conv.id] ?? []
            const last = msgs.length > 0 ? msgs[msgs.length - 1] : (conv.last_message ?? null)
            const unread = unreadByConv[conv.id] ?? 0
            const active = conv.id === selectedConvId
            const memberCount = conv.members.length
            const preview = formatConversationPreview(
              draftsByConv[conv.id],
              last,
              me.id,
              conv.last_seq,
              { kind: conv.kind, usersById },
            )

            return (
              <button
                key={conv.id}
                type="button"
                data-conv-id={conv.id}
                data-conv-kind={conv.kind}
                className={`conv-item ${active ? 'active' : ''}`}
                aria-current={active ? 'true' : undefined}
                onClick={() => onSelectConversation(conv.id)}
              >
                <span
                  className={`avatar avatar-md ${isGroup ? 'avatar-group' : ''}`}
                  style={{ background: tone.bg, color: tone.fg }}
                  aria-hidden="true"
                >
                  {initialsFor(title)}
                  {isGroup && (
                    <span className="avatar-group-pip">
                      <svg
                        width="9"
                        height="9"
                        viewBox="0 0 24 24"
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="2.6"
                        strokeLinecap="round"
                        strokeLinejoin="round"
                      >
                        <path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2" />
                        <circle cx="9" cy="7" r="4" />
                        <path d="M22 21v-2a4 4 0 0 0-3-3.87" />
                        <path d="M16 3.13a4 4 0 0 1 0 7.75" />
                      </svg>
                    </span>
                  )}
                </span>
                <span className="conv-body">
                  <span className="conv-top">
                    <span className="conv-title-wrap">
                      <span className="conv-name">{isGroup ? title : `@${title}`}</span>
                      {isGroup && (
                        <span className="conv-member-chip">
                          {memberCount} {memberCount === 1 ? 'member' : 'members'}
                        </span>
                      )}
                    </span>
                    <span className="conv-time">
                      {formatRelativeDate(last?.created_at ?? conv.created_at)}
                    </span>
                  </span>
                  <span className="conv-bottom">
                    <span className="conv-preview">
                      {preview.isDraft && <span className="conv-draft-tag">Draft:</span>}
                      {preview.text}
                    </span>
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
          title="Inspect PostgreSQL vs db-engine parity & run audits"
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
