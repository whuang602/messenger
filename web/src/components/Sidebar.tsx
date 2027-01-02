import { memo, useCallback, useEffect, useMemo, useRef, useState, type RefObject } from 'react'
import type {
  AccentId,
  ResolvedTheme,
  ThemeMode,
  ThemeTransitionOrigin,
} from '../hooks/useAppearance'
import type { Conversation, SocketStatus, UiMessage, User } from '../types'
import {
  compareIsoDesc,
  formatConversationPreview,
  formatRelativeDateRef,
  formatUserError,
  groupNameFor,
  isGroupConversation,
  makeCalendarReference,
  matchesConversationQuery,
  peerNameFor,
  type CalendarReference,
} from '../utils'
import { ConversationAvatar, UserAvatar } from './ConversationAvatar'
import { RefreshIcon, SidebarPanelIcon } from './Icons'
import { SettingsPopover } from './SettingsPopover'

const IS_APPLE =
  typeof navigator !== 'undefined' && /Mac|iPhone|iPad|iPod/i.test(navigator.userAgent)

const SEARCH_SHORTCUT = IS_APPLE ? '⌘K' : 'Ctrl+K'
const COLLAPSE_SHORTCUT = IS_APPLE ? '⌘\\' : 'Ctrl+\\'

interface ConversationRowProps {
  conv: Conversation
  meId: string
  usersById: Record<string, User>
  lastMsg: UiMessage | null
  draft: string | undefined
  unread: number
  active: boolean
  calRef: CalendarReference
  onSelectConversation: (convId: string) => void
}

const ConversationRow = memo(function ConversationRow({
  conv,
  meId,
  usersById,
  lastMsg,
  draft,
  unread,
  active,
  calRef,
  onSelectConversation,
}: ConversationRowProps) {
  const isGroup = isGroupConversation(conv)
  const title = isGroup ? groupNameFor(conv) : peerNameFor(conv, meId, usersById)
  const preview = formatConversationPreview(draft, lastMsg, meId, conv.last_seq, {
    kind: conv.kind,
    usersById,
  })
  const timeLabel = formatRelativeDateRef(lastMsg?.created_at ?? conv.created_at, calRef)

  return (
    <button
      type="button"
      data-conv-id={conv.id}
      data-conv-kind={conv.kind}
      className={`conv-item ${active ? 'active' : ''}`}
      aria-current={active ? 'true' : undefined}
      onClick={() => onSelectConversation(conv.id)}
    >
      <ConversationAvatar conversation={conv} meId={meId} usersById={usersById} size="md" />
      <span className="conv-body">
        <span className="conv-top">
          <span className="conv-name">{title}</span>
          <span className="conv-time">{timeLabel}</span>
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

interface SidebarProps {
  me: User
  socketStatus: SocketStatus
  users: User[]
  usersById: Record<string, User>
  conversations: Conversation[]
  selectedConvId: string | null
  latestMessageByConv: Record<string, UiMessage>
  draftsByConv: Record<string, string>
  unreadByConv: Record<string, number>
  themeMode: ThemeMode
  resolvedTheme: ResolvedTheme
  accent: AccentId
  searchInputRef?: RefObject<HTMLInputElement | null>
  onThemeModeChange: (mode: ThemeMode, origin?: ThemeTransitionOrigin) => void
  onAccentChange: (accent: AccentId) => void
  onToggleCollapse: () => void
  onSelectConversation: (convId: string) => void
  onStartDirectChat: (peer: User) => Promise<void>
  onOpenCreateGroup: () => void
  onRefreshDirectory: () => Promise<void>
  onOpenSecurity: () => void
  onOpenParity: () => void
  onLogout: () => void | Promise<void>
}

export const Sidebar = memo(function Sidebar({
  me,
  socketStatus,
  users,
  usersById,
  conversations,
  selectedConvId,
  latestMessageByConv,
  draftsByConv,
  unreadByConv,
  themeMode,
  resolvedTheme,
  accent,
  searchInputRef,
  onThemeModeChange,
  onAccentChange,
  onToggleCollapse,
  onSelectConversation,
  onStartDirectChat,
  onOpenCreateGroup,
  onRefreshDirectory,
  onOpenSecurity,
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
      const aLast = latestMessageByConv[a.id] ?? a.last_message ?? null
      const bLast = latestMessageByConv[b.id] ?? b.last_message ?? null
      const aTs = aLast?.created_at ?? a.created_at
      const bTs = bLast?.created_at ?? b.created_at
      return compareIsoDesc(aTs, bTs)
    })
  }, [conversations, latestMessageByConv])

  const filteredConversations = useMemo(() => {
    if (!convQuery.trim()) return sortedConversations
    return sortedConversations.filter((conv) => {
      const last = latestMessageByConv[conv.id] ?? conv.last_message ?? null
      return matchesConversationQuery(
        conv,
        convQuery,
        me.id,
        usersById,
        last,
        draftsByConv[conv.id],
      )
    })
  }, [sortedConversations, convQuery, me.id, usersById, latestMessageByConv, draftsByConv])

  // Keep today/yesterday calendar bounds pure during render and refresh on calendar day rollover.
  const [calRef, setCalRef] = useState<CalendarReference>(() => makeCalendarReference())
  useEffect(() => {
    const id = setInterval(() => {
      const next = makeCalendarReference()
      setCalRef((prev) =>
        prev.year === next.year && prev.month === next.month && prev.day === next.day ? prev : next,
      )
    }, 60_000)
    return () => clearInterval(id)
  }, [])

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
      setDirectoryError(formatUserError(err, `Could not open a chat with @${peer.username}.`))
    } finally {
      setStartingPeerId(null)
    }
  }

  const handleLogoutClick = useCallback(async () => {
    setLoggingOut(true)
    try {
      await onLogout()
    } finally {
      setLoggingOut(false)
    }
  }, [onLogout])

  function closeDirectory() {
    setShowDirectory(false)
    setDirectoryError(null)
    requestAnimationFrame(() => newChatBtnRef.current?.focus())
  }

  return (
    <aside className="sidebar" aria-label="Conversations and contacts">
      <div className="sidebar-inner">
        <header className="sidebar-header">
          <h2 className="sidebar-title">Messages</h2>

          <div className="sidebar-actions">
            <button
              id="new-chat-toggle-btn"
              ref={newChatBtnRef}
              type="button"
              className={`icon-btn ${showDirectory ? 'active' : ''}`}
              aria-label={showDirectory ? 'Close people directory' : 'New direct message'}
              title={showDirectory ? 'Close directory' : 'New message'}
              aria-expanded={showDirectory}
              aria-controls="directory-panel"
              onClick={() => {
                const next = !showDirectory
                setDirectoryError(null)
                setShowDirectory(next)
                if (next) void onRefreshDirectory()
              }}
            >
              <svg
                width="16"
                height="16"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.95"
                strokeLinecap="round"
                strokeLinejoin="round"
                aria-hidden="true"
              >
                <path d="M12 20h9" />
                <path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z" />
              </svg>
            </button>

            <button
              id="new-group-btn"
              type="button"
              className="icon-btn"
              aria-label="New group chat"
              title="New group"
              onClick={onOpenCreateGroup}
            >
              <svg
                width="16"
                height="16"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.95"
                strokeLinecap="round"
                strokeLinejoin="round"
                aria-hidden="true"
              >
                <path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2" />
                <circle cx="9" cy="7" r="4" />
                <line x1="19" y1="8" x2="19" y2="14" />
                <line x1="22" y1="11" x2="16" y2="11" />
              </svg>
            </button>

            <button
              id="collapse-sidebar-btn"
              type="button"
              className="icon-btn desktop-only-btn"
              aria-label="Collapse sidebar"
              title={`Collapse sidebar (${COLLAPSE_SHORTCUT})`}
              onClick={onToggleCollapse}
            >
              <SidebarPanelIcon />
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
                className="icon-btn compact-icon-btn"
                aria-label="Refresh people"
                title="Refresh people"
                onClick={() => void onRefreshDirectory()}
              >
                <RefreshIcon size={13} strokeWidth={2.1} />
              </button>
            </div>
            <input
              id="directory-search-input"
              className="input compact-input"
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
                <div className="directory-empty">
                  {search.trim()
                    ? `No users match "${search.trim()}".`
                    : 'No other users registered yet.'}
                </div>
              ) : (
                otherUsers.map((peer) => (
                  <button
                    key={peer.id}
                    type="button"
                    className="directory-item"
                    disabled={startingPeerId === peer.id}
                    onClick={() => void handlePickUser(peer)}
                  >
                    <span className="directory-item-left">
                      <UserAvatar username={peer.username} size="sm" />
                      <span className="directory-item-name">@{peer.username}</span>
                    </span>
                    <span className="directory-item-cta">
                      {startingPeerId === peer.id ? 'Opening…' : 'Message'}
                    </span>
                  </button>
                ))
              )}
            </div>
          </section>
        )}

        {conversations.length > 0 && (
          <div className="sidebar-search-wrap">
            <div className="sidebar-search-box">
              <svg
                className="sidebar-search-icon"
                width="14"
                height="14"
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
                placeholder="Search"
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
                  New message
                </button>
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={onOpenCreateGroup}
                >
                  New group
                </button>
              </div>
            </div>
          ) : filteredConversations.length === 0 ? (
            <div className="conv-empty">
              <div>No chats matching &ldquo;{convQuery.trim()}&rdquo;.</div>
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
                Search people
              </button>
            </div>
          ) : (
            filteredConversations.map((conv) => (
              <ConversationRow
                key={conv.id}
                conv={conv}
                meId={me.id}
                usersById={usersById}
                lastMsg={latestMessageByConv[conv.id] ?? conv.last_message ?? null}
                draft={draftsByConv[conv.id]}
                unread={unreadByConv[conv.id] ?? 0}
                active={conv.id === selectedConvId}
                calRef={calRef}
                onSelectConversation={onSelectConversation}
              />
            ))
          )}
        </nav>

        <footer className="sidebar-footer">
          <div className="sidebar-me" title={`${me.username} · ${statusLabel}`}>
            <UserAvatar username={me.username} size="sm" />
            <div className="sidebar-me-info">
              <div className="sidebar-me-name-row">
                <span className="sidebar-me-name">{me.username}</span>
                <span
                  className={`status-dot ${statusClass}`}
                  role="status"
                  aria-label={statusLabel}
                  title={statusLabel}
                />
              </div>
            </div>
          </div>

          <SettingsPopover
            variant="workspace"
            themeMode={themeMode}
            resolvedTheme={resolvedTheme}
            accent={accent}
            loggingOut={loggingOut}
            onThemeModeChange={onThemeModeChange}
            onAccentChange={onAccentChange}
            onOpenSecurity={onOpenSecurity}
            onOpenParity={onOpenParity}
            onLogout={handleLogoutClick}
          />
        </footer>
      </div>
    </aside>
  )
})
