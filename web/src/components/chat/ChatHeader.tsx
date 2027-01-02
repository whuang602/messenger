import { memo } from 'react'
import type { Conversation, User } from '../../types'
import { ConversationAvatar } from '../ConversationAvatar'
import { ChevronRightIcon, RefreshIcon, SidebarPanelIcon } from '../Icons'

const EXPAND_SHORTCUT =
  typeof navigator !== 'undefined' && /Mac|iPhone|iPad|iPod/i.test(navigator.userAgent)
    ? '⌘\\'
    : 'Ctrl+\\'

interface ExpandSidebarButtonProps {
  sidebarCollapsed: boolean
  onToggleSidebar: () => void
}

export const ExpandSidebarButton = memo(function ExpandSidebarButton({
  sidebarCollapsed,
  onToggleSidebar,
}: ExpandSidebarButtonProps) {
  return (
    <button
      id="expand-sidebar-btn"
      type="button"
      className="float-glass-btn desktop-only-btn expand-sidebar-btn"
      aria-label="Show sidebar"
      aria-hidden={!sidebarCollapsed || undefined}
      tabIndex={sidebarCollapsed ? 0 : -1}
      title={`Show sidebar (${EXPAND_SHORTCUT})`}
      onClick={onToggleSidebar}
    >
      <SidebarPanelIcon />
    </button>
  )
})

interface ChatHeaderProps {
  meId: string
  conversation: Conversation
  usersById: Record<string, User>
  isGroup: boolean
  displayTitle: string
  groupInfoOpen: boolean
  sidebarCollapsed: boolean
  loadingHistory: boolean
  onBackMobile: () => void
  onToggleSidebar: () => void
  onOpenGroupInfo: () => void
  onRefresh: () => Promise<void>
}

export const ChatHeader = memo(function ChatHeader({
  meId,
  conversation,
  usersById,
  isGroup,
  displayTitle,
  groupInfoOpen,
  sidebarCollapsed,
  loadingHistory,
  onBackMobile,
  onToggleSidebar,
  onOpenGroupInfo,
  onRefresh,
}: ChatHeaderProps) {
  return (
    <header className="chat-floating-chrome">
      <div className="float-corner float-corner-left">
        <button
          id="mobile-back-btn"
          type="button"
          className="float-glass-btn mobile-back-btn"
          aria-label="Back to conversations"
          onClick={onBackMobile}
        >
          <svg
            width="19"
            height="19"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2.2"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            <path d="M15 18l-6-6 6-6" />
          </svg>
        </button>

        <ExpandSidebarButton
          sidebarCollapsed={sidebarCollapsed}
          onToggleSidebar={onToggleSidebar}
        />
      </div>

      {isGroup ? (
        <button
          id="open-group-info-btn"
          type="button"
          className="float-identity interactive"
          aria-label={`Open group info for ${displayTitle}`}
          aria-expanded={groupInfoOpen}
          onClick={onOpenGroupInfo}
        >
          <span className="float-emblem">
            <ConversationAvatar
              conversation={conversation}
              meId={meId}
              usersById={usersById}
              size="lg"
            />
          </span>
          <h1 className="float-label-pill">
            <span className="float-label-text">{displayTitle}</span>
            <ChevronRightIcon size={12} strokeWidth={2.5} className="float-label-chev" />
          </h1>
        </button>
      ) : (
        <div className="float-identity">
          <span className="float-emblem">
            <ConversationAvatar
              conversation={conversation}
              meId={meId}
              usersById={usersById}
              size="lg"
            />
          </span>
          <h1 className="float-label-pill">
            <span className="float-label-text">{displayTitle}</span>
          </h1>
        </div>
      )}

      <div className="float-corner float-corner-right">
        <button
          id="refresh-messages-btn"
          type="button"
          className="float-glass-btn subtle"
          title="Reload latest messages"
          aria-label={loadingHistory ? 'Refreshing messages' : 'Refresh messages'}
          disabled={loadingHistory}
          onClick={() => void onRefresh()}
        >
          <RefreshIcon className={loadingHistory ? 'spin' : undefined} />
        </button>
      </div>
    </header>
  )
}, (prev, next) =>
  prev.meId === next.meId &&
  prev.usersById === next.usersById &&
  prev.isGroup === next.isGroup &&
  prev.displayTitle === next.displayTitle &&
  prev.groupInfoOpen === next.groupInfoOpen &&
  prev.sidebarCollapsed === next.sidebarCollapsed &&
  prev.loadingHistory === next.loadingHistory &&
  prev.onBackMobile === next.onBackMobile &&
  prev.onToggleSidebar === next.onToggleSidebar &&
  prev.onOpenGroupInfo === next.onOpenGroupInfo &&
  prev.onRefresh === next.onRefresh &&
  prev.conversation.id === next.conversation.id &&
  prev.conversation.kind === next.conversation.kind &&
  prev.conversation.name === next.conversation.name &&
  prev.conversation.members === next.conversation.members)
