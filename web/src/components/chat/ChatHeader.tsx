import type { ConversationSecurityKind } from '../../e2ee/types'
import type { Conversation, User } from '../../types'
import { ConversationAvatar } from '../ConversationAvatar'
import {
  ChevronRightIcon,
  LockIcon,
  LockOpenIcon,
  RefreshIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  SidebarPanelIcon,
} from '../Icons'

const EXPAND_SHORTCUT =
  typeof navigator !== 'undefined' && /Mac|iPhone|iPad|iPod/i.test(navigator.userAgent)
    ? '⌘\\'
    : 'Ctrl+\\'

interface ExpandSidebarButtonProps {
  sidebarCollapsed: boolean
  onToggleSidebar: () => void
}

export function ExpandSidebarButton({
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
}

interface ChatHeaderProps {
  meId: string
  conversation: Conversation
  usersById: Record<string, User>
  isGroup: boolean
  displayTitle: string
  groupInfoOpen: boolean
  sidebarCollapsed: boolean
  loadingHistory: boolean
  securityKind: ConversationSecurityKind
  onBackMobile: () => void
  onToggleSidebar: () => void
  onOpenGroupInfo: () => void
  onOpenVerify: () => void
  onRefresh: () => Promise<void>
}

export function ChatHeader({
  meId,
  conversation,
  usersById,
  isGroup,
  displayTitle,
  groupInfoOpen,
  sidebarCollapsed,
  loadingHistory,
  securityKind,
  onBackMobile,
  onToggleSidebar,
  onOpenGroupInfo,
  onOpenVerify,
  onRefresh,
}: ChatHeaderProps) {
  const e2eeBtnMeta = (() => {
    switch (securityKind) {
      case 'verified':
        return {
          cls: 'e2ee-verified',
          title: 'Verified end-to-end encrypted — click to inspect keys',
          icon: <ShieldCheckIcon size={15} />,
        }
      case 'encrypted':
        return {
          cls: 'e2ee-encrypted',
          title: 'End-to-end encrypted (unverified) — click to verify Safety Number or QR',
          icon: <LockIcon size={14} />,
        }
      case 'key_changed':
      case 'downgrade_blocked':
        return {
          cls: 'e2ee-danger',
          title: 'Security alarm: identity key changed or downgraded — click to inspect',
          icon: <ShieldAlertIcon size={15} />,
        }
      case 'unverified_strict_blocked':
        return {
          cls: 'e2ee-warn',
          title: 'Strict mode: verify contact before sending',
          icon: <ShieldAlertIcon size={15} />,
        }
      default:
        return {
          cls: 'subtle',
          title: 'Encryption info & verification',
          icon: <LockOpenIcon size={14} />,
        }
    }
  })()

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
          id="chat-e2ee-btn"
          type="button"
          className={`float-glass-btn ${e2eeBtnMeta.cls}`}
          title={e2eeBtnMeta.title}
          aria-label={e2eeBtnMeta.title}
          onClick={onOpenVerify}
        >
          {e2eeBtnMeta.icon}
        </button>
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
}
