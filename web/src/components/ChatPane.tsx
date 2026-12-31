import { useEffect, useRef, useState } from 'react'
import type { ConversationSecurityState, E2eeBootstrapStatus } from '../e2ee/types'
import type { PendingPlaintextAction } from '../hooks/useE2ee'
import type { Conversation, UiMessage, User } from '../types'
import { formatUserError, groupNameFor, isGroupConversation, peerNameFor, usernameFor } from '../utils'
import { BrandGlyph, KeyIcon, ShieldAlertIcon } from './Icons'
import type { FetchAttachmentFn } from './chat/AttachmentImage'
import { ChatHeader, ExpandSidebarButton } from './chat/ChatHeader'
import { MessageComposer } from './chat/MessageComposer'
import { MessageList } from './chat/MessageList'

const NEAR_BOTTOM_PX = 80

interface ChatPaneProps {
  me: User
  conversation: Conversation | null
  usersById: Record<string, User>
  messages: UiMessage[]
  draft: string
  liveAnnouncement: string
  hasMore: boolean
  loadingHistory: boolean
  loadingOlder: boolean
  historyError: string | null
  groupInfoOpen: boolean
  sidebarCollapsed: boolean
  e2eeStatus: E2eeBootstrapStatus
  conversationSecurity: ConversationSecurityState | null
  pendingPlaintext: PendingPlaintextAction | null
  onToggleSidebar: () => void
  onDraftChange: (value: string) => void
  onBackMobile: () => void
  onOpenGroupInfo: () => void
  onOpenVerify: () => void
  onOpenE2eeSetup: () => void
  onConfirmPlaintextSend: () => Promise<void>
  onCancelPlaintextSend: () => void
  onLoadOlder: () => Promise<void>
  onRefresh: () => Promise<void>
  onSendMessage: (body: string) => Promise<void>
  onSendImage: (file: File, caption: string) => Promise<void>
  fetchAttachment: FetchAttachmentFn
  onRetryMessage: (msg: UiMessage) => Promise<void>
  onDiscardMessage: (msgId: string) => void
}

export function ChatPane({
  me,
  conversation,
  usersById,
  messages,
  draft,
  liveAnnouncement,
  hasMore,
  loadingHistory,
  loadingOlder,
  historyError,
  groupInfoOpen,
  sidebarCollapsed,
  e2eeStatus,
  conversationSecurity,
  pendingPlaintext,
  onToggleSidebar,
  onDraftChange,
  onBackMobile,
  onOpenGroupInfo,
  onOpenVerify,
  onOpenE2eeSetup,
  onConfirmPlaintextSend,
  onCancelPlaintextSend,
  onLoadOlder,
  onRefresh,
  onSendMessage,
  onSendImage,
  fetchAttachment,
  onRetryMessage,
  onDiscardMessage,
}: ChatPaneProps) {
  const [sendError, setSendError] = useState<string | null>(null)
  const [olderError, setOlderError] = useState<string | null>(null)
  const [retryingId, setRetryingId] = useState<string | null>(null)
  const [confirmingPlaintext, setConfirmingPlaintext] = useState(false)
  const [showJump, setShowJump] = useState(false)

  const scrollRef = useRef<HTMLDivElement | null>(null)
  const prevTailIdRef = useRef<string | null>(null)
  const prevConvIdRef = useRef<string | null>(null)
  const isNearBottomRef = useRef(true)

  const convId = conversation?.id ?? null

  function scrollToBottom() {
    const el = scrollRef.current
    if (!el) return
    el.scrollTop = el.scrollHeight
    isNearBottomRef.current = true
    setShowJump(false)
  }

  function handleScroll() {
    const el = scrollRef.current
    if (!el) return
    const distance = el.scrollHeight - el.scrollTop - el.clientHeight
    const near = distance < NEAR_BOTTOM_PX
    isNearBottomRef.current = near
    if (near) setShowJump(false)
  }

  useEffect(() => {
    const el = scrollRef.current
    if (!el) return
    const tail = messages.length > 0 ? messages[messages.length - 1] : null
    const tailId = tail ? tail.id : null
    const convChanged = prevConvIdRef.current !== convId
    prevConvIdRef.current = convId
    if (convChanged) {
      prevTailIdRef.current = tailId
      el.scrollTop = el.scrollHeight
      isNearBottomRef.current = true
      setShowJump(false)
      return
    }
    if (tailId === prevTailIdRef.current) return
    const firstLoad = prevTailIdRef.current === null
    prevTailIdRef.current = tailId
    if (!tail) return
    if (firstLoad || isNearBottomRef.current || tail.sender_id === me.id) {
      el.scrollTop = el.scrollHeight
      isNearBottomRef.current = true
      setShowJump(false)
    } else {
      setShowJump(true)
    }
  }, [messages, convId, me.id])

  async function handleLoadOlderClick() {
    const el = scrollRef.current
    const prevHeight = el?.scrollHeight ?? 0
    const prevTop = el?.scrollTop ?? 0
    setOlderError(null)
    try {
      await onLoadOlder()
    } catch (err) {
      setOlderError(formatUserError(err, 'Could not load older messages.'))
      return
    }
    if (el) {
      requestAnimationFrame(() => {
        const delta = el.scrollHeight - prevHeight
        el.scrollTop = Math.max(0, prevTop + delta)
      })
    }
  }

  async function handleRetry(msg: UiMessage) {
    setRetryingId(msg.id)
    setSendError(null)
    try {
      await onRetryMessage(msg)
    } catch (err) {
      setSendError(formatUserError(err, 'Failed to resend message.'))
    } finally {
      setRetryingId(null)
    }
  }

  async function handleConfirmPlaintext() {
    if (confirmingPlaintext) return
    setConfirmingPlaintext(true)
    setSendError(null)
    try {
      await onConfirmPlaintextSend()
    } catch (err) {
      setSendError(formatUserError(err, 'Failed to send message.'))
    } finally {
      setConfirmingPlaintext(false)
    }
  }

  if (!conversation) {
    return (
      <main className="chat-stage" aria-label="Message panel">
        <div className="chat-floating-chrome empty-chrome">
          <div className="float-corner float-corner-left">
            <ExpandSidebarButton
              sidebarCollapsed={sidebarCollapsed}
              onToggleSidebar={onToggleSidebar}
            />
          </div>
        </div>
        <div className="chat-empty-state">
          <div className="chat-empty-glyph" aria-hidden="true">
            <BrandGlyph size={24} />
          </div>
          <h1>Select a conversation</h1>
          <p>Choose a thread from the sidebar or start a new direct or group message.</p>
          {(e2eeStatus === 'needs_recovery' || e2eeStatus === 'device_revoked') && (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              style={{ marginTop: 12 }}
              onClick={onOpenE2eeSetup}
            >
              <KeyIcon size={14} />
              <span>Unlock E2EE history</span>
            </button>
          )}
        </div>
      </main>
    )
  }

  const isGroup = isGroupConversation(conversation)
  const peerName = isGroup ? groupNameFor(conversation) : peerNameFor(conversation, me.id, usersById)
  const displayTitle = peerName
  const secKind = conversationSecurity?.kind ?? 'e2ee_not_ready'
  const showPendingPlaintext =
    pendingPlaintext && pendingPlaintext.convId === conversation.id ? pendingPlaintext : null

  const missingPeersLabel = (() => {
    if (!showPendingPlaintext) return ''
    const ids = showPendingPlaintext.missingUserIds
    if (ids.length === 1) return `@${usernameFor(ids[0], usersById)}`
    return `${ids.length} group members`
  })()

  return (
    <main
      className="chat-stage"
      aria-label={isGroup ? `Group chat ${peerName}` : `Chat with ${peerName}`}
    >
      <ChatHeader
        meId={me.id}
        conversation={conversation}
        usersById={usersById}
        isGroup={isGroup}
        displayTitle={displayTitle}
        groupInfoOpen={groupInfoOpen}
        sidebarCollapsed={sidebarCollapsed}
        loadingHistory={loadingHistory}
        securityKind={secKind}
        onBackMobile={onBackMobile}
        onToggleSidebar={onToggleSidebar}
        onOpenGroupInfo={onOpenGroupInfo}
        onOpenVerify={onOpenVerify}
        onRefresh={onRefresh}
      />

      {(e2eeStatus === 'needs_recovery' || e2eeStatus === 'device_revoked') && (
        <div className="e2ee-chat-banner warn" role="status">
          <div className="e2ee-chat-banner-text">
            <KeyIcon size={15} />
            <span>
              {e2eeStatus === 'device_revoked'
                ? 'This browser’s E2EE key was revoked. Unlock with your Recovery Key to resume.'
                : 'Unlock your Recovery Key to decrypt end-to-end encrypted history.'}
            </span>
          </div>
          <button
            id="banner-unlock-e2ee-btn"
            type="button"
            className="btn btn-primary btn-sm"
            onClick={onOpenE2eeSetup}
          >
            Unlock
          </button>
        </div>
      )}

      {e2eeStatus === 'error' && (
        <div className="e2ee-chat-banner danger" role="alert">
          <div className="e2ee-chat-banner-text">
            <ShieldAlertIcon size={15} />
            <span>
              Could not initialize end-to-end encryption. Sending is paused to prevent unencrypted
              leaks — reload to retry.
            </span>
          </div>
        </div>
      )}

      {(secKind === 'key_changed' || secKind === 'downgrade_blocked') && (
        <div id="e2ee-mitm-banner" className="e2ee-chat-banner danger" role="alert">
          <div className="e2ee-chat-banner-text">
            <ShieldAlertIcon size={15} />
            <span>
              {secKind === 'downgrade_blocked'
                ? 'Security alarm: a previously verified contact lost their E2EE key. Sending is blocked.'
                : 'Security key changed: verify out-of-band before sending new messages.'}
            </span>
          </div>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={onOpenVerify}
          >
            Inspect
          </button>
        </div>
      )}

      {secKind === 'unverified_strict_blocked' && (
        <div className="e2ee-chat-banner warn" role="status">
          <div className="e2ee-chat-banner-text">
            <ShieldAlertIcon size={15} />
            <span>Strict Verified-Only mode: verify every participant before sending.</span>
          </div>
          <button type="button" className="btn btn-secondary btn-sm" onClick={onOpenVerify}>
            Verify
          </button>
        </div>
      )}

      <MessageList
        meId={me.id}
        isGroup={isGroup}
        peerName={peerName}
        displayTitle={displayTitle}
        conversationEpoch={conversation.current_e2ee_epoch ?? 0}
        usersById={usersById}
        messages={messages}
        liveAnnouncement={liveAnnouncement}
        hasMore={hasMore}
        loadingHistory={loadingHistory}
        loadingOlder={loadingOlder}
        historyError={historyError}
        olderError={olderError}
        retryingId={retryingId}
        showJump={showJump}
        scrollRef={scrollRef}
        onScroll={handleScroll}
        onScrollToBottom={scrollToBottom}
        onImageLoad={() => {
          if (isNearBottomRef.current) scrollToBottom()
        }}
        onLoadOlderClick={handleLoadOlderClick}
        onRefresh={onRefresh}
        fetchAttachment={fetchAttachment}
        onRetry={handleRetry}
        onDiscardMessage={onDiscardMessage}
      />

      {showPendingPlaintext && (
        <div id="e2ee-plaintext-confirm" className="e2ee-confirm-bar" role="alertdialog" aria-label="Unencrypted send confirmation">
          <div className="e2ee-confirm-text">
            <ShieldAlertIcon size={16} />
            <span>
              Are you sure you want to continue? <strong>{missingPeersLabel}</strong>{' '}
              {showPendingPlaintext.missingUserIds.length === 1 ? "hasn't" : "haven't"} enabled
              end-to-end encryption yet, so messages in this conversation won&apos;t be end-to-end
              encrypted.
            </span>
          </div>
          <div className="e2ee-confirm-actions">
            <button
              id="cancel-plaintext-send-btn"
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={confirmingPlaintext}
              onClick={onCancelPlaintextSend}
            >
              Cancel
            </button>
            <button
              id="confirm-plaintext-send-btn"
              type="button"
              className="btn btn-primary btn-sm"
              disabled={confirmingPlaintext}
              onClick={() => void handleConfirmPlaintext()}
            >
              {confirmingPlaintext ? 'Sending…' : 'Send unencrypted'}
            </button>
          </div>
        </div>
      )}

      <MessageComposer
        convId={conversation.id}
        displayTitle={displayTitle}
        draft={draft}
        sendError={sendError}
        onSendErrorChange={setSendError}
        onDraftChange={onDraftChange}
        onSendMessage={onSendMessage}
        onSendImage={onSendImage}
      />
    </main>
  )
}
