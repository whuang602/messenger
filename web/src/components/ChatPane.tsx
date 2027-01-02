import { memo, useCallback, useLayoutEffect, useRef, useState } from 'react'
import type { Conversation, UiMessage, User } from '../types'
import { formatUserError, groupNameFor, isGroupConversation, peerNameFor } from '../utils'
import { BrandGlyph } from './Icons'
import type {
  FetchAttachmentFn,
  GetCachedAttachmentUrlFn,
  RetainAttachmentFn,
} from './chat/AttachmentImage'
import { ChatHeader, ExpandSidebarButton } from './chat/ChatHeader'
import { MessageComposer } from './chat/MessageComposer'
import { MessageList } from './chat/MessageList'

const NEAR_BOTTOM_PX = 80

interface ChatPaneProps {
  me: User
  conversation: Conversation | null
  convVisitKey: string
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
  onToggleSidebar: () => void
  onDraftChange: (convId: string, value: string) => void
  onBackMobile: () => void
  onOpenGroupInfo: () => void
  onLoadOlder: () => Promise<void>
  onRefresh: () => Promise<void>
  onSendMessage: (convId: string, body: string) => Promise<void>
  onSendImage: (convId: string, file: File, caption: string) => Promise<void>
  fetchAttachment: FetchAttachmentFn
  getCachedAttachmentUrl?: GetCachedAttachmentUrlFn
  retainAttachment?: RetainAttachmentFn
  onRetryMessage: (msg: UiMessage) => Promise<void>
  onDiscardMessage: (msgId: string) => void
}

export const ChatPane = memo(function ChatPane({
  me,
  conversation,
  convVisitKey,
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
  onToggleSidebar,
  onDraftChange,
  onBackMobile,
  onOpenGroupInfo,
  onLoadOlder,
  onRefresh,
  onSendMessage,
  onSendImage,
  fetchAttachment,
  getCachedAttachmentUrl,
  retainAttachment,
  onRetryMessage,
  onDiscardMessage,
}: ChatPaneProps) {
  const [sendError, setSendError] = useState<string | null>(null)
  const [olderError, setOlderError] = useState<string | null>(null)
  const [retryingId, setRetryingId] = useState<string | null>(null)
  const [showJump, setShowJump] = useState(false)
  const [forceBottomNonce, setForceBottomNonce] = useState(0)

  const scrollRef = useRef<HTMLDivElement | null>(null)
  const prevTailIdRef = useRef<string | null>(null)
  const prevConvIdRef = useRef<string | null>(null)
  const isNearBottomRef = useRef(true)

  const convId = conversation?.id ?? null
  const bottomAnchorKey = `${convVisitKey}:${forceBottomNonce}`

  const scrollToBottom = useCallback(() => {
    const el = scrollRef.current
    if (!el) return
    el.scrollTop = el.scrollHeight
    isNearBottomRef.current = true
    setShowJump(false)
  }, [])

  const handleJumpToBottom = useCallback(() => {
    scrollToBottom()
    setForceBottomNonce((n) => n + 1)
  }, [scrollToBottom])

  const handleSendMessageWithScroll = useCallback(
    async (targetConvId: string, body: string) => {
      if (prevConvIdRef.current === targetConvId && !isNearBottomRef.current) {
        isNearBottomRef.current = true
        setShowJump(false)
        setForceBottomNonce((n) => n + 1)
      }
      await onSendMessage(targetConvId, body)
    },
    [onSendMessage],
  )

  const handleSendImageWithScroll = useCallback(
    async (targetConvId: string, file: File, caption: string) => {
      if (prevConvIdRef.current === targetConvId && !isNearBottomRef.current) {
        isNearBottomRef.current = true
        setShowJump(false)
        setForceBottomNonce((n) => n + 1)
      }
      await onSendImage(targetConvId, file, caption)
    },
    [onSendImage],
  )

  const handleScroll = useCallback(() => {
    const el = scrollRef.current
    if (!el) return
    const distance = el.scrollHeight - el.scrollTop - el.clientHeight
    const near = distance < NEAR_BOTTOM_PX
    isNearBottomRef.current = near
    if (near) setShowJump(false)
  }, [])

  const handleImageLoad = useCallback(() => {
    if (isNearBottomRef.current) scrollToBottom()
  }, [scrollToBottom])

  // Smart auto-scroll before paint (single layout pass) and per-conversation state reset without unmounting.
  useLayoutEffect(() => {
    const el = scrollRef.current
    const tail = messages.length > 0 ? messages[messages.length - 1] : null
    const tailId = tail ? tail.id : null
    const convChanged = prevConvIdRef.current !== convId
    prevConvIdRef.current = convId
    if (convChanged) {
      prevTailIdRef.current = tailId
      setSendError(null)
      setOlderError(null)
      setRetryingId(null)
      isNearBottomRef.current = true
      setShowJump(false)
      if (el) el.scrollTop = el.scrollHeight
      return
    }
    if (!el) return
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

  const handleLoadOlderClick = useCallback(async () => {
    const targetConvId = prevConvIdRef.current
    setOlderError(null)
    try {
      await onLoadOlder()
    } catch (err) {
      if (prevConvIdRef.current === targetConvId) {
        setOlderError(formatUserError(err, 'Could not load older messages.'))
      }
    }
  }, [onLoadOlder])

  const handleRetry = useCallback(
    async (msg: UiMessage) => {
      const targetConvId = msg.conversation_id
      setRetryingId(msg.id)
      setSendError(null)
      try {
        await onRetryMessage(msg)
      } catch (err) {
        if (prevConvIdRef.current === targetConvId) {
          setSendError(formatUserError(err, 'Failed to resend message.'))
        }
      } finally {
        setRetryingId((cur) => (cur === msg.id ? null : cur))
      }
    },
    [onRetryMessage],
  )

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
        </div>
      </main>
    )
  }

  const isGroup = isGroupConversation(conversation)
  const peerName = isGroup ? groupNameFor(conversation) : peerNameFor(conversation, me.id, usersById)
  const displayTitle = peerName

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
        onBackMobile={onBackMobile}
        onToggleSidebar={onToggleSidebar}
        onOpenGroupInfo={onOpenGroupInfo}
        onRefresh={onRefresh}
      />

      <MessageList
        bottomAnchorKey={bottomAnchorKey}
        meId={me.id}
        isGroup={isGroup}
        peerName={peerName}
        displayTitle={displayTitle}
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
        onJumpToBottom={handleJumpToBottom}
        onImageLoad={handleImageLoad}
        onLoadOlderClick={handleLoadOlderClick}
        onRefresh={onRefresh}
        fetchAttachment={fetchAttachment}
        getCachedAttachmentUrl={getCachedAttachmentUrl}
        retainAttachment={retainAttachment}
        onRetry={handleRetry}
        onDiscardMessage={onDiscardMessage}
      />

      <MessageComposer
        convId={conversation.id}
        displayTitle={displayTitle}
        draft={draft}
        sendError={sendError}
        onSendErrorChange={setSendError}
        onDraftChange={onDraftChange}
        onSendMessage={handleSendMessageWithScroll}
        onSendImage={handleSendImageWithScroll}
      />
    </main>
  )
})
