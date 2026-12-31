import { useEffect, useRef, useState } from 'react'
import type { Conversation, UiMessage, User } from '../types'
import { formatUserError, groupNameFor, isGroupConversation, peerNameFor } from '../utils'
import { BrandGlyph } from './Icons'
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
  onToggleSidebar: () => void
  onDraftChange: (value: string) => void
  onBackMobile: () => void
  onOpenGroupInfo: () => void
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
  onToggleSidebar,
  onDraftChange,
  onBackMobile,
  onOpenGroupInfo,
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

  // Smart auto-scroll: follow new messages only when the reader is already at
  // the bottom or just sent the message themselves; otherwise offer a jump button.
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
