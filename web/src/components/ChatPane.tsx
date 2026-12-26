import {
  Fragment,
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type KeyboardEvent,
  type ReactNode,
} from 'react'
import type { Conversation, UiMessage, User } from '../types'
import {
  avatarTone,
  formatDateDivider,
  formatTimeShort,
  initialsFor,
  isSameCalendarDay,
  peerNameFor,
  shouldGroupWithPrevious,
  shouldShowMessageMeta,
  utf8ByteLength,
} from '../utils'

const MAX_MESSAGE_BYTES = 16 * 1024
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
  onDraftChange: (value: string) => void
  onBackMobile: () => void
  onLoadOlder: () => Promise<void>
  onRefresh: () => Promise<void>
  onSendMessage: (body: string) => Promise<void>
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
  onDraftChange,
  onBackMobile,
  onLoadOlder,
  onRefresh,
  onSendMessage,
  onRetryMessage,
  onDiscardMessage,
}: ChatPaneProps) {
  const [sendError, setSendError] = useState<string | null>(null)
  const [olderError, setOlderError] = useState<string | null>(null)
  const [retryingId, setRetryingId] = useState<string | null>(null)
  const [showJump, setShowJump] = useState(false)
  const scrollRef = useRef<HTMLDivElement | null>(null)
  const textareaRef = useRef<HTMLTextAreaElement | null>(null)
  const prevTailIdRef = useRef<string | null>(null)
  const prevConvIdRef = useRef<string | null>(null)
  const isNearBottomRef = useRef(true)

  const byteLen = utf8ByteLength(draft)
  const overLimit = byteLen > MAX_MESSAGE_BYTES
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

  // Focus composer automatically on desktop fine-pointer devices when opening a thread.
  useEffect(() => {
    if (!convId) return
    if (window.matchMedia('(pointer: fine)').matches) {
      textareaRef.current?.focus()
    }
  }, [convId])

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

  // Auto-resize composer textarea cleanly.
  useEffect(() => {
    const ta = textareaRef.current
    if (!ta) return
    ta.style.height = 'auto'
    ta.style.height = `${Math.min(ta.scrollHeight, 148)}px`
  }, [draft])

  async function submitDraft() {
    if (!conversation) return
    const body = draft
    if (!body.trim()) return
    if (body.includes('\0')) {
      setSendError('Messages cannot contain NUL (\\0) characters. Remove them and try again.')
      return
    }
    if (overLimit) {
      setSendError(`Message exceeds maximum ${MAX_MESSAGE_BYTES} bytes.`)
      return
    }
    setSendError(null)
    onDraftChange('')
    try {
      await onSendMessage(body)
    } catch (err) {
      onDraftChange(body)
      setSendError(
        err instanceof Error && err.message ? err.message : 'Failed to send message.',
      )
    }
  }

  function handleFormSubmit(e: FormEvent) {
    e.preventDefault()
    void submitDraft()
  }

  function handleKeyDown(e: KeyboardEvent<HTMLTextAreaElement>) {
    if (
      e.key === 'Enter' &&
      !e.shiftKey &&
      !e.nativeEvent.isComposing &&
      e.nativeEvent.keyCode !== 229 &&
      window.matchMedia('(pointer: fine)').matches
    ) {
      e.preventDefault()
      void submitDraft()
    }
  }

  async function handleLoadOlderClick() {
    const el = scrollRef.current
    const prevHeight = el?.scrollHeight ?? 0
    const prevTop = el?.scrollTop ?? 0
    setOlderError(null)
    try {
      await onLoadOlder()
    } catch (err) {
      setOlderError(
        err instanceof Error && err.message
          ? err.message
          : 'Could not load older messages.',
      )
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
      setSendError(
        err instanceof Error && err.message ? err.message : 'Failed to resend message.',
      )
    } finally {
      setRetryingId(null)
    }
  }

  if (!conversation) {
    return (
      <main className="chat-stage" aria-label="Message panel">
        <div className="chat-empty-state">
          <img
            src="./icon.svg"
            alt=""
            style={{ width: 48, height: 48, borderRadius: 12, opacity: 0.9 }}
          />
          <h1>Pick a conversation</h1>
          <p>
            Select a thread on the left or click <strong>+ New</strong> to start a 1-1 message
            with another registered user.
          </p>
        </div>
      </main>
    )
  }

  const peerName = peerNameFor(conversation, me.id, usersById)
  const peerTone = avatarTone(peerName)
  const totalSeq = Math.max(
    conversation.last_seq,
    messages.reduce((m, x) => Math.max(m, x.seq), 0),
  )

  return (
    <main className="chat-stage" aria-label={`Chat with ${peerName}`}>
      <header className="chat-header">
        <div className="chat-header-left">
          <button
            id="mobile-back-btn"
            type="button"
            className="icon-btn mobile-back-btn"
            aria-label="Back to conversations"
            onClick={onBackMobile}
          >
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M15 18l-6-6 6-6" />
            </svg>
          </button>

          <div
            className="avatar avatar-md"
            style={{ background: peerTone.bg, color: peerTone.fg }}
            aria-hidden="true"
          >
            {initialsFor(peerName)}
          </div>
          <div style={{ minWidth: 0 }}>
            <h1 className="chat-peer-title">@{peerName}</h1>
            <div className="chat-peer-meta">
              Direct message
              {totalSeq > 0 ? ` · ${totalSeq} ${totalSeq === 1 ? 'message' : 'messages'}` : ''}
            </div>
          </div>
        </div>

        <button
          id="refresh-messages-btn"
          type="button"
          className="btn btn-ghost chat-refresh-btn"
          title="Reload latest messages from the server"
          aria-label={loadingHistory ? 'Refreshing messages' : 'Refresh messages'}
          disabled={loadingHistory}
          onClick={() => void onRefresh()}
        >
          <svg
            className={loadingHistory ? 'spin' : undefined}
            width="14"
            height="14"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2.2"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            <path d="M21 12a9 9 0 1 1-2.64-6.36" />
            <path d="M21 3v6h-6" />
          </svg>
          <span>{loadingHistory ? 'Refreshing…' : 'Refresh'}</span>
        </button>
      </header>

      <div className="messages-region">
        <div className="sr-only" aria-live="polite" aria-atomic="true">
          {liveAnnouncement}
        </div>

        <div
          className="messages-scroll"
          ref={scrollRef}
          onScroll={handleScroll}
          role="region"
          aria-label={`Messages with @${peerName}`}
          tabIndex={0}
        >
          {hasMore && (
            <div className="load-older-wrap">
              <button
                id="load-older-btn"
                type="button"
                className="btn btn-secondary"
                style={{ fontSize: '12.5px', padding: '7px 12px' }}
                disabled={loadingOlder}
                onClick={() => void handleLoadOlderClick()}
              >
                {loadingOlder ? 'Loading…' : 'Load older messages'}
              </button>
            </div>
          )}

          {olderError && (
            <div className="inline-error" role="alert">
              <span>{olderError}</span>
            </div>
          )}

          {historyError && (
            <div className="inline-error" role="alert">
              <span>{historyError}</span>
              <button
                id="history-retry-btn"
                type="button"
                className="link-btn"
                disabled={loadingHistory}
                onClick={() => void onRefresh()}
              >
                {loadingHistory ? 'Retrying…' : 'Retry'}
              </button>
            </div>
          )}

          {loadingHistory && messages.length === 0 ? (
            <div className="chat-empty-state">
              <p>Loading message history…</p>
            </div>
          ) : messages.length === 0 ? (
            historyError ? null : (
              <div className="chat-empty-state">
                <p>
                  No messages yet. Say hello to <strong>@{peerName}</strong> to start the
                  conversation.
                </p>
              </div>
            )
          ) : (
            messages.map((msg, idx) => {
              const outgoing = msg.sender_id === me.id
              const prev = idx > 0 ? (messages[idx - 1] ?? null) : null
              const next = idx + 1 < messages.length ? (messages[idx + 1] ?? null) : null
              const currDate = new Date(msg.created_at)
              const prevDate = prev ? new Date(prev.created_at) : null
              const showDateDivider =
                !Number.isNaN(currDate.getTime()) &&
                (!prevDate ||
                  Number.isNaN(prevDate.getTime()) ||
                  !isSameCalendarDay(prevDate, currDate))
              const dateLabel = showDateDivider ? formatDateDivider(msg.created_at) : ''

              const groupedPrev = shouldGroupWithPrevious(prev, msg)
              const groupedNext = next ? shouldGroupWithPrevious(msg, next) : false
              const showMeta = shouldShowMessageMeta(msg, next)
              const groupGap = !showDateDivider && prev !== null && !groupedPrev
              const failed = msg.local_status === 'failed'

              const clusterClass =
                groupedPrev && groupedNext
                  ? 'cluster-mid'
                  : groupedPrev
                    ? 'cluster-end'
                    : groupedNext
                      ? 'cluster-start'
                      : 'cluster-single'

              let receipt: ReactNode = null
              let receiptClass = 'msg-receipt'
              if (outgoing) {
                if (failed) {
                  receipt = msg.local_error ? `Failed: ${msg.local_error}` : 'Failed'
                  receiptClass += ' failed'
                } else if (msg.local_status === 'sending') {
                  receipt = 'Sending…'
                } else if (msg.delivered_at) {
                  receipt = (
                    <>
                      <span aria-hidden="true">✓✓ </span>Delivered
                    </>
                  )
                  receiptClass += ' delivered'
                } else {
                  receipt = (
                    <>
                      <span aria-hidden="true">✓ </span>Sent
                    </>
                  )
                }
              }

              const timeLabel = formatTimeShort(msg.created_at)
              const bubbleTitle = msg.seq > 0 ? `${timeLabel} · #${msg.seq}` : timeLabel

              return (
                <Fragment key={msg.client_msg_id ?? msg.id}>
                  {showDateDivider && dateLabel && (
                    <div className="date-divider" role="separator" aria-label={dateLabel}>
                      <span>{dateLabel}</span>
                    </div>
                  )}
                  <div
                    className={[
                      'msg-row',
                      outgoing ? 'outgoing' : 'incoming',
                      clusterClass,
                      groupGap ? 'group-gap' : '',
                      groupedPrev ? 'grouped' : '',
                      msg.local_status === 'sending' ? 'sending' : '',
                      failed ? 'failed' : '',
                    ]
                      .filter(Boolean)
                      .join(' ')}
                  >
                    <div className="msg-bubble" title={bubbleTitle}>
                      <span className="sr-only">
                        {outgoing ? 'You: ' : `@${peerName}: `}
                      </span>
                      {msg.body}
                      {!showMeta && timeLabel && (
                        <span className="sr-only"> ({timeLabel})</span>
                      )}
                    </div>
                    {showMeta && (
                      <div className="msg-meta">
                        <time dateTime={msg.created_at}>{timeLabel}</time>
                        {msg.seq > 0 && <span className="mono">#{msg.seq}</span>}
                        {outgoing && <span className={receiptClass}>{receipt}</span>}
                        {outgoing && failed && (
                          <span className="msg-actions">
                            <button
                              type="button"
                              className="link-btn"
                              disabled={retryingId === msg.id}
                              onClick={() => void handleRetry(msg)}
                            >
                              {retryingId === msg.id ? 'Retrying…' : 'Retry'}
                            </button>
                            <button
                              type="button"
                              className="link-btn danger"
                              disabled={retryingId === msg.id}
                              onClick={() => onDiscardMessage(msg.id)}
                            >
                              Discard
                            </button>
                          </span>
                        )}
                      </div>
                    )}
                  </div>
                </Fragment>
              )
            })
          )}
        </div>

        {showJump && (
          <button
            id="jump-to-new-btn"
            type="button"
            className="jump-new-btn"
            onClick={scrollToBottom}
          >
            New messages ↓
          </button>
        )}
      </div>

      <div className="composer-wrap">
        {sendError && (
          <div
            className="alert alert-error"
            role="alert"
            style={{ marginBottom: 10 }}
          >
            {sendError}
          </div>
        )}
        <form className="composer-box" onSubmit={handleFormSubmit}>
          <textarea
            id="message-composer-input"
            ref={textareaRef}
            className="composer-input"
            rows={1}
            placeholder={`Message @${peerName}…`}
            value={draft}
            enterKeyHint="send"
            aria-label={`Message @${peerName}`}
            aria-invalid={overLimit ? true : undefined}
            onChange={(e) => {
              onDraftChange(e.target.value)
              if (sendError) setSendError(null)
            }}
            onKeyDown={handleKeyDown}
          />
          <button
            id="send-message-btn"
            type="submit"
            className="composer-send"
            aria-label="Send message"
            disabled={!draft.trim() || overLimit}
          >
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M22 2L11 13" />
              <path d="M22 2L15 22L11 13L2 9L22 2Z" />
            </svg>
          </button>
        </form>
        <div className="composer-footer">
          <span className="kbd-hint">Enter to send · Shift+Enter for new line</span>
          {byteLen > 12000 && (
            <span className={`mono ${overLimit ? 'over-limit' : ''}`}>
              {byteLen} / {MAX_MESSAGE_BYTES} B
            </span>
          )}
        </div>
      </div>
    </main>
  )
}
