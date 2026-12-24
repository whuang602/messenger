import {
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type KeyboardEvent,
} from 'react'
import type { Conversation, UiMessage, User } from '../types'
import {
  avatarTone,
  formatTimeShort,
  initialsFor,
  peerNameFor,
  utf8ByteLength,
} from '../utils'

const MAX_MESSAGE_BYTES = 16 * 1024

interface ChatPaneProps {
  me: User
  conversation: Conversation | null
  usersById: Record<string, User>
  messages: UiMessage[]
  hasMore: boolean
  loadingHistory: boolean
  loadingOlder: boolean
  onBackMobile: () => void
  onLoadOlder: () => Promise<void>
  onRefresh: () => Promise<void>
  onSendMessage: (body: string) => Promise<void>
}

export function ChatPane({
  me,
  conversation,
  usersById,
  messages,
  hasMore,
  loadingHistory,
  loadingOlder,
  onBackMobile,
  onLoadOlder,
  onRefresh,
  onSendMessage,
}: ChatPaneProps) {
  const [draft, setDraft] = useState('')
  const [sendError, setSendError] = useState<string | null>(null)
  const scrollRef = useRef<HTMLDivElement | null>(null)
  const textareaRef = useRef<HTMLTextAreaElement | null>(null)
  const prevTailIdRef = useRef<string | null>(null)

  const byteLen = utf8ByteLength(draft)
  const overLimit = byteLen > MAX_MESSAGE_BYTES

  // Auto-scroll to bottom when opening a chat or receiving/sending a new bottom message.
  useEffect(() => {
    const el = scrollRef.current
    if (!el) return
    const tailId = messages.length > 0 ? messages[messages.length - 1].id : null
    if (tailId !== prevTailIdRef.current) {
      prevTailIdRef.current = tailId
      el.scrollTop = el.scrollHeight
    }
  }, [messages])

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
    if (overLimit) {
      setSendError(`Message exceeds maximum ${MAX_MESSAGE_BYTES} bytes.`)
      return
    }
    setSendError(null)
    setDraft('')
    try {
      await onSendMessage(body)
    } catch (err) {
      setSendError(
        err instanceof Error ? err.message : 'Failed to send message.',
      )
    }
  }

  function handleFormSubmit(e: FormEvent) {
    e.preventDefault()
    void submitDraft()
  }

  function handleKeyDown(e: KeyboardEvent<HTMLTextAreaElement>) {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault()
      void submitDraft()
    }
  }

  async function handleLoadOlderClick() {
    const el = scrollRef.current
    const prevHeight = el?.scrollHeight ?? 0
    await onLoadOlder()
    if (el) {
      requestAnimationFrame(() => {
        const delta = el.scrollHeight - prevHeight
        el.scrollTop = Math.max(0, delta)
      })
    }
  }

  if (!conversation) {
    return (
      <main className="chat-stage" aria-label="Message panel">
        <div className="chat-empty-state">
          <img
            src="/icon.svg"
            alt=""
            style={{ width: 48, height: 48, borderRadius: 12, opacity: 0.9 }}
          />
          <h2>Pick a conversation</h2>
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
            <div className="chat-peer-meta mono">
              1-1 direct · seq #{Math.max(conversation.last_seq, messages.reduce((m, x) => Math.max(m, x.seq), 0))}
            </div>
          </div>
        </div>

        <button
          id="refresh-messages-btn"
          type="button"
          className="btn btn-ghost"
          style={{ fontSize: '13px' }}
          disabled={loadingHistory}
          onClick={() => void onRefresh()}
        >
          {loadingHistory ? 'Syncing…' : 'Sync'}
        </button>
      </header>

      <div className="messages-scroll" ref={scrollRef}>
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

        {loadingHistory && messages.length === 0 ? (
          <div className="chat-empty-state">
            <p>Loading message history…</p>
          </div>
        ) : messages.length === 0 ? (
          <div className="chat-empty-state">
            <p>
              Say hello to <strong>@{peerName}</strong>. Messages are persisted to PostgreSQL and
              mirrored to <code>db-engine</code> in real time.
            </p>
          </div>
        ) : (
          messages.map((msg, idx) => {
            const outgoing = msg.sender_id === me.id
            const prev = idx > 0 ? messages[idx - 1] : null
            const groupGap = prev !== null && prev.sender_id !== msg.sender_id

            let receiptText = ''
            let receiptClass = 'msg-receipt'
            if (outgoing) {
              if (msg.local_status === 'failed') {
                receiptText = msg.local_error ? `Failed: ${msg.local_error}` : 'Failed'
                receiptClass += ' failed'
              } else if (msg.local_status === 'sending') {
                receiptText = 'Sending…'
              } else if (msg.delivered_at) {
                receiptText = '✓✓ Delivered'
                receiptClass += ' delivered'
              } else {
                receiptText = '✓ Sent'
              }
            }

            return (
              <div
                key={msg.id}
                className={[
                  'msg-row',
                  outgoing ? 'outgoing' : 'incoming',
                  groupGap ? 'group-gap' : '',
                  msg.local_status === 'sending' ? 'sending' : '',
                  msg.local_status === 'failed' ? 'failed' : '',
                ]
                  .filter(Boolean)
                  .join(' ')}
              >
                <div className="msg-bubble">{msg.body}</div>
                <div className="msg-meta">
                  <span>{formatTimeShort(msg.created_at)}</span>
                  {msg.seq > 0 && <span className="mono">#{msg.seq}</span>}
                  {outgoing && <span className={receiptClass}>{receiptText}</span>}
                </div>
              </div>
            )
          })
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
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={handleKeyDown}
          />
          <button
            id="send-message-btn"
            type="submit"
            className="composer-send"
            aria-label="Send message"
            disabled={!draft.trim() || overLimit}
          >
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M22 2L11 13" />
              <path d="M22 2L15 22L11 13L2 9L22 2Z" />
            </svg>
          </button>
        </form>
        <div className="composer-footer">
          <span>Enter to send · Shift+Enter for new line</span>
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
