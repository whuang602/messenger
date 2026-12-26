import {
  Fragment,
  useEffect,
  useRef,
  useState,
  type ChangeEvent,
  type ClipboardEvent,
  type FormEvent,
  type KeyboardEvent,
  type ReactNode,
} from 'react'
import type { AttachmentMeta, Conversation, UiMessage, User } from '../types'
import {
  avatarTone,
  formatBytes,
  formatDateDivider,
  formatTimeShort,
  groupNameFor,
  initialsFor,
  isGroupConversation,
  isSameCalendarDay,
  peerNameFor,
  shouldGroupWithPrevious,
  shouldShowMessageMeta,
  usernameFor,
  utf8ByteLength,
} from '../utils'

const MAX_MESSAGE_BYTES = 16 * 1024
const MAX_IMAGE_BYTES = 10 * 1024 * 1024
const ACCEPTED_IMAGE_TYPES = new Set(['image/png', 'image/jpeg', 'image/gif', 'image/webp'])
const NEAR_BOTTOM_PX = 80

type FetchAttachmentFn = (
  attachmentId: string,
  signal?: AbortSignal,
) => Promise<{ blob: Blob; sha256: string | null; contentType: string }>

function AttachmentImage({
  attachment,
  fetchAttachment,
}: {
  attachment: AttachmentMeta
  fetchAttachment: FetchAttachmentFn
}) {
  const [blobUrl, setBlobUrl] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const controller = new AbortController()
    let objectUrl: string | null = null
    let cancelled = false

    void fetchAttachment(attachment.id, controller.signal)
      .then(({ blob, contentType }) => {
        if (cancelled) return
        const validatedMime = contentType.split(';', 1)[0].trim().toLowerCase()
        if (!ACCEPTED_IMAGE_TYPES.has(validatedMime)) {
          setError(`Unsupported image type: ${validatedMime || 'unknown'}`)
          return
        }
        const safeBlob = new Blob([blob], { type: validatedMime })
        objectUrl = URL.createObjectURL(safeBlob)
        setBlobUrl(objectUrl)
        setError(null)
      })
      .catch((err) => {
        if (cancelled || (err instanceof DOMException && err.name === 'AbortError')) return
        setError(err instanceof Error ? err.message : 'Could not load image')
      })

    return () => {
      cancelled = true
      controller.abort()
      if (objectUrl) URL.revokeObjectURL(objectUrl)
    }
  }, [attachment.id, fetchAttachment])

  return (
    <div className="msg-attachment">
      {error ? (
        <div className="msg-attachment-error">{error}</div>
      ) : blobUrl ? (
        <a
          href={blobUrl}
          target="_blank"
          rel="noopener noreferrer"
          className="msg-image-link"
          title={`Open ${attachment.filename}`}
        >
          <img src={blobUrl} alt={attachment.filename} className="msg-image" loading="lazy" />
        </a>
      ) : (
        <div className="msg-attachment-loading">Loading {attachment.filename}…</div>
      )}
      <div className="msg-attachment-meta">
        <span className="msg-attachment-name" title={attachment.filename}>
          {attachment.filename}
        </span>
        <span className="msg-attachment-size">{formatBytes(attachment.byte_size)}</span>
        {blobUrl && (
          <a
            href={blobUrl}
            download={attachment.filename}
            className="msg-attachment-dl"
            title={`Download original (${attachment.byte_size} B, SHA-256 ${attachment.sha256.slice(0, 12)})`}
          >
            Download
          </a>
        )}
      </div>
    </div>
  )
}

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
  const [pendingAttachment, setPendingAttachment] = useState<{
    file: File
    previewUrl: string
  } | null>(null)
  const [uploadingImage, setUploadingImage] = useState(false)
  const scrollRef = useRef<HTMLDivElement | null>(null)
  const textareaRef = useRef<HTMLTextAreaElement | null>(null)
  const fileInputRef = useRef<HTMLInputElement | null>(null)
  const pendingPreviewUrlRef = useRef<string | null>(null)
  const prevTailIdRef = useRef<string | null>(null)
  const prevConvIdRef = useRef<string | null>(null)
  const isNearBottomRef = useRef(true)

  const byteLen = utf8ByteLength(draft)
  const overLimit = byteLen > MAX_MESSAGE_BYTES
  const convId = conversation?.id ?? null

  function setPendingFile(file: File | null) {
    if (pendingPreviewUrlRef.current) {
      URL.revokeObjectURL(pendingPreviewUrlRef.current)
      pendingPreviewUrlRef.current = null
    }
    if (!file) {
      setPendingAttachment(null)
      return
    }
    const previewUrl = URL.createObjectURL(file)
    pendingPreviewUrlRef.current = previewUrl
    setPendingAttachment({ file, previewUrl })
  }

  useEffect(() => {
    return () => {
      if (pendingPreviewUrlRef.current) {
        URL.revokeObjectURL(pendingPreviewUrlRef.current)
        pendingPreviewUrlRef.current = null
      }
    }
  }, [])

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

  function selectImageFile(file: File | null) {
    if (!file) return
    if (file.size === 0) {
      setSendError('Selected image file is empty.')
      return
    }
    if (file.size > MAX_IMAGE_BYTES) {
      setSendError(`Image exceeds maximum size of ${formatBytes(MAX_IMAGE_BYTES)}.`)
      return
    }
    if (file.type && !ACCEPTED_IMAGE_TYPES.has(file.type)) {
      setSendError('Supported image formats: PNG, JPEG, GIF, and WebP.')
      return
    }
    setSendError(null)
    setPendingFile(file)
  }

  function handleFileChange(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0] ?? null
    e.target.value = ''
    selectImageFile(file)
  }

  function handlePaste(e: ClipboardEvent<HTMLTextAreaElement>) {
    const items = e.clipboardData?.items
    if (!items) return
    for (const item of items) {
      if (item.kind === 'file' && ACCEPTED_IMAGE_TYPES.has(item.type)) {
        const file = item.getAsFile()
        if (file) {
          e.preventDefault()
          selectImageFile(file)
          return
        }
      }
    }
  }

  async function submitDraft() {
    if (!conversation || uploadingImage) return
    const body = draft
    if (body.includes('\0')) {
      setSendError('Messages cannot contain NUL (\\0) characters. Remove them and try again.')
      return
    }
    if (overLimit) {
      setSendError(`Message exceeds maximum ${MAX_MESSAGE_BYTES} bytes.`)
      return
    }

    if (pendingAttachment) {
      const fileToSend = pendingAttachment.file
      const caption = body.trim() ? body : ''
      setSendError(null)
      setUploadingImage(true)
      try {
        await onSendImage(fileToSend, caption)
        setPendingFile(null)
        if (caption) onDraftChange('')
      } catch (err) {
        setSendError(
          err instanceof Error && err.message ? err.message : 'Failed to send image.',
        )
      } finally {
        setUploadingImage(false)
      }
      return
    }

    if (!body.trim()) return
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
            Select a thread on the left, click <strong>+ New</strong> for a 1-1 message, or click{' '}
            <strong>+ New Group</strong> to start a group chat.
          </p>
        </div>
      </main>
    )
  }

  const isGroup = isGroupConversation(conversation)
  const peerName = isGroup ? groupNameFor(conversation) : peerNameFor(conversation, me.id, usersById)
  const displayTitle = isGroup ? peerName : `@${peerName}`
  const peerTone = avatarTone(isGroup ? `group:${conversation.id}:${peerName}` : peerName)
  const memberCount = conversation.members.length
  const totalSeq = Math.max(
    conversation.last_seq,
    messages.reduce((m, x) => Math.max(m, x.seq), 0),
  )

  return (
    <main className="chat-stage" aria-label={isGroup ? `Group chat ${peerName}` : `Chat with ${peerName}`}>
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
            className={`avatar avatar-md ${isGroup ? 'avatar-group' : ''}`}
            style={{ background: peerTone.bg, color: peerTone.fg }}
            aria-hidden="true"
          >
            {initialsFor(peerName)}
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
          </div>
          <div style={{ minWidth: 0 }}>
            <h1 className="chat-peer-title">{displayTitle}</h1>
            {isGroup ? (
              <button
                id="chat-group-subtitle-btn"
                type="button"
                className="chat-peer-meta chat-peer-meta-btn"
                onClick={onOpenGroupInfo}
              >
                {memberCount} {memberCount === 1 ? 'member' : 'members'}
                {totalSeq > 0 ? ` · ${totalSeq} ${totalSeq === 1 ? 'message' : 'messages'}` : ''}
              </button>
            ) : (
              <div className="chat-peer-meta">
                Direct message
                {totalSeq > 0 ? ` · ${totalSeq} ${totalSeq === 1 ? 'message' : 'messages'}` : ''}
              </div>
            )}
          </div>
        </div>

        <div className="chat-header-actions">
          {isGroup && (
            <button
              id="open-group-info-btn"
              type="button"
              className="btn btn-ghost chat-info-btn"
              aria-label="Open group info"
              aria-expanded={groupInfoOpen}
              onClick={onOpenGroupInfo}
            >
              <svg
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
                <path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2" />
                <circle cx="9" cy="7" r="4" />
                <path d="M22 21v-2a4 4 0 0 0-3-3.87" />
                <path d="M16 3.13a4 4 0 0 1 0 7.75" />
              </svg>
              <span>Info</span>
            </button>
          )}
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
        </div>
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
          aria-label={isGroup ? `Messages in ${peerName}` : `Messages with @${peerName}`}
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
                  No messages yet. Say hello to <strong>{displayTitle}</strong> to start the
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
              const senderName = usernameFor(msg.sender_id, usersById)
              const showSenderHeader = isGroup && !outgoing && !groupedPrev
              const senderTone = showSenderHeader ? avatarTone(senderName) : null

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
                } else if (!isGroup && msg.delivered_at) {
                  receipt = (
                    <>
                      <span aria-hidden="true">✓✓ </span>Delivered
                    </>
                  )
                  receiptClass += ' delivered'
                } else if (!isGroup) {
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
                    {showSenderHeader && senderTone && (
                      <div className="msg-sender-header" aria-hidden="true">
                        <span
                          className="avatar avatar-xs"
                          style={{ background: senderTone.bg, color: senderTone.fg }}
                        >
                          {initialsFor(senderName)}
                        </span>
                        <span className="msg-sender-name">@{senderName}</span>
                      </div>
                    )}
                    <div
                      className={`msg-bubble${msg.attachment ? ' has-attachment' : ''}`}
                      title={bubbleTitle}
                    >
                      <span className="sr-only">
                        {outgoing ? 'You: ' : `@${senderName}: `}
                      </span>
                      {msg.attachment && (
                        <AttachmentImage
                          attachment={msg.attachment}
                          fetchAttachment={fetchAttachment}
                        />
                      )}
                      {msg.body && <div className="msg-text">{msg.body}</div>}
                      {!showMeta && timeLabel && (
                        <span className="sr-only"> ({timeLabel})</span>
                      )}
                    </div>
                    {showMeta && (
                      <div className="msg-meta">
                        <time dateTime={msg.created_at}>{timeLabel}</time>
                        {msg.seq > 0 && <span className="mono">#{msg.seq}</span>}
                        {outgoing && receipt && <span className={receiptClass}>{receipt}</span>}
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
        {pendingAttachment && (
          <div className="composer-attachment-bar">
            <img
              src={pendingAttachment.previewUrl}
              alt={pendingAttachment.file.name}
              className="composer-attachment-thumb"
            />
            <div className="composer-attachment-info">
              <span className="composer-attachment-name">{pendingAttachment.file.name}</span>
              <span className="composer-attachment-size">
                {formatBytes(pendingAttachment.file.size)}
              </span>
            </div>
            <button
              type="button"
              className="composer-attachment-remove"
              aria-label="Remove attached image"
              disabled={uploadingImage}
              onClick={() => setPendingFile(null)}
            >
              ×
            </button>
          </div>
        )}
        <form className="composer-box" onSubmit={handleFormSubmit}>
          <input
            ref={fileInputRef}
            id="image-upload-input"
            type="file"
            accept="image/png,image/jpeg,image/gif,image/webp"
            className="sr-only"
            onChange={handleFileChange}
          />
          <button
            id="attach-image-btn"
            type="button"
            className="composer-attach"
            aria-label="Attach image"
            title="Attach image (PNG, JPEG, GIF, WebP up to 10 MB)"
            disabled={uploadingImage}
            onClick={() => fileInputRef.current?.click()}
          >
            <svg
              width="16"
              height="16"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <rect x="3" y="3" width="18" height="18" rx="2" ry="2" />
              <circle cx="8.5" cy="8.5" r="1.5" />
              <polyline points="21 15 16 10 5 21" />
            </svg>
          </button>
          <textarea
            id="message-composer-input"
            ref={textareaRef}
            className="composer-input"
            rows={1}
            placeholder={
              pendingAttachment
                ? `Add a caption for ${displayTitle} (optional)…`
                : `Message ${displayTitle}…`
            }
            value={draft}
            enterKeyHint="send"
            aria-label={`Message ${displayTitle}`}
            aria-invalid={overLimit ? true : undefined}
            onChange={(e) => {
              onDraftChange(e.target.value)
              if (sendError) setSendError(null)
            }}
            onKeyDown={handleKeyDown}
            onPaste={handlePaste}
          />
          <button
            id="send-message-btn"
            type="submit"
            className="composer-send"
            aria-label={uploadingImage ? 'Sending image' : 'Send message'}
            disabled={uploadingImage || (!draft.trim() && !pendingAttachment) || overLimit}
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
