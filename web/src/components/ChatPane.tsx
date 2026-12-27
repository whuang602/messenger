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
  formatUserError,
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
import { ConversationAvatar } from './ConversationAvatar'

const MAX_MESSAGE_BYTES = 16 * 1024
const MAX_IMAGE_BYTES = 10 * 1024 * 1024
const ACCEPTED_IMAGE_TYPES = new Set(['image/png', 'image/jpeg', 'image/gif', 'image/webp'])
const NEAR_BOTTOM_PX = 80
const EXPAND_SHORTCUT =
  typeof navigator !== 'undefined' && /Mac|iPhone|iPad|iPod/i.test(navigator.userAgent)
    ? '⌘\\'
    : 'Ctrl+\\'

type FetchAttachmentFn = (
  attachmentId: string,
  signal?: AbortSignal,
) => Promise<{ blob: Blob; sha256: string | null; contentType: string }>

function AttachmentImage({
  attachment,
  fetchAttachment,
  onImageLoad,
}: {
  attachment: AttachmentMeta
  fetchAttachment: FetchAttachmentFn
  onImageLoad?: () => void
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
        setError(formatUserError(err, 'Could not load image'))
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
          <img
            src={blobUrl}
            alt={attachment.filename}
            className="msg-image"
            loading="lazy"
            onLoad={onImageLoad}
          />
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
  const [attachMenuOpen, setAttachMenuOpen] = useState(false)
  const [pendingAttachment, setPendingAttachment] = useState<{
    file: File
    previewUrl: string
  } | null>(null)
  const [uploadingImage, setUploadingImage] = useState(false)
  const scrollRef = useRef<HTMLDivElement | null>(null)
  const textareaRef = useRef<HTMLTextAreaElement | null>(null)
  const fileInputRef = useRef<HTMLInputElement | null>(null)
  const attachWrapRef = useRef<HTMLDivElement | null>(null)
  const plusBtnRef = useRef<HTMLButtonElement | null>(null)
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

  // Close the composer "+" attachment popover on outside click or Escape.
  useEffect(() => {
    if (!attachMenuOpen) return
    function onPointerDown(e: MouseEvent) {
      if (attachWrapRef.current && !attachWrapRef.current.contains(e.target as Node)) {
        setAttachMenuOpen(false)
      }
    }
    function onKeyDown(e: globalThis.KeyboardEvent) {
      if (e.key === 'Escape' && !e.isComposing) {
        e.preventDefault()
        setAttachMenuOpen(false)
        plusBtnRef.current?.focus()
      }
    }
    document.addEventListener('mousedown', onPointerDown)
    document.addEventListener('keydown', onKeyDown)
    return () => {
      document.removeEventListener('mousedown', onPointerDown)
      document.removeEventListener('keydown', onKeyDown)
    }
  }, [attachMenuOpen])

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

  // Auto-resize composer textarea cleanly while keeping single-line height symmetric (34px).
  useEffect(() => {
    const ta = textareaRef.current
    if (!ta) return
    ta.style.height = 'auto'
    ta.style.height = `${Math.min(Math.max(ta.scrollHeight, 34), 148)}px`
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
        setSendError(formatUserError(err, 'Failed to send image.'))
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
      setSendError(formatUserError(err, 'Failed to send message.'))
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
                <rect x="3" y="3" width="18" height="18" rx="3" />
                <line x1="9" y1="3" x2="9" y2="21" />
              </svg>
            </button>
          </div>
        </div>
        <div className="chat-empty-state">
          <div className="chat-empty-glyph" aria-hidden="true">
            <svg width="24" height="24" viewBox="0 0 24 24" fill="currentColor">
              <path d="M12 3C6.48 3 2 6.86 2 11.6c0 2.55 1.29 4.84 3.35 6.42-.16 1.15-.63 2.15-1.26 2.95a.45.45 0 0 0 .37.73c1.82-.05 3.45-.72 4.62-1.45.93.24 1.91.37 2.92.37 5.52 0 10-3.86 10-8.62C22 6.86 17.52 3 12 3Z" />
            </svg>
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
              <rect x="3" y="3" width="18" height="18" rx="3" />
              <line x1="9" y1="3" x2="9" y2="21" />
            </svg>
          </button>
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
                meId={me.id}
                usersById={usersById}
                size="lg"
              />
            </span>
            <h1 className="float-label-pill">
              <span className="float-label-text">{displayTitle}</span>
              <svg
                className="float-label-chev"
                width="12"
                height="12"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2.5"
                strokeLinecap="round"
                strokeLinejoin="round"
                aria-hidden="true"
              >
                <path d="M9 18l6-6-6-6" />
              </svg>
            </h1>
          </button>
        ) : (
          <div className="float-identity">
            <span className="float-emblem">
              <ConversationAvatar
                conversation={conversation}
                meId={me.id}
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
            <svg
              className={loadingHistory ? 'spin' : undefined}
              width="15"
              height="15"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="M21 12a9 9 0 1 1-2.64-6.36" />
              <path d="M21 3v6h-6" />
            </svg>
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
          aria-label={isGroup ? `Messages in ${peerName}` : `Messages with ${peerName}`}
          tabIndex={0}
        >
          <div className="messages-inner">
            {hasMore && (
              <div className="load-older-wrap">
                <button
                  id="load-older-btn"
                  type="button"
                  className="btn btn-secondary load-older-btn"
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
                <p>Loading messages…</p>
              </div>
            ) : messages.length === 0 ? (
              historyError ? null : (
                <div className="chat-empty-state">
                  <p>
                    No messages yet. Say hello to <strong>{displayTitle}</strong>.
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
                    receipt = 'Delivered'
                    receiptClass += ' delivered'
                  } else if (!isGroup) {
                    receipt = 'Sent'
                  }
                }

                const timeLabel = formatTimeShort(msg.created_at)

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
                          <span className="msg-sender-name">{senderName}</span>
                        </div>
                      )}
                      <div
                        className={`msg-bubble${msg.attachment ? ' has-attachment' : ''}`}
                        title={timeLabel}
                      >
                        <span className="sr-only">
                          {outgoing ? 'You: ' : `${senderName}: `}
                        </span>
                        {msg.attachment && (
                          <AttachmentImage
                            attachment={msg.attachment}
                            fetchAttachment={fetchAttachment}
                            onImageLoad={() => {
                              if (isNearBottomRef.current) scrollToBottom()
                            }}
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
        <div className="composer-inner">
          {sendError && (
            <div className="alert alert-error composer-alert" role="alert">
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

          <div ref={attachWrapRef} className="composer-shell">
            {attachMenuOpen && (
              <div
                id="composer-attach-menu"
                className="composer-attach-menu"
                role="menu"
                aria-label="Add attachment"
              >
                <button
                  id="attach-image-btn"
                  type="button"
                  role="menuitem"
                  className="composer-attach-item"
                  disabled={uploadingImage}
                  onClick={() => {
                    setAttachMenuOpen(false)
                    fileInputRef.current?.click()
                  }}
                >
                  <span className="composer-attach-item-icon" aria-hidden="true">
                    <svg
                      width="15"
                      height="15"
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="2"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    >
                      <rect x="3" y="3" width="18" height="18" rx="2" ry="2" />
                      <circle cx="8.5" cy="8.5" r="1.5" />
                      <polyline points="21 15 16 10 5 21" />
                    </svg>
                  </span>
                  <span className="composer-attach-item-copy">
                    <span className="composer-attach-item-title">Upload image</span>
                    <span className="composer-attach-item-sub">
                      PNG, JPEG, GIF, WebP · up to 10 MB
                    </span>
                  </span>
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
                ref={plusBtnRef}
                id="composer-plus-btn"
                type="button"
                className={`composer-plus ${attachMenuOpen ? 'open' : ''}`}
                aria-label="Add attachment"
                aria-haspopup="menu"
                aria-expanded={attachMenuOpen}
                aria-controls="composer-attach-menu"
                title="Add attachment"
                disabled={uploadingImage}
                onClick={() => setAttachMenuOpen((v) => !v)}
              >
                <svg
                  width="16"
                  height="16"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2.3"
                  strokeLinecap="round"
                  aria-hidden="true"
                >
                  <line x1="12" y1="5" x2="12" y2="19" />
                  <line x1="5" y1="12" x2="19" y2="12" />
                </svg>
              </button>
              <textarea
                id="message-composer-input"
                ref={textareaRef}
                className="composer-input"
                rows={1}
                placeholder={
                  pendingAttachment
                    ? `Add a caption for ${displayTitle}…`
                    : `Message ${displayTitle}`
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
                <svg
                  width="16"
                  height="16"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2.4"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  aria-hidden="true"
                >
                  <path d="M12 19V5" />
                  <path d="M5 12l7-7 7 7" />
                </svg>
              </button>
            </form>
          </div>

          {byteLen > 12000 && (
            <div className="composer-limit-row">
              <span className={`mono ${overLimit ? 'over-limit' : ''}`}>
                {byteLen} / {MAX_MESSAGE_BYTES} B
              </span>
            </div>
          )}
        </div>
      </div>
    </main>
  )
}
