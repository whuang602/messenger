import {
  memo,
  useEffect,
  useRef,
  useState,
  type ChangeEvent,
  type ClipboardEvent,
  type FormEvent,
  type KeyboardEvent,
} from 'react'
import { useDismissOnOutsideClick } from '../../hooks/useDismissOnOutsideClick'
import { formatBytes, formatUserError, utf8ByteLength } from '../../utils'
import { ACCEPTED_IMAGE_TYPES } from './AttachmentImage'

const MAX_MESSAGE_BYTES = 16 * 1024
const MAX_IMAGE_BYTES = 10 * 1024 * 1024
const DRAFT_FLUSH_DELAY_MS = 200
const MIN_COMPOSER_HEIGHT = 34
const MAX_COMPOSER_HEIGHT = 148

interface MessageComposerProps {
  convId: string
  displayTitle: string
  draft: string
  sendError: string | null
  onSendErrorChange: (error: string | null) => void
  onDraftChange: (convId: string, value: string) => void
  onSendMessage: (body: string) => Promise<void>
  onSendImage: (file: File, caption: string) => Promise<void>
}

export const MessageComposer = memo(function MessageComposer({
  convId,
  displayTitle,
  draft,
  sendError,
  onSendErrorChange,
  onDraftChange,
  onSendMessage,
  onSendImage,
}: MessageComposerProps) {
  const [localDraft, setLocalDraft] = useState(draft)
  const [attachMenuOpen, setAttachMenuOpen] = useState(false)
  const [pendingAttachment, setPendingAttachment] = useState<{
    file: File
    previewUrl: string
  } | null>(null)
  const [uploadingImage, setUploadingImage] = useState(false)

  const textareaRef = useRef<HTMLTextAreaElement | null>(null)
  const fileInputRef = useRef<HTMLInputElement | null>(null)
  const attachWrapRef = useRef<HTMLDivElement | null>(null)
  const plusBtnRef = useRef<HTMLButtonElement | null>(null)
  const pendingPreviewUrlRef = useRef<string | null>(null)

  const activeConvIdRef = useRef(convId)
  const localDraftRef = useRef(localDraft)
  const onDraftChangeRef = useRef(onDraftChange)
  const flushTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const isMultiLineRef = useRef(false)
  const prevLenRef = useRef(draft.length)
  const resizeRafRef = useRef<number | null>(null)

  useEffect(() => {
    onDraftChangeRef.current = onDraftChange
  }, [onDraftChange])

  function clearFlushTimer() {
    if (flushTimerRef.current !== null) {
      clearTimeout(flushTimerRef.current)
      flushTimerRef.current = null
    }
  }

  function flushDraftNow(targetConvId: string, value: string) {
    clearFlushTimer()
    onDraftChangeRef.current(targetConvId, value)
  }

  function scheduleDraftFlush(targetConvId: string, value: string) {
    clearFlushTimer()
    flushTimerRef.current = setTimeout(() => {
      flushTimerRef.current = null
      onDraftChangeRef.current(targetConvId, value)
    }, DRAFT_FLUSH_DELAY_MS)
  }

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

  // Handle conversation switches without tearing down the composer DOM subtree.
  useEffect(() => {
    if (activeConvIdRef.current !== convId) {
      const prevConvId = activeConvIdRef.current
      if (flushTimerRef.current !== null) {
        flushDraftNow(prevConvId, localDraftRef.current)
      }
      activeConvIdRef.current = convId
      localDraftRef.current = draft
      setLocalDraft(draft)
      setAttachMenuOpen(false)
      setPendingFile(null)
      isMultiLineRef.current = false
      prevLenRef.current = draft.length
      const ta = textareaRef.current
      if (ta) {
        ta.style.height = `${MIN_COMPOSER_HEIGHT}px`
      }
    }
  }, [convId, draft])

  // Flush any pending draft and revoke preview URLs on unmount.
  useEffect(() => {
    return () => {
      if (flushTimerRef.current !== null) {
        clearTimeout(flushTimerRef.current)
        flushTimerRef.current = null
        onDraftChangeRef.current(activeConvIdRef.current, localDraftRef.current)
      }
      if (resizeRafRef.current !== null) {
        cancelAnimationFrame(resizeRafRef.current)
        resizeRafRef.current = null
      }
      if (pendingPreviewUrlRef.current) {
        URL.revokeObjectURL(pendingPreviewUrlRef.current)
        pendingPreviewUrlRef.current = null
      }
    }
  }, [])

  useDismissOnOutsideClick(
    attachMenuOpen,
    attachWrapRef,
    () => setAttachMenuOpen(false),
    plusBtnRef,
  )

  // Focus composer automatically on desktop fine-pointer devices when opening a thread.
  useEffect(() => {
    if (!convId) return
    if (window.matchMedia('(pointer: fine)').matches) {
      textareaRef.current?.focus()
    }
  }, [convId])

  // Zero-reflow auto-resize: avoids `height = 'auto'; scrollHeight` thrashing on single-line keystrokes.
  useEffect(() => {
    const ta = textareaRef.current
    if (!ta) return
    const len = localDraft.length
    const shrank = len < prevLenRef.current
    prevLenRef.current = len

    if (len === 0) {
      if (isMultiLineRef.current) {
        ta.style.height = `${MIN_COMPOSER_HEIGHT}px`
        isMultiLineRef.current = false
      }
      return
    }

    const hasNewline = localDraft.includes('\n')
    // Short single-line text never overflows even on 320px viewports: skip layout read completely.
    if (!isMultiLineRef.current && !hasNewline && len <= 28) {
      return
    }

    if (resizeRafRef.current !== null) {
      cancelAnimationFrame(resizeRafRef.current)
    }
    resizeRafRef.current = requestAnimationFrame(() => {
      resizeRafRef.current = null
      const el = textareaRef.current
      if (!el) return
      if (!isMultiLineRef.current) {
        // Measure without resetting `height = 'auto'` first — if it hasn't wrapped, zero style writes!
        const sh = el.scrollHeight
        if (sh > MIN_COMPOSER_HEIGHT) {
          el.style.height = `${Math.min(sh, MAX_COMPOSER_HEIGHT)}px`
          isMultiLineRef.current = true
        }
      } else if (shrank || !hasNewline) {
        el.style.height = 'auto'
        const clamped = Math.min(Math.max(el.scrollHeight, MIN_COMPOSER_HEIGHT), MAX_COMPOSER_HEIGHT)
        el.style.height = `${clamped}px`
        isMultiLineRef.current = clamped > MIN_COMPOSER_HEIGHT
      } else {
        const sh = el.scrollHeight
        const target = Math.min(Math.max(sh, MIN_COMPOSER_HEIGHT), MAX_COMPOSER_HEIGHT)
        const currentPx = Number.parseFloat(el.style.height) || MIN_COMPOSER_HEIGHT
        if (target > currentPx) {
          el.style.height = `${target}px`
        }
      }
    })
  }, [localDraft])

  const byteLen = localDraft.length > 4000 ? utf8ByteLength(localDraft) : localDraft.length
  const exactByteLen = byteLen > 12000 ? utf8ByteLength(localDraft) : byteLen
  const overLimit = exactByteLen > MAX_MESSAGE_BYTES

  function selectImageFile(file: File | null) {
    if (!file) return
    if (file.size === 0) {
      onSendErrorChange('Selected image file is empty.')
      return
    }
    if (file.size > MAX_IMAGE_BYTES) {
      onSendErrorChange(`Image exceeds maximum size of ${formatBytes(MAX_IMAGE_BYTES)}.`)
      return
    }
    if (file.type && !ACCEPTED_IMAGE_TYPES.has(file.type)) {
      onSendErrorChange('Supported image formats: PNG, JPEG, GIF, and WebP.')
      return
    }
    onSendErrorChange(null)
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

  function updateLocalDraft(nextVal: string) {
    localDraftRef.current = nextVal
    setLocalDraft(nextVal)
    scheduleDraftFlush(activeConvIdRef.current, nextVal)
    if (sendError) onSendErrorChange(null)
  }

  async function submitDraft() {
    if (uploadingImage) return
    const targetConvId = activeConvIdRef.current
    const body = localDraftRef.current
    if (body.includes('\0')) {
      onSendErrorChange('Messages cannot contain NUL (\\0) characters. Remove them and try again.')
      return
    }
    if (utf8ByteLength(body) > MAX_MESSAGE_BYTES) {
      onSendErrorChange(`Message exceeds maximum ${MAX_MESSAGE_BYTES} bytes.`)
      return
    }

    if (pendingAttachment) {
      const fileToSend = pendingAttachment.file
      const caption = body.trim() ? body : ''
      onSendErrorChange(null)
      setUploadingImage(true)
      try {
        await onSendImage(fileToSend, caption)
        if (activeConvIdRef.current === targetConvId) {
          setPendingFile(null)
          if (caption) {
            localDraftRef.current = ''
            setLocalDraft('')
          }
        }
        if (caption) {
          flushDraftNow(targetConvId, '')
        }
      } catch (err) {
        onSendErrorChange(formatUserError(err, 'Failed to send image.'))
      } finally {
        setUploadingImage(false)
      }
      return
    }

    if (!body.trim()) return
    onSendErrorChange(null)
    localDraftRef.current = ''
    setLocalDraft('')
    flushDraftNow(targetConvId, '')
    try {
      await onSendMessage(body)
    } catch (err) {
      if (activeConvIdRef.current === targetConvId) {
        localDraftRef.current = body
        setLocalDraft(body)
      }
      flushDraftNow(targetConvId, body)
      onSendErrorChange(formatUserError(err, 'Failed to send message.'))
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

  return (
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
              value={localDraft}
              enterKeyHint="send"
              aria-label={`Message ${displayTitle}`}
              aria-invalid={overLimit ? true : undefined}
              onChange={(e) => updateLocalDraft(e.target.value)}
              onBlur={() => {
                if (flushTimerRef.current !== null) {
                  flushDraftNow(activeConvIdRef.current, localDraftRef.current)
                }
              }}
              onKeyDown={handleKeyDown}
              onPaste={handlePaste}
            />
            <button
              id="send-message-btn"
              type="submit"
              className="composer-send"
              aria-label={uploadingImage ? 'Sending image' : 'Send message'}
              disabled={uploadingImage || (!localDraft.trim() && !pendingAttachment) || overLimit}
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

        {exactByteLen > 12000 && (
          <div className="composer-limit-row">
            <span className={`mono ${overLimit ? 'over-limit' : ''}`}>
              {exactByteLen} / {MAX_MESSAGE_BYTES} B
            </span>
          </div>
        )}
      </div>
    </div>
  )
})
