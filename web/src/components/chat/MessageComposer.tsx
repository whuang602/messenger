import {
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

interface MessageComposerProps {
  convId: string
  displayTitle: string
  draft: string
  sendError: string | null
  onSendErrorChange: (error: string | null) => void
  onDraftChange: (value: string) => void
  onSendMessage: (body: string) => Promise<void>
  onSendImage: (file: File, caption: string) => Promise<void>
}

export function MessageComposer({
  convId,
  displayTitle,
  draft,
  sendError,
  onSendErrorChange,
  onDraftChange,
  onSendMessage,
  onSendImage,
}: MessageComposerProps) {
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

  const byteLen = utf8ByteLength(draft)
  const overLimit = byteLen > MAX_MESSAGE_BYTES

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

  async function submitDraft() {
    if (uploadingImage) return
    const body = draft
    if (body.includes('\0')) {
      onSendErrorChange('Messages cannot contain NUL (\\0) characters. Remove them and try again.')
      return
    }
    if (overLimit) {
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
        setPendingFile(null)
        if (caption) onDraftChange('')
      } catch (err) {
        onSendErrorChange(formatUserError(err, 'Failed to send image.'))
      } finally {
        setUploadingImage(false)
      }
      return
    }

    if (!body.trim()) return
    onSendErrorChange(null)
    onDraftChange('')
    try {
      await onSendMessage(body)
    } catch (err) {
      onDraftChange(body)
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
              value={draft}
              enterKeyHint="send"
              aria-label={`Message ${displayTitle}`}
              aria-invalid={overLimit ? true : undefined}
              onChange={(e) => {
                onDraftChange(e.target.value)
                if (sendError) onSendErrorChange(null)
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
  )
}
