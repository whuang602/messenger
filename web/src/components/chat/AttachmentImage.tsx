import { useEffect, useState } from 'react'
import { isAbortError } from '../../api'
import type { EncryptedAttachmentContext } from '../../hooks/useMessages'
import type { AttachmentMeta } from '../../types'
import { formatBytes, formatUserError } from '../../utils'

export const ACCEPTED_IMAGE_TYPES = new Set([
  'image/png',
  'image/jpeg',
  'image/gif',
  'image/webp',
])

export type FetchAttachmentFn = (
  attachmentId: string,
  signal?: AbortSignal,
  e2eeContext?: EncryptedAttachmentContext,
) => Promise<{ blob: Blob; sha256: string | null; contentType: string }>

interface AttachmentImageProps {
  attachment: AttachmentMeta
  e2eeContext?: EncryptedAttachmentContext
  fetchAttachment: FetchAttachmentFn
  onImageLoad?: () => void
}

export function AttachmentImage({
  attachment,
  e2eeContext,
  fetchAttachment,
  onImageLoad,
}: AttachmentImageProps) {
  const [blobUrl, setBlobUrl] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  const e2eeFileKey = e2eeContext?.descriptor.file_key ?? ''
  const e2eeFileNonce = e2eeContext?.descriptor.file_nonce ?? ''

  useEffect(() => {
    const controller = new AbortController()
    let objectUrl: string | null = null
    let cancelled = false

    void fetchAttachment(attachment.id, controller.signal, e2eeContext)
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
        if (cancelled || isAbortError(err)) return
        setError(formatUserError(err, 'Could not load image'))
      })

    return () => {
      cancelled = true
      controller.abort()
      if (objectUrl) URL.revokeObjectURL(objectUrl)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [attachment.id, e2eeFileKey, e2eeFileNonce, fetchAttachment])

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
