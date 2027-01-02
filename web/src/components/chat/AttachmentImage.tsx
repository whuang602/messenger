import { memo, useEffect, useState } from 'react'
import { isAbortError } from '../../api'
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
) => Promise<{ blobUrl: string; sha256: string | null; contentType: string }>

export type GetCachedAttachmentUrlFn = (attachmentId: string) => string | null
export type RetainAttachmentFn = (attachmentId: string) => () => void

interface AttachmentImageProps {
  attachment: AttachmentMeta
  fetchAttachment: FetchAttachmentFn
  getCachedAttachmentUrl?: GetCachedAttachmentUrlFn
  retainAttachment?: RetainAttachmentFn
  onImageLoad?: () => void
}

export const AttachmentImage = memo(function AttachmentImage({
  attachment,
  fetchAttachment,
  getCachedAttachmentUrl,
  retainAttachment,
  onImageLoad,
}: AttachmentImageProps) {
  const cachedUrl = getCachedAttachmentUrl?.(attachment.id) ?? null
  const [loaded, setLoaded] = useState<{ id: string; url: string } | null>(null)
  const [errorState, setErrorState] = useState<{ id: string; message: string } | null>(null)

  const blobUrl = cachedUrl ?? (loaded?.id === attachment.id ? loaded.url : null)
  const error = cachedUrl ? null : errorState?.id === attachment.id ? errorState.message : null

  useEffect(() => {
    if (!retainAttachment) return
    return retainAttachment(attachment.id)
  }, [attachment.id, retainAttachment])

  useEffect(() => {
    // Re-check cache liveness after retainAttachment runs so an entry evicted
    // between render and effect setup still triggers a clean re-fetch.
    if (getCachedAttachmentUrl?.(attachment.id)) return

    let cancelled = false

    void fetchAttachment(attachment.id)
      .then(({ blobUrl: url, contentType }) => {
        if (cancelled) return
        const validatedMime = contentType.split(';', 1)[0].trim().toLowerCase()
        if (!ACCEPTED_IMAGE_TYPES.has(validatedMime)) {
          setErrorState({
            id: attachment.id,
            message: `Unsupported image type: ${validatedMime || 'unknown'}`,
          })
          return
        }
        setLoaded({ id: attachment.id, url })
        setErrorState(null)
      })
      .catch((err) => {
        if (cancelled || isAbortError(err)) return
        setErrorState({
          id: attachment.id,
          message: formatUserError(err, 'Could not load image'),
        })
      })

    return () => {
      cancelled = true
    }
  }, [attachment.id, cachedUrl, fetchAttachment, getCachedAttachmentUrl])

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
            decoding="async"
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
})
