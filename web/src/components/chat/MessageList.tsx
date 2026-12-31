import { Fragment, type ReactNode, type RefObject } from 'react'
import { E2EE_MESSAGE_CONTENT_TYPE } from '../../e2ee/types'
import type { AttachmentMeta, UiMessage, User } from '../../types'
import {
  formatDateDivider,
  formatTimeShort,
  isSameCalendarDay,
  shouldGroupWithPrevious,
  shouldShowMessageMeta,
  usernameFor,
} from '../../utils'
import { UserAvatar } from '../ConversationAvatar'
import { LockIcon, LockOpenIcon, ShieldCheckIcon } from '../Icons'
import { AttachmentImage, type FetchAttachmentFn } from './AttachmentImage'

interface MessageListProps {
  meId: string
  isGroup: boolean
  peerName: string
  displayTitle: string
  conversationEpoch: number
  usersById: Record<string, User>
  messages: UiMessage[]
  liveAnnouncement: string
  hasMore: boolean
  loadingHistory: boolean
  loadingOlder: boolean
  historyError: string | null
  olderError: string | null
  retryingId: string | null
  showJump: boolean
  scrollRef: RefObject<HTMLDivElement | null>
  onScroll: () => void
  onScrollToBottom: () => void
  onImageLoad: () => void
  onLoadOlderClick: () => Promise<void>
  onRefresh: () => Promise<void>
  fetchAttachment: FetchAttachmentFn
  onRetry: (msg: UiMessage) => Promise<void>
  onDiscardMessage: (msgId: string) => void
}

export function MessageList({
  meId,
  isGroup,
  peerName,
  displayTitle,
  conversationEpoch,
  usersById,
  messages,
  liveAnnouncement,
  hasMore,
  loadingHistory,
  loadingOlder,
  historyError,
  olderError,
  retryingId,
  showJump,
  scrollRef,
  onScroll,
  onScrollToBottom,
  onImageLoad,
  onLoadOlderClick,
  onRefresh,
  fetchAttachment,
  onRetry,
  onDiscardMessage,
}: MessageListProps) {
  return (
    <div className="messages-region">
      <div className="sr-only" aria-live="polite" aria-atomic="true">
        {liveAnnouncement}
      </div>

      <div
        className="messages-scroll"
        ref={scrollRef}
        onScroll={onScroll}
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
                onClick={() => void onLoadOlderClick()}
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
              const outgoing = msg.sender_id === meId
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

              const isE2ee = msg.content_type === E2EE_MESSAGE_CONTENT_TYPE
              const e2eeInfo = msg.e2ee
              const e2eeDesc = e2eeInfo?.status === 'decrypted' ? e2eeInfo.attachment : undefined
              const displayAttachment: AttachmentMeta | null | undefined = e2eeDesc
                ? {
                    id: e2eeDesc.attachment_id,
                    conversation_id: msg.conversation_id,
                    uploader_id: msg.sender_id,
                    content_type: e2eeDesc.mime_type,
                    filename: e2eeDesc.filename,
                    byte_size: e2eeDesc.byte_size,
                    sha256: e2eeDesc.plaintext_sha256,
                    created_at: msg.created_at,
                  }
                : isE2ee
                  ? null
                  : msg.attachment
              const displayBody = isE2ee
                ? e2eeInfo?.status === 'decrypted'
                  ? e2eeInfo.text
                  : ''
                : msg.body
              const e2eeStatusText = isE2ee
                ? !e2eeInfo
                  ? 'Decrypting message…'
                  : e2eeInfo.status === 'failed'
                    ? (e2eeInfo.error ?? 'Unable to decrypt this message.')
                    : null
                : null

              const clusterClass =
                groupedPrev && groupedNext ? 'cluster-mid' : groupedPrev ? 'cluster-end' : ''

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
                    {showSenderHeader && (
                      <div className="msg-sender-header" aria-hidden="true">
                        <UserAvatar username={senderName} size="xs" />
                        <span className="msg-sender-name">{senderName}</span>
                      </div>
                    )}
                    <div
                      className={`msg-bubble${displayAttachment ? ' has-attachment' : ''}${e2eeStatusText ? ' e2ee-locked' : ''}`}
                      title={timeLabel}
                    >
                      <span className="sr-only">
                        {outgoing ? 'You: ' : `${senderName}: `}
                      </span>
                      {displayAttachment && (
                        <AttachmentImage
                          key={`${displayAttachment.id}:${e2eeDesc?.file_key ?? ''}`}
                          attachment={displayAttachment}
                          e2eeContext={
                            e2eeDesc
                              ? { conversationId: msg.conversation_id, descriptor: e2eeDesc }
                              : undefined
                          }
                          fetchAttachment={fetchAttachment}
                          onImageLoad={onImageLoad}
                        />
                      )}
                      {!isE2ee && conversationEpoch > 0 && (
                        <div className="msg-unencrypted-pill" role="note">
                          <LockOpenIcon size={11} />
                          <span>Unencrypted message</span>
                        </div>
                      )}
                      {e2eeStatusText ? (
                        <div className="msg-e2ee-placeholder">
                          <LockIcon size={13} />
                          <span>{e2eeStatusText}</span>
                        </div>
                      ) : (
                        displayBody && <div className="msg-text">{displayBody}</div>
                      )}
                      {!showMeta && timeLabel && (
                        <span className="sr-only"> ({timeLabel})</span>
                      )}
                    </div>
                    {showMeta && (
                      <div className="msg-meta">
                        {isE2ee ? (
                          <span
                            className={`msg-e2ee-mark${e2eeInfo?.senderVerified ? ' verified' : ''}`}
                            title={
                              e2eeInfo?.senderVerified
                                ? 'Verified end-to-end encrypted'
                                : 'End-to-end encrypted (unverified)'
                            }
                          >
                            {e2eeInfo?.senderVerified ? (
                              <ShieldCheckIcon size={11} />
                            ) : (
                              <LockIcon size={11} />
                            )}
                          </span>
                        ) : (
                          conversationEpoch > 0 && (
                            <span
                              className="msg-e2ee-mark unencrypted"
                              title="Unencrypted message"
                            >
                              <LockOpenIcon size={11} />
                            </span>
                          )
                        )}
                        <time dateTime={msg.created_at}>{timeLabel}</time>
                        {outgoing && receipt && <span className={receiptClass}>{receipt}</span>}
                        {outgoing && failed && (
                          <span className="msg-actions">
                            <button
                              type="button"
                              className="link-btn"
                              disabled={retryingId === msg.id}
                              onClick={() => void onRetry(msg)}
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
          onClick={onScrollToBottom}
        >
          New messages ↓
        </button>
      )}
    </div>
  )
}
