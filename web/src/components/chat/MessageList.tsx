import {
  Fragment,
  memo,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
  type RefObject,
} from 'react'
import type { UiMessage, User } from '../../types'
import {
  MESSAGE_GROUP_WINDOW_MS,
  formatDateDividerRef,
  makeCalendarReference,
  parseMessageTimestamp,
  usernameFor,
} from '../../utils'
import { UserAvatar } from '../ConversationAvatar'
import {
  AttachmentImage,
  type FetchAttachmentFn,
  type GetCachedAttachmentUrlFn,
  type RetainAttachmentFn,
} from './AttachmentImage'

/** Below this count, render all rows directly without spacer/observer overhead. */
const VIRTUALIZE_THRESHOLD = 40
/** Initial bottom slice mounted immediately on conversation switch / pinned live appends. */
const INITIAL_BOTTOM_WINDOW = 36
/** Overscan buffer (px) above and below the scroll viewport for smooth scrolling. */
const OVERSCAN_PX = 450
const NEAR_BOTTOM_PX = 80
const ROW_HEIGHT_CACHE_CAP = 2048

let cachedWidthBucket: number | null = null
const rowHeightCache = new Map<string, number>()

function syncRowHeightCacheWidth(widthBucket: number | null): void {
  if (widthBucket === null) return
  if (cachedWidthBucket === null) {
    cachedWidthBucket = widthBucket
    return
  }
  if (cachedWidthBucket !== widthBucket) {
    rowHeightCache.clear()
    cachedWidthBucket = widthBucket
  }
}

function getCachedRowHeight(key: string): number | undefined {
  return rowHeightCache.get(key)
}

function setCachedRowHeight(key: string, height: number): void {
  if (rowHeightCache.has(key)) {
    rowHeightCache.delete(key)
  } else if (rowHeightCache.size >= ROW_HEIGHT_CACHE_CAP) {
    const oldest = rowHeightCache.keys().next().value
    if (oldest !== undefined) rowHeightCache.delete(oldest)
  }
  rowHeightCache.set(key, height)
}

interface RowDescriptor {
  key: string
  msg: UiMessage
  showDateDivider: boolean
  dateLabel: string
  groupedPrev: boolean
  groupedNext: boolean
  showMeta: boolean
  groupGap: boolean
  timeLabel: string
}

function estimateRowHeight(
  r: RowDescriptor,
  showSenderHeader: boolean,
  containerWidthPx: number,
): number {
  let h = 42
  if (r.groupGap) h += 11
  if (r.showDateDivider) h += 36
  if (r.showMeta) h += 19
  if (showSenderHeader) h += 22
  if (r.msg.attachment) h += 220
  const body = r.msg.body
  if (body.length > 0) {
    const bubbleWidth = Math.min(540, Math.max(220, containerWidthPx * 0.72))
    const charsPerLine = Math.max(18, Math.floor((bubbleWidth - 28) / 8))
    let lines = 0
    let lineStart = 0
    for (let i = 0; i <= body.length; i += 1) {
      if (i === body.length || body.charCodeAt(i) === 10) {
        const segLen = i - lineStart
        lines += Math.max(1, Math.ceil(segLen / charsPerLine))
        lineStart = i + 1
      }
    }
    if (lines > 1) {
      h += (lines - 1) * 21
    }
  }
  return h
}

/** First row index `i` whose bottom offset `offsets[i + 1] > targetY`. */
function findStartIndex(offsets: Float64Array, count: number, targetY: number): number {
  if (count === 0 || targetY <= 0) return 0
  let lo = 0
  let hi = count - 1
  while (lo < hi) {
    const mid = (lo + hi) >>> 1
    if (offsets[mid + 1] <= targetY) lo = mid + 1
    else hi = mid
  }
  return lo
}

/** Last row index `i` whose top offset `offsets[i] < targetY`. */
function findEndIndex(offsets: Float64Array, count: number, targetY: number): number {
  if (count === 0) return 0
  if (targetY >= offsets[count]) return count - 1
  let lo = 0
  let hi = count - 1
  while (lo < hi) {
    const mid = (lo + hi + 1) >>> 1
    if (offsets[mid] < targetY) lo = mid
    else hi = mid - 1
  }
  return lo
}

interface MessageRowProps {
  msg: UiMessage
  outgoing: boolean
  isGroup: boolean
  senderName: string
  showDateDivider: boolean
  dateLabel: string
  groupedPrev: boolean
  groupedNext: boolean
  showMeta: boolean
  groupGap: boolean
  timeLabel: string
  isRetrying: boolean
  fetchAttachment: FetchAttachmentFn
  getCachedAttachmentUrl?: GetCachedAttachmentUrlFn
  retainAttachment?: RetainAttachmentFn
  onImageLoad: () => void
  onRetry: (msg: UiMessage) => Promise<void>
  onDiscardMessage: (msgId: string) => void
}

const MessageRow = memo(function MessageRow({
  msg,
  outgoing,
  isGroup,
  senderName,
  showDateDivider,
  dateLabel,
  groupedPrev,
  groupedNext,
  showMeta,
  groupGap,
  timeLabel,
  isRetrying,
  fetchAttachment,
  getCachedAttachmentUrl,
  retainAttachment,
  onImageLoad,
  onRetry,
  onDiscardMessage,
}: MessageRowProps) {
  const failed = msg.local_status === 'failed'
  const showSenderHeader = isGroup && !outgoing && !groupedPrev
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

  let rowClass = outgoing ? 'msg-row outgoing' : 'msg-row incoming'
  if (clusterClass) rowClass += ` ${clusterClass}`
  if (groupGap) rowClass += ' group-gap'
  if (groupedPrev) rowClass += ' grouped'
  if (msg.local_status === 'sending') rowClass += ' sending'
  if (failed) rowClass += ' failed'

  return (
    <Fragment>
      {showDateDivider && dateLabel && (
        <div className="date-divider" role="separator" aria-label={dateLabel}>
          <span>{dateLabel}</span>
        </div>
      )}
      <div className={rowClass}>
        {showSenderHeader && (
          <div className="msg-sender-header" aria-hidden="true">
            <UserAvatar username={senderName} size="xs" />
            <span className="msg-sender-name">{senderName}</span>
          </div>
        )}
        <div
          className={`msg-bubble${msg.attachment ? ' has-attachment' : ''}`}
          title={timeLabel}
        >
          <span className="sr-only">{outgoing ? 'You: ' : `${senderName}: `}</span>
          {msg.attachment && (
            <AttachmentImage
              attachment={msg.attachment}
              fetchAttachment={fetchAttachment}
              getCachedAttachmentUrl={getCachedAttachmentUrl}
              retainAttachment={retainAttachment}
              onImageLoad={onImageLoad}
            />
          )}
          {msg.body && <div className="msg-text">{msg.body}</div>}
          {!showMeta && timeLabel && <span className="sr-only"> ({timeLabel})</span>}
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
                  disabled={isRetrying}
                  onClick={() => void onRetry(msg)}
                >
                  {isRetrying ? 'Retrying…' : 'Retry'}
                </button>
                <button
                  type="button"
                  className="link-btn danger"
                  disabled={isRetrying}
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

interface MessageListProps {
  bottomAnchorKey: string
  meId: string
  isGroup: boolean
  peerName: string
  displayTitle: string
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
  onJumpToBottom: () => void
  onImageLoad: () => void
  onLoadOlderClick: () => Promise<void>
  onRefresh: () => Promise<void>
  fetchAttachment: FetchAttachmentFn
  getCachedAttachmentUrl?: GetCachedAttachmentUrlFn
  retainAttachment?: RetainAttachmentFn
  onRetry: (msg: UiMessage) => Promise<void>
  onDiscardMessage: (msgId: string) => void
}

interface VirtualWindowState {
  anchorKey: string
  start: number
  end: number
  atBottom: boolean
}

export const MessageList = memo(function MessageList({
  bottomAnchorKey,
  meId,
  isGroup,
  peerName,
  displayTitle,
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
  onJumpToBottom,
  onImageLoad,
  onLoadOlderClick,
  onRefresh,
  fetchAttachment,
  getCachedAttachmentUrl,
  retainAttachment,
  onRetry,
  onDiscardMessage,
}: MessageListProps) {
  const rows = useMemo<RowDescriptor[]>(() => {
    const len = messages.length
    if (len === 0) return []
    const calRef = makeCalendarReference()
    const parsed = new Array(len)
    for (let i = 0; i < len; i += 1) {
      parsed[i] = parseMessageTimestamp(messages[i].created_at)
    }

    const canGroup = (i: number, j: number): boolean => {
      const a = messages[i]
      const b = messages[j]
      if (a.sender_id !== b.sender_id) return false
      if (a.local_status === 'failed' || b.local_status === 'failed') return false
      const ta = parsed[i]
      const tb = parsed[j]
      if (!ta.valid || !tb.valid) return false
      if (ta.year !== tb.year || ta.month !== tb.month || ta.day !== tb.day) return false
      const delta = tb.ms - ta.ms
      return delta >= 0 && delta <= MESSAGE_GROUP_WINDOW_MS
    }

    const out: RowDescriptor[] = new Array(len)
    for (let i = 0; i < len; i += 1) {
      const msg = messages[i]
      const currTs = parsed[i]
      const prevTs = i > 0 ? parsed[i - 1] : null
      const showDateDivider =
        currTs.valid &&
        (!prevTs ||
          !prevTs.valid ||
          prevTs.year !== currTs.year ||
          prevTs.month !== currTs.month ||
          prevTs.day !== currTs.day)
      const dateLabel = showDateDivider ? formatDateDividerRef(msg.created_at, calRef) : ''
      const groupedPrev = i > 0 ? canGroup(i - 1, i) : false
      const groupedNext = i + 1 < len ? canGroup(i, i + 1) : false
      const showMeta =
        msg.local_status === 'sending' ||
        msg.local_status === 'failed' ||
        i + 1 === len ||
        !groupedNext
      const groupGap = !showDateDivider && i > 0 && !groupedPrev
      out[i] = {
        key: msg.client_msg_id ?? msg.id,
        msg,
        showDateDivider,
        dateLabel,
        groupedPrev,
        groupedNext,
        showMeta,
        groupGap,
        timeLabel: currTs.timeShort,
      }
    }
    return out
  }, [messages])

  const [widthBucket, setWidthBucket] = useState<number | null>(null)
  const [heightRev, setHeightRev] = useState(0)
  const [windowRange, setWindowRange] = useState<VirtualWindowState>({
    anchorKey: '',
    start: 0,
    end: 0,
    atBottom: true,
  })

  const virtualized = rows.length > VIRTUALIZE_THRESHOLD
  const isBottomAnchored =
    !virtualized || windowRange.anchorKey !== bottomAnchorKey || windowRange.atBottom

  // Compute rendered slice purely from state + props (zero ref reads during render).
  // Quantizing the bottom-anchored start index to 16-row strides keeps mounted DOM rows
  // bounded to 36–51 while avoiding unmount + spacer churn on 15 out of 16 live appends.
  let startIdx = 0
  let endIdx = rows.length - 1
  if (virtualized) {
    if (isBottomAnchored) {
      endIdx = rows.length - 1
      startIdx = Math.max(0, (rows.length - INITIAL_BOTTOM_WINDOW) & ~15)
    } else {
      startIdx = Math.max(0, Math.min(windowRange.start, rows.length - 1))
      endIdx = Math.max(startIdx, Math.min(windowRange.end, rows.length - 1))
    }
  }

  // Prefix-sum vertical layout table rebuilt whenever rows, viewport width, or measured
  // row heights change (zero per-row string allocations; MessageRow is memoized).
  const layout = useMemo(() => {
    void heightRev
    const len = rows.length
    if (!virtualized) {
      return { offsets: new Float64Array(0), totalHeight: 0 }
    }
    syncRowHeightCacheWidth(widthBucket)
    const containerWidthPx = widthBucket !== null ? widthBucket * 16 : 720
    const offsets = new Float64Array(len + 1)
    let acc = 0
    for (let i = 0; i < len; i += 1) {
      const r = rows[i]
      offsets[i] = acc
      const cached = getCachedRowHeight(r.key)
      if (cached !== undefined) {
        acc += cached
      } else {
        const outgoing = r.msg.sender_id === meId
        const showSenderHeader = isGroup && !outgoing && !r.groupedPrev
        acc += estimateRowHeight(r, showSenderHeader, containerWidthPx)
      }
    }
    offsets[len] = acc
    return { offsets, totalHeight: acc }
  }, [rows, virtualized, meId, isGroup, widthBucket, heightRev])

  const offsetsRef = useRef(layout.offsets)
  const rowCountRef = useRef(rows.length)
  const listStartRef = useRef<HTMLDivElement | null>(null)
  const scrollRafRef = useRef<number | null>(null)
  const itemObserverRef = useRef<ResizeObserver | null>(null)
  const mountedVItemsRef = useRef<Set<HTMLDivElement>>(new Set())
  const pendingPrependScrollTopRef = useRef<number | null>(null)
  const prevSnapshotRef = useRef<{
    anchorKey: string
    firstKey: string | null
    count: number
    scrollHeight: number
  }>({ anchorKey: '', firstKey: null, count: 0, scrollHeight: 0 })

  // Keep layout refs synchronized before paint so ResizeObserver and scroll handlers never read stale offsets.
  useLayoutEffect(() => {
    offsetsRef.current = layout.offsets
    rowCountRef.current = rows.length
  }, [layout.offsets, rows.length])

  // Track viewport width changes so cached row heights re-measure cleanly on resize/sidebar toggle.
  useEffect(() => {
    const el = scrollRef.current
    if (!el || typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver((entries) => {
      const w = entries[0]?.contentRect.width ?? el.clientWidth
      if (w > 0) {
        const nextBucket = Math.round(w / 16)
        setWidthBucket((prev) => (prev === nextBucket ? prev : nextBucket))
      }
    })
    ro.observe(el)
    return () => ro.disconnect()
  }, [scrollRef])

  // Single shared ResizeObserver records exact heights into the LRU cache and coalesces a
  // layout-offsets sync whenever any mounted row diverges from the stored prefix-sum table.
  useEffect(() => {
    if (typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver((entries) => {
      const scrollEl = scrollRef.current
      const listStartEl = listStartRef.current
      const offsets = offsetsRef.current
      const listOrigin = listStartEl ? listStartEl.offsetTop : 96
      const scrollTop = scrollEl ? scrollEl.scrollTop : 0
      const pinnedBottom = scrollEl
        ? scrollEl.scrollHeight - scrollEl.scrollTop - scrollEl.clientHeight < NEAR_BOTTOM_PX
        : true

      let deltaAboveViewport = 0
      let offsetsDiverged = false
      for (const entry of entries) {
        const target = entry.target as HTMLElement
        const vkey = target.dataset.vkey
        if (!vkey) continue
        const measured =
          entry.borderBoxSize && entry.borderBoxSize.length > 0
            ? entry.borderBoxSize[0].blockSize
            : target.offsetHeight
        if (!(measured > 0)) continue
        const vidx = Number(target.dataset.vidx)
        const storedOffsetHeight =
          Number.isFinite(vidx) && vidx >= 0 && vidx + 1 < offsets.length
            ? offsets[vidx + 1] - offsets[vidx]
            : undefined
        const prev = getCachedRowHeight(vkey)
        const cacheChanged = prev === undefined || Math.abs(measured - prev) >= 1
        const offsetChanged =
          storedOffsetHeight !== undefined && Math.abs(measured - storedOffsetHeight) >= 1
        if (!cacheChanged && !offsetChanged) continue

        const baseline = storedOffsetHeight ?? prev ?? measured
        setCachedRowHeight(vkey, measured)
        if (offsetChanged) {
          offsetsDiverged = true
        }
        if (!pinnedBottom && Number.isFinite(vidx) && vidx >= 0 && vidx < offsets.length) {
          const rowTop = listOrigin + offsets[vidx]
          if (rowTop < scrollTop && Math.abs(measured - baseline) >= 1) {
            deltaAboveViewport += measured - baseline
          }
        }
      }

      if (scrollEl && !pinnedBottom && deltaAboveViewport !== 0) {
        scrollEl.scrollTop = Math.max(0, scrollEl.scrollTop + deltaAboveViewport)
      }
      if (offsetsDiverged) {
        setHeightRev((r) => r + 1)
      }
    })
    itemObserverRef.current = ro
    // Observe every row that already mounted during layout commit before this effect ran.
    for (const node of mountedVItemsRef.current) {
      ro.observe(node)
    }
    return () => {
      ro.disconnect()
      itemObserverRef.current = null
    }
  }, [scrollRef])

  useEffect(() => {
    return () => {
      if (scrollRafRef.current !== null) {
        cancelAnimationFrame(scrollRafRef.current)
        scrollRafRef.current = null
      }
    }
  }, [bottomAnchorKey])

  // Synchronously handle older-message prepends (shifting virtualized indices + scrollTop
  // before paint with zero flash) and bottom-anchoring re-pins in a single ordered layout pass.
  useLayoutEffect(() => {
    const el = scrollRef.current
    const prev = prevSnapshotRef.current
    const firstKey = rows.length > 0 ? rows[0].key : null
    const sameVisit = prev.anchorKey === bottomAnchorKey
    let handledPrepend = false

    if (
      el &&
      sameVisit &&
      prev.firstKey !== null &&
      firstKey !== null &&
      firstKey !== prev.firstKey &&
      rows.length > prev.count
    ) {
      const shiftedIdx = rows.findIndex((r) => r.key === prev.firstKey)
      if (shiftedIdx > 0) {
        handledPrepend = true
        if (virtualized) {
          const deltaPx = layout.offsets[shiftedIdx]
          const nextScrollTop = Math.max(0, el.scrollTop + deltaPx)
          pendingPrependScrollTopRef.current = nextScrollTop
          el.scrollTop = nextScrollTop
          const listOrigin = listStartRef.current ? listStartRef.current.offsetTop : 96
          const relTop = nextScrollTop - listOrigin
          const nextStart = findStartIndex(layout.offsets, rows.length, relTop - OVERSCAN_PX)
          const nextEnd = findEndIndex(
            layout.offsets,
            rows.length,
            relTop + el.clientHeight + OVERSCAN_PX,
          )
          setWindowRange({
            anchorKey: bottomAnchorKey,
            start: nextStart,
            end: nextEnd,
            atBottom: false,
          })
        } else {
          const deltaPx = el.scrollHeight - prev.scrollHeight
          if (deltaPx > 0) {
            el.scrollTop = Math.max(0, el.scrollTop + deltaPx)
          }
        }
      }
    } else if (el && sameVisit && pendingPrependScrollTopRef.current !== null) {
      el.scrollTop = pendingPrependScrollTopRef.current
      pendingPrependScrollTopRef.current = null
      handledPrepend = true
    } else if (!sameVisit) {
      pendingPrependScrollTopRef.current = null
    }

    if (!handledPrepend && el && virtualized && isBottomAnchored) {
      el.scrollTop = el.scrollHeight
    }

    prevSnapshotRef.current = {
      anchorKey: bottomAnchorKey,
      firstKey,
      count: rows.length,
      scrollHeight: el?.scrollHeight ?? 0,
    }
  }, [bottomAnchorKey, isBottomAnchored, layout.offsets, rows, scrollRef, startIdx, endIdx, virtualized])

  // Track mounted virtualized rows in a Set ref so both initial mount and React 19 StrictMode
  // replays are always observed cleanly with O(1) cleanup on unmount.
  const handleVItemRef = useCallback((node: HTMLDivElement | null) => {
    if (!node) return
    mountedVItemsRef.current.add(node)
    itemObserverRef.current?.observe(node)
    return () => {
      mountedVItemsRef.current.delete(node)
      itemObserverRef.current?.unobserve(node)
    }
  }, [])

  const handleScrollCombined = useCallback(() => {
    onScroll()
    if (!virtualized) return
    if (scrollRafRef.current !== null) return
    scrollRafRef.current = requestAnimationFrame(() => {
      scrollRafRef.current = null
      const el = scrollRef.current
      const count = rowCountRef.current
      if (!el || count <= VIRTUALIZE_THRESHOLD) return
      const offsets = offsetsRef.current
      const listOrigin = listStartRef.current ? listStartRef.current.offsetTop : 96
      const relTop = el.scrollTop - listOrigin
      const nextStart = findStartIndex(offsets, count, relTop - OVERSCAN_PX)
      const nextEnd = findEndIndex(offsets, count, relTop + el.clientHeight + OVERSCAN_PX)
      const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < NEAR_BOTTOM_PX
      setWindowRange((prev) => {
        const wasBottomAnchored = prev.anchorKey !== bottomAnchorKey || prev.atBottom
        if (wasBottomAnchored && atBottom) return prev
        if (
          prev.anchorKey === bottomAnchorKey &&
          prev.start === nextStart &&
          prev.end === nextEnd &&
          prev.atBottom === atBottom
        ) {
          return prev
        }
        return { anchorKey: bottomAnchorKey, start: nextStart, end: nextEnd, atBottom }
      })
    })
  }, [bottomAnchorKey, onScroll, scrollRef, virtualized])

  const topSpacerPx = virtualized ? layout.offsets[startIdx] : 0
  const bottomSpacerPx = virtualized
    ? Math.max(0, layout.totalHeight - layout.offsets[endIdx + 1])
    : 0
  const visibleRows = virtualized ? rows.slice(startIdx, endIdx + 1) : rows

  return (
    <div className="messages-region">
      <div className="sr-only" aria-live="polite" aria-atomic="true">
        {liveAnnouncement}
      </div>

      <div
        className="messages-scroll"
        ref={scrollRef}
        onScroll={handleScrollCombined}
        role="region"
        aria-label={isGroup ? `Messages in ${peerName}` : `Messages with ${peerName}`}
        tabIndex={0}
      >
        <div className="messages-inner" data-total-messages={rows.length}>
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
          ) : virtualized ? (
            <Fragment>
              <div ref={listStartRef} style={{ height: topSpacerPx }} aria-hidden="true" />
              {visibleRows.map((r, offset) => {
                const idx = startIdx + offset
                return (
                  <div
                    key={r.key}
                    ref={handleVItemRef}
                    className="msg-vitem"
                    data-vkey={r.key}
                    data-vidx={idx}
                  >
                    <MessageRow
                      msg={r.msg}
                      outgoing={r.msg.sender_id === meId}
                      isGroup={isGroup}
                      senderName={usernameFor(r.msg.sender_id, usersById)}
                      showDateDivider={r.showDateDivider}
                      dateLabel={r.dateLabel}
                      groupedPrev={r.groupedPrev}
                      groupedNext={r.groupedNext}
                      showMeta={r.showMeta}
                      groupGap={r.groupGap}
                      timeLabel={r.timeLabel}
                      isRetrying={retryingId === r.msg.id}
                      fetchAttachment={fetchAttachment}
                      getCachedAttachmentUrl={getCachedAttachmentUrl}
                      retainAttachment={retainAttachment}
                      onImageLoad={onImageLoad}
                      onRetry={onRetry}
                      onDiscardMessage={onDiscardMessage}
                    />
                  </div>
                )
              })}
              {bottomSpacerPx > 0 && <div style={{ height: bottomSpacerPx }} aria-hidden="true" />}
            </Fragment>
          ) : (
            visibleRows.map((r) => (
              <MessageRow
                key={r.key}
                msg={r.msg}
                outgoing={r.msg.sender_id === meId}
                isGroup={isGroup}
                senderName={usernameFor(r.msg.sender_id, usersById)}
                showDateDivider={r.showDateDivider}
                dateLabel={r.dateLabel}
                groupedPrev={r.groupedPrev}
                groupedNext={r.groupedNext}
                showMeta={r.showMeta}
                groupGap={r.groupGap}
                timeLabel={r.timeLabel}
                isRetrying={retryingId === r.msg.id}
                fetchAttachment={fetchAttachment}
                getCachedAttachmentUrl={getCachedAttachmentUrl}
                retainAttachment={retainAttachment}
                onImageLoad={onImageLoad}
                onRetry={onRetry}
                onDiscardMessage={onDiscardMessage}
              />
            ))
          )}
        </div>
      </div>

      {showJump && (
        <button
          id="jump-to-new-btn"
          type="button"
          className="jump-new-btn"
          onClick={onJumpToBottom}
        >
          New messages ↓
        </button>
      )}
    </div>
  )
})
