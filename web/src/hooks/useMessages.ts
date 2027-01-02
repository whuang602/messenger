import { useCallback, useEffect, useRef, useState } from 'react'
import type { RefObject } from 'react'
import { ACCEPTED_IMAGE_TYPES } from '../components/chat/AttachmentImage'
import type { Message, UiMessage } from '../types'
import {
  capConversationMessages,
  formatUserError,
  generateClientMsgId,
  mergeMessages,
  peerIdFor,
  persistedSeqBounds,
  shouldLoadInitialHistoryPage,
} from '../utils'
import type { MessengerSocket } from '../ws'
import { omitKey } from './helpers'
import type { ConversationsController } from './useConversations'
import type { SessionController } from './useSession'

const PAGE_SIZE = 50
/** Max persisted messages retained in RAM for non-active conversations (newest page). */
const MAX_BACKGROUND_MESSAGES_PER_CONV = PAGE_SIZE
/** Max persisted messages retained automatically for live traffic in the active conversation. */
const MAX_ACTIVE_LIVE_MESSAGES_PER_CONV = 250
/** Hard ceiling for explicit "Load older messages" paging in memory. */
const MAX_EXPLICIT_HISTORY_MESSAGES_PER_CONV = 500
/** Max forward pages fetched while catching up before falling back to a clean reset. */
const MAX_CATCHUP_PAGES = 10
const ACK_TIMEOUT_MS = 15_000
const MAX_PENDING_DELIVERED = 500
/** Session-scoped LRU limits for immutable attachment blob URLs (revoked on logout/reset). */
const MAX_CACHED_ATTACHMENTS = 48
const MAX_CACHED_ATTACHMENT_BYTES = 64 * 1024 * 1024

interface CachedAttachmentEntry {
  blobUrl: string
  sha256: string | null
  contentType: string
  bytes: number
}

export interface UseMessagesOptions {
  session: SessionController
  convs: ConversationsController
  socketRef: RefObject<MessengerSocket | null>
}

export interface MessagesController {
  messagesByConv: Record<string, UiMessage[]>
  latestMessageByConv: Record<string, UiMessage>
  messagesByConvRef: RefObject<Record<string, UiMessage[]>>
  historyFloorByConv: Record<string, number>
  loadingHistoryByConv: Record<string, boolean>
  loadingOlderByConv: Record<string, boolean>
  historyErrorByConv: Record<string, string>
  isConversationUpToDate: (convId: string) => boolean
  markWsConnectedEpoch: () => void
  invalidateWsSyncedCache: () => void
  mergeIntoConversation: (convId: string, incoming: UiMessage[]) => void
  setLoadingHistory: (convId: string, loading: boolean) => void
  trimConversationMemory: (convId: string) => void
  markFailed: (clientMsgIds: Set<string>, error: string) => void
  clearAckTimer: (clientMsgId: string | undefined) => void
  failAllPendingAcks: (error: string) => void
  applyDeliveredReceipt: (convId: string, messageId: string, deliveredAt: string) => void
  syncConversation: (
    convId: string,
    token: string | null,
    opts?: { signal?: AbortSignal; markLoading?: boolean },
  ) => Promise<void>
  handleLoadOlder: () => Promise<void>
  handleSendMessage: (convId: string, body: string) => Promise<void>
  handleSendImage: (convId: string, file: File, caption: string) => Promise<void>
  getCachedAttachmentUrl: (attachmentId: string) => string | null
  retainAttachment: (attachmentId: string) => () => void
  handleFetchAttachment: (
    attachmentId: string,
    signal?: AbortSignal,
  ) => Promise<{ blobUrl: string; sha256: string | null; contentType: string }>
  handleRetryMessage: (msg: UiMessage) => Promise<void>
  handleDiscardMessage: (msgId: string) => void
  clearConversationMessages: (convId: string) => void
  resetMessages: () => void
}

function sameSidebarTail(a: UiMessage | undefined, b: UiMessage | undefined): boolean {
  if (a === b) return true
  if (!a || !b) return false
  return (
    a.id === b.id &&
    a.seq === b.seq &&
    a.body === b.body &&
    a.created_at === b.created_at &&
    a.attachment?.id === b.attachment?.id
  )
}

export function useMessages({
  session,
  convs,
  socketRef,
}: UseMessagesOptions): MessagesController {
  const { api, sessionKey, sessionRef, sessionEpochRef, sessionAbortRef, handleAuthError } =
    session
  const {
    selectedConvId,
    selectedConvRef,
    conversationsRef,
    isConversationVisible,
    markRead,
    recordPersistedMessage,
  } = convs

  const [messagesByConv, setMessagesByConv] = useState<Record<string, UiMessage[]>>({})
  const [latestMessageByConv, setLatestMessageByConv] = useState<Record<string, UiMessage>>({})
  /** Lowest seq the server confirmed has nothing older (from a `before_seq` page with `has_more: false`). */
  const [historyFloorByConv, setHistoryFloorByConv] = useState<Record<string, number>>({})
  const [loadingHistoryByConv, setLoadingHistoryByConv] = useState<Record<string, boolean>>({})
  const [loadingOlderByConv, setLoadingOlderByConv] = useState<Record<string, boolean>>({})
  const [historyErrorByConv, setHistoryErrorByConv] = useState<Record<string, string>>({})

  const messagesByConvRef = useRef<Record<string, UiMessage[]>>({})
  const historyErrorByConvRef = useRef<Record<string, string>>({})
  /** client_msg_id -> ack timeout for messages sent over WS and not yet acknowledged. */
  const pendingAcksRef = useRef<Map<string, ReturnType<typeof setTimeout>>>(new Map())
  /** message_id -> delivered_at for receipts that arrived before the message itself. */
  const pendingDeliveredRef = useRef<Map<string, string>>(new Map())
  /** Per-conversation sync ticket so only the newest overlapping sync clears the loading flag. */
  const historySyncTicketRef = useRef<Map<string, number>>(new Map())
  /** Conversations that have completed at least one initial newest-page history fetch. */
  const initialHistoryLoadedRef = useRef<Set<string>>(new Set())
  /** Active conversations where the user explicitly paged older history (preserved up to 500 on live WS traffic). */
  const explicitHistoryConvIdsRef = useRef<Set<string>>(new Set())
  /** Incremented on every WS `connected` frame so reconnects invalidate switch-skip freshness. */
  const wsEpochRef = useRef(0)
  /** Conversation id -> wsEpochRef value at which history was last synced without WS drops. */
  const syncedWsEpochByConvRef = useRef<Map<string, number>>(new Map())
  /** Session-scoped LRU cache for immutable attachment blob URLs. */
  const attachmentCacheRef = useRef<Map<string, CachedAttachmentEntry>>(new Map())
  const attachmentCacheBytesRef = useRef(0)
  const attachmentRefCountsRef = useRef<Map<string, number>>(new Map())
  const attachmentEvictScheduledRef = useRef(false)
  const attachmentInFlightRef = useRef<
    Map<string, Promise<{ blobUrl: string; sha256: string | null; contentType: string }>>
  >(new Map())

  useEffect(() => {
    messagesByConvRef.current = messagesByConv
  }, [messagesByConv])

  useEffect(() => {
    historyErrorByConvRef.current = historyErrorByConv
  }, [historyErrorByConv])

  const evictUnusedAttachments = useCallback(() => {
    const cache = attachmentCacheRef.current
    const refCounts = attachmentRefCountsRef.current
    if (
      cache.size <= MAX_CACHED_ATTACHMENTS &&
      attachmentCacheBytesRef.current <= MAX_CACHED_ATTACHMENT_BYTES
    ) {
      return
    }
    for (const [key, entry] of cache) {
      if (
        cache.size <= MAX_CACHED_ATTACHMENTS &&
        (cache.size <= 1 || attachmentCacheBytesRef.current <= MAX_CACHED_ATTACHMENT_BYTES)
      ) {
        break
      }
      if ((refCounts.get(key) ?? 0) > 0) continue
      cache.delete(key)
      attachmentCacheBytesRef.current = Math.max(0, attachmentCacheBytesRef.current - entry.bytes)
      URL.revokeObjectURL(entry.blobUrl)
    }
  }, [])

  // Defer LRU eviction until after all mounting/unmounting effects in the current React commit
  // settle so an unmounting image can never revoke a sibling image's cached blob URL mid-commit.
  const scheduleEvictUnusedAttachments = useCallback(() => {
    if (attachmentEvictScheduledRef.current) return
    attachmentEvictScheduledRef.current = true
    queueMicrotask(() => {
      attachmentEvictScheduledRef.current = false
      evictUnusedAttachments()
    })
  }, [evictUnusedAttachments])

  const retainAttachment = useCallback(
    (attachmentId: string): (() => void) => {
      const refCounts = attachmentRefCountsRef.current
      refCounts.set(attachmentId, (refCounts.get(attachmentId) ?? 0) + 1)
      const cache = attachmentCacheRef.current
      const hit = cache.get(attachmentId)
      if (hit) {
        cache.delete(attachmentId)
        cache.set(attachmentId, hit)
      }
      let released = false
      return () => {
        if (released) return
        released = true
        const next = (refCounts.get(attachmentId) ?? 0) - 1
        if (next > 0) {
          refCounts.set(attachmentId, next)
        } else {
          refCounts.delete(attachmentId)
          scheduleEvictUnusedAttachments()
        }
      }
    },
    [scheduleEvictUnusedAttachments],
  )

  const clearAttachmentCache = useCallback(() => {
    attachmentEvictScheduledRef.current = false
    for (const entry of attachmentCacheRef.current.values()) {
      URL.revokeObjectURL(entry.blobUrl)
    }
    attachmentCacheRef.current.clear()
    attachmentCacheBytesRef.current = 0
    attachmentRefCountsRef.current.clear()
    attachmentInFlightRef.current.clear()
  }, [])

  // Revoke any remaining cached blob URLs on unmount.
  useEffect(() => () => clearAttachmentCache(), [clearAttachmentCache])

  const syncLatestTail = useCallback((convId: string, tail: UiMessage | undefined) => {
    setLatestMessageByConv((prev) => {
      const existing = prev[convId]
      if (sameSidebarTail(existing, tail)) return prev
      if (!tail) return omitKey(prev, convId)
      return { ...prev, [convId]: tail }
    })
  }, [])

  const clearAckTimers = useCallback(() => {
    for (const timer of pendingAcksRef.current.values()) clearTimeout(timer)
    pendingAcksRef.current.clear()
  }, [])

  const clearAckTimer = useCallback((clientMsgId: string | undefined) => {
    if (!clientMsgId) return
    const timer = pendingAcksRef.current.get(clientMsgId)
    if (timer !== undefined) {
      clearTimeout(timer)
      pendingAcksRef.current.delete(clientMsgId)
    }
  }, [])

  /** Applies (and consumes) buffered `delivered` receipts to incoming messages. Call outside updaters. */
  const applyPendingDelivered = useCallback((incoming: UiMessage[]): UiMessage[] => {
    const pending = pendingDeliveredRef.current
    if (pending.size === 0) return incoming
    return incoming.map((m) => {
      const deliveredAt = pending.get(m.id)
      if (deliveredAt === undefined) return m
      pending.delete(m.id)
      return m.delivered_at ? m : { ...m, delivered_at: deliveredAt }
    })
  }, [])

  const mergeIntoConversation = useCallback(
    (convId: string, incoming: UiMessage[], opts?: { maxPersisted?: number }) => {
      if (incoming.length === 0) return
      const ready = applyPendingDelivered(incoming)
      const cap =
        opts?.maxPersisted ??
        (convId === selectedConvRef.current
          ? explicitHistoryConvIdsRef.current.has(convId)
            ? MAX_EXPLICIT_HISTORY_MESSAGES_PER_CONV
            : MAX_ACTIVE_LIVE_MESSAGES_PER_CONV
          : MAX_BACKGROUND_MESSAGES_PER_CONV)
      const preview = capConversationMessages(
        mergeMessages(messagesByConvRef.current[convId] ?? [], ready),
        cap,
      )
      messagesByConvRef.current = {
        ...messagesByConvRef.current,
        [convId]: preview.messages,
      }
      setMessagesByConv((prev) => {
        const capped = capConversationMessages(mergeMessages(prev[convId] ?? [], ready), cap)
        return {
          ...prev,
          [convId]: capped.messages,
        }
      })
      if (preview.trimmed) {
        setHistoryFloorByConv((prev) => omitKey(prev, convId))
      }
      const nextTail =
        preview.messages.length > 0 ? preview.messages[preview.messages.length - 1] : undefined
      syncLatestTail(convId, nextTail)
    },
    [applyPendingDelivered, selectedConvRef, syncLatestTail],
  )

  /** Trims a non-active conversation back to the newest page to keep memory tightly bounded. */
  const trimConversationMemory = useCallback((convId: string) => {
    explicitHistoryConvIdsRef.current.delete(convId)
    const existing = messagesByConvRef.current[convId]
    if (!existing) return
    const preview = capConversationMessages(existing, MAX_BACKGROUND_MESSAGES_PER_CONV)
    if (!preview.trimmed) return
    messagesByConvRef.current = {
      ...messagesByConvRef.current,
      [convId]: preview.messages,
    }
    setMessagesByConv((prev) => {
      const current = prev[convId]
      if (!current) return prev
      const capped = capConversationMessages(current, MAX_BACKGROUND_MESSAGES_PER_CONV)
      return capped.trimmed ? { ...prev, [convId]: capped.messages } : prev
    })
    setHistoryFloorByConv((prev) => omitKey(prev, convId))
  }, [])

  const setLoadingHistory = useCallback((convId: string, loading: boolean) => {
    setLoadingHistoryByConv((prev) => {
      if (loading) {
        return prev[convId] ? prev : { ...prev, [convId]: true }
      }
      return omitKey(prev, convId)
    })
  }, [])

  const setHistoryError = useCallback((convId: string, error: string | null) => {
    setHistoryErrorByConv((prev) => {
      if (error) {
        return prev[convId] === error ? prev : { ...prev, [convId]: error }
      }
      return omitKey(prev, convId)
    })
  }, [])

  const markWsConnectedEpoch = useCallback(() => {
    wsEpochRef.current += 1
  }, [])

  const invalidateWsSyncedCache = useCallback(() => {
    syncedWsEpochByConvRef.current.clear()
  }, [])

  /**
   * Returns true when `convId` already synced its history during the current continuous WebSocket
   * connection (which pushes new messages and delivery receipts in real time), has no error, and
   * covers `conv.last_seq`. Reconnects bump `wsEpochRef` so switching catches up automatically.
   */
  const isConversationUpToDate = useCallback(
    (convId: string): boolean => {
      if (!socketRef.current?.isOpen()) return false
      if (!initialHistoryLoadedRef.current.has(convId)) return false
      if (historyErrorByConvRef.current[convId]) return false
      const currentWsEpoch = wsEpochRef.current
      if (currentWsEpoch === 0 || syncedWsEpochByConvRef.current.get(convId) !== currentWsEpoch) {
        return false
      }
      const existing = messagesByConvRef.current[convId] ?? []
      const bounds = persistedSeqBounds(existing)
      const conv = conversationsRef.current.find((c) => c.id === convId)
      if (!bounds) {
        // An empty conversation that already completed its initial load with last_seq === 0 is up to date.
        return conv !== undefined && conv.last_seq === 0
      }
      if (conv && bounds.newest < conv.last_seq) return false
      return true
    },
    [conversationsRef, socketRef],
  )

  /** Records that nothing exists before `seq` when a backwards page reports `has_more: false`. */
  const recordBackwardPage = useCallback(
    (convId: string, page: Message[], hasMore: boolean, beforeSeq: number) => {
      if (hasMore) return
      const bounds = persistedSeqBounds(page)
      const floor = bounds ? bounds.oldest : beforeSeq
      setHistoryFloorByConv((prev) =>
        prev[convId] !== undefined && prev[convId] <= floor ? prev : { ...prev, [convId]: floor },
      )
    },
    [],
  )

  const markFailed = useCallback((clientMsgIds: Set<string>, error: string) => {
    if (clientMsgIds.size === 0) return
    setMessagesByConv((prev) => {
      let changed = false
      const next: Record<string, UiMessage[]> = {}
      for (const [cid, list] of Object.entries(prev)) {
        next[cid] = list.map((m) => {
          if (
            m.local_status === 'sending' &&
            m.client_msg_id !== undefined &&
            clientMsgIds.has(m.client_msg_id)
          ) {
            changed = true
            return { ...m, local_status: 'failed', local_error: error }
          }
          return m
        })
      }
      return changed ? next : prev
    })
  }, [])

  const failAllPendingAcks = useCallback(
    (error: string) => {
      const pending = new Set(pendingAcksRef.current.keys())
      clearAckTimers()
      markFailed(pending, error)
    },
    [clearAckTimers, markFailed],
  )

  const applyDeliveredReceipt = useCallback(
    (convId: string, messageId: string, deliveredAt: string) => {
      const list = messagesByConvRef.current[convId] ?? []
      if (!list.some((m) => m.id === messageId)) {
        // Receipt raced ahead of message_ack / REST: buffer it (bounded, oldest evicted).
        const pending = pendingDeliveredRef.current
        pending.delete(messageId)
        pending.set(messageId, deliveredAt)
        while (pending.size > MAX_PENDING_DELIVERED) {
          const oldest = pending.keys().next().value
          if (oldest === undefined) break
          pending.delete(oldest)
        }
      }
      // Also apply directly, in case the message is in state but not yet mirrored to the ref.
      setMessagesByConv((prev) => {
        const convList = prev[convId]
        if (!convList) return prev
        const idx = convList.findIndex((m) => m.id === messageId)
        if (idx === -1 || convList[idx].delivered_at === deliveredAt) return prev
        const nextList = convList.slice()
        nextList[idx] = { ...convList[idx], delivered_at: deliveredAt }
        return { ...prev, [convId]: nextList }
      })
    },
    [],
  )

  /** Replaces the persisted part of a conversation with its newest page (keeps optimistic rows). */
  const loadLatestPage = useCallback(
    async (
      convId: string,
      token: string | null,
      epoch: number,
      signal: AbortSignal,
      reset: boolean,
    ) => {
      const startWsEpoch = wsEpochRef.current
      const res = await api.listMessages(
        token,
        convId,
        { beforeSeq: Number.MAX_SAFE_INTEGER, limit: PAGE_SIZE },
        signal,
      )
      if (epoch !== sessionEpochRef.current || signal.aborted) return
      const ready = applyPendingDelivered(res.messages)
      const prevList = messagesByConvRef.current[convId] ?? []
      const nextBase = reset ? prevList.filter((m) => m.seq <= 0) : prevList
      const nextMerged = mergeMessages(nextBase, ready)
      messagesByConvRef.current = {
        ...messagesByConvRef.current,
        [convId]: nextMerged,
      }
      setMessagesByConv((prev) => {
        const base = reset ? (prev[convId] ?? []).filter((m) => m.seq <= 0) : (prev[convId] ?? [])
        return { ...prev, [convId]: mergeMessages(base, ready) }
      })
      syncLatestTail(convId, nextMerged.length > 0 ? nextMerged[nextMerged.length - 1] : undefined)
      if (reset) {
        setHistoryFloorByConv((prev) => omitKey(prev, convId))
      }
      recordBackwardPage(convId, res.messages, res.has_more, Number.MAX_SAFE_INTEGER)
      initialHistoryLoadedRef.current.add(convId)
      if (startWsEpoch > 0 && socketRef.current?.isOpen() && wsEpochRef.current === startWsEpoch) {
        syncedWsEpochByConvRef.current.set(convId, startWsEpoch)
      }
      const pageBounds = persistedSeqBounds(res.messages)
      if (pageBounds && isConversationVisible(convId)) {
        markRead(convId, pageBounds.newest)
      }
    },
    [
      api,
      applyPendingDelivered,
      isConversationVisible,
      markRead,
      recordBackwardPage,
      sessionEpochRef,
      socketRef,
      syncLatestTail,
    ],
  )

  /**
   * Brings a conversation up to date without ever leaving a hole:
   * - initial history page not loaded yet (even if offline WS frames arrived first) -> newest page;
   * - otherwise page forward with `after_seq` from the newest loaded seq (re-reading the window of
   *   recent undelivered outgoing messages so their receipts refresh), up to MAX_CATCHUP_PAGES;
   *   if still behind, reset cleanly to the newest page.
   */
  const syncConversation = useCallback(
    async (
      convId: string,
      token: string | null,
      opts: { signal?: AbortSignal; markLoading?: boolean } = {},
    ) => {
      const epoch = sessionEpochRef.current
      const sig = opts.signal ?? sessionAbortRef.current.signal
      const ticket = (historySyncTicketRef.current.get(convId) ?? 0) + 1
      historySyncTicketRef.current.set(convId, ticket)
      // Callers inside effects pre-set the flag from the triggering event handler instead.
      if (opts.markLoading !== false) setLoadingHistory(convId, true)
      try {
        const existing = messagesByConvRef.current[convId] ?? []
        const bounds = persistedSeqBounds(existing)
        if (
          !bounds ||
          shouldLoadInitialHistoryPage(existing, initialHistoryLoadedRef.current.has(convId))
        ) {
          await loadLatestPage(convId, token, epoch, sig, false)
        } else {
          const startWsEpoch = wsEpochRef.current
          const meId = sessionRef.current?.user.id
          const conv = conversationsRef.current.find((c) => c.id === convId)
          let afterSeq = bounds.newest
          if (conv?.kind !== 'group') {
            const windowStart = Math.max(0, bounds.newest - PAGE_SIZE)
            for (const m of existing) {
              if (
                m.seq > windowStart &&
                m.seq <= afterSeq &&
                m.sender_id === meId &&
                !m.delivered_at
              ) {
                afterSeq = m.seq - 1
              }
            }
          }

          const collected: Message[] = []
          let hasMore = true
          let pages = 0
          while (hasMore && pages < MAX_CATCHUP_PAGES) {
            const res = await api.listMessages(token, convId, { afterSeq, limit: PAGE_SIZE }, sig)
            if (epoch !== sessionEpochRef.current || sig.aborted) return
            pages += 1
            collected.push(...res.messages)
            hasMore = res.has_more
            const pageBounds = persistedSeqBounds(res.messages)
            if (!pageBounds) break
            afterSeq = pageBounds.newest
          }

          if (hasMore) {
            await loadLatestPage(convId, token, epoch, sig, true)
          } else {
            mergeIntoConversation(convId, collected)
            if (
              startWsEpoch > 0 &&
              socketRef.current?.isOpen() &&
              wsEpochRef.current === startWsEpoch
            ) {
              syncedWsEpochByConvRef.current.set(convId, startWsEpoch)
            }
            const newest = Math.max(bounds.newest, persistedSeqBounds(collected)?.newest ?? 0)
            if (newest > 0 && isConversationVisible(convId)) {
              markRead(convId, newest)
            }
          }
        }
        if (epoch !== sessionEpochRef.current || sig.aborted) return
        setHistoryError(convId, null)
      } catch (err) {
        if (handleAuthError(err, epoch) || sig.aborted) return
        setHistoryError(convId, formatUserError(err, 'Could not load messages.'))
      } finally {
        if (
          epoch === sessionEpochRef.current &&
          historySyncTicketRef.current.get(convId) === ticket
        ) {
          setLoadingHistory(convId, false)
        }
      }
    },
    [
      api,
      conversationsRef,
      handleAuthError,
      isConversationVisible,
      loadLatestPage,
      markRead,
      mergeIntoConversation,
      sessionAbortRef,
      sessionEpochRef,
      sessionRef,
      setHistoryError,
      setLoadingHistory,
      socketRef,
    ],
  )

  // Load / catch up the conversation whenever switching to it, skipping redundant HTTP
  // fetches when the conversation is already loaded and caught up over an open WebSocket.
  useEffect(() => {
    if (!sessionKey || !selectedConvId) return
    const controller = new AbortController()
    const token = sessionRef.current?.token ?? null
    let started = false
    // Loading flag is set by selectConversation() (the event that caused this effect); the
    // fetch itself only updates state asynchronously, after its first network round-trip.
    void Promise.resolve().then(() => {
      if (controller.signal.aborted) return
      if (isConversationUpToDate(selectedConvId)) {
        setLoadingHistory(selectedConvId, false)
        return
      }
      started = true
      return syncConversation(selectedConvId, token, {
        signal: controller.signal,
        markLoading: false,
      })
    })
    return () => {
      controller.abort()
      if (!started) {
        setLoadingHistory(selectedConvId, false)
      }
    }
  }, [
    isConversationUpToDate,
    selectedConvId,
    sessionKey,
    sessionRef,
    setLoadingHistory,
    syncConversation,
  ])

  // Clear all pending ack timers on unmount.
  useEffect(() => () => clearAckTimers(), [clearAckTimers])

  const handleLoadOlder = useCallback(async () => {
    const current = sessionRef.current
    const convId = selectedConvRef.current
    if (!current || !convId) return
    const epoch = sessionEpochRef.current
    const existing = messagesByConvRef.current[convId] ?? []
    const bounds = persistedSeqBounds(existing)
    if (!bounds || bounds.oldest <= 1) {
      if (bounds) recordBackwardPage(convId, [], false, bounds.oldest)
      return
    }
    let persistedCount = 0
    for (const m of existing) {
      if (m.seq > 0) persistedCount += 1
    }
    if (persistedCount >= MAX_EXPLICIT_HISTORY_MESSAGES_PER_CONV) {
      throw new Error(
        `Showing the latest ${MAX_EXPLICIT_HISTORY_MESSAGES_PER_CONV} messages in memory.`,
      )
    }
    setLoadingOlderByConv((prev) => ({ ...prev, [convId]: true }))
    try {
      const res = await api.listMessages(
        current.token,
        convId,
        { beforeSeq: bounds.oldest, limit: PAGE_SIZE },
        sessionAbortRef.current.signal,
      )
      if (epoch !== sessionEpochRef.current || selectedConvRef.current !== convId) return
      if (res.messages.length > 0) {
        explicitHistoryConvIdsRef.current.add(convId)
      }
      mergeIntoConversation(convId, res.messages, {
        maxPersisted: MAX_EXPLICIT_HISTORY_MESSAGES_PER_CONV,
      })
      recordBackwardPage(convId, res.messages, res.has_more, bounds.oldest)
    } catch (err) {
      if (handleAuthError(err, epoch)) return
      throw err
    } finally {
      if (epoch === sessionEpochRef.current) {
        setLoadingOlderByConv((prev) => omitKey(prev, convId))
      }
    }
  }, [
    api,
    handleAuthError,
    mergeIntoConversation,
    recordBackwardPage,
    selectedConvRef,
    sessionAbortRef,
    sessionEpochRef,
    sessionRef,
  ])

  /**
   * Sends `body` into `convId` with an optimistic row (replacing `replaceMsgId` when retrying).
   * Prefers the live WebSocket (15s ack timeout); falls back to HTTP POST when the socket is down.
   * Failures are surfaced on the row itself (Retry / Discard), so this never rejects for send errors.
   */
  const sendInConversation = useCallback(
    async (convId: string, body: string, replaceMsgId?: string) => {
      const current = sessionRef.current
      if (!current) return
      const conv = conversationsRef.current.find((c) => c.id === convId)
      if (!conv) return
      const epoch = sessionEpochRef.current

      // New client_msg_id per attempt: the server does not dedupe on it, and reusing one could
      // make a late ack of the original attempt collapse two persisted rows.
      const clientMsgId = generateClientMsgId()
      const tempId = `optimistic:${clientMsgId}`
      const optimistic: UiMessage = {
        id: tempId,
        conversation_id: conv.id,
        seq: 0,
        sender_id: current.user.id,
        recipient_id: conv.kind === 'direct' ? peerIdFor(conv, current.user.id) : null,
        content_type: 'text/plain',
        body,
        created_at: new Date().toISOString(),
        delivered_at: null,
        client_msg_id: clientMsgId,
        local_status: 'sending',
      }

      const prevList = messagesByConvRef.current[conv.id] ?? []
      const nextBase = replaceMsgId ? prevList.filter((m) => m.id !== replaceMsgId) : prevList
      const nextMerged = mergeMessages(nextBase, [optimistic])
      messagesByConvRef.current = {
        ...messagesByConvRef.current,
        [conv.id]: nextMerged,
      }
      setMessagesByConv((prev) => {
        const base = replaceMsgId
          ? (prev[conv.id] ?? []).filter((m) => m.id !== replaceMsgId)
          : (prev[conv.id] ?? [])
        return { ...prev, [conv.id]: mergeMessages(base, [optimistic]) }
      })
      syncLatestTail(conv.id, nextMerged.length > 0 ? nextMerged[nextMerged.length - 1] : undefined)

      const sentViaWs =
        socketRef.current?.sendMessage({
          client_msg_id: clientMsgId,
          conversation_id: conv.id,
          body,
        }) ?? false

      if (sentViaWs) {
        pendingAcksRef.current.set(
          clientMsgId,
          setTimeout(() => {
            pendingAcksRef.current.delete(clientMsgId)
            if (epoch !== sessionEpochRef.current) return
            markFailed(
              new Set([clientMsgId]),
              'No confirmation from the server. It may not have been sent.',
            )
          }, ACK_TIMEOUT_MS),
        )
        return
      }

      try {
        const persisted = await api.sendMessageHttp(
          current.token,
          { conversation_id: conv.id, body, client_msg_id: clientMsgId },
          sessionAbortRef.current.signal,
        )
        if (epoch !== sessionEpochRef.current) return
        mergeIntoConversation(conv.id, [{ ...persisted, client_msg_id: clientMsgId }])
        recordPersistedMessage(conv.id, persisted)
      } catch (err) {
        if (handleAuthError(err, epoch)) return
        markFailed(new Set([clientMsgId]), formatUserError(err, 'Send failed'))
      }
    },
    [
      api,
      conversationsRef,
      handleAuthError,
      markFailed,
      mergeIntoConversation,
      recordPersistedMessage,
      sessionAbortRef,
      sessionEpochRef,
      sessionRef,
      socketRef,
      syncLatestTail,
    ],
  )

  const handleSendMessage = useCallback(
    async (convId: string, body: string) => {
      if (!convId) return
      await sendInConversation(convId, body)
    },
    [sendInConversation],
  )

  const handleSendImage = useCallback(
    async (convId: string, file: File, caption: string) => {
      const current = sessionRef.current
      if (!current || !convId) return
      const epoch = sessionEpochRef.current
      try {
        const uploaded = await api.uploadImage(
          current.token,
          convId,
          file,
          sessionAbortRef.current.signal,
        )
        if (epoch !== sessionEpochRef.current) return

        const clientMsgId = generateClientMsgId()
        const persisted = await api.sendMessageHttp(
          current.token,
          {
            conversation_id: convId,
            body: caption,
            attachment_id: uploaded.id,
            client_msg_id: clientMsgId,
          },
          sessionAbortRef.current.signal,
        )
        if (epoch !== sessionEpochRef.current) return
        mergeIntoConversation(convId, [{ ...persisted, client_msg_id: clientMsgId }])
        recordPersistedMessage(convId, persisted)
      } catch (err) {
        handleAuthError(err, epoch)
        throw err
      }
    },
    [
      api,
      handleAuthError,
      mergeIntoConversation,
      recordPersistedMessage,
      sessionAbortRef,
      sessionEpochRef,
      sessionRef,
    ],
  )

  // Pure read-only lookup for render; LRU touching happens in `retainAttachment` / `handleFetchAttachment`.
  const getCachedAttachmentUrl = useCallback((attachmentId: string): string | null => {
    return attachmentCacheRef.current.get(attachmentId)?.blobUrl ?? null
  }, [])

  const handleFetchAttachment = useCallback(
    async (attachmentId: string) => {
      const cache = attachmentCacheRef.current
      const cached = cache.get(attachmentId)
      if (cached) {
        cache.delete(attachmentId)
        cache.set(attachmentId, cached)
        return {
          blobUrl: cached.blobUrl,
          sha256: cached.sha256,
          contentType: cached.contentType,
        }
      }

      const existingInFlight = attachmentInFlightRef.current.get(attachmentId)
      if (existingInFlight) {
        return existingInFlight
      }

      const current = sessionRef.current
      if (!current) throw new Error('Not signed in')
      const epoch = sessionEpochRef.current
      const sessionSignal = sessionAbortRef.current.signal

      let fetchPromise: Promise<{
        blobUrl: string
        sha256: string | null
        contentType: string
      }> | null = null
      fetchPromise = (async () => {
        try {
          const { blob, sha256, contentType } = await api.downloadAttachment(
            current.token,
            attachmentId,
            sessionSignal,
          )
          const validatedMime = contentType.split(';', 1)[0].trim().toLowerCase()
          if (!ACCEPTED_IMAGE_TYPES.has(validatedMime)) {
            return { blobUrl: '', sha256, contentType }
          }
          const safeBlob = new Blob([blob], { type: validatedMime })
          const blobUrl = URL.createObjectURL(safeBlob)
          if (epoch !== sessionEpochRef.current || sessionSignal.aborted) {
            URL.revokeObjectURL(blobUrl)
            throw new DOMException('Session changed', 'AbortError')
          }

          const existing = cache.get(attachmentId)
          if (existing) {
            URL.revokeObjectURL(blobUrl)
            cache.delete(attachmentId)
            cache.set(attachmentId, existing)
            return {
              blobUrl: existing.blobUrl,
              sha256: existing.sha256,
              contentType: existing.contentType,
            }
          }

          const bytes = safeBlob.size
          const entry: CachedAttachmentEntry = {
            blobUrl,
            sha256,
            contentType: validatedMime,
            bytes,
          }
          cache.set(attachmentId, entry)
          attachmentCacheBytesRef.current += bytes
          scheduleEvictUnusedAttachments()
          return { blobUrl, sha256, contentType: validatedMime }
        } catch (err) {
          handleAuthError(err, epoch)
          throw err
        } finally {
          if (attachmentInFlightRef.current.get(attachmentId) === fetchPromise) {
            attachmentInFlightRef.current.delete(attachmentId)
          }
        }
      })()

      attachmentInFlightRef.current.set(attachmentId, fetchPromise)
      return fetchPromise
    },
    [
      api,
      handleAuthError,
      scheduleEvictUnusedAttachments,
      sessionAbortRef,
      sessionEpochRef,
      sessionRef,
    ],
  )

  const handleRetryMessage = useCallback(
    async (msg: UiMessage) => {
      if (msg.local_status !== 'failed') return
      clearAckTimer(msg.client_msg_id)
      await sendInConversation(msg.conversation_id, msg.body, msg.id)
    },
    [clearAckTimer, sendInConversation],
  )

  const handleDiscardMessage = useCallback(
    (msgId: string) => {
      let targetConvId: string | null = null
      let nextFiltered: UiMessage[] | null = null
      for (const [cid, list] of Object.entries(messagesByConvRef.current)) {
        const target = list.find((m) => m.id === msgId)
        if (!target) continue
        clearAckTimer(target.client_msg_id)
        // Only local (unpersisted) rows can be discarded.
        if (target.seq > 0) return
        targetConvId = cid
        nextFiltered = list.filter((m) => m.id !== msgId)
        break
      }
      if (targetConvId && nextFiltered) {
        messagesByConvRef.current = {
          ...messagesByConvRef.current,
          [targetConvId]: nextFiltered,
        }
      }
      setMessagesByConv((prev) => {
        for (const [cid, list] of Object.entries(prev)) {
          const target = list.find((m) => m.id === msgId)
          if (!target) continue
          if (target.seq > 0) return prev
          return { ...prev, [cid]: list.filter((m) => m.id !== msgId) }
        }
        return prev
      })
      if (targetConvId && nextFiltered) {
        syncLatestTail(
          targetConvId,
          nextFiltered.length > 0 ? nextFiltered[nextFiltered.length - 1] : undefined,
        )
      }
    },
    [clearAckTimer, syncLatestTail],
  )

  const clearConversationMessages = useCallback(
    (convId: string) => {
      for (const m of messagesByConvRef.current[convId] ?? []) {
        if (m.client_msg_id) clearAckTimer(m.client_msg_id)
      }
      messagesByConvRef.current = omitKey(messagesByConvRef.current, convId)
      initialHistoryLoadedRef.current.delete(convId)
      explicitHistoryConvIdsRef.current.delete(convId)
      syncedWsEpochByConvRef.current.delete(convId)
      historySyncTicketRef.current.delete(convId)

      setMessagesByConv((prev) => omitKey(prev, convId))
      setLatestMessageByConv((prev) => omitKey(prev, convId))
      setHistoryFloorByConv((prev) => omitKey(prev, convId))
      setLoadingHistoryByConv((prev) => omitKey(prev, convId))
      setLoadingOlderByConv((prev) => omitKey(prev, convId))
      setHistoryErrorByConv((prev) => omitKey(prev, convId))
    },
    [clearAckTimer],
  )

  const resetMessages = useCallback(() => {
    clearAckTimers()
    clearAttachmentCache()
    pendingDeliveredRef.current.clear()
    historySyncTicketRef.current.clear()
    initialHistoryLoadedRef.current.clear()
    explicitHistoryConvIdsRef.current.clear()
    syncedWsEpochByConvRef.current.clear()
    wsEpochRef.current = 0
    messagesByConvRef.current = {}
    historyErrorByConvRef.current = {}
    setMessagesByConv({})
    setLatestMessageByConv({})
    setHistoryFloorByConv({})
    setLoadingHistoryByConv({})
    setLoadingOlderByConv({})
    setHistoryErrorByConv({})
  }, [clearAckTimers, clearAttachmentCache])

  return {
    messagesByConv,
    latestMessageByConv,
    messagesByConvRef,
    historyFloorByConv,
    loadingHistoryByConv,
    loadingOlderByConv,
    historyErrorByConv,
    isConversationUpToDate,
    markWsConnectedEpoch,
    invalidateWsSyncedCache,
    mergeIntoConversation,
    setLoadingHistory,
    trimConversationMemory,
    markFailed,
    clearAckTimer,
    failAllPendingAcks,
    applyDeliveredReceipt,
    syncConversation,
    handleLoadOlder,
    handleSendMessage,
    handleSendImage,
    getCachedAttachmentUrl,
    retainAttachment,
    handleFetchAttachment,
    handleRetryMessage,
    handleDiscardMessage,
    clearConversationMessages,
    resetMessages,
  }
}
