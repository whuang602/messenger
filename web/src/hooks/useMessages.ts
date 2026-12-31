import { useCallback, useEffect, useRef, useState } from 'react'
import type { RefObject } from 'react'
import type { Message, UiMessage } from '../types'
import {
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
/** Max forward pages fetched while catching up before falling back to a clean reset. */
const MAX_CATCHUP_PAGES = 10
const ACK_TIMEOUT_MS = 15_000
const MAX_PENDING_DELIVERED = 500

export interface UseMessagesOptions {
  session: SessionController
  convs: ConversationsController
  socketRef: RefObject<MessengerSocket | null>
}

export interface MessagesController {
  messagesByConv: Record<string, UiMessage[]>
  messagesByConvRef: RefObject<Record<string, UiMessage[]>>
  historyFloorByConv: Record<string, number>
  loadingHistoryByConv: Record<string, boolean>
  loadingOlderByConv: Record<string, boolean>
  historyErrorByConv: Record<string, string>
  mergeIntoConversation: (convId: string, incoming: UiMessage[]) => void
  setLoadingHistory: (convId: string, loading: boolean) => void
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
  handleSendMessage: (body: string) => Promise<void>
  handleSendImage: (file: File, caption: string) => Promise<void>
  handleFetchAttachment: (
    attachmentId: string,
    signal?: AbortSignal,
  ) => Promise<{ blob: Blob; sha256: string | null; contentType: string }>
  handleRetryMessage: (msg: UiMessage) => Promise<void>
  handleDiscardMessage: (msgId: string) => void
  clearConversationMessages: (convId: string) => void
  resetMessages: () => void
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
  /** Lowest seq the server confirmed has nothing older (from a `before_seq` page with `has_more: false`). */
  const [historyFloorByConv, setHistoryFloorByConv] = useState<Record<string, number>>({})
  const [loadingHistoryByConv, setLoadingHistoryByConv] = useState<Record<string, boolean>>({})
  const [loadingOlderByConv, setLoadingOlderByConv] = useState<Record<string, boolean>>({})
  const [historyErrorByConv, setHistoryErrorByConv] = useState<Record<string, string>>({})

  const messagesByConvRef = useRef<Record<string, UiMessage[]>>({})
  /** client_msg_id -> ack timeout for messages sent over WS and not yet acknowledged. */
  const pendingAcksRef = useRef<Map<string, ReturnType<typeof setTimeout>>>(new Map())
  /** message_id -> delivered_at for receipts that arrived before the message itself. */
  const pendingDeliveredRef = useRef<Map<string, string>>(new Map())
  /** Per-conversation sync ticket so only the newest overlapping sync clears the loading flag. */
  const historySyncTicketRef = useRef<Map<string, number>>(new Map())
  /** Conversations that have completed at least one initial newest-page history fetch. */
  const initialHistoryLoadedRef = useRef<Set<string>>(new Set())

  useEffect(() => {
    messagesByConvRef.current = messagesByConv
  }, [messagesByConv])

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
    (convId: string, incoming: UiMessage[]) => {
      if (incoming.length === 0) return
      const ready = applyPendingDelivered(incoming)
      setMessagesByConv((prev) => ({
        ...prev,
        [convId]: mergeMessages(prev[convId] ?? [], ready),
      }))
    },
    [applyPendingDelivered],
  )

  const setLoadingHistory = useCallback((convId: string, loading: boolean) => {
    setLoadingHistoryByConv((prev) =>
      loading ? { ...prev, [convId]: true } : omitKey(prev, convId),
    )
  }, [])

  const setHistoryError = useCallback((convId: string, error: string | null) => {
    setHistoryErrorByConv((prev) => (error ? { ...prev, [convId]: error } : omitKey(prev, convId)))
  }, [])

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
        if (!convList || !convList.some((m) => m.id === messageId)) return prev
        return {
          ...prev,
          [convId]: convList.map((m) =>
            m.id === messageId ? { ...m, delivered_at: deliveredAt } : m,
          ),
        }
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
      const res = await api.listMessages(
        token,
        convId,
        { beforeSeq: Number.MAX_SAFE_INTEGER, limit: PAGE_SIZE },
        signal,
      )
      if (epoch !== sessionEpochRef.current || signal.aborted) return
      const ready = applyPendingDelivered(res.messages)
      setMessagesByConv((prev) => {
        const base = reset ? (prev[convId] ?? []).filter((m) => m.seq <= 0) : (prev[convId] ?? [])
        return { ...prev, [convId]: mergeMessages(base, ready) }
      })
      if (reset) {
        setHistoryFloorByConv((prev) => omitKey(prev, convId))
      }
      recordBackwardPage(convId, res.messages, res.has_more, Number.MAX_SAFE_INTEGER)
      initialHistoryLoadedRef.current.add(convId)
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
    ],
  )

  // Load / catch up the conversation whenever switching to it.
  useEffect(() => {
    if (!sessionKey || !selectedConvId) return
    const controller = new AbortController()
    const token = sessionRef.current?.token ?? null
    // Loading flag is set by selectConversation() (the event that caused this effect); the
    // fetch itself only updates state asynchronously, after its first network round-trip.
    void Promise.resolve().then(() => {
      if (controller.signal.aborted) return
      return syncConversation(selectedConvId, token, {
        signal: controller.signal,
        markLoading: false,
      })
    })
    return () => controller.abort()
  }, [selectedConvId, sessionKey, sessionRef, syncConversation])

  // Clear all pending ack timers on unmount.
  useEffect(() => () => clearAckTimers(), [clearAckTimers])

  const handleLoadOlder = useCallback(async () => {
    const current = sessionRef.current
    const convId = selectedConvRef.current
    if (!current || !convId) return
    const epoch = sessionEpochRef.current
    const bounds = persistedSeqBounds(messagesByConvRef.current[convId] ?? [])
    if (!bounds || bounds.oldest <= 1) {
      if (bounds) recordBackwardPage(convId, [], false, bounds.oldest)
      return
    }
    setLoadingOlderByConv((prev) => ({ ...prev, [convId]: true }))
    try {
      const res = await api.listMessages(
        current.token,
        convId,
        { beforeSeq: bounds.oldest, limit: PAGE_SIZE },
        sessionAbortRef.current.signal,
      )
      if (epoch !== sessionEpochRef.current) return
      mergeIntoConversation(convId, res.messages)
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

      setMessagesByConv((prev) => {
        const base = (prev[conv.id] ?? []).filter((m) => m.id !== replaceMsgId)
        return { ...prev, [conv.id]: mergeMessages(base, [optimistic]) }
      })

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
    ],
  )

  const handleSendMessage = useCallback(
    async (body: string) => {
      const convId = selectedConvRef.current
      if (!convId) return
      await sendInConversation(convId, body)
    },
    [selectedConvRef, sendInConversation],
  )

  const handleSendImage = useCallback(
    async (file: File, caption: string) => {
      const current = sessionRef.current
      const convId = selectedConvRef.current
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
      selectedConvRef,
      sessionAbortRef,
      sessionEpochRef,
      sessionRef,
    ],
  )

  const handleFetchAttachment = useCallback(
    async (attachmentId: string, signal?: AbortSignal) => {
      const current = sessionRef.current
      if (!current) throw new Error('Not signed in')
      const epoch = sessionEpochRef.current
      try {
        return await api.downloadAttachment(current.token, attachmentId, signal)
      } catch (err) {
        handleAuthError(err, epoch)
        throw err
      }
    },
    [api, handleAuthError, sessionEpochRef, sessionRef],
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
      for (const list of Object.values(messagesByConvRef.current)) {
        const target = list.find((m) => m.id === msgId)
        if (target) clearAckTimer(target.client_msg_id)
      }
      setMessagesByConv((prev) => {
        for (const [cid, list] of Object.entries(prev)) {
          const target = list.find((m) => m.id === msgId)
          if (!target) continue
          // Only local (unpersisted) rows can be discarded.
          if (target.seq > 0) return prev
          return { ...prev, [cid]: list.filter((m) => m.id !== msgId) }
        }
        return prev
      })
    },
    [clearAckTimer],
  )

  const clearConversationMessages = useCallback(
    (convId: string) => {
      for (const m of messagesByConvRef.current[convId] ?? []) {
        if (m.client_msg_id) clearAckTimer(m.client_msg_id)
      }
      messagesByConvRef.current = omitKey(messagesByConvRef.current, convId)
      initialHistoryLoadedRef.current.delete(convId)
      historySyncTicketRef.current.delete(convId)

      setMessagesByConv((prev) => omitKey(prev, convId))
      setHistoryFloorByConv((prev) => omitKey(prev, convId))
      setLoadingHistoryByConv((prev) => omitKey(prev, convId))
      setLoadingOlderByConv((prev) => omitKey(prev, convId))
      setHistoryErrorByConv((prev) => omitKey(prev, convId))
    },
    [clearAckTimer],
  )

  const resetMessages = useCallback(() => {
    clearAckTimers()
    pendingDeliveredRef.current.clear()
    historySyncTicketRef.current.clear()
    initialHistoryLoadedRef.current.clear()
    messagesByConvRef.current = {}
    setMessagesByConv({})
    setHistoryFloorByConv({})
    setLoadingHistoryByConv({})
    setLoadingOlderByConv({})
    setHistoryErrorByConv({})
  }, [clearAckTimers])

  return {
    messagesByConv,
    messagesByConvRef,
    historyFloorByConv,
    loadingHistoryByConv,
    loadingOlderByConv,
    historyErrorByConv,
    mergeIntoConversation,
    setLoadingHistory,
    markFailed,
    clearAckTimer,
    failAllPendingAcks,
    applyDeliveredReceipt,
    syncConversation,
    handleLoadOlder,
    handleSendMessage,
    handleSendImage,
    handleFetchAttachment,
    handleRetryMessage,
    handleDiscardMessage,
    clearConversationMessages,
    resetMessages,
  }
}
