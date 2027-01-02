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
import { E2EE_MESSAGE_CONTENT_TYPE, type E2eeAttachmentDescriptor } from '../e2ee/types'
import { omitKey } from './helpers'
import type { ConversationsController } from './useConversations'
import type { E2eeController } from './useE2ee'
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
  e2ee?: E2eeController
}

export interface EncryptedAttachmentContext {
  conversationId: string
  descriptor: E2eeAttachmentDescriptor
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
  confirmPendingPlaintextSend: () => Promise<void>
  handleFetchAttachment: (
    attachmentId: string,
    signal?: AbortSignal,
    e2eeContext?: EncryptedAttachmentContext,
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
  e2ee,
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
    applyEpochRotated,
  } = convs

  const e2eeStatus = e2ee?.status
  const e2eeRevision = e2ee?.revision ?? 0
  const e2eeFetchAndVerifyBundles = e2ee?.fetchAndVerifyBundles
  const e2eeSyncConversationEnvelopes = e2ee?.syncConversationEnvelopes
  const e2eeEnsureMessagesDecrypted = e2ee?.ensureMessagesDecrypted
  const e2eeDecryptDownloadedAttachment = e2ee?.decryptDownloadedAttachment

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
      if (e2eeEnsureMessagesDecrypted) {
        const conv = conversationsRef.current.find((c) => c.id === convId)
        void e2eeEnsureMessagesDecrypted(
          ready,
          conv ? { id: conv.id, members: conv.members } : undefined,
        )
      }
    },
    [applyPendingDelivered, conversationsRef, e2eeEnsureMessagesDecrypted],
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
      if (e2eeEnsureMessagesDecrypted) {
        const conv = conversationsRef.current.find((c) => c.id === convId)
        void e2eeEnsureMessagesDecrypted(
          ready,
          conv ? { id: conv.id, members: conv.members } : undefined,
        )
      }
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
      conversationsRef,
      e2eeEnsureMessagesDecrypted,
      isConversationVisible,
      markRead,
      recordBackwardPage,
      sessionEpochRef,
    ],
  )

  /**
   * Brings a conversation up to date without ever leaving a hole.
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
    void Promise.resolve().then(() => {
      if (controller.signal.aborted) return
      return syncConversation(selectedConvId, token, {
        signal: controller.signal,
        markLoading: false,
      })
    })
    return () => controller.abort()
  }, [selectedConvId, sessionKey, sessionRef, syncConversation])

  // Decouple network bundle/envelope sync from local re-decryption so bundle updates never loop.
  const selectedConvObj = selectedConvId
    ? convs.conversations.find((c) => c.id === selectedConvId)
    : undefined
  const selectedConvMembersKey = selectedConvObj
    ? [...selectedConvObj.members].sort().join(',')
    : ''
  const selectedConvEpoch = selectedConvObj?.current_e2ee_epoch ?? 0

  useEffect(() => {
    if (
      !selectedConvId ||
      e2eeStatus !== 'ready' ||
      !e2eeFetchAndVerifyBundles ||
      !e2eeSyncConversationEnvelopes ||
      !e2eeEnsureMessagesDecrypted
    ) {
      return
    }
    const conv = conversationsRef.current.find((c) => c.id === selectedConvId)
    if (!conv) return
    let cancelled = false
    void e2eeFetchAndVerifyBundles(conv.members)
      .then(() => {
        if (cancelled) return 0
        if (selectedConvEpoch > 0) {
          return e2eeSyncConversationEnvelopes(conv.id, conv.members)
        }
        return 0
      })
      .then(() => {
        if (cancelled) return
        const latest = messagesByConvRef.current[selectedConvId] ?? []
        if (latest.length > 0) {
          return e2eeEnsureMessagesDecrypted(latest, { id: conv.id, members: conv.members })
        }
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
  }, [
    conversationsRef,
    e2eeEnsureMessagesDecrypted,
    e2eeFetchAndVerifyBundles,
    e2eeStatus,
    e2eeSyncConversationEnvelopes,
    selectedConvEpoch,
    selectedConvId,
    selectedConvMembersKey,
  ])

  // Re-decrypt loaded messages locally whenever E2EE revision advances (e.g. unlock or new epoch key).
  useEffect(() => {
    if (!selectedConvId || !e2eeEnsureMessagesDecrypted) return
    const conv = conversationsRef.current.find((c) => c.id === selectedConvId)
    if (!conv) return
    const loaded = messagesByConvRef.current[selectedConvId] ?? []
    if (loaded.length > 0) {
      void e2eeEnsureMessagesDecrypted(loaded, { id: conv.id, members: conv.members })
    }
  }, [conversationsRef, e2eeEnsureMessagesDecrypted, e2eeRevision, selectedConvId])

  // Decrypt sidebar `last_message` previews whenever conversations or E2EE state update.
  useEffect(() => {
    if (!e2eeEnsureMessagesDecrypted) return
    const previews: Message[] = []
    for (const conv of convs.conversations) {
      if (conv.last_message && conv.last_message.content_type === E2EE_MESSAGE_CONTENT_TYPE) {
        previews.push(conv.last_message)
      }
    }
    if (previews.length > 0) {
      void e2eeEnsureMessagesDecrypted(previews)
    }
  }, [convs.conversations, e2eeEnsureMessagesDecrypted, e2eeRevision])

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
   * Checks whether `conv` should encrypt automatically, block on MitM/strict policy or
   * locked/failed E2EE state, or pause for explicit user confirmation before sending plaintext.
   */
  const resolveSendMode = useCallback(
    async (
      conv: { id: string; members: string[]; kind: 'direct' | 'group'; current_e2ee_epoch?: number },
      opts: { allowPlaintext?: boolean },
    ): Promise<'encrypt' | 'plaintext' | { promptPlaintext: string[] }> => {
      if (!e2ee) {
        return 'plaintext'
      }
      if (e2ee.status === 'loading') {
        throw new Error('Initializing end-to-end encryption — please wait a moment and try again.')
      }
      if (e2ee.status === 'needs_recovery') {
        throw new Error('Unlock your E2EE Recovery Key before sending messages.')
      }
      if (e2ee.status === 'device_revoked') {
        throw new Error(
          'This browser’s E2EE device key was revoked. Unlock with your Recovery Key before sending.',
        )
      }
      if (e2ee.status === 'error') {
        throw new Error(
          'Could not verify E2EE state with the server. Reload the page before sending.',
        )
      }
      if (e2ee.status === 'uninitialized' || e2ee.status === 'unsupported') {
        if ((conv.current_e2ee_epoch ?? 0) > 0) {
          throw new Error(
            'This conversation is end-to-end encrypted. Enable or unlock E2EE before sending.',
          )
        }
        return 'plaintext'
      }
      await e2ee.fetchAndVerifyBundles(conv.members)
      let fullConv = conversationsRef.current.find((c) => c.id === conv.id)
      if (!fullConv) {
        throw new Error('Conversation is no longer available.')
      }
      // If a member joined while bundles were being fetched, fetch their bundle too before
      // evaluating security state so an E2EE-enabled newcomer does not trigger a false block.
      const fetchedSet = new Set(conv.members)
      const addedMembers = fullConv.members.filter((m) => !fetchedSet.has(m))
      if (addedMembers.length > 0) {
        await e2ee.fetchAndVerifyBundles(addedMembers)
        fullConv = conversationsRef.current.find((c) => c.id === conv.id)
        if (!fullConv) {
          throw new Error('Conversation is no longer available.')
        }
      }
      const sec = e2ee.inspectConversationSecurity(fullConv)
      if (sec.kind === 'e2ee_not_ready') {
        throw new Error(
          'End-to-end encryption is not ready on this device (it may have been revoked or reset). Unlock or set up E2EE before sending.',
        )
      }
      if (sec.kind === 'downgrade_blocked') {
        throw new Error(
          'Security alarm: a previously verified contact no longer advertises an E2EE key. Sending is blocked to prevent a downgrade attack.',
        )
      }
      if (sec.kind === 'key_changed') {
        throw new Error(
          'Security alarm: a contact’s identity key changed. Open Encryption Info to verify out-of-band before sending.',
        )
      }
      if (sec.kind === 'unverified_strict_blocked') {
        throw new Error(
          'Strict Verified-Only mode is enabled: verify every participant’s Safety Number or QR code before sending.',
        )
      }
      if (sec.kind === 'unencrypted_peers') {
        if ((fullConv.current_e2ee_epoch ?? 0) > 0) {
          throw new Error(
            'This conversation is already end-to-end encrypted. Plaintext sending is blocked until every participant enables E2EE.',
          )
        }
        if (opts.allowPlaintext) {
          return 'plaintext'
        }
        return { promptPlaintext: sec.missingE2eeUserIds }
      }
      return 'encrypt'
    },
    [conversationsRef, e2ee],
  )

  /**
   * Sends `body` into `convId` with auto-E2EE when all participants have verified E2EE keys,
   * or pauses for explicit confirmation when peers lack E2EE.
   */
  const sendInConversation = useCallback(
    async (
      convId: string,
      body: string,
      replaceMsgId?: string,
      opts: { allowPlaintext?: boolean } = {},
    ) => {
      const current = sessionRef.current
      if (!current) return
      const initialConv = conversationsRef.current.find((c) => c.id === convId)
      if (!initialConv) return
      const epoch = sessionEpochRef.current

      let mode = await resolveSendMode(initialConv, opts)
      if (epoch !== sessionEpochRef.current) return
      // Re-read the latest conversation snapshot after `await` so concurrent WS membership
      // removals/additions or epoch advances are never missed before encrypting.
      let conv = conversationsRef.current.find((c) => c.id === convId)
      if (!conv) return
      if (
        conv.members.length !== initialConv.members.length ||
        conv.members.some((m, i) => m !== initialConv.members[i]) ||
        (conv.current_e2ee_epoch ?? 0) !== (initialConv.current_e2ee_epoch ?? 0)
      ) {
        mode = await resolveSendMode(conv, opts)
        if (epoch !== sessionEpochRef.current) return
        conv = conversationsRef.current.find((c) => c.id === convId)
        if (!conv) return
      }

      if (typeof mode === 'object') {
        e2ee?.setPendingPlaintext({
          convId,
          missingUserIds: mode.promptPlaintext,
          kind: 'text',
          body,
          replaceMsgId,
        })
        return
      }
      if (mode === 'plaintext' && (conv.current_e2ee_epoch ?? 0) > 0) {
        throw new Error('This conversation is now end-to-end encrypted. Please retry sending.')
      }

      let wireBody = body
      let contentType = 'text/plain'
      let optimisticE2ee: UiMessage['e2ee']

      if (mode === 'encrypt' && e2ee) {
        const enc = await e2ee.encryptOutgoingMessage(conv, body)
        if (epoch !== sessionEpochRef.current) return
        wireBody = enc.wireBody
        contentType = E2EE_MESSAGE_CONTENT_TYPE
        applyEpochRotated(conv.id, enc.epoch)
        optimisticE2ee = {
          status: 'decrypted',
          epoch: enc.epoch,
          senderDeviceId: enc.senderDeviceId,
          text: body,
          senderVerified: true,
        }
      }

      const clientMsgId = generateClientMsgId()
      const tempId = `optimistic:${clientMsgId}`
      const optimistic: UiMessage = {
        id: tempId,
        conversation_id: conv.id,
        seq: 0,
        sender_id: current.user.id,
        recipient_id: conv.kind === 'direct' ? peerIdFor(conv, current.user.id) : null,
        content_type: contentType,
        body: wireBody,
        e2ee: optimisticE2ee,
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
          body: wireBody,
          content_type: contentType === E2EE_MESSAGE_CONTENT_TYPE ? contentType : undefined,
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
          {
            conversation_id: conv.id,
            body: wireBody,
            content_type: contentType === E2EE_MESSAGE_CONTENT_TYPE ? contentType : undefined,
            client_msg_id: clientMsgId,
          },
          sessionAbortRef.current.signal,
        )
        if (epoch !== sessionEpochRef.current) return
        mergeIntoConversation(conv.id, [
          { ...persisted, client_msg_id: clientMsgId, e2ee: optimisticE2ee },
        ])
        recordPersistedMessage(conv.id, persisted)
      } catch (err) {
        if (handleAuthError(err, epoch)) return
        markFailed(new Set([clientMsgId]), formatUserError(err, 'Send failed'))
      }
    },
    [
      api,
      applyEpochRotated,
      conversationsRef,
      e2ee,
      handleAuthError,
      markFailed,
      mergeIntoConversation,
      recordPersistedMessage,
      resolveSendMode,
      sessionAbortRef,
      sessionEpochRef,
      sessionRef,
      socketRef,
    ],
  )

  const sendImageInConversation = useCallback(
    async (
      convId: string,
      file: File,
      caption: string,
      opts: { allowPlaintext?: boolean } = {},
    ) => {
      const current = sessionRef.current
      if (!current) return
      const initialConv = conversationsRef.current.find((c) => c.id === convId)
      if (!initialConv) return
      const epoch = sessionEpochRef.current

      try {
        let mode = await resolveSendMode(initialConv, opts)
        if (epoch !== sessionEpochRef.current) return
        let conv = conversationsRef.current.find((c) => c.id === convId)
        if (!conv) {
          throw new Error('Conversation is no longer available.')
        }
        if (
          conv.members.length !== initialConv.members.length ||
          conv.members.some((m, i) => m !== initialConv.members[i]) ||
          (conv.current_e2ee_epoch ?? 0) !== (initialConv.current_e2ee_epoch ?? 0)
        ) {
          mode = await resolveSendMode(conv, opts)
          if (epoch !== sessionEpochRef.current) return
          conv = conversationsRef.current.find((c) => c.id === convId)
          if (!conv) {
            throw new Error('Conversation is no longer available.')
          }
        }

        if (typeof mode === 'object') {
          e2ee?.setPendingPlaintext({
            convId,
            missingUserIds: mode.promptPlaintext,
            kind: 'image',
            body: caption,
            file,
          })
          return
        }
        if (mode === 'plaintext' && (conv.current_e2ee_epoch ?? 0) > 0) {
          throw new Error('This conversation is now end-to-end encrypted. Please retry sending.')
        }

        const clientMsgId = generateClientMsgId()
        if (mode === 'encrypt' && e2ee) {
          const { uploaded, descriptor } = await e2ee.encryptAndUploadAttachment(conv, file)
          if (epoch !== sessionEpochRef.current) return
          // Re-read conversation and re-validate E2EE policy AFTER multi-second blob upload
          // so any member removal or key-change alarm arriving mid-upload forces rotation/blocking.
          const postUploadConv = conversationsRef.current.find((c) => c.id === convId)
          if (!postUploadConv) {
            throw new Error('Conversation is no longer available.')
          }
          const postUploadMode = await resolveSendMode(postUploadConv, opts)
          if (epoch !== sessionEpochRef.current) return
          if (postUploadMode !== 'encrypt') {
            throw new Error('Conversation membership or security changed during upload; please retry.')
          }
          const finalConv = conversationsRef.current.find((c) => c.id === convId)
          if (!finalConv) {
            throw new Error('Conversation is no longer available.')
          }
          const enc = await e2ee.encryptOutgoingMessage(finalConv, caption, descriptor)
          if (epoch !== sessionEpochRef.current) return
          applyEpochRotated(finalConv.id, enc.epoch)

          const persisted = await api.sendMessageHttp(
            current.token,
            {
              conversation_id: convId,
              body: enc.wireBody,
              content_type: E2EE_MESSAGE_CONTENT_TYPE,
              attachment_id: uploaded.id,
              client_msg_id: clientMsgId,
            },
            sessionAbortRef.current.signal,
          )
          if (epoch !== sessionEpochRef.current) return
          const decryptedView: UiMessage['e2ee'] = {
            status: 'decrypted',
            epoch: enc.epoch,
            senderDeviceId: enc.senderDeviceId,
            text: caption,
            attachment: descriptor,
            senderVerified: true,
          }
          mergeIntoConversation(convId, [
            { ...persisted, client_msg_id: clientMsgId, e2ee: decryptedView },
          ])
          recordPersistedMessage(convId, persisted)
          return
        }

        const uploaded = await api.uploadImage(
          current.token,
          convId,
          file,
          sessionAbortRef.current.signal,
        )
        if (epoch !== sessionEpochRef.current) return
        const postPlainConv = conversationsRef.current.find((c) => c.id === convId)
        if (!postPlainConv) {
          throw new Error('Conversation is no longer available.')
        }
        if ((postPlainConv.current_e2ee_epoch ?? 0) > 0) {
          throw new Error('This conversation is now end-to-end encrypted. Please retry sending.')
        }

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
      applyEpochRotated,
      conversationsRef,
      e2ee,
      handleAuthError,
      mergeIntoConversation,
      recordPersistedMessage,
      resolveSendMode,
      sessionAbortRef,
      sessionEpochRef,
      sessionRef,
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
      const convId = selectedConvRef.current
      if (!convId) return
      await sendImageInConversation(convId, file, caption)
    },
    [selectedConvRef, sendImageInConversation],
  )

  const confirmPendingPlaintextSend = useCallback(async () => {
    const pending = e2ee?.pendingPlaintext
    if (!pending || !e2ee) return
    e2ee.dismissPendingPlaintext()
    if (pending.kind === 'image' && pending.file) {
      await sendImageInConversation(pending.convId, pending.file, pending.body, {
        allowPlaintext: true,
      })
    } else {
      await sendInConversation(pending.convId, pending.body, pending.replaceMsgId, {
        allowPlaintext: true,
      })
    }
  }, [e2ee, sendImageInConversation, sendInConversation])

  const handleFetchAttachment = useCallback(
    async (
      attachmentId: string,
      signal?: AbortSignal,
      e2eeContext?: EncryptedAttachmentContext,
    ) => {
      const current = sessionRef.current
      if (!current) throw new Error('Not signed in')
      const epoch = sessionEpochRef.current
      try {
        const downloaded = await api.downloadAttachment(current.token, attachmentId, signal)
        if (e2eeContext && e2eeDecryptDownloadedAttachment) {
          return await e2eeDecryptDownloadedAttachment(
            e2eeContext.conversationId,
            e2eeContext.descriptor,
            downloaded.blob,
            downloaded.sha256,
          )
        }
        return downloaded
      } catch (err) {
        handleAuthError(err, epoch)
        throw err
      }
    },
    [api, e2eeDecryptDownloadedAttachment, handleAuthError, sessionEpochRef, sessionRef],
  )

  const handleRetryMessage = useCallback(
    async (msg: UiMessage) => {
      if (msg.local_status !== 'failed') return
      clearAckTimer(msg.client_msg_id)
      let originalBody: string
      if (msg.content_type === E2EE_MESSAGE_CONTENT_TYPE) {
        if (msg.e2ee?.status !== 'decrypted') {
          throw new Error('Cannot resend an encrypted message until it is decrypted.')
        }
        originalBody = msg.e2ee.text
      } else {
        originalBody = msg.body
      }
      await sendInConversation(msg.conversation_id, originalBody, msg.id)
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
    confirmPendingPlaintextSend,
    handleFetchAttachment,
    handleRetryMessage,
    handleDiscardMessage,
    clearConversationMessages,
    resetMessages,
  }
}
