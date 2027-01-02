import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { RefObject } from 'react'
import type { Conversation, Message, UiMessage, User } from '../types'
import {
  groupNameFor,
  isGroupConversation,
  mergeRefreshedConversations,
  persistedSeqBounds,
  upsertConversation,
} from '../utils'
import type { MessengerSocket } from '../ws'
import { applyLatestMessage, omitKey } from './helpers'
import { useConversationActions } from './useConversationActions'
import type { MobileNavigationController } from './useMobileNavigation'
import type { SessionController } from './useSession'

export interface ConversationsMessagesBridge {
  getMessages: (convId: string) => UiMessage[]
  setLoadingHistory: (convId: string, loading: boolean) => void
  clearConversationMessages: (convId: string) => void
}

export interface UseConversationsOptions {
  session: SessionController
  nav: MobileNavigationController
  socketRef: RefObject<MessengerSocket | null>
  messagesBridgeRef: RefObject<ConversationsMessagesBridge>
  onAfterMembershipChangeRef?: RefObject<
    ((updated: Conversation, action: 'added' | 'removed', targetUserId?: string) => void) | null
  >
}

export interface ConversationsController {
  users: User[]
  usersById: Record<string, User>
  conversations: Conversation[]
  selectedConvId: string | null
  selectedConv: Conversation | null
  unreadByConv: Record<string, number>
  draftsByConv: Record<string, string>
  liveAnnouncement: string
  selectedConvRef: RefObject<string | null>
  conversationsRef: RefObject<Conversation[]>
  isConversationVisible: (convId: string) => boolean
  markRead: (convId: string, seq: number) => void
  markVisibleConversationRead: () => void
  clearLiveAnnouncement: () => void
  recordPersistedMessage: (
    convId: string,
    msg: Message,
    opts?: { refreshIfMissing?: boolean },
  ) => void
  handleIncomingMessageReceipt: (msg: Message) => void
  applyReadUpdated: (
    convId: string,
    lastReadSeq: number,
    currentUserId: string,
    token: string | null,
  ) => void
  applyConversationUpdated: (incoming: Conversation) => void
  applyConversationRemoved: (convId: string) => void
  applyEpochRotated: (convId: string, epoch: number) => void
  refreshDirectoryAndConversations: (token: string | null, signal?: AbortSignal) => Promise<boolean>
  handleRefreshDirectory: () => Promise<void>
  handleRefreshDirectoryOnly: () => Promise<void>
  handleSelectConversation: (convId: string) => void
  handleStartDirectChat: (peer: User) => Promise<void>
  handleCreateGroup: (
    name: string,
    memberIds: string[],
    shareHistoryWithNewMembers: boolean,
  ) => Promise<void>
  handleRenameGroup: (convId: string, name: string) => Promise<void>
  handleToggleShareHistory: (
    convId: string,
    shareHistoryWithNewMembers: boolean,
  ) => Promise<void>
  handleAddGroupMember: (convId: string, userId: string) => Promise<void>
  handleRemoveGroupMember: (convId: string, userId: string) => Promise<void>
  handleDraftChange: (convId: string, value: string) => void
  resetConversations: () => void
}

export function useConversations({
  session,
  nav,
  socketRef,
  messagesBridgeRef,
  onAfterMembershipChangeRef,
}: UseConversationsOptions): ConversationsController {
  const {
    api,
    session: activeSession,
    sessionRef,
    sessionEpochRef,
    sessionAbortRef,
    handleAuthError,
    updateSessionUser,
    showNotice,
  } = session
  const {
    isChatPaneVisible,
    openMobileChatForSelection,
    closeGroupModalForCreatedGroup,
    closeActiveConversationNavigation,
  } = nav

  const [users, setUsers] = useState<User[]>([])
  const [conversations, setConversations] = useState<Conversation[]>([])
  const [selectedConvId, setSelectedConvId] = useState<string | null>(null)
  const [unreadByConv, setUnreadByConv] = useState<Record<string, number>>({})
  const [draftsByConv, setDraftsByConv] = useState<Record<string, string>>({})
  const [liveAnnouncement, setLiveAnnouncement] = useState('')

  const selectedConvRef = useRef<string | null>(null)
  const conversationsRef = useRef<Conversation[]>([])
  const usersByIdRef = useRef<Record<string, User>>({})
  const announcementFlipRef = useRef(false)

  /** Monotonic generation bumped on every local DM/group mutation and WS conversation/message event. */
  const convMutationGenRef = useRef(0)
  /** Per-conversation latest mutation generation, used to prevent stale refreshes from clobbering state. */
  const convMutatedGenRef = useRef<Map<string, number>>(new Map())
  /** Per-conversation latest removal generation, used to prevent stale refreshes from resurrecting left/kicked groups. */
  const convRemovedGenRef = useRef<Map<string, number>>(new Map())

  const newConvRefreshRequestedRef = useRef<Set<string>>(new Set())
  /** Highest read-cursor seq already sent to or confirmed by the server per conversation. */
  const lastSentReadSeqRef = useRef<Map<string, number>>(new Map())
  /** Groups the current user intentionally left, so a trailing WS `conversation_removed` doesn't flash a removed error. */
  const selfLeftConvIdsRef = useRef<Set<string>>(new Set())
  const missingUsersRefreshInFlightRef = useRef(false)

  useEffect(() => {
    selectedConvRef.current = selectedConvId
  }, [selectedConvId])
  useEffect(() => {
    conversationsRef.current = conversations
  }, [conversations])

  const usersById = useMemo(() => {
    const map: Record<string, User> = {}
    for (const u of users) {
      map[u.id] = u
    }
    if (activeSession?.user) {
      map[activeSession.user.id] = activeSession.user
    }
    return map
  }, [users, activeSession])

  useEffect(() => {
    usersByIdRef.current = usersById
  }, [usersById])

  // Reflect total unread count in the browser tab title.
  const totalUnread = useMemo(
    () => Object.values(unreadByConv).reduce((sum, count) => sum + count, 0),
    [unreadByConv],
  )

  useEffect(() => {
    document.title = totalUnread > 0 ? `(${totalUnread}) Messenger` : 'Messenger'
    return () => {
      document.title = 'Messenger'
    }
  }, [totalUnread])

  const markConversationMutated = useCallback((convId: string) => {
    const nextGen = convMutationGenRef.current + 1
    convMutationGenRef.current = nextGen
    convMutatedGenRef.current.set(convId, nextGen)
    convRemovedGenRef.current.delete(convId)
  }, [])

  const markConversationRemoved = useCallback((convId: string) => {
    const nextGen = convMutationGenRef.current + 1
    convMutationGenRef.current = nextGen
    convRemovedGenRef.current.set(convId, nextGen)
    convMutatedGenRef.current.delete(convId)
  }, [])

  const isConversationVisible = useCallback(
    (convId: string): boolean => selectedConvRef.current === convId && isChatPaneVisible(),
    [isChatPaneVisible],
  )

  const markRead = useCallback(
    (convId: string, seq: number) => {
      if (seq <= 0) return
      const alreadySent = lastSentReadSeqRef.current.get(convId) ?? 0
      if (seq <= alreadySent) return
      const current = sessionRef.current
      if (!current) return

      lastSentReadSeqRef.current.set(convId, seq)
      if (socketRef.current?.sendMarkRead(convId, seq)) return

      const epoch = sessionEpochRef.current
      void api
        .markConversationRead(current.token, convId, seq, sessionAbortRef.current.signal)
        .catch((err: unknown) => {
          if (handleAuthError(err, epoch)) return
          // Allow a later attempt to retry if the network dropped.
          if (lastSentReadSeqRef.current.get(convId) === seq) {
            lastSentReadSeqRef.current.set(convId, alreadySent)
          }
        })
    },
    [api, handleAuthError, sessionAbortRef, sessionEpochRef, sessionRef, socketRef],
  )

  const markVisibleConversationRead = useCallback(() => {
    const convId = selectedConvRef.current
    if (!convId || !isConversationVisible(convId)) return
    setUnreadByConv((prev) => omitKey(prev, convId))
    const conv = conversationsRef.current.find((c) => c.id === convId)
    const loadedBounds = persistedSeqBounds(messagesBridgeRef.current.getMessages(convId))
    const maxKnownSeq = Math.max(conv?.last_seq ?? 0, loadedBounds?.newest ?? 0)
    if (maxKnownSeq > 0) {
      markRead(convId, maxKnownSeq)
    }
  }, [isConversationVisible, markRead, messagesBridgeRef])

  const clearLiveAnnouncement = useCallback(() => {
    setLiveAnnouncement('')
  }, [])

  /** Refreshes only the user directory (never touches conversations). */
  const refreshDirectoryOnly = useCallback(
    async (token: string | null, signal?: AbortSignal): Promise<boolean> => {
      const epoch = sessionEpochRef.current
      try {
        const sig = signal ?? sessionAbortRef.current.signal
        const allUsers = await api.listUsers(token, sig)
        if (epoch !== sessionEpochRef.current || signal?.aborted) return false
        setUsers(allUsers)
        return true
      } catch (err) {
        handleAuthError(err, epoch)
        return false
      }
    },
    [api, handleAuthError, sessionAbortRef, sessionEpochRef],
  )

  const refreshDirectoryAndConversations = useCallback(
    async (token: string | null, signal?: AbortSignal): Promise<boolean> => {
      const epoch = sessionEpochRef.current
      const snapshotGen = convMutationGenRef.current
      try {
        const sig = signal ?? sessionAbortRef.current.signal
        const [me, allUsers, convs] = await Promise.all([
          api.getMe(token, sig),
          api.listUsers(token, sig),
          api.listConversations(token, sig),
        ])
        if (epoch !== sessionEpochRef.current || signal?.aborted) return false
        updateSessionUser(me)
        setUsers(allUsers)

        const fetchedById = new Map(convs.map((c) => [c.id, c]))
        const mergedConvs = mergeRefreshedConversations(conversationsRef.current, convs, {
          snapshotGen,
          currentGen: convMutationGenRef.current,
          mutatedAtGen: convMutatedGenRef.current,
          removedAtGen: convRemovedGenRef.current,
        })
        conversationsRef.current = mergedConvs
        setConversations(mergedConvs)

        const unreadSnapshots = new Map<
          string,
          {
            visible: boolean
            mutatedAfterSnapshot: boolean
            serverUnread: number
            serverLastSeq: number
            sentReadSeq: number
          }
        >()
        for (const c of mergedConvs) {
          const serverConv = fetchedById.get(c.id)
          const serverRead = Math.max(c.last_read_seq ?? 0, serverConv?.last_read_seq ?? 0)
          const prevSent = lastSentReadSeqRef.current.get(c.id) ?? 0
          const effectiveSent = Math.max(prevSent, serverRead)
          if (effectiveSent > prevSent) {
            lastSentReadSeqRef.current.set(c.id, effectiveSent)
          }
          const visible = isConversationVisible(c.id)
          if (visible && c.last_seq > effectiveSent) {
            markRead(c.id, c.last_seq)
          }
          unreadSnapshots.set(c.id, {
            visible,
            mutatedAfterSnapshot: (convMutatedGenRef.current.get(c.id) ?? 0) > snapshotGen,
            serverUnread: serverConv?.unread_count ?? c.unread_count ?? 0,
            serverLastSeq: serverConv?.last_seq ?? c.last_seq,
            sentReadSeq: effectiveSent,
          })
        }

        setUnreadByConv((prev) => {
          const nextUnread: Record<string, number> = {}
          for (const [cid, info] of unreadSnapshots) {
            if (info.visible) continue
            if (info.mutatedAfterSnapshot) {
              const prevCount = prev[cid]
              if (prevCount !== undefined) {
                if (prevCount > 0) nextUnread[cid] = prevCount
              } else if (info.serverUnread > 0 && info.sentReadSeq < info.serverLastSeq) {
                nextUnread[cid] = info.serverUnread
              }
            } else if (info.serverUnread > 0) {
              nextUnread[cid] = info.serverUnread
            }
          }
          return nextUnread
        })
        return true
      } catch (err) {
        handleAuthError(err, epoch)
        return false
      }
    },
    [
      api,
      handleAuthError,
      isConversationVisible,
      markRead,
      sessionAbortRef,
      sessionEpochRef,
      updateSessionUser,
    ],
  )

  const requestNewConversationRefresh = useCallback(
    (convId: string, opts?: { allowExisting?: boolean }) => {
      const current = sessionRef.current
      if (!current) return
      if (!opts?.allowExisting && conversationsRef.current.some((c) => c.id === convId)) return
      if (newConvRefreshRequestedRef.current.has(convId)) return
      newConvRefreshRequestedRef.current.add(convId)
      void refreshDirectoryAndConversations(current.token).finally(() => {
        newConvRefreshRequestedRef.current.delete(convId)
      })
    },
    [refreshDirectoryAndConversations, sessionRef],
  )

  const refreshUsersIfMissing = useCallback(
    (memberIds: readonly string[]) => {
      const current = sessionRef.current
      if (!current || missingUsersRefreshInFlightRef.current) return
      const missing = memberIds.some((id) => !usersByIdRef.current[id])
      if (!missing) return
      const epoch = sessionEpochRef.current
      missingUsersRefreshInFlightRef.current = true
      void api
        .listUsers(current.token, sessionAbortRef.current.signal)
        .then((allUsers) => {
          if (epoch !== sessionEpochRef.current) return
          setUsers(allUsers)
        })
        .catch((err: unknown) => {
          handleAuthError(err, epoch)
        })
        .finally(() => {
          missingUsersRefreshInFlightRef.current = false
        })
    },
    [api, handleAuthError, sessionAbortRef, sessionEpochRef, sessionRef],
  )

  const recordPersistedMessage = useCallback(
    (convId: string, msg: Message, opts?: { refreshIfMissing?: boolean }) => {
      markConversationMutated(convId)
      if (!opts?.refreshIfMissing || conversationsRef.current.some((c) => c.id === convId)) {
        conversationsRef.current = applyLatestMessage(conversationsRef.current, msg)
        setConversations((prev) => applyLatestMessage(prev, msg))
      } else {
        // Newly created conversation from a peer — refresh list + users (outside any updater).
        requestNewConversationRefresh(convId)
      }
    },
    [markConversationMutated, requestNewConversationRefresh],
  )

  const handleIncomingMessageReceipt = useCallback(
    (msg: Message) => {
      const convId = msg.conversation_id
      if (isConversationVisible(convId)) {
        markRead(convId, msg.seq)
        const senderName = usersByIdRef.current[msg.sender_id]?.username ?? 'peer'
        announcementFlipRef.current = !announcementFlipRef.current
        const spokenBody =
          msg.content_type === 'application/x-e2ee-v1'
            ? 'New encrypted message'
            : msg.body
        setLiveAnnouncement(
          `New message from @${senderName}: ${spokenBody}${announcementFlipRef.current ? '' : '\u200B'}`,
        )
      } else {
        setUnreadByConv((prev) => ({
          ...prev,
          [convId]: (prev[convId] ?? 0) + 1,
        }))
      }
    },
    [isConversationVisible, markRead],
  )

  const removeConversationLocally = useCallback(
    (convId: string, noticeMessage?: string | null) => {
      markConversationRemoved(convId)
      conversationsRef.current = conversationsRef.current.filter((c) => c.id !== convId)
      lastSentReadSeqRef.current.delete(convId)
      messagesBridgeRef.current.clearConversationMessages(convId)

      setConversations((prev) => prev.filter((c) => c.id !== convId))
      setUnreadByConv((prev) => omitKey(prev, convId))
      setDraftsByConv((prev) => omitKey(prev, convId))

      if (selectedConvRef.current === convId) {
        selectedConvRef.current = null
        setSelectedConvId(null)
        setLiveAnnouncement('')
        closeActiveConversationNavigation()
      }

      if (noticeMessage) {
        showNotice(noticeMessage)
      }
    },
    [closeActiveConversationNavigation, markConversationRemoved, messagesBridgeRef, showNotice],
  )

  const applyReadUpdated = useCallback(
    (cid: string, lastReadSeq: number, currentUserId: string, token: string | null) => {
      const conv = conversationsRef.current.find((c) => c.id === cid)
      const prevSent = lastSentReadSeqRef.current.get(cid) ?? 0
      const effectiveReadSeq = Math.max(prevSent, conv?.last_read_seq ?? 0, lastReadSeq)
      lastSentReadSeqRef.current.set(cid, effectiveReadSeq)
      markConversationMutated(cid)
      conversationsRef.current = conversationsRef.current.map((c) =>
        c.id === cid ? { ...c, last_read_seq: Math.max(c.last_read_seq ?? 0, effectiveReadSeq) } : c,
      )
      setConversations((prev) =>
        prev.map((c) =>
          c.id === cid
            ? { ...c, last_read_seq: Math.max(c.last_read_seq ?? 0, effectiveReadSeq) }
            : c,
        ),
      )
      if (!conv || effectiveReadSeq >= conv.last_seq) {
        setUnreadByConv((prev) => omitKey(prev, cid))
      } else {
        const loaded = messagesBridgeRef.current.getMessages(cid)
        const bounds = persistedSeqBounds(loaded)
        if (bounds && bounds.oldest <= effectiveReadSeq + 1 && bounds.newest >= conv.last_seq) {
          const remaining = loaded.filter(
            (m) => m.seq > effectiveReadSeq && m.sender_id !== currentUserId,
          ).length
          setUnreadByConv((prev) =>
            remaining > 0 ? { ...prev, [cid]: remaining } : omitKey(prev, cid),
          )
        } else {
          void refreshDirectoryAndConversations(token)
        }
      }
    },
    [markConversationMutated, messagesBridgeRef, refreshDirectoryAndConversations],
  )

  const applyConversationUpdated = useCallback(
    (incoming: Conversation) => {
      selfLeftConvIdsRef.current.delete(incoming.id)
      const existed = conversationsRef.current.some((c) => c.id === incoming.id)
      markConversationMutated(incoming.id)
      conversationsRef.current = upsertConversation(conversationsRef.current, incoming)
      setConversations((prev) => upsertConversation(prev, incoming))
      if (!existed && (incoming.unread_count ?? 0) > 0 && !isConversationVisible(incoming.id)) {
        setUnreadByConv((prev) => ({
          ...prev,
          [incoming.id]: incoming.unread_count ?? 0,
        }))
      }
      if (!existed && incoming.last_seq > 0) {
        // Newly added to a group with prior history: fetch authoritative unread_count and last_message.
        requestNewConversationRefresh(incoming.id, { allowExisting: true })
      }
      refreshUsersIfMissing(incoming.members)
    },
    [
      isConversationVisible,
      markConversationMutated,
      refreshUsersIfMissing,
      requestNewConversationRefresh,
    ],
  )

  const applyConversationRemoved = useCallback(
    (cid: string) => {
      const wasSelfLeft = selfLeftConvIdsRef.current.delete(cid)
      const existing = conversationsRef.current.find((c) => c.id === cid)
      const wasActive = selectedConvRef.current === cid
      const label = existing
        ? isGroupConversation(existing)
          ? `"${groupNameFor(existing)}"`
          : 'that conversation'
        : 'that group'
      removeConversationLocally(
        cid,
        !wasSelfLeft && wasActive ? `You are no longer a member of ${label}.` : null,
      )
    },
    [removeConversationLocally],
  )

  const applyEpochRotated = useCallback(
    (cid: string, epoch: number) => {
      if (!Number.isInteger(epoch) || epoch <= 0) return
      markConversationMutated(cid)
      conversationsRef.current = conversationsRef.current.map((c) =>
        c.id === cid
          ? { ...c, current_e2ee_epoch: Math.max(c.current_e2ee_epoch ?? 0, epoch) }
          : c,
      )
      setConversations((prev) =>
        prev.map((c) =>
          c.id === cid
            ? { ...c, current_e2ee_epoch: Math.max(c.current_e2ee_epoch ?? 0, epoch) }
            : c,
        ),
      )
    },
    [markConversationMutated],
  )

  const handleRefreshDirectory = useCallback(async () => {
    const current = sessionRef.current
    if (!current) return
    await refreshDirectoryAndConversations(current.token)
  }, [refreshDirectoryAndConversations, sessionRef])

  const handleRefreshDirectoryOnly = useCallback(async () => {
    const current = sessionRef.current
    if (!current) return
    await refreshDirectoryOnly(current.token)
  }, [refreshDirectoryOnly, sessionRef])

  const selectConversation = useCallback(
    (convId: string) => {
      // The selection effect only re-runs (and later clears the flag) when the id actually changes.
      const changed = selectedConvRef.current !== convId
      openMobileChatForSelection(changed)
      selectedConvRef.current = convId
      if (changed) {
        messagesBridgeRef.current.setLoadingHistory(convId, true)
        setLiveAnnouncement('')
      }
      if (isConversationVisible(convId)) {
        setUnreadByConv((prev) => omitKey(prev, convId))
        const conv = conversationsRef.current.find((c) => c.id === convId)
        const loadedBounds = persistedSeqBounds(messagesBridgeRef.current.getMessages(convId))
        const maxKnownSeq = Math.max(conv?.last_seq ?? 0, loadedBounds?.newest ?? 0)
        if (maxKnownSeq > 0) {
          markRead(convId, maxKnownSeq)
        }
      }
      setSelectedConvId(convId)
    },
    [isConversationVisible, markRead, messagesBridgeRef, openMobileChatForSelection],
  )

  const {
    handleStartDirectChat,
    handleCreateGroup,
    handleRenameGroup,
    handleToggleShareHistory,
    handleAddGroupMember,
    handleRemoveGroupMember,
  } = useConversationActions({
    session,
    conversationsRef,
    selfLeftConvIdsRef,
    setConversations,
    markConversationMutated,
    refreshUsersIfMissing,
    removeConversationLocally,
    closeGroupModalForCreatedGroup,
    selectConversation,
    onAfterMembershipChangeRef,
  })

  const handleDraftChange = useCallback((convId: string, value: string) => {
    setDraftsByConv((prev) => {
      if (!value) return omitKey(prev, convId)
      if (prev[convId] === value) return prev
      return { ...prev, [convId]: value }
    })
  }, [])

  const resetConversations = useCallback(() => {
    newConvRefreshRequestedRef.current.clear()
    lastSentReadSeqRef.current.clear()
    selfLeftConvIdsRef.current.clear()
    convMutationGenRef.current = 0
    convMutatedGenRef.current.clear()
    convRemovedGenRef.current.clear()
    missingUsersRefreshInFlightRef.current = false
    selectedConvRef.current = null
    conversationsRef.current = []
    usersByIdRef.current = {}
    setUsers([])
    setConversations([])
    setSelectedConvId(null)
    setUnreadByConv({})
    setDraftsByConv({})
    setLiveAnnouncement('')
  }, [])

  const selectedConv = conversations.find((c) => c.id === selectedConvId) ?? null

  return {
    users,
    usersById,
    conversations,
    selectedConvId,
    selectedConv,
    unreadByConv,
    draftsByConv,
    liveAnnouncement,
    selectedConvRef,
    conversationsRef,
    isConversationVisible,
    markRead,
    markVisibleConversationRead,
    clearLiveAnnouncement,
    recordPersistedMessage,
    handleIncomingMessageReceipt,
    applyReadUpdated,
    applyConversationUpdated,
    applyConversationRemoved,
    applyEpochRotated,
    refreshDirectoryAndConversations,
    handleRefreshDirectory,
    handleRefreshDirectoryOnly,
    handleSelectConversation: selectConversation,
    handleStartDirectChat,
    handleCreateGroup,
    handleRenameGroup,
    handleToggleShareHistory,
    handleAddGroupMember,
    handleRemoveGroupMember,
    handleDraftChange,
    resetConversations,
  }
}
