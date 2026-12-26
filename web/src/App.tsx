import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { ApiClientError, MessengerApi, isAbortError, normalizeBaseUrl } from './api'
import { AuthView } from './components/AuthView'
import { ChatPane } from './components/ChatPane'
import { ParityDrawer } from './components/ParityDrawer'
import { Sidebar } from './components/Sidebar'
import type {
  AuthResponse,
  Conversation,
  Message,
  ServerWsMessage,
  SocketStatus,
  UiMessage,
  User,
} from './types'
import {
  ADMIN_TOKEN_STORAGE_KEY,
  generateClientMsgId,
  hasOlderMessages,
  mergeMessages,
  peerIdFor,
  persistedSeqBounds,
  safeStorageGet,
  safeStorageRemove,
  safeStorageSet,
  shouldLoadInitialHistoryPage,
} from './utils'
import { MessengerSocket } from './ws'

const STORAGE_SERVER_URL = 'messenger.server_url'
const STORAGE_SESSION = 'messenger.session'

const PAGE_SIZE = 50
/** Max forward pages fetched while catching up before falling back to a clean reset. */
const MAX_CATCHUP_PAGES = 10
const ACK_TIMEOUT_MS = 15_000
const MAX_PENDING_DELIVERED = 500
const MAX_SEEN_MESSAGE_IDS = 2000
const VISIBILITY_RESYNC_MIN_INTERVAL_MS = 5_000
/** Matches the single-pane breakpoint in index.css. */
const MOBILE_LAYOUT_QUERY = '(max-width: 780px)'

interface SavedSession {
  token: string
  user: User
  /** Normalized server base URL this token was issued by; the token is never sent elsewhere. */
  serverUrl: string
}

type StorageKind = 'localStorage' | 'sessionStorage'

/** Resolves a Web Storage area; merely touching `window.localStorage` can throw in sandboxed contexts. */
function storageArea(kind: StorageKind): Storage | null {
  try {
    return window[kind]
  } catch {
    return null
  }
}

function storeGet(kind: StorageKind, key: string): string | null {
  const area = storageArea(kind)
  return area ? safeStorageGet(area, key) : null
}

function storeSet(kind: StorageKind, key: string, value: string): void {
  const area = storageArea(kind)
  if (area) safeStorageSet(area, key, value)
}

function storeRemove(kind: StorageKind, key: string): void {
  const area = storageArea(kind)
  if (area) safeStorageRemove(area, key)
}

function readStoredServerUrl(): string {
  return normalizeBaseUrl(storeGet('localStorage', STORAGE_SERVER_URL) ?? '')
}

function parseSession(raw: string | null): SavedSession | null {
  if (!raw) return null
  try {
    const parsed = JSON.parse(raw) as Partial<SavedSession> | null
    if (
      parsed &&
      typeof parsed.token === 'string' &&
      parsed.token &&
      parsed.user?.id &&
      typeof parsed.serverUrl === 'string'
    ) {
      return parsed as SavedSession
    }
  } catch {
    // Ignore corrupted storage
  }
  return null
}

/** Loads the saved session only if it was issued by `serverUrl`; otherwise discards it. */
function loadSavedSession(serverUrl: string): SavedSession | null {
  const raw = storeGet('localStorage', STORAGE_SESSION)
  const parsed = parseSession(raw)
  if (parsed && parsed.serverUrl === serverUrl) return parsed
  if (raw !== null) storeRemove('localStorage', STORAGE_SESSION)
  return null
}

function isMobileLayout(): boolean {
  return typeof window !== 'undefined' && typeof window.matchMedia === 'function'
    ? window.matchMedia(MOBILE_LAYOUT_QUERY).matches
    : false
}

function isUnauthorized(err: unknown): boolean {
  return err instanceof ApiClientError && err.status === 401
}

function errorMessage(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback
}

function omitKey<T>(record: Record<string, T>, key: string): Record<string, T> {
  if (!(key in record)) return record
  const next = { ...record }
  delete next[key]
  return next
}

function applyLatestMessage(list: Conversation[], msg: Message): Conversation[] {
  let changed = false
  const next = list.map((c) => {
    if (c.id !== msg.conversation_id) return c
    const nextSeq = Math.max(c.last_seq, msg.seq)
    const shouldReplaceLast =
      !c.last_message || msg.seq >= c.last_message.seq
    if (nextSeq === c.last_seq && !shouldReplaceLast) return c
    changed = true
    return {
      ...c,
      last_seq: nextSeq,
      last_message: shouldReplaceLast ? msg : c.last_message,
    }
  })
  return changed ? next : list
}

export function App() {
  const [initial] = useState(() => {
    const url = readStoredServerUrl()
    return { serverUrl: url, session: loadSavedSession(url) }
  })
  const [serverUrl, setServerUrl] = useState<string>(initial.serverUrl)
  const [session, setSession] = useState<SavedSession | null>(initial.session)
  const [socketStatus, setSocketStatus] = useState<SocketStatus>('disconnected')

  const [users, setUsers] = useState<User[]>([])
  const [conversations, setConversations] = useState<Conversation[]>([])
  const [selectedConvId, setSelectedConvId] = useState<string | null>(null)
  const [mobileChatOpen, setMobileChatOpen] = useState(false)

  const [messagesByConv, setMessagesByConv] = useState<Record<string, UiMessage[]>>({})
  /** Lowest seq the server confirmed has nothing older (from a `before_seq` page with `has_more: false`). */
  const [historyFloorByConv, setHistoryFloorByConv] = useState<Record<string, number>>({})
  const [unreadByConv, setUnreadByConv] = useState<Record<string, number>>({})
  const [draftsByConv, setDraftsByConv] = useState<Record<string, string>>({})
  const [liveAnnouncement, setLiveAnnouncement] = useState('')
  const [loadingHistoryByConv, setLoadingHistoryByConv] = useState<Record<string, boolean>>({})
  const [loadingOlderByConv, setLoadingOlderByConv] = useState<Record<string, boolean>>({})
  const [historyErrorByConv, setHistoryErrorByConv] = useState<Record<string, string>>({})
  const [parityOpen, setParityOpen] = useState(false)

  const socketRef = useRef<MessengerSocket | null>(null)
  const sidebarSearchRef = useRef<HTMLInputElement | null>(null)

  // Synchronously-maintained mirrors of state, read from async callbacks and WS handlers.
  const sessionRef = useRef<SavedSession | null>(initial.session)
  const serverUrlRef = useRef<string>(initial.serverUrl)
  const selectedConvRef = useRef<string | null>(null)
  const mobileChatOpenRef = useRef(false)
  const parityOpenRef = useRef(false)
  const conversationsRef = useRef<Conversation[]>([])
  const messagesByConvRef = useRef<Record<string, UiMessage[]>>({})
  const usersByIdRef = useRef<Record<string, User>>({})
  const pushedChatHistoryRef = useRef(false)
  const pushedParityHistoryRef = useRef(false)
  const ignoringProgrammaticPopRef = useRef(0)
  const announcementFlipRef = useRef(false)

  /** Bumped on every login / logout / session switch; async results from older epochs are dropped. */
  const sessionEpochRef = useRef(0)
  /** Aborted on every epoch change so in-flight requests of a previous session are cancelled. */
  const sessionAbortRef = useRef<AbortController>(new AbortController())

  const hasConnectedOnceRef = useRef(false)
  /** True when the mount-time directory fetch failed, so the first WS connect must refetch. */
  const initialLoadFailedRef = useRef(false)
  /** client_msg_id -> ack timeout for messages sent over WS and not yet acknowledged. */
  const pendingAcksRef = useRef<Map<string, ReturnType<typeof setTimeout>>>(new Map())
  /** message_id -> delivered_at for receipts that arrived before the message itself. */
  const pendingDeliveredRef = useRef<Map<string, string>>(new Map())
  /** Recently seen incoming WS message ids, for unread de-duplication before state commits. */
  const seenMessageIdsRef = useRef<Set<string>>(new Set())
  const newConvRefreshRequestedRef = useRef<Set<string>>(new Set())
  /** Highest read-cursor seq already sent to or confirmed by the server per conversation. */
  const lastSentReadSeqRef = useRef<Map<string, number>>(new Map())
  const probeInFlightRef = useRef(false)
  const lastResyncAtRef = useRef(0)
  /** Per-conversation sync ticket so only the newest overlapping sync clears the loading flag. */
  const historySyncTicketRef = useRef<Map<string, number>>(new Map())
  /** Conversations that have completed at least one initial newest-page history fetch. */
  const initialHistoryLoadedRef = useRef<Set<string>>(new Set())

  const sessionToken = session?.token ?? null

  useEffect(() => {
    sessionRef.current = session
  }, [session])
  useEffect(() => {
    serverUrlRef.current = serverUrl
  }, [serverUrl])
  useEffect(() => {
    selectedConvRef.current = selectedConvId
  }, [selectedConvId])
  useEffect(() => {
    mobileChatOpenRef.current = mobileChatOpen
  }, [mobileChatOpen])
  useEffect(() => {
    parityOpenRef.current = parityOpen
  }, [parityOpen])
  useEffect(() => {
    conversationsRef.current = conversations
  }, [conversations])
  useEffect(() => {
    messagesByConvRef.current = messagesByConv
  }, [messagesByConv])

  const api = useMemo(() => new MessengerApi(serverUrl), [serverUrl])

  const usersById = useMemo(() => {
    const map: Record<string, User> = {}
    for (const u of users) {
      map[u.id] = u
    }
    if (session?.user) {
      map[session.user.id] = session.user
    }
    return map
  }, [users, session])

  useEffect(() => {
    usersByIdRef.current = usersById
  }, [usersById])

  // ---------------------------------------------------------------------------
  // Session lifecycle
  // ---------------------------------------------------------------------------

  /** Starts a new session epoch: cancels all in-flight work of the previous one. */
  const beginEpoch = useCallback(() => {
    sessionEpochRef.current += 1
    sessionAbortRef.current.abort()
    sessionAbortRef.current = new AbortController()
  }, [])

  const clearAckTimers = useCallback(() => {
    for (const timer of pendingAcksRef.current.values()) clearTimeout(timer)
    pendingAcksRef.current.clear()
  }, [])

  /** Resets all per-session UI state (not storage, not `session`). */
  const resetSessionState = useCallback(() => {
    clearAckTimers()
    pendingDeliveredRef.current.clear()
    seenMessageIdsRef.current.clear()
    newConvRefreshRequestedRef.current.clear()
    historySyncTicketRef.current.clear()
    initialHistoryLoadedRef.current.clear()
    lastSentReadSeqRef.current.clear()
    hasConnectedOnceRef.current = false
    selectedConvRef.current = null
    mobileChatOpenRef.current = false
    parityOpenRef.current = false
    pushedChatHistoryRef.current = false
    pushedParityHistoryRef.current = false
    ignoringProgrammaticPopRef.current = 0
    conversationsRef.current = []
    messagesByConvRef.current = {}
    usersByIdRef.current = {}
    try {
      window.history.replaceState(null, '')
    } catch {
      // Ignore restricted history API
    }
    setUsers([])
    setConversations([])
    setSelectedConvId(null)
    setMobileChatOpen(false)
    setMessagesByConv({})
    setHistoryFloorByConv({})
    setUnreadByConv({})
    setDraftsByConv({})
    setLiveAnnouncement('')
    setLoadingHistoryByConv({})
    setLoadingOlderByConv({})
    setHistoryErrorByConv({})
    setParityOpen(false)
    setSocketStatus('disconnected')
  }, [clearAckTimers])

  /**
   * Signs out locally. `removeStored: false` is used when another tab already changed storage,
   * so we never delete a session that tab just wrote.
   */
  const clearSession = useCallback(
    (opts: { reason?: string; removeStored?: boolean } = {}) => {
      beginEpoch()
      socketRef.current?.close(opts.reason ?? 'session_cleared')
      socketRef.current = null
      if (opts.removeStored !== false) {
        storeRemove('localStorage', STORAGE_SESSION)
      }
      storeRemove('sessionStorage', ADMIN_TOKEN_STORAGE_KEY)
      sessionRef.current = null
      resetSessionState()
      setSession(null)
    },
    [beginEpoch, resetSessionState],
  )

  /** Switches to a (different) authenticated session, discarding all previous-session state. */
  const adoptSession = useCallback(
    (next: SavedSession) => {
      beginEpoch()
      socketRef.current?.close('session_changed')
      socketRef.current = null
      storeRemove('sessionStorage', ADMIN_TOKEN_STORAGE_KEY)
      sessionRef.current = next
      resetSessionState()
      setSession(next)
    },
    [beginEpoch, resetSessionState],
  )

  /**
   * Common error handling for authenticated calls made in `epoch`.
   * Returns true when the error was fully handled (stale epoch, abort, or 401 -> signed out).
   */
  const handleAuthError = useCallback(
    (err: unknown, epoch: number): boolean => {
      if (epoch !== sessionEpochRef.current) return true
      if (isAbortError(err)) return true
      if (isUnauthorized(err)) {
        clearSession({ reason: 'session_invalid' })
        return true
      }
      return false
    },
    [clearSession],
  )

  const handleServerUrlChange = useCallback(
    (url: string) => {
      const normalized = normalizeBaseUrl(url)
      serverUrlRef.current = normalized
      setServerUrl(normalized)
      storeSet('localStorage', STORAGE_SERVER_URL, normalized)
      // Never let an admin token (or session) issued by one server follow us to another.
      storeRemove('sessionStorage', ADMIN_TOKEN_STORAGE_KEY)
      const storedSession = parseSession(storeGet('localStorage', STORAGE_SESSION))
      if (storedSession && storedSession.serverUrl !== normalized) {
        storeRemove('localStorage', STORAGE_SESSION)
      }
      const current = sessionRef.current
      if (current && current.serverUrl !== normalized) {
        clearSession({ reason: 'server_changed' })
      }
    },
    [clearSession],
  )

  const handleAuthenticated = useCallback(
    (auth: AuthResponse, requestUrl: string) => {
      if (requestUrl !== serverUrlRef.current) return
      const saved: SavedSession = {
        token: auth.token,
        user: auth.user,
        serverUrl: requestUrl,
      }
      storeSet('localStorage', STORAGE_SESSION, JSON.stringify(saved))
      adoptSession(saved)
    },
    [adoptSession],
  )

  // Cross-tab sync: logout, login-as-someone-else and server URL changes in other tabs.
  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.storageArea !== null && e.storageArea !== storageArea('localStorage')) return

      if (e.key === null) {
        // localStorage.clear() in another tab.
        if (sessionRef.current) clearSession({ reason: 'storage_cleared', removeStored: false })
        return
      }

      if (e.key === STORAGE_SERVER_URL) {
        const nextUrl = normalizeBaseUrl(e.newValue ?? '')
        if (nextUrl === serverUrlRef.current) return
        serverUrlRef.current = nextUrl
        setServerUrl(nextUrl)
        storeRemove('sessionStorage', ADMIN_TOKEN_STORAGE_KEY)
        const storedSession = parseSession(storeGet('localStorage', STORAGE_SESSION))
        if (storedSession && storedSession.serverUrl !== nextUrl) {
          storeRemove('localStorage', STORAGE_SESSION)
        }
        const current = sessionRef.current
        if (current && current.serverUrl !== nextUrl) {
          clearSession({ reason: 'server_changed', removeStored: false })
        }
        return
      }

      if (e.key === STORAGE_SESSION) {
        const next = parseSession(e.newValue)
        const current = sessionRef.current
        if (!next || next.serverUrl !== serverUrlRef.current) {
          if (current) clearSession({ reason: 'remote_logout', removeStored: false })
          return
        }
        if (current?.token === next.token) return
        adoptSession(next)
      }
    }
    window.addEventListener('storage', onStorage)
    return () => window.removeEventListener('storage', onStorage)
  }, [adoptSession, clearSession])

  // ---------------------------------------------------------------------------
  // Message bookkeeping helpers
  // ---------------------------------------------------------------------------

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
    setHistoryErrorByConv((prev) =>
      error ? { ...prev, [convId]: error } : omitKey(prev, convId),
    )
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

  const clearAckTimer = useCallback((clientMsgId: string | undefined) => {
    if (!clientMsgId) return
    const timer = pendingAcksRef.current.get(clientMsgId)
    if (timer !== undefined) {
      clearTimeout(timer)
      pendingAcksRef.current.delete(clientMsgId)
    }
  }, [])

  // ---------------------------------------------------------------------------
  // Data loading
  // ---------------------------------------------------------------------------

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
    [api, handleAuthError],
  )

  const isConversationVisible = useCallback((convId: string): boolean => {
    return (
      selectedConvRef.current === convId &&
      (!isMobileLayout() || mobileChatOpenRef.current) &&
      document.visibilityState === 'visible' &&
      !parityOpenRef.current
    )
  }, [])

  const markVisibleConversationRead = useCallback(() => {
    const convId = selectedConvRef.current
    if (!convId || !isConversationVisible(convId)) return
    const conv = conversationsRef.current.find((c) => c.id === convId)
    const loadedBounds = persistedSeqBounds(messagesByConvRef.current[convId] ?? [])
    const maxKnownSeq = Math.max(conv?.last_seq ?? 0, loadedBounds?.newest ?? 0)
    if (maxKnownSeq > 0) {
      markRead(convId, maxKnownSeq)
    }
  }, [isConversationVisible, markRead])

  const refreshDirectoryAndConversations = useCallback(
    async (token: string, signal?: AbortSignal): Promise<boolean> => {
      const epoch = sessionEpochRef.current
      try {
        const sig = signal ?? sessionAbortRef.current.signal
        const [me, allUsers, convs] = await Promise.all([
          api.getMe(token, sig),
          api.listUsers(token, sig),
          api.listConversations(token, sig),
        ])
        if (epoch !== sessionEpochRef.current || signal?.aborted) return false
        setSession((prev) => (prev && prev.token === token ? { ...prev, user: me } : prev))
        setUsers(allUsers)
        conversationsRef.current = convs
        setConversations(convs)

        const nextUnread: Record<string, number> = {}
        for (const c of convs) {
          const serverRead = c.last_read_seq ?? 0
          const prevSent = lastSentReadSeqRef.current.get(c.id) ?? 0
          if (serverRead > prevSent) {
            lastSentReadSeqRef.current.set(c.id, serverRead)
          }
          if (isConversationVisible(c.id)) {
            if (c.last_seq > serverRead) {
              markRead(c.id, c.last_seq)
            }
          } else if ((c.unread_count ?? 0) > 0) {
            nextUnread[c.id] = c.unread_count ?? 0
          }
        }
        setUnreadByConv(nextUnread)
        return true
      } catch (err) {
        handleAuthError(err, epoch)
        return false
      }
    },
    [api, handleAuthError, isConversationVisible, markRead],
  )

  /** Replaces the persisted part of a conversation with its newest page (keeps optimistic rows). */
  const loadLatestPage = useCallback(
    async (convId: string, token: string, epoch: number, signal: AbortSignal, reset: boolean) => {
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
    [api, applyPendingDelivered, isConversationVisible, markRead, recordBackwardPage],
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
      token: string,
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
          let afterSeq = bounds.newest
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
        setHistoryError(convId, errorMessage(err, 'Could not load messages.'))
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
      handleAuthError,
      isConversationVisible,
      loadLatestPage,
      markRead,
      mergeIntoConversation,
      setHistoryError,
      setLoadingHistory,
    ],
  )

  /** Reconnect / foreground catch-up: directory, conversation list and the open conversation. */
  const resync = useCallback(() => {
    const current = sessionRef.current
    if (!current) return
    lastResyncAtRef.current = Date.now()
    void refreshDirectoryAndConversations(current.token)
    const convId = selectedConvRef.current
    if (convId) void syncConversation(convId, current.token)
  }, [refreshDirectoryAndConversations, syncConversation])

  const requestNewConversationRefresh = useCallback(
    (convId: string) => {
      const current = sessionRef.current
      if (!current) return
      if (conversationsRef.current.some((c) => c.id === convId)) return
      if (newConvRefreshRequestedRef.current.has(convId)) return
      newConvRefreshRequestedRef.current.add(convId)
      void refreshDirectoryAndConversations(current.token).finally(() => {
        newConvRefreshRequestedRef.current.delete(convId)
      })
    },
    [refreshDirectoryAndConversations],
  )

  // ---------------------------------------------------------------------------
  // WebSocket
  // ---------------------------------------------------------------------------

  const handleWsFrame = useCallback(
    (frame: ServerWsMessage) => {
      const current = sessionRef.current
      if (!current) return

      switch (frame.type) {
        case 'connected': {
          if (!hasConnectedOnceRef.current) {
            // The mount effect already fetched everything for the first connection (unless it failed).
            hasConnectedOnceRef.current = true
            if (initialLoadFailedRef.current) {
              initialLoadFailedRef.current = false
              void refreshDirectoryAndConversations(current.token)
            }
          } else {
            resync()
          }
          break
        }
        case 'message': {
          const msg = frame.message
          const convId = msg.conversation_id
          const alreadyKnown =
            seenMessageIdsRef.current.has(msg.id) ||
            (messagesByConvRef.current[convId] ?? []).some((m) => m.id === msg.id)
          if (!alreadyKnown) {
            const seen = seenMessageIdsRef.current
            seen.add(msg.id)
            if (seen.size > MAX_SEEN_MESSAGE_IDS) {
              const oldest = seen.values().next().value
              if (oldest !== undefined) seen.delete(oldest)
            }
          }

          mergeIntoConversation(convId, [msg])

          if (conversationsRef.current.some((c) => c.id === convId)) {
            setConversations((prev) => applyLatestMessage(prev, msg))
          } else {
            // Newly created conversation from a peer — refresh list + users (outside any updater).
            requestNewConversationRefresh(convId)
          }

          const isOwn = msg.sender_id === current.user.id
          if (!alreadyKnown && !isOwn) {
            if (isConversationVisible(convId)) {
              markRead(convId, msg.seq)
              const senderName = usersByIdRef.current[msg.sender_id]?.username ?? 'peer'
              announcementFlipRef.current = !announcementFlipRef.current
              setLiveAnnouncement(
                `New message from @${senderName}: ${msg.body}${announcementFlipRef.current ? '' : '\u200B'}`,
              )
            } else {
              setUnreadByConv((prev) => ({
                ...prev,
                [convId]: (prev[convId] ?? 0) + 1,
              }))
            }
          }
          break
        }
        case 'message_ack': {
          clearAckTimer(frame.client_msg_id)
          const msg: UiMessage = {
            ...frame.message,
            client_msg_id: frame.client_msg_id,
          }
          mergeIntoConversation(msg.conversation_id, [msg])
          if (conversationsRef.current.some((c) => c.id === msg.conversation_id)) {
            setConversations((prev) => applyLatestMessage(prev, msg))
          } else {
            requestNewConversationRefresh(msg.conversation_id)
          }
          break
        }
        case 'delivered': {
          const list = messagesByConvRef.current[frame.conversation_id] ?? []
          if (!list.some((m) => m.id === frame.message_id)) {
            // Receipt raced ahead of message_ack / REST: buffer it (bounded, oldest evicted).
            const pending = pendingDeliveredRef.current
            pending.delete(frame.message_id)
            pending.set(frame.message_id, frame.delivered_at)
            while (pending.size > MAX_PENDING_DELIVERED) {
              const oldest = pending.keys().next().value
              if (oldest === undefined) break
              pending.delete(oldest)
            }
          }
          // Also apply directly, in case the message is in state but not yet mirrored to the ref.
          setMessagesByConv((prev) => {
            const convList = prev[frame.conversation_id]
            if (!convList || !convList.some((m) => m.id === frame.message_id)) return prev
            return {
              ...prev,
              [frame.conversation_id]: convList.map((m) =>
                m.id === frame.message_id ? { ...m, delivered_at: frame.delivered_at } : m,
              ),
            }
          })
          break
        }
        case 'read_updated': {
          if (frame.user_id !== current.user.id) break
          if (!Number.isFinite(frame.last_read_seq) || frame.last_read_seq < 0) break
          const cid = frame.conversation_id
          const conv = conversationsRef.current.find((c) => c.id === cid)
          const prevSent = lastSentReadSeqRef.current.get(cid) ?? 0
          const effectiveReadSeq = Math.max(prevSent, conv?.last_read_seq ?? 0, frame.last_read_seq)
          lastSentReadSeqRef.current.set(cid, effectiveReadSeq)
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
            const loaded = messagesByConvRef.current[cid] ?? []
            const bounds = persistedSeqBounds(loaded)
            if (bounds && bounds.oldest <= effectiveReadSeq + 1 && bounds.newest >= conv.last_seq) {
              const remaining = loaded.filter(
                (m) => m.seq > effectiveReadSeq && m.sender_id !== current.user.id,
              ).length
              setUnreadByConv((prev) =>
                remaining > 0 ? { ...prev, [cid]: remaining } : omitKey(prev, cid),
              )
            } else {
              void refreshDirectoryAndConversations(current.token)
            }
          }
          break
        }
        case 'error': {
          if (frame.client_msg_id) {
            clearAckTimer(frame.client_msg_id)
            markFailed(new Set([frame.client_msg_id]), frame.message)
          }
          break
        }
        case 'pong':
          break
      }
    },
    [
      clearAckTimer,
      isConversationVisible,
      markFailed,
      markRead,
      mergeIntoConversation,
      refreshDirectoryAndConversations,
      requestNewConversationRefresh,
      resync,
    ],
  )

  const handleWsFrameRef = useRef(handleWsFrame)
  useEffect(() => {
    handleWsFrameRef.current = handleWsFrame
  }, [handleWsFrame])

  const handleSocketDisconnect = useCallback(
    (wasManual: boolean, epoch: number, token: string) => {
      if (wasManual || epoch !== sessionEpochRef.current) return

      // Anything still awaiting an ack will never get one on this connection.
      const pending = new Set(pendingAcksRef.current.keys())
      clearAckTimers()
      markFailed(pending, 'Connection lost before the server confirmed this message.')

      // A rejected upgrade (revoked token) only surfaces as a close: probe the session.
      if (probeInFlightRef.current) return
      probeInFlightRef.current = true
      void api
        .getMe(token, sessionAbortRef.current.signal)
        .catch((err: unknown) => {
          handleAuthError(err, epoch)
        })
        .finally(() => {
          probeInFlightRef.current = false
        })
    },
    [api, clearAckTimers, handleAuthError, markFailed],
  )

  const handleSocketDisconnectRef = useRef(handleSocketDisconnect)
  useEffect(() => {
    handleSocketDisconnectRef.current = handleSocketDisconnect
  }, [handleSocketDisconnect])

  // Establish WebSocket & load initial data whenever the authenticated session or serverUrl changes.
  useEffect(() => {
    if (!sessionToken) return

    const epoch = sessionEpochRef.current
    const controller = new AbortController()
    hasConnectedOnceRef.current = false
    initialLoadFailedRef.current = false
    void refreshDirectoryAndConversations(sessionToken, controller.signal).then((ok) => {
      if (!ok && !controller.signal.aborted && epoch === sessionEpochRef.current) {
        initialLoadFailedRef.current = true
      }
    })

    const sock = new MessengerSocket(serverUrl, sessionToken, {
      onStatus: (status) => {
        if (epoch === sessionEpochRef.current && socketRef.current === sock) {
          setSocketStatus(status)
        }
      },
      onFrame: (frame) => {
        if (epoch === sessionEpochRef.current && socketRef.current === sock) {
          handleWsFrameRef.current(frame)
        }
      },
      onDisconnect: (wasManual) => {
        if (socketRef.current === sock) {
          handleSocketDisconnectRef.current(wasManual, epoch, sessionToken)
        }
      },
    })
    socketRef.current = sock
    sock.connect()

    return () => {
      controller.abort()
      if (socketRef.current === sock) {
        socketRef.current = null
      }
      sock.close('effect_cleanup')
    }
  }, [sessionToken, serverUrl, refreshDirectoryAndConversations])

  // Load / catch up the conversation whenever switching to it.
  useEffect(() => {
    if (!sessionToken || !selectedConvId) return
    const controller = new AbortController()
    // Loading flag is set by selectConversation() (the event that caused this effect); the
    // fetch itself only updates state asynchronously, after its first network round-trip.
    void Promise.resolve().then(() => {
      if (controller.signal.aborted) return
      return syncConversation(selectedConvId, sessionToken, {
        signal: controller.signal,
        markLoading: false,
      })
    })
    return () => controller.abort()
  }, [selectedConvId, sessionToken, syncConversation])

  // Returning to the foreground (mobile background, sleeping laptop): kick the socket, catch up,
  // and advance the read cursor for the visible conversation.
  useEffect(() => {
    if (!sessionToken) return
    const onVisibility = () => {
      if (document.visibilityState !== 'visible') return
      markVisibleConversationRead()
      socketRef.current?.connect()
      if (!hasConnectedOnceRef.current) return
      if (Date.now() - lastResyncAtRef.current < VISIBILITY_RESYNC_MIN_INTERVAL_MS) return
      resync()
    }
    document.addEventListener('visibilitychange', onVisibility)
    return () => document.removeEventListener('visibilitychange', onVisibility)
  }, [sessionToken, markVisibleConversationRead, resync])

  // Track visualViewport height so mobile software keyboards (especially iOS Safari)
  // keep the composer pinned cleanly above the keyboard without bottom-inset bloat.
  useEffect(() => {
    const vv = window.visualViewport
    if (!vv) return
    const root = document.documentElement
    const syncViewport = () => {
      root.style.setProperty('--vvh', `${Math.round(vv.height)}px`)
      const keyboardOpen = window.innerHeight - vv.height > 120
      root.classList.toggle('keyboard-open', keyboardOpen)
      if (keyboardOpen && window.scrollY > 0) {
        window.scrollTo(0, 0)
      }
    }
    syncViewport()
    vv.addEventListener('resize', syncViewport)
    vv.addEventListener('scroll', syncViewport)
    return () => {
      vv.removeEventListener('resize', syncViewport)
      vv.removeEventListener('scroll', syncViewport)
      root.style.removeProperty('--vvh')
      root.classList.remove('keyboard-open')
    }
  }, [])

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

  const focusConversationInSidebar = useCallback((convId: string | null) => {
    requestAnimationFrame(() => {
      if (convId && typeof CSS !== 'undefined' && typeof CSS.escape === 'function') {
        const btn = document.querySelector<HTMLButtonElement>(
          `.conv-item[data-conv-id="${CSS.escape(convId)}"]`,
        )
        if (btn) {
          btn.focus()
          return
        }
      }
      sidebarSearchRef.current?.focus()
    })
  }, [])

  // Browser / Android hardware Back button closes the parity drawer or returns from mobile chat.
  useEffect(() => {
    const onPopState = () => {
      if (ignoringProgrammaticPopRef.current > 0) {
        ignoringProgrammaticPopRef.current -= 1
        return
      }
      if (parityOpenRef.current) {
        pushedParityHistoryRef.current = false
        parityOpenRef.current = false
        setParityOpen(false)
        markVisibleConversationRead()
        return
      }
      if (mobileChatOpenRef.current) {
        pushedChatHistoryRef.current = false
        mobileChatOpenRef.current = false
        setMobileChatOpen(false)
        setLiveAnnouncement('')
        focusConversationInSidebar(selectedConvRef.current)
      }
    }
    window.addEventListener('popstate', onPopState)
    return () => window.removeEventListener('popstate', onPopState)
  }, [focusConversationInSidebar, markVisibleConversationRead])

  // Global Cmd/Ctrl+K shortcut focuses conversation search (returning to sidebar on mobile).
  useEffect(() => {
    if (!sessionToken) return
    const onKeyDown = (e: KeyboardEvent) => {
      if (!(e.metaKey || e.ctrlKey) || e.altKey || e.shiftKey) return
      if (e.key.toLowerCase() !== 'k') return
      if (parityOpenRef.current) return
      e.preventDefault()
      if (isMobileLayout() && mobileChatOpenRef.current) {
        mobileChatOpenRef.current = false
        setMobileChatOpen(false)
        setLiveAnnouncement('')
        if (pushedChatHistoryRef.current) {
          pushedChatHistoryRef.current = false
          ignoringProgrammaticPopRef.current += 1
          try {
            window.history.back()
          } catch {
            ignoringProgrammaticPopRef.current = Math.max(0, ignoringProgrammaticPopRef.current - 1)
          }
        }
        requestAnimationFrame(() => {
          sidebarSearchRef.current?.focus()
          sidebarSearchRef.current?.select()
        })
      } else {
        sidebarSearchRef.current?.focus()
        sidebarSearchRef.current?.select()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [sessionToken])

  // Clear all pending ack timers on unmount.
  useEffect(() => clearAckTimers, [clearAckTimers])

  // ---------------------------------------------------------------------------
  // UI handlers
  // ---------------------------------------------------------------------------

  function selectConversation(convId: string) {
    // The selection effect only re-runs (and later clears the flag) when the id actually changes.
    const changed = selectedConvRef.current !== convId
    const openingMobileChat = isMobileLayout() && !mobileChatOpenRef.current
    if (openingMobileChat && !pushedChatHistoryRef.current) {
      try {
        window.history.pushState({ messengerView: 'chat' }, '')
        pushedChatHistoryRef.current = true
      } catch {
        // Sandboxed contexts may disallow pushState
      }
    }
    selectedConvRef.current = convId
    mobileChatOpenRef.current = true
    if (changed) {
      setLoadingHistory(convId, true)
      setLiveAnnouncement('')
    }
    if (isConversationVisible(convId)) {
      setUnreadByConv((prev) => omitKey(prev, convId))
      const conv = conversationsRef.current.find((c) => c.id === convId)
      const loadedBounds = persistedSeqBounds(messagesByConvRef.current[convId] ?? [])
      const maxKnownSeq = Math.max(conv?.last_seq ?? 0, loadedBounds?.newest ?? 0)
      if (maxKnownSeq > 0) {
        markRead(convId, maxKnownSeq)
      }
    }
    setSelectedConvId(convId)
    setMobileChatOpen(true)
  }

  async function handleStartDirectChat(peer: User) {
    const current = sessionRef.current
    if (!current) return
    const epoch = sessionEpochRef.current
    try {
      const conv = await api.createDirectConversation(
        current.token,
        { peer_user_id: peer.id },
        sessionAbortRef.current.signal,
      )
      if (epoch !== sessionEpochRef.current) return
      if (!conversationsRef.current.some((c) => c.id === conv.id)) {
        conversationsRef.current = [conv, ...conversationsRef.current]
      }
      setConversations((prev) => (prev.some((c) => c.id === conv.id) ? prev : [conv, ...prev]))
      selectConversation(conv.id)
    } catch (err) {
      if (handleAuthError(err, epoch)) return
      throw err
    }
  }

  function handleSelectConversation(convId: string) {
    selectConversation(convId)
  }

  function handleBackMobile() {
    mobileChatOpenRef.current = false
    setMobileChatOpen(false)
    setLiveAnnouncement('')
    if (pushedChatHistoryRef.current) {
      pushedChatHistoryRef.current = false
      ignoringProgrammaticPopRef.current += 1
      try {
        window.history.back()
      } catch {
        ignoringProgrammaticPopRef.current = Math.max(0, ignoringProgrammaticPopRef.current - 1)
      }
    }
    focusConversationInSidebar(selectedConvRef.current)
  }

  function handleOpenParity() {
    if (!parityOpenRef.current && !pushedParityHistoryRef.current) {
      try {
        window.history.pushState({ messengerView: 'parity' }, '')
        pushedParityHistoryRef.current = true
      } catch {
        // Ignore restricted history API
      }
    }
    parityOpenRef.current = true
    setParityOpen(true)
  }

  function handleCloseParity() {
    parityOpenRef.current = false
    setParityOpen(false)
    if (pushedParityHistoryRef.current) {
      pushedParityHistoryRef.current = false
      ignoringProgrammaticPopRef.current += 1
      try {
        window.history.back()
      } catch {
        ignoringProgrammaticPopRef.current = Math.max(0, ignoringProgrammaticPopRef.current - 1)
      }
    }
    markVisibleConversationRead()
  }

  function handleDraftChange(convId: string, value: string) {
    setDraftsByConv((prev) => {
      if (!value) return omitKey(prev, convId)
      if (prev[convId] === value) return prev
      return { ...prev, [convId]: value }
    })
  }

  async function handleLoadOlder() {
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
  }

  /**
   * Sends `body` into `convId` with an optimistic row (replacing `replaceMsgId` when retrying).
   * Prefers the live WebSocket (15s ack timeout); falls back to HTTP POST when the socket is down.
   * Failures are surfaced on the row itself (Retry / Discard), so this never rejects for send errors.
   */
  async function sendInConversation(convId: string, body: string, replaceMsgId?: string) {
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
      recipient_id: peerIdFor(conv, current.user.id),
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
      setConversations((prev) => applyLatestMessage(prev, persisted))
    } catch (err) {
      if (handleAuthError(err, epoch)) return
      markFailed(new Set([clientMsgId]), errorMessage(err, 'Send failed'))
    }
  }

  async function handleSendMessage(body: string) {
    const convId = selectedConvRef.current
    if (!convId) return
    await sendInConversation(convId, body)
  }

  async function handleSendImage(file: File, caption: string) {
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
      setConversations((prev) => applyLatestMessage(prev, persisted))
    } catch (err) {
      handleAuthError(err, epoch)
      throw err
    }
  }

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
    [api, handleAuthError],
  )

  async function handleRetryMessage(msg: UiMessage) {
    if (msg.local_status !== 'failed') return
    clearAckTimer(msg.client_msg_id)
    await sendInConversation(msg.conversation_id, msg.body, msg.id)
  }

  function handleDiscardMessage(msgId: string) {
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
  }

  function handleLogout() {
    const token = sessionRef.current?.token
    const currentApi = api
    clearSession({ reason: 'client_logout' })
    if (token) {
      const controller = new AbortController()
      const timer = setTimeout(() => controller.abort(), 5_000)
      void currentApi
        .logout(token, controller.signal)
        .catch(() => {
          // Local session is already cleared; ignore unreachable/revoked server errors.
        })
        .finally(() => clearTimeout(timer))
    }
  }

  if (!session) {
    return (
      <AuthView
        serverUrl={serverUrl}
        onServerUrlChange={handleServerUrlChange}
        onAuthenticated={handleAuthenticated}
      />
    )
  }

  const selectedConv = conversations.find((c) => c.id === selectedConvId) ?? null
  const selectedMessages = selectedConv ? (messagesByConv[selectedConv.id] ?? []) : []

  return (
    <div className={`workspace ${mobileChatOpen ? 'mobile-chat-open' : ''}`}>
      <div className="workspace-content" inert={parityOpen || undefined}>
        <Sidebar
          key={session.user.id}
          me={session.user}
          socketStatus={socketStatus}
          users={users}
          usersById={usersById}
          conversations={conversations}
          selectedConvId={selectedConvId}
          messagesByConv={messagesByConv}
          draftsByConv={draftsByConv}
          unreadByConv={unreadByConv}
          searchInputRef={sidebarSearchRef}
          onSelectConversation={handleSelectConversation}
          onStartDirectChat={handleStartDirectChat}
          onRefreshDirectory={async () => {
            await refreshDirectoryAndConversations(session.token)
          }}
          onOpenParity={handleOpenParity}
          onLogout={handleLogout}
        />

        <ChatPane
          key={selectedConv?.id ?? 'none'}
          me={session.user}
          conversation={selectedConv}
          usersById={usersById}
          messages={selectedMessages}
          draft={selectedConv ? (draftsByConv[selectedConv.id] ?? '') : ''}
          liveAnnouncement={liveAnnouncement}
          hasMore={
            selectedConv
              ? hasOlderMessages(selectedMessages, historyFloorByConv[selectedConv.id])
              : false
          }
          loadingHistory={selectedConv ? Boolean(loadingHistoryByConv[selectedConv.id]) : false}
          loadingOlder={selectedConv ? Boolean(loadingOlderByConv[selectedConv.id]) : false}
          historyError={selectedConv ? (historyErrorByConv[selectedConv.id] ?? null) : null}
          onDraftChange={(val) => {
            if (selectedConv) handleDraftChange(selectedConv.id, val)
          }}
          onBackMobile={handleBackMobile}
          onLoadOlder={handleLoadOlder}
          onRefresh={async () => {
            if (selectedConv) {
              await syncConversation(selectedConv.id, session.token)
            }
          }}
          onSendMessage={handleSendMessage}
          onSendImage={handleSendImage}
          fetchAttachment={handleFetchAttachment}
          onRetryMessage={handleRetryMessage}
          onDiscardMessage={handleDiscardMessage}
        />
      </div>

      <ParityDrawer
        key={session.token}
        open={parityOpen}
        serverUrl={serverUrl}
        onClose={handleCloseParity}
      />
    </div>
  )
}

export default App
