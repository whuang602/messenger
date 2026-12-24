import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { ApiClientError, MessengerApi, normalizeBaseUrl } from './api'
import { AuthView } from './components/AuthView'
import { ChatPane } from './components/ChatPane'
import { ParityDrawer } from './components/ParityDrawer'
import { Sidebar } from './components/Sidebar'
import type {
  AuthResponse,
  Conversation,
  ServerWsMessage,
  SocketStatus,
  UiMessage,
  User,
} from './types'
import { generateClientMsgId, mergeMessages, peerIdFor } from './utils'
import { MessengerSocket } from './ws'

const STORAGE_SERVER_URL = 'messenger.server_url'
const STORAGE_SESSION = 'messenger.session'

interface SavedSession {
  token: string
  user: User
}

function loadSavedSession(): SavedSession | null {
  try {
    const raw = localStorage.getItem(STORAGE_SESSION)
    if (!raw) return null
    const parsed = JSON.parse(raw) as SavedSession
    if (parsed?.token && parsed?.user?.id) return parsed
  } catch {
    // Ignore corrupted storage
  }
  return null
}

export function App() {
  const [serverUrl, setServerUrl] = useState<string>(() =>
    normalizeBaseUrl(localStorage.getItem(STORAGE_SERVER_URL) ?? ''),
  )
  const [session, setSession] = useState<SavedSession | null>(loadSavedSession)
  const [socketStatus, setSocketStatus] = useState<SocketStatus>('disconnected')

  const [users, setUsers] = useState<User[]>([])
  const [conversations, setConversations] = useState<Conversation[]>([])
  const [selectedConvId, setSelectedConvId] = useState<string | null>(null)
  const [mobileChatOpen, setMobileChatOpen] = useState(false)

  const [messagesByConv, setMessagesByConv] = useState<Record<string, UiMessage[]>>({})
  const [hasMoreByConv, setHasMoreByConv] = useState<Record<string, boolean>>({})
  const [unreadByConv, setUnreadByConv] = useState<Record<string, number>>({})
  const [loadingHistory, setLoadingHistory] = useState(false)
  const [loadingOlder, setLoadingOlder] = useState(false)
  const [parityOpen, setParityOpen] = useState(false)

  const socketRef = useRef<MessengerSocket | null>(null)
  const selectedConvRef = useRef<string | null>(selectedConvId)
  const sessionToken = session?.token ?? null

  useEffect(() => {
    selectedConvRef.current = selectedConvId
  }, [selectedConvId])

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

  const handleServerUrlChange = useCallback((url: string) => {
    const normalized = normalizeBaseUrl(url)
    setServerUrl(normalized)
    localStorage.setItem(STORAGE_SERVER_URL, normalized)
  }, [])

  const clearSession = useCallback(() => {
    socketRef.current?.close()
    socketRef.current = null
    localStorage.removeItem(STORAGE_SESSION)
    setSession(null)
    setUsers([])
    setConversations([])
    setSelectedConvId(null)
    setMobileChatOpen(false)
    setMessagesByConv({})
    setHasMoreByConv({})
    setUnreadByConv({})
    setSocketStatus('disconnected')
  }, [])

  const refreshDirectoryAndConversations = useCallback(
    async (token: string) => {
      try {
        const [me, allUsers, convs] = await Promise.all([
          api.getMe(token),
          api.listUsers(token),
          api.listConversations(token),
        ])
        setSession((prev) => (prev ? { ...prev, user: me } : prev))
        setUsers(allUsers)
        setConversations(convs)
      } catch (err) {
        if (err instanceof ApiClientError && err.status === 401) {
          clearSession()
        }
      }
    },
    [api, clearSession],
  )

  const loadLatestMessages = useCallback(
    async (convId: string, token: string) => {
      setLoadingHistory(true)
      try {
        const res = await api.listMessages(token, convId, {
          beforeSeq: Number.MAX_SAFE_INTEGER,
          limit: 50,
        })
        setMessagesByConv((prev) => ({
          ...prev,
          [convId]: mergeMessages(prev[convId] ?? [], res.messages),
        }))
        setHasMoreByConv((prev) => ({ ...prev, [convId]: res.has_more }))
      } catch (err) {
        if (err instanceof ApiClientError && err.status === 401) {
          clearSession()
        }
      } finally {
        setLoadingHistory(false)
      }
    },
    [api, clearSession],
  )

  const handleWsFrame = useCallback(
    (frame: ServerWsMessage) => {
      if (!sessionToken) return

      switch (frame.type) {
        case 'connected': {
          void refreshDirectoryAndConversations(sessionToken)
          break
        }
        case 'message': {
          const msg = frame.message
          setMessagesByConv((prev) => ({
            ...prev,
            [msg.conversation_id]: mergeMessages(
              prev[msg.conversation_id] ?? [],
              [msg],
            ),
          }))
          setConversations((prev) => {
            const exists = prev.some((c) => c.id === msg.conversation_id)
            if (exists) {
              return prev.map((c) =>
                c.id === msg.conversation_id
                  ? { ...c, last_seq: Math.max(c.last_seq, msg.seq) }
                  : c,
              )
            }
            // Newly created conversation from peer — refresh list + users.
            void refreshDirectoryAndConversations(sessionToken)
            return prev
          })
          if (selectedConvRef.current !== msg.conversation_id) {
            setUnreadByConv((prev) => ({
              ...prev,
              [msg.conversation_id]: (prev[msg.conversation_id] ?? 0) + 1,
            }))
          }
          break
        }
        case 'message_ack': {
          const msg: UiMessage = {
            ...frame.message,
            client_msg_id: frame.client_msg_id,
          }
          setMessagesByConv((prev) => ({
            ...prev,
            [msg.conversation_id]: mergeMessages(
              prev[msg.conversation_id] ?? [],
              [msg],
            ),
          }))
          setConversations((prev) =>
            prev.map((c) =>
              c.id === msg.conversation_id
                ? { ...c, last_seq: Math.max(c.last_seq, msg.seq) }
                : c,
            ),
          )
          break
        }
        case 'delivered': {
          setMessagesByConv((prev) => {
            const list = prev[frame.conversation_id]
            if (!list) return prev
            return {
              ...prev,
              [frame.conversation_id]: list.map((m) =>
                m.id === frame.message_id
                  ? { ...m, delivered_at: frame.delivered_at }
                  : m,
              ),
            }
          })
          break
        }
        case 'error': {
          if (frame.client_msg_id) {
            setMessagesByConv((prev) => {
              const next: Record<string, UiMessage[]> = {}
              for (const [cid, list] of Object.entries(prev)) {
                next[cid] = list.map((m) =>
                  m.client_msg_id === frame.client_msg_id
                    ? { ...m, local_status: 'failed', local_error: frame.message }
                    : m,
                )
              }
              return next
            })
          }
          break
        }
        case 'pong':
          break
      }
    },
    [sessionToken, refreshDirectoryAndConversations],
  )

  const handleWsFrameRef = useRef(handleWsFrame)
  useEffect(() => {
    handleWsFrameRef.current = handleWsFrame
  }, [handleWsFrame])

  // Establish WebSocket & load initial data whenever authenticated session or serverUrl changes.
  useEffect(() => {
    if (!sessionToken) return

    let active = true
    void Promise.all([
      api.getMe(sessionToken),
      api.listUsers(sessionToken),
      api.listConversations(sessionToken),
    ])
      .then(([me, allUsers, convs]) => {
        if (!active) return
        setSession((prev) => (prev ? { ...prev, user: me } : prev))
        setUsers(allUsers)
        setConversations(convs)
      })
      .catch((err: unknown) => {
        if (!active) return
        if (err instanceof ApiClientError && err.status === 401) {
          clearSession()
        }
      })

    const sock = new MessengerSocket(serverUrl, sessionToken, {
      onStatus: setSocketStatus,
      onFrame: (frame) => handleWsFrameRef.current(frame),
    })
    socketRef.current = sock
    sock.connect()

    return () => {
      active = false
      sock.close()
      if (socketRef.current === sock) {
        socketRef.current = null
      }
    }
  }, [sessionToken, serverUrl, api, clearSession])

  // Load latest message page whenever switching to a conversation.
  useEffect(() => {
    if (!sessionToken || !selectedConvId) return
    let active = true
    void api
      .listMessages(sessionToken, selectedConvId, {
        beforeSeq: Number.MAX_SAFE_INTEGER,
        limit: 50,
      })
      .then((res) => {
        if (!active) return
        setMessagesByConv((prev) => ({
          ...prev,
          [selectedConvId]: mergeMessages(prev[selectedConvId] ?? [], res.messages),
        }))
        setHasMoreByConv((prev) => ({ ...prev, [selectedConvId]: res.has_more }))
      })
      .catch((err: unknown) => {
        if (!active) return
        if (err instanceof ApiClientError && err.status === 401) {
          clearSession()
        }
      })
    return () => {
      active = false
    }
  }, [selectedConvId, sessionToken, api, clearSession])

  function handleAuthenticated(auth: AuthResponse) {
    const saved: SavedSession = { token: auth.token, user: auth.user }
    localStorage.setItem(STORAGE_SESSION, JSON.stringify(saved))
    setSession(saved)
  }

  async function handleStartDirectChat(peer: User) {
    if (!session) return
    const conv = await api.createDirectConversation(session.token, {
      peer_user_id: peer.id,
    })
    setConversations((prev) =>
      prev.some((c) => c.id === conv.id) ? prev : [conv, ...prev],
    )
    setUnreadByConv((prev) => {
      if (!prev[conv.id]) return prev
      const next = { ...prev }
      delete next[conv.id]
      return next
    })
    setSelectedConvId(conv.id)
    setMobileChatOpen(true)
  }

  function handleSelectConversation(convId: string) {
    setUnreadByConv((prev) => {
      if (!prev[convId]) return prev
      const next = { ...prev }
      delete next[convId]
      return next
    })
    setSelectedConvId(convId)
    setMobileChatOpen(true)
  }

  async function handleLoadOlder() {
    if (!session || !selectedConvId) return
    const existing = messagesByConv[selectedConvId] ?? []
    const oldestSeq = existing.find((m) => m.seq > 0)?.seq
    if (!oldestSeq || oldestSeq <= 1) {
      setHasMoreByConv((prev) => ({ ...prev, [selectedConvId]: false }))
      return
    }
    setLoadingOlder(true)
    try {
      const res = await api.listMessages(session.token, selectedConvId, {
        beforeSeq: oldestSeq,
        limit: 50,
      })
      setMessagesByConv((prev) => ({
        ...prev,
        [selectedConvId]: mergeMessages(prev[selectedConvId] ?? [], res.messages),
      }))
      setHasMoreByConv((prev) => ({ ...prev, [selectedConvId]: res.has_more }))
    } finally {
      setLoadingOlder(false)
    }
  }

  async function handleSendMessage(body: string) {
    if (!session || !selectedConvId) return
    const conv = conversations.find((c) => c.id === selectedConvId)
    if (!conv) return

    const clientMsgId = generateClientMsgId()
    const tempId = `optimistic:${clientMsgId}`
    const peerId = peerIdFor(conv, session.user.id)

    const optimistic: UiMessage = {
      id: tempId,
      conversation_id: conv.id,
      seq: 0,
      sender_id: session.user.id,
      recipient_id: peerId,
      content_type: 'text/plain',
      body,
      created_at: new Date().toISOString(),
      delivered_at: null,
      client_msg_id: clientMsgId,
      local_status: 'sending',
    }

    setMessagesByConv((prev) => ({
      ...prev,
      [conv.id]: mergeMessages(prev[conv.id] ?? [], [optimistic]),
    }))

    // Prefer live WebSocket; fall back to HTTP POST if WS is reconnecting.
    const sentViaWs = socketRef.current?.sendMessage({
      client_msg_id: clientMsgId,
      conversation_id: conv.id,
      body,
    })

    if (!sentViaWs) {
      try {
        const persisted = await api.sendMessageHttp(session.token, {
          conversation_id: conv.id,
          body,
          client_msg_id: clientMsgId,
        })
        setMessagesByConv((prev) => ({
          ...prev,
          [conv.id]: mergeMessages(prev[conv.id] ?? [], [
            { ...persisted, client_msg_id: clientMsgId },
          ]),
        }))
        setConversations((prev) =>
          prev.map((c) =>
            c.id === conv.id
              ? { ...c, last_seq: Math.max(c.last_seq, persisted.seq) }
              : c,
          ),
        )
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Send failed'
        setMessagesByConv((prev) => ({
          ...prev,
          [conv.id]: (prev[conv.id] ?? []).map((m) =>
            m.id === tempId
              ? { ...m, local_status: 'failed', local_error: msg }
              : m,
          ),
        }))
        throw err
      }
    }
  }

  async function handleLogout() {
    if (session) {
      try {
        await api.logout(session.token)
      } catch {
        // Always clear local session even if server already revoked it
      }
    }
    clearSession()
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

  const selectedConv =
    conversations.find((c) => c.id === selectedConvId) ?? null

  return (
    <div className={`workspace ${mobileChatOpen ? 'mobile-chat-open' : ''}`}>
      <Sidebar
        me={session.user}
        socketStatus={socketStatus}
        users={users}
        usersById={usersById}
        conversations={conversations}
        selectedConvId={selectedConvId}
        messagesByConv={messagesByConv}
        unreadByConv={unreadByConv}
        onSelectConversation={handleSelectConversation}
        onStartDirectChat={handleStartDirectChat}
        onRefreshDirectory={() => refreshDirectoryAndConversations(session.token)}
        onOpenParity={() => setParityOpen(true)}
        onLogout={handleLogout}
      />

      <ChatPane
        key={selectedConv?.id ?? 'none'}
        me={session.user}
        conversation={selectedConv}
        usersById={usersById}
        messages={selectedConv ? (messagesByConv[selectedConv.id] ?? []) : []}
        hasMore={selectedConv ? Boolean(hasMoreByConv[selectedConv.id]) : false}
        loadingHistory={loadingHistory}
        loadingOlder={loadingOlder}
        onBackMobile={() => setMobileChatOpen(false)}
        onLoadOlder={handleLoadOlder}
        onRefresh={async () => {
          if (selectedConv) {
            await loadLatestMessages(selectedConv.id, session.token)
          }
        }}
        onSendMessage={handleSendMessage}
      />

      <ParityDrawer
        open={parityOpen}
        serverUrl={serverUrl}
        onClose={() => setParityOpen(false)}
      />
    </div>
  )
}

export default App
