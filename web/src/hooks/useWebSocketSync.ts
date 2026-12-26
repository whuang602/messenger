import { useCallback, useEffect, useRef, useState } from 'react'
import type { RefObject } from 'react'
import type { ServerWsMessage, SocketStatus, UiMessage } from '../types'
import { formatWsError } from '../utils'
import { MessengerSocket } from '../ws'
import type { ConversationsController } from './useConversations'
import type { MessagesController } from './useMessages'
import type { SessionController } from './useSession'

const MAX_SEEN_MESSAGE_IDS = 2000
const VISIBILITY_RESYNC_MIN_INTERVAL_MS = 5_000

export interface UseWebSocketSyncOptions {
  session: SessionController
  convs: ConversationsController
  msgs: MessagesController
  socketRef: RefObject<MessengerSocket | null>
}

export interface WebSocketSyncController {
  socketStatus: SocketStatus
  resetWebSocket: () => void
}

export function useWebSocketSync({
  session,
  convs,
  msgs,
  socketRef,
}: UseWebSocketSyncOptions): WebSocketSyncController {
  const {
    api,
    serverUrl,
    sessionToken,
    sessionRef,
    sessionEpochRef,
    sessionAbortRef,
    handleAuthError,
    showNotice,
  } = session
  const {
    selectedConvRef,
    markVisibleConversationRead,
    recordPersistedMessage,
    handleIncomingMessageReceipt,
    applyReadUpdated,
    applyConversationUpdated,
    applyConversationRemoved,
    refreshDirectoryAndConversations,
  } = convs
  const {
    messagesByConvRef,
    mergeIntoConversation,
    markFailed,
    clearAckTimer,
    failAllPendingAcks,
    applyDeliveredReceipt,
    syncConversation,
  } = msgs

  const [socketStatus, setSocketStatus] = useState<SocketStatus>('disconnected')

  const hasConnectedOnceRef = useRef(false)
  /** True when the mount-time directory fetch failed, so the first WS connect must refetch. */
  const initialLoadFailedRef = useRef(false)
  /** Recently seen incoming WS message ids, for unread de-duplication before state commits. */
  const seenMessageIdsRef = useRef<Set<string>>(new Set())
  const probeInFlightRef = useRef(false)
  const lastResyncAtRef = useRef(0)

  /** Reconnect / foreground catch-up: directory, conversation list and the open conversation. */
  const resync = useCallback(() => {
    const current = sessionRef.current
    if (!current) return
    lastResyncAtRef.current = Date.now()
    void refreshDirectoryAndConversations(current.token)
    const convId = selectedConvRef.current
    if (convId) void syncConversation(convId, current.token)
  }, [refreshDirectoryAndConversations, selectedConvRef, sessionRef, syncConversation])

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
          recordPersistedMessage(convId, msg, { refreshIfMissing: true })

          const isOwn = msg.sender_id === current.user.id
          if (!alreadyKnown && !isOwn) {
            handleIncomingMessageReceipt(msg)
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
          recordPersistedMessage(msg.conversation_id, msg, { refreshIfMissing: true })
          break
        }
        case 'delivered': {
          applyDeliveredReceipt(frame.conversation_id, frame.message_id, frame.delivered_at)
          break
        }
        case 'read_updated': {
          if (frame.user_id !== current.user.id) break
          if (!Number.isFinite(frame.last_read_seq) || frame.last_read_seq < 0) break
          applyReadUpdated(frame.conversation_id, frame.last_read_seq, current.user.id, current.token)
          break
        }
        case 'conversation_updated': {
          applyConversationUpdated(frame.conversation)
          break
        }
        case 'conversation_removed': {
          applyConversationRemoved(frame.conversation_id)
          break
        }
        case 'error': {
          const friendly = formatWsError(frame.code, frame.message)
          if (frame.client_msg_id) {
            clearAckTimer(frame.client_msg_id)
            markFailed(new Set([frame.client_msg_id]), friendly)
          } else if (
            frame.code === 'rate_limited' ||
            frame.code === 'too_many_requests' ||
            frame.code === 'storage_quota_exceeded'
          ) {
            showNotice(friendly)
          }
          break
        }
        case 'pong':
          break
      }
    },
    [
      applyConversationRemoved,
      applyConversationUpdated,
      applyDeliveredReceipt,
      applyReadUpdated,
      clearAckTimer,
      handleIncomingMessageReceipt,
      markFailed,
      mergeIntoConversation,
      messagesByConvRef,
      recordPersistedMessage,
      refreshDirectoryAndConversations,
      resync,
      sessionRef,
      showNotice,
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
      failAllPendingAcks('Connection lost before the server confirmed this message.')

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
    [api, failAllPendingAcks, handleAuthError, sessionAbortRef, sessionEpochRef],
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
  }, [sessionToken, serverUrl, refreshDirectoryAndConversations, sessionEpochRef, socketRef])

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
  }, [sessionToken, markVisibleConversationRead, resync, socketRef])

  const resetWebSocket = useCallback(() => {
    seenMessageIdsRef.current.clear()
    hasConnectedOnceRef.current = false
    setSocketStatus('disconnected')
  }, [])

  return {
    socketStatus,
    resetWebSocket,
  }
}
