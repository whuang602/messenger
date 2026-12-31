import { useCallback, useEffect, useRef, useState } from 'react'
import type { RefObject } from 'react'
import type { ServerWsMessage, SocketStatus, UiMessage } from '../types.ts'
import { formatWsError } from '../utils.ts'
import { MessengerSocket } from '../ws.ts'
import type { ConversationsController } from './useConversations.ts'
import type { MessagesController } from './useMessages.ts'
import type { SessionController } from './useSession.ts'

const MAX_SEEN_MESSAGE_IDS = 2000
const VISIBILITY_RESYNC_MIN_INTERVAL_MS = 5_000

export interface DisconnectProbeCoordinatorOptions {
  getEpoch: () => number
  isProbeSuppressed: () => boolean
  getRotationGraceUntil: () => number
  hasSession: () => boolean
  isSocketOpen: () => boolean
  probeSession: () => Promise<unknown>
  onAuthError: (err: unknown, epoch: number) => void
  now?: () => number
}

/**
 * Coordinates post-disconnect `GET /api/v1/users/me` probes so genuine revocations sign out
 * immediately while sibling same-origin tabs defer probing during a bounded password-rotation
 * grace window (`session_rotating` -> `session_rotated` / `session_rotation_aborted`).
 */
export class DisconnectProbeCoordinator {
  private readonly opts: DisconnectProbeCoordinatorOptions
  private readonly now: () => number
  private probeInFlight = false
  private deferredTimer: ReturnType<typeof setTimeout> | null = null
  private deferredEpoch: number | null = null

  constructor(opts: DisconnectProbeCoordinatorOptions) {
    this.opts = opts
    this.now = opts.now ?? Date.now
  }

  hasDeferredProbe(): boolean {
    return this.deferredEpoch !== null
  }

  cancelDeferred(): void {
    if (this.deferredTimer !== null) {
      clearTimeout(this.deferredTimer)
      this.deferredTimer = null
    }
    this.deferredEpoch = null
  }

  handleDisconnect(epoch: number): void {
    if (epoch !== this.opts.getEpoch()) return
    // Skip probing while this tab itself is swapping the HttpOnly cookie.
    if (this.opts.isProbeSuppressed()) return

    const graceRemaining = this.opts.getRotationGraceUntil() - this.now()
    if (graceRemaining > 0) {
      this.scheduleDeferredProbe(epoch, graceRemaining)
      return
    }

    // A rejected upgrade (revoked session) only surfaces as a close: probe the session.
    if (this.probeInFlight) return
    this.probeInFlight = true
    void this.opts
      .probeSession()
      .catch((err: unknown) => {
        if (this.opts.isProbeSuppressed()) return
        const remainingGrace = this.opts.getRotationGraceUntil() - this.now()
        if (remainingGrace > 0) {
          if (epoch === this.opts.getEpoch()) {
            this.scheduleDeferredProbe(epoch, remainingGrace)
          }
          return
        }
        this.opts.onAuthError(err, epoch)
      })
      .finally(() => {
        this.probeInFlight = false
      })
  }

  /** Called when a sibling tab broadcasts `session_rotation_aborted` and clears the grace window. */
  onRotationAborted(): void {
    const hadDeferred = this.deferredEpoch !== null
    this.cancelDeferred()
    if (hadDeferred || (this.opts.hasSession() && !this.opts.isSocketOpen())) {
      this.handleDisconnect(this.opts.getEpoch())
    }
  }

  private scheduleDeferredProbe(epoch: number, delayMs: number): void {
    this.deferredEpoch = epoch
    if (this.deferredTimer !== null) {
      clearTimeout(this.deferredTimer)
    }
    this.deferredTimer = setTimeout(() => {
      this.deferredTimer = null
      const pendingEpoch = this.deferredEpoch
      this.deferredEpoch = null
      if (pendingEpoch !== null && pendingEpoch === this.opts.getEpoch() && !this.opts.isSocketOpen()) {
        this.handleDisconnect(pendingEpoch)
      }
    }, Math.max(0, delayMs))
  }
}

export interface UseWebSocketSyncOptions {
  session: SessionController
  convs: ConversationsController
  msgs: MessagesController
  socketRef: RefObject<MessengerSocket | null>
  onEpochRotated?: (convId: string, epoch: number, memberIds: readonly string[]) => void
  onPeerE2eeChanged?: (userId: string) => void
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
  onEpochRotated,
  onPeerE2eeChanged,
}: UseWebSocketSyncOptions): WebSocketSyncController {
  const {
    api,
    serverUrl,
    sessionKey,
    wsReconnectNonce,
    suppressDisconnectProbeRef,
    rotationGraceUntilRef,
    rotationAbortedNonce,
    sessionRef,
    sessionEpochRef,
    sessionAbortRef,
    handleAuthError,
    showNotice,
  } = session
  const {
    selectedConvRef,
    conversationsRef,
    markVisibleConversationRead,
    recordPersistedMessage,
    handleIncomingMessageReceipt,
    applyReadUpdated,
    applyConversationUpdated,
    applyConversationRemoved,
    applyEpochRotated,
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
  const lastResyncAtRef = useRef(0)
  const apiRef = useRef(api)
  const handleAuthErrorRef = useRef(handleAuthError)
  const probeCoordinatorRef = useRef<DisconnectProbeCoordinator | null>(null)

  useEffect(() => {
    apiRef.current = api
  }, [api])
  useEffect(() => {
    handleAuthErrorRef.current = handleAuthError
  }, [handleAuthError])

  const getProbeCoordinator = useCallback((): DisconnectProbeCoordinator => {
    if (probeCoordinatorRef.current === null) {
      probeCoordinatorRef.current = new DisconnectProbeCoordinator({
        getEpoch: () => sessionEpochRef.current,
        isProbeSuppressed: () => suppressDisconnectProbeRef.current,
        getRotationGraceUntil: () => rotationGraceUntilRef.current,
        hasSession: () => sessionRef.current !== null,
        isSocketOpen: () => socketRef.current?.isOpen() ?? false,
        probeSession: () =>
          apiRef.current.getMe(sessionRef.current?.token ?? null, sessionAbortRef.current.signal),
        onAuthError: (err, epoch) => handleAuthErrorRef.current(err, epoch),
      })
    }
    return probeCoordinatorRef.current
  }, [
    rotationGraceUntilRef,
    sessionAbortRef,
    sessionEpochRef,
    sessionRef,
    socketRef,
    suppressDisconnectProbeRef,
  ])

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
          getProbeCoordinator().cancelDeferred()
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
        case 'epoch_rotated': {
          applyEpochRotated(frame.conversation_id, frame.epoch)
          const conv = conversationsRef.current.find((c) => c.id === frame.conversation_id)
          onEpochRotated?.(frame.conversation_id, frame.epoch, conv?.members ?? [])
          break
        }
        case 'e2ee_identity_changed':
        case 'e2ee_device_changed': {
          onPeerE2eeChanged?.(frame.user_id)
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
      applyEpochRotated,
      applyReadUpdated,
      clearAckTimer,
      conversationsRef,
      getProbeCoordinator,
      handleIncomingMessageReceipt,
      markFailed,
      mergeIntoConversation,
      messagesByConvRef,
      onEpochRotated,
      onPeerE2eeChanged,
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
    (wasManual: boolean, epoch: number) => {
      if (wasManual || epoch !== sessionEpochRef.current) return

      // Anything still awaiting an ack will never get one on this connection.
      failAllPendingAcks('Connection lost before the server confirmed this message.')

      getProbeCoordinator().handleDisconnect(epoch)
    },
    [failAllPendingAcks, getProbeCoordinator, sessionEpochRef],
  )

  const handleSocketDisconnectRef = useRef(handleSocketDisconnect)
  useEffect(() => {
    handleSocketDisconnectRef.current = handleSocketDisconnect
  }, [handleSocketDisconnect])

  // Load initial directory & conversations whenever the authenticated session or serverUrl changes.
  useEffect(() => {
    if (!sessionKey) return

    const epoch = sessionEpochRef.current
    const token = sessionRef.current?.token ?? null
    const controller = new AbortController()
    hasConnectedOnceRef.current = false
    initialLoadFailedRef.current = false
    void refreshDirectoryAndConversations(token, controller.signal).then((ok) => {
      if (!ok && !controller.signal.aborted && epoch === sessionEpochRef.current) {
        initialLoadFailedRef.current = true
      }
    })

    return () => {
      controller.abort()
    }
  }, [sessionKey, serverUrl, refreshDirectoryAndConversations, sessionEpochRef, sessionRef])

  // Establish (or rotate) the WebSocket connection whenever the session, serverUrl, or rotation nonce changes.
  useEffect(() => {
    if (!sessionKey) return

    getProbeCoordinator().cancelDeferred()
    const epoch = sessionEpochRef.current
    const token = sessionRef.current?.token ?? null
    const sock = new MessengerSocket(serverUrl, token, {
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
          handleSocketDisconnectRef.current(wasManual, epoch)
        }
      },
    })
    socketRef.current = sock
    sock.connect()

    return () => {
      getProbeCoordinator().cancelDeferred()
      if (socketRef.current === sock) {
        socketRef.current = null
      }
      sock.close('effect_cleanup')
    }
  }, [
    sessionKey,
    serverUrl,
    wsReconnectNonce,
    getProbeCoordinator,
    sessionEpochRef,
    sessionRef,
    socketRef,
  ])

  // If a sibling tab aborts password rotation, immediately run any deferred disconnect probe.
  useEffect(() => {
    if (rotationAbortedNonce === 0) return
    getProbeCoordinator().onRotationAborted()
  }, [getProbeCoordinator, rotationAbortedNonce])

  // Cancel any pending deferred disconnect timer on unmount.
  useEffect(
    () => () => {
      probeCoordinatorRef.current?.cancelDeferred()
    },
    [],
  )

  // Returning to the foreground (mobile background, sleeping laptop): kick the socket, catch up,
  // and advance the read cursor for the visible conversation.
  useEffect(() => {
    if (!sessionKey) return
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
  }, [sessionKey, markVisibleConversationRead, resync, socketRef])

  const resetWebSocket = useCallback(() => {
    probeCoordinatorRef.current?.cancelDeferred()
    seenMessageIdsRef.current.clear()
    hasConnectedOnceRef.current = false
    setSocketStatus('disconnected')
  }, [])

  return {
    socketStatus,
    resetWebSocket,
  }
}
