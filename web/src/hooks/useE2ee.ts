import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { isAbortError } from '../api'
import { E2eeEngine, type E2eeSetupResult, type QrVerifyResult } from '../e2ee/engine'
import { createDefaultE2eeVaultStore } from '../e2ee/store'
import {
  E2EE_MESSAGE_CONTENT_TYPE,
  type ConversationSecurityState,
  type DecryptedMessageInfo,
  type E2eeAttachmentDescriptor,
  type E2eeBootstrapStatus,
  type UserDevice,
  type VerifiedContactState,
} from '../e2ee/types'
import type { AttachmentMeta, Conversation, Message, UiMessage } from '../types'
import type { SessionController } from './useSession'

export interface PendingPlaintextAction {
  convId: string
  missingUserIds: string[]
  kind: 'text' | 'image'
  body: string
  file?: File
  replaceMsgId?: string
}

export interface UseE2eeOptions {
  session: SessionController
}

export interface E2eeController {
  status: E2eeBootstrapStatus
  revision: number
  hasServerBackup: boolean
  bootstrapError: string | null
  deviceId: string | null
  deviceLabel: string | null
  identityPub: string | null
  myQrPayload: string | null
  myDevices: UserDevice[]
  strictVerifiedOnly: boolean
  decryptedByMsgId: Record<string, DecryptedMessageInfo>
  pendingPlaintext: PendingPlaintextAction | null
  setupModalOpen: boolean
  verifyModalOpen: boolean
  openSetupModal: () => void
  closeSetupModal: () => void
  openVerifyModal: () => void
  closeVerifyModal: () => void
  dismissPendingPlaintext: () => void
  setPendingPlaintext: (action: PendingPlaintextAction | null) => void
  setupNewIdentity: (label?: string) => Promise<E2eeSetupResult>
  restoreFromRecoveryKey: (
    recoveryKey: string,
    label?: string,
  ) => Promise<{ deviceId: string; restoredEpochsCount: number }>
  resetIdentity: (currentPassword: string, label?: string) => Promise<E2eeSetupResult>
  refreshMyDevices: () => Promise<UserDevice[]>
  revokeDevice: (deviceId: string) => Promise<{ revokedSelf: boolean }>
  clearLocalVault: () => Promise<void>
  fetchAndVerifyBundles: (userIds: readonly string[]) => Promise<Record<string, VerifiedContactState>>
  syncConversationEnvelopes: (convId: string, memberIds: readonly string[]) => Promise<number>
  verifyContactByQr: (qrPayload: string, expectedUserId?: string) => Promise<QrVerifyResult>
  markContactVerified: (userId: string) => Promise<void>
  acceptKeyChange: (userId: string, newIdentityPub: string, markVerified?: boolean) => Promise<void>
  setStrictVerifiedOnly: (enabled: boolean, convId?: string) => Promise<void>
  inspectConversationSecurity: (conv: Conversation) => ConversationSecurityState
  encryptOutgoingMessage: (
    conv: Conversation,
    text: string,
    attachment?: E2eeAttachmentDescriptor,
  ) => Promise<{ wireBody: string; epoch: number; senderDeviceId: string }>
  encryptAndUploadAttachment: (
    conv: Conversation,
    file: File,
  ) => Promise<{ uploaded: AttachmentMeta; descriptor: E2eeAttachmentDescriptor }>
  decryptDownloadedAttachment: (
    convId: string,
    descriptor: E2eeAttachmentDescriptor,
    encryptedBlob: Blob,
    serverSha256: string | null,
  ) => Promise<{ blob: Blob; sha256: string; contentType: string }>
  rotateAfterMembershipChange: (
    conv: Conversation,
    opts?: { allowHistoricalBackfill?: boolean },
  ) => Promise<{ epoch: number | null; error?: string }>
  ensureMessagesDecrypted: (
    messages: readonly Message[],
    convContext?: { id: string; members: readonly string[] },
  ) => Promise<void>
  applyDecryptedView: (msg: UiMessage) => UiMessage
  resetConversationSyncCache: (convId: string) => void
  onEpochRotated: (convId: string, epoch: number, memberIds: readonly string[]) => void
  onPeerE2eeChanged: (userId: string) => void
  resetE2ee: () => void
}

/**
 * Composite decryption cache key binding `(conversation_id, id, sender_id, body)` so
 * a compromised server cannot poison the cache by reusing a message ID across contexts.
 */
function decryptCacheKey(msg: Pick<Message, 'conversation_id' | 'id' | 'sender_id' | 'body'>): string {
  return `${msg.conversation_id}:${msg.id}:${msg.sender_id}:${msg.body}`
}

function decryptedInfoEquals(
  a: DecryptedMessageInfo | undefined,
  b: DecryptedMessageInfo,
): boolean {
  if (!a) return false
  return (
    a.status === b.status &&
    a.epoch === b.epoch &&
    a.senderDeviceId === b.senderDeviceId &&
    a.text === b.text &&
    a.error === b.error &&
    a.senderVerified === b.senderVerified &&
    a.attachment?.attachment_id === b.attachment?.attachment_id &&
    a.attachment?.file_key === b.attachment?.file_key
  )
}

interface E2eeSnapshot {
  status: E2eeBootstrapStatus
  hasServerBackup: boolean
  deviceId: string | null
  deviceLabel: string | null
  identityPub: string | null
  myQrPayload: string | null
  myDevices: UserDevice[]
  strictVerifiedOnly: boolean
}

const INITIAL_SNAPSHOT: E2eeSnapshot = {
  status: 'loading',
  hasServerBackup: false,
  deviceId: null,
  deviceLabel: null,
  identityPub: null,
  myQrPayload: null,
  myDevices: [],
  strictVerifiedOnly: false,
}

function readEngineSnapshot(engine: E2eeEngine): E2eeSnapshot {
  return {
    status: engine.getStatus(),
    hasServerBackup: engine.getHasServerBackup(),
    deviceId: engine.getDeviceId(),
    deviceLabel: engine.getDeviceLabel(),
    identityPub: engine.getIdentityPub(),
    myQrPayload: engine.getMyQrPayload(),
    myDevices: engine.getMyDevices(),
    strictVerifiedOnly: engine.getStrictVerifiedOnly(),
  }
}

export function useE2ee({ session }: UseE2eeOptions): E2eeController {
  const {
    api,
    serverUrl,
    session: activeSession,
    sessionKey,
    sessionRef,
    sessionEpochRef,
    sessionAbortRef,
    handleAuthError,
  } = session

  const [revision, setRevision] = useState(0)
  const [snapshot, setSnapshot] = useState<E2eeSnapshot>(INITIAL_SNAPSHOT)
  const [bootstrapError, setBootstrapError] = useState<string | null>(null)
  const [decryptedByMsgId, setDecryptedByMsgId] = useState<Record<string, DecryptedMessageInfo>>({})
  const [pendingPlaintext, setPendingPlaintext] = useState<PendingPlaintextAction | null>(null)
  const [setupModalOpen, setSetupModalOpen] = useState(false)
  const [verifyModalOpen, setVerifyModalOpen] = useState(false)

  const engineRef = useRef<E2eeEngine | null>(null)
  const revisionRef = useRef(0)
  const decryptedRef = useRef<Record<string, DecryptedMessageInfo>>({})
  const failedDecryptRevisionRef = useRef<Map<string, number>>(new Map())
  const decryptInFlightRef = useRef<Set<string>>(new Set())
  const syncedEpochAttemptRef = useRef<Set<string>>(new Set())
  const pendingResetConvsRef = useRef<Set<string>>(new Set())

  useEffect(() => {
    decryptedRef.current = decryptedByMsgId
  }, [decryptedByMsgId])

  useEffect(() => {
    revisionRef.current = revision
  }, [revision])

  // Instantiate & bootstrap E2eeEngine only when the authenticated user/server session changes,
  // never when `updateSessionUser` refreshes the user object reference.
  const sessionUserId = activeSession?.user.id ?? null
  useEffect(() => {
    if (!sessionKey || !sessionUserId) {
      engineRef.current?.dispose()
      engineRef.current = null
      decryptedRef.current = {}
      failedDecryptRevisionRef.current.clear()
      syncedEpochAttemptRef.current.clear()
      pendingResetConvsRef.current.clear()
      return
    }

    const epoch = sessionEpochRef.current
    const expectedUserId = sessionUserId
    const controller = new AbortController()
    const engine = new E2eeEngine({
      api,
      serverUrl,
      userId: expectedUserId,
      getToken: () => {
        if (
          epoch !== sessionEpochRef.current ||
          controller.signal.aborted ||
          sessionRef.current?.user.id !== expectedUserId
        ) {
          throw new DOMException('E2EE session invalidated', 'AbortError')
        }
        return sessionRef.current?.token ?? null
      },
      store: createDefaultE2eeVaultStore(),
      onChange: () => {
        if (epoch !== sessionEpochRef.current || controller.signal.aborted || engine.isDisposed()) {
          return
        }
        const nextSnap = readEngineSnapshot(engine)
        if (nextSnap.status !== 'ready') {
          decryptedRef.current = {}
          failedDecryptRevisionRef.current.clear()
          syncedEpochAttemptRef.current.clear()
          pendingResetConvsRef.current.clear()
          setDecryptedByMsgId({})
        }
        setSnapshot(nextSnap)
        setRevision((n) => {
          const next = n + 1
          revisionRef.current = next
          return next
        })
      },
    })
    engineRef.current = engine

    void engine
      .bootstrap(controller.signal)
      .then(() => {
        if (epoch !== sessionEpochRef.current || controller.signal.aborted || engine.isDisposed()) {
          return
        }
        setBootstrapError(null)
        setSnapshot(readEngineSnapshot(engine))
        setRevision((n) => {
          const next = n + 1
          revisionRef.current = next
          return next
        })
      })
      .catch((err: unknown) => {
        if (
          epoch !== sessionEpochRef.current ||
          controller.signal.aborted ||
          engine.isDisposed() ||
          isAbortError(err)
        ) {
          return
        }
        if (handleAuthError(err, epoch)) return
        setBootstrapError(err instanceof Error ? err.message : 'Failed to initialize E2EE.')
        setSnapshot({ ...INITIAL_SNAPSHOT, status: 'error' })
      })

    return () => {
      engine.dispose()
      controller.abort()
      if (engineRef.current === engine) {
        engineRef.current = null
      }
    }
  }, [api, handleAuthError, serverUrl, sessionEpochRef, sessionKey, sessionRef, sessionUserId])

  const getEngine = useCallback((): E2eeEngine => {
    const engine = engineRef.current
    if (!engine) throw new Error('End-to-end encryption engine is not ready.')
    return engine
  }, [])

  const openSetupModal = useCallback(() => setSetupModalOpen(true), [])
  const closeSetupModal = useCallback(() => setSetupModalOpen(false), [])
  const openVerifyModal = useCallback(() => setVerifyModalOpen(true), [])
  const closeVerifyModal = useCallback(() => setVerifyModalOpen(false), [])
  const dismissPendingPlaintext = useCallback(() => setPendingPlaintext(null), [])

  const setupNewIdentity = useCallback(
    async (label?: string) => {
      const res = await getEngine().setupNewIdentity(label, sessionAbortRef.current.signal)
      syncedEpochAttemptRef.current.clear()
      failedDecryptRevisionRef.current.clear()
      pendingResetConvsRef.current.clear()
      decryptedRef.current = {}
      setDecryptedByMsgId({})
      return res
    },
    [getEngine, sessionAbortRef],
  )

  const restoreFromRecoveryKey = useCallback(
    async (recoveryKey: string, label?: string) => {
      const res = await getEngine().restoreFromRecoveryKey(
        recoveryKey,
        label,
        sessionAbortRef.current.signal,
      )
      syncedEpochAttemptRef.current.clear()
      failedDecryptRevisionRef.current.clear()
      pendingResetConvsRef.current.clear()
      decryptedRef.current = {}
      setDecryptedByMsgId({})
      return res
    },
    [getEngine, sessionAbortRef],
  )

  const resetIdentity = useCallback(
    async (currentPassword: string, label?: string) => {
      const res = await getEngine().resetIdentity(
        currentPassword,
        label,
        sessionAbortRef.current.signal,
      )
      syncedEpochAttemptRef.current.clear()
      failedDecryptRevisionRef.current.clear()
      pendingResetConvsRef.current.clear()
      decryptedRef.current = {}
      setDecryptedByMsgId({})
      return res
    },
    [getEngine, sessionAbortRef],
  )

  const refreshMyDevices = useCallback(
    () => getEngine().refreshMyDevices(sessionAbortRef.current.signal),
    [getEngine, sessionAbortRef],
  )

  const revokeDevice = useCallback(
    async (deviceId: string) => {
      const res = await getEngine().revokeDevice(deviceId, sessionAbortRef.current.signal)
      if (res.revokedSelf) {
        syncedEpochAttemptRef.current.clear()
        failedDecryptRevisionRef.current.clear()
        pendingResetConvsRef.current.clear()
        decryptedRef.current = {}
        setDecryptedByMsgId({})
      }
      return res
    },
    [getEngine, sessionAbortRef],
  )

  const clearLocalVault = useCallback(async () => {
    await getEngine().clearLocalVault()
    syncedEpochAttemptRef.current.clear()
    failedDecryptRevisionRef.current.clear()
    pendingResetConvsRef.current.clear()
    decryptedRef.current = {}
    setDecryptedByMsgId({})
  }, [getEngine])

  const fetchAndVerifyBundles = useCallback(
    (userIds: readonly string[]) => {
      const engine = engineRef.current
      if (!engine) return Promise.resolve({})
      return engine.fetchAndVerifyBundles(userIds, sessionAbortRef.current.signal)
    },
    [sessionAbortRef],
  )

  const syncConversationEnvelopes = useCallback(
    async (convId: string, memberIds: readonly string[]) => {
      const engine = engineRef.current
      if (!engine || engine.getStatus() !== 'ready') return 0
      const unwrapped = await engine.syncConversationEnvelopes(
        convId,
        memberIds,
        sessionAbortRef.current.signal,
      )
      if (unwrapped > 0) {
        failedDecryptRevisionRef.current.clear()
        // Clear failed decryption cache entries so they re-decrypt now.
        setDecryptedByMsgId((prev) => {
          let changed = false
          const next: Record<string, DecryptedMessageInfo> = {}
          for (const [key, info] of Object.entries(prev)) {
            if (info.status === 'failed') {
              changed = true
            } else {
              next[key] = info
            }
          }
          return changed ? next : prev
        })
      }
      return unwrapped
    },
    [sessionAbortRef],
  )

  const clearFailedSyncCaches = useCallback(() => {
    syncedEpochAttemptRef.current.clear()
    failedDecryptRevisionRef.current.clear()
  }, [])

  const verifyContactByQr = useCallback(
    async (qrPayload: string, expectedUserId?: string) => {
      const res = await getEngine().verifyContactByQr(qrPayload, expectedUserId)
      clearFailedSyncCaches()
      return res
    },
    [clearFailedSyncCaches, getEngine],
  )

  const markContactVerified = useCallback(
    async (userId: string) => {
      await getEngine().markContactVerified(userId)
      clearFailedSyncCaches()
    },
    [clearFailedSyncCaches, getEngine],
  )

  const acceptKeyChange = useCallback(
    async (userId: string, newIdentityPub: string, markVerified = false) => {
      await getEngine().acceptKeyChange(userId, newIdentityPub, markVerified)
      clearFailedSyncCaches()
    },
    [clearFailedSyncCaches, getEngine],
  )

  const setStrictVerifiedOnly = useCallback(
    async (enabled: boolean, convId?: string) => {
      await getEngine().setStrictVerifiedOnly(enabled, convId)
      clearFailedSyncCaches()
    },
    [clearFailedSyncCaches, getEngine],
  )

  const inspectConversationSecurity = useCallback(
    (conv: Conversation): ConversationSecurityState => {
      const engine = engineRef.current
      if (!engine) {
        return {
          kind: 'e2ee_not_ready',
          currentEpoch: conv.current_e2ee_epoch ?? 0,
          strictMode: false,
          missingE2eeUserIds: [],
          changedUserIds: [],
          downgradedUserIds: [],
          unverifiedUserIds: [],
          contacts: {},
        }
      }
      return engine.inspectConversationSecurity(conv)
    },
    // `revision` dependency ensures consumers re-read security state after verification updates.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [revision],
  )

  const encryptOutgoingMessage = useCallback(
    (conv: Conversation, text: string, attachment?: E2eeAttachmentDescriptor) =>
      getEngine().encryptOutgoingMessage(conv, text, attachment, sessionAbortRef.current.signal),
    [getEngine, sessionAbortRef],
  )

  const encryptAndUploadAttachment = useCallback(
    (conv: Conversation, file: File) =>
      getEngine().encryptAndUploadAttachment(conv, file, sessionAbortRef.current.signal),
    [getEngine, sessionAbortRef],
  )

  const decryptDownloadedAttachment = useCallback(
    (
      convId: string,
      descriptor: E2eeAttachmentDescriptor,
      encryptedBlob: Blob,
      serverSha256: string | null,
    ) =>
      getEngine().decryptDownloadedAttachment(convId, descriptor, encryptedBlob, serverSha256),
    [getEngine],
  )

  const rotateAfterMembershipChange = useCallback(
    (conv: Conversation, opts?: { allowHistoricalBackfill?: boolean }) =>
      engineRef.current
        ? engineRef.current.rotateAfterMembershipChange(conv, {
            allowHistoricalBackfill: opts?.allowHistoricalBackfill,
            signal: sessionAbortRef.current.signal,
          })
        : Promise.resolve({ epoch: null }),
    [sessionAbortRef],
  )

  const ensureMessagesDecrypted = useCallback(
    async (
      messages: readonly Message[],
      convContext?: { id: string; members: readonly string[] },
    ) => {
      const engine = engineRef.current
      if (!engine || engine.isDisposed()) return
      const sessionEpoch = sessionEpochRef.current
      const currentRevision = revisionRef.current
      const startStatus = engine.getStatus()

      const isStale = () =>
        sessionEpoch !== sessionEpochRef.current ||
        engine !== engineRef.current ||
        engine.isDisposed() ||
        (startStatus === 'ready' && engine.getStatus() !== 'ready')

      const candidates = messages.filter((m) => {
        if (m.content_type !== E2EE_MESSAGE_CONTENT_TYPE) return false
        const key = decryptCacheKey(m)
        const cached = decryptedRef.current[key]
        if (cached && cached.status === 'decrypted') return false
        if (
          cached &&
          cached.status === 'failed' &&
          failedDecryptRevisionRef.current.get(key) === currentRevision
        ) {
          return false
        }
        if (decryptInFlightRef.current.has(key)) return false
        return true
      })
      if (candidates.length === 0) return

      const candidateKeys = candidates.map((m) => decryptCacheKey(m))
      const touchedConvIds = new Set(candidates.map((m) => m.conversation_id))
      for (const key of candidateKeys) decryptInFlightRef.current.add(key)
      try {
        const updates: Record<string, DecryptedMessageInfo> = {}
        let needEnvelopeSyncForConv: string | null = null
        let minMissingEpoch = Number.POSITIVE_INFINITY

        for (const msg of candidates) {
          const key = decryptCacheKey(msg)
          const info = await engine.decryptMessage(msg)
          if (isStale()) return
          if (!info) continue
          if (
            info.status === 'failed' &&
            info.epoch > 0 &&
            engine.getStatus() === 'ready' &&
            convContext &&
            convContext.id === msg.conversation_id
          ) {
            const attemptKey = `${msg.conversation_id}:${info.epoch}`
            if (!syncedEpochAttemptRef.current.has(attemptKey)) {
              syncedEpochAttemptRef.current.add(attemptKey)
              needEnvelopeSyncForConv = msg.conversation_id
              if (info.epoch < minMissingEpoch) minMissingEpoch = info.epoch
            }
          }
          updates[key] = info
        }

        if (needEnvelopeSyncForConv && convContext) {
          const newlyUnwrapped = await engine
            .syncConversationEnvelopes(
              needEnvelopeSyncForConv,
              convContext.members,
              sessionAbortRef.current.signal,
              Number.isFinite(minMissingEpoch)
                ? { fromEpoch: Math.max(0, minMissingEpoch - 1) }
                : undefined,
            )
            .catch(() => 0)
          if (isStale()) return
          if (newlyUnwrapped > 0) {
            for (const msg of candidates) {
              const key = decryptCacheKey(msg)
              if (updates[key]?.status === 'failed') {
                const retryInfo = await engine.decryptMessage(msg)
                if (isStale()) return
                if (retryInfo) updates[key] = retryInfo
              }
            }
          }
        }

        if (isStale()) return

        for (const [key, info] of Object.entries(updates)) {
          if (info.status === 'failed') {
            // Stamp failures with the revision captured when this pass started so a
            // concurrent manual Refresh (`resetConversationSyncCache`) is never suppressed.
            failedDecryptRevisionRef.current.set(key, currentRevision)
          } else {
            failedDecryptRevisionRef.current.delete(key)
          }
        }

        if (Object.keys(updates).length > 0 && !isStale()) {
          setDecryptedByMsgId((prev) => {
            let changed = false
            for (const [key, info] of Object.entries(updates)) {
              if (!decryptedInfoEquals(prev[key], info)) {
                changed = true
                break
              }
            }
            return changed ? { ...prev, ...updates } : prev
          })
        }
      } finally {
        for (const key of candidateKeys) decryptInFlightRef.current.delete(key)
        let shouldRebump = false
        for (const cid of touchedConvIds) {
          if (!pendingResetConvsRef.current.has(cid)) continue
          shouldRebump = true
          const prefix = `${cid}:`
          let stillInFlight = false
          for (const key of decryptInFlightRef.current) {
            if (key.startsWith(prefix)) {
              stillInFlight = true
              break
            }
          }
          if (!stillInFlight) {
            pendingResetConvsRef.current.delete(cid)
          }
        }
        if (shouldRebump && !isStale()) {
          setRevision((n) => {
            const next = n + 1
            revisionRef.current = next
            return next
          })
        }
      }
    },
    [sessionAbortRef, sessionEpochRef],
  )

  const applyDecryptedView = useCallback(
    (msg: UiMessage): UiMessage => {
      if (msg.content_type !== E2EE_MESSAGE_CONTENT_TYPE) return msg
      // Only trust `msg.e2ee` on local optimistic rows (`seq <= 0`); persisted rows
      // must come strictly from local client decryption keyed by `(conv, id, sender, body)`.
      const cacheKey = decryptCacheKey(msg)
      const info = decryptedByMsgId[cacheKey] ?? (msg.seq <= 0 ? msg.e2ee : undefined)
      if (!info) {
        return msg.e2ee !== undefined && msg.seq > 0 ? { ...msg, e2ee: undefined } : msg
      }
      if (info === msg.e2ee) return msg
      return { ...msg, e2ee: info }
    },
    [decryptedByMsgId],
  )

  const resetConversationSyncCache = useCallback((convId: string) => {
    const prefix = `${convId}:`
    for (const key of syncedEpochAttemptRef.current) {
      if (key.startsWith(prefix)) syncedEpochAttemptRef.current.delete(key)
    }
    for (const key of failedDecryptRevisionRef.current.keys()) {
      if (key.startsWith(prefix)) failedDecryptRevisionRef.current.delete(key)
    }
    // If a decryption pass for `convId` is already in flight, queue a follow-up revision
    // bump once it exits `decryptInFlightRef` so manual Refresh is never swallowed.
    for (const key of decryptInFlightRef.current) {
      if (key.startsWith(prefix)) {
        pendingResetConvsRef.current.add(convId)
        break
      }
    }
    setDecryptedByMsgId((prev) => {
      let changed = false
      const next: Record<string, DecryptedMessageInfo> = {}
      for (const [key, info] of Object.entries(prev)) {
        if (key.startsWith(prefix) && info.status === 'failed') {
          changed = true
        } else {
          next[key] = info
        }
      }
      if (changed) decryptedRef.current = next
      return changed ? next : prev
    })
    setRevision((n) => {
      const next = n + 1
      revisionRef.current = next
      return next
    })
  }, [])

  const onEpochRotated = useCallback(
    (convId: string, epoch: number, memberIds: readonly string[]) => {
      syncedEpochAttemptRef.current.delete(`${convId}:${epoch}`)
      void syncConversationEnvelopes(convId, memberIds).catch(() => {})
    },
    [syncConversationEnvelopes],
  )

  const onPeerE2eeChanged = useCallback(
    (userId: string) => {
      const engine = engineRef.current
      if (!engine) return
      void engine.fetchAndVerifyBundles([userId], sessionAbortRef.current.signal).catch(() => {})
      if (userId === sessionUserId) {
        void engine.refreshMyDevices(sessionAbortRef.current.signal).catch(() => {})
      }
    },
    [sessionAbortRef, sessionUserId],
  )

  const resetE2ee = useCallback(() => {
    engineRef.current?.dispose()
    engineRef.current = null
    revisionRef.current = 0
    decryptedRef.current = {}
    failedDecryptRevisionRef.current.clear()
    decryptInFlightRef.current.clear()
    syncedEpochAttemptRef.current.clear()
    pendingResetConvsRef.current.clear()
    setDecryptedByMsgId({})
    setPendingPlaintext(null)
    setSetupModalOpen(false)
    setVerifyModalOpen(false)
    setBootstrapError(null)
    setSnapshot(INITIAL_SNAPSHOT)
    setRevision(0)
  }, [])

  return useMemo(
    () => ({
      status: snapshot.status,
      revision,
      hasServerBackup: snapshot.hasServerBackup,
      bootstrapError,
      deviceId: snapshot.deviceId,
      deviceLabel: snapshot.deviceLabel,
      identityPub: snapshot.identityPub,
      myQrPayload: snapshot.myQrPayload,
      myDevices: snapshot.myDevices,
      strictVerifiedOnly: snapshot.strictVerifiedOnly,
      decryptedByMsgId,
      pendingPlaintext,
      setupModalOpen,
      verifyModalOpen,
      openSetupModal,
      closeSetupModal,
      openVerifyModal,
      closeVerifyModal,
      dismissPendingPlaintext,
      setPendingPlaintext,
      setupNewIdentity,
      restoreFromRecoveryKey,
      resetIdentity,
      refreshMyDevices,
      revokeDevice,
      clearLocalVault,
      fetchAndVerifyBundles,
      syncConversationEnvelopes,
      verifyContactByQr,
      markContactVerified,
      acceptKeyChange,
      setStrictVerifiedOnly,
      inspectConversationSecurity,
      encryptOutgoingMessage,
      encryptAndUploadAttachment,
      decryptDownloadedAttachment,
      rotateAfterMembershipChange,
      ensureMessagesDecrypted,
      applyDecryptedView,
      resetConversationSyncCache,
      onEpochRotated,
      onPeerE2eeChanged,
      resetE2ee,
    }),
    [
      acceptKeyChange,
      applyDecryptedView,
      bootstrapError,
      clearLocalVault,
      closeSetupModal,
      closeVerifyModal,
      decryptDownloadedAttachment,
      decryptedByMsgId,
      dismissPendingPlaintext,
      encryptAndUploadAttachment,
      encryptOutgoingMessage,
      ensureMessagesDecrypted,
      fetchAndVerifyBundles,
      inspectConversationSecurity,
      markContactVerified,
      onEpochRotated,
      onPeerE2eeChanged,
      openSetupModal,
      openVerifyModal,
      pendingPlaintext,
      refreshMyDevices,
      resetConversationSyncCache,
      resetE2ee,
      resetIdentity,
      restoreFromRecoveryKey,
      revision,
      revokeDevice,
      rotateAfterMembershipChange,
      setStrictVerifiedOnly,
      setupModalOpen,
      setupNewIdentity,
      snapshot,
      syncConversationEnvelopes,
      verifyContactByQr,
      verifyModalOpen,
    ],
  )
}
