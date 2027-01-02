import { ApiClientError, type MessengerApi } from '../api.ts'
import type { AttachmentMeta, Conversation, Message } from '../types.ts'
import {
  computeSafetyNumber,
  decodeBase64,
  decodeRecoveryKey,
  decryptAttachmentBlob,
  decryptKeyBackup,
  decryptMessageBody,
  deriveBackupKey,
  encodeBase64,
  encryptAttachmentBlob,
  encryptKeyBackup,
  encryptMessageBody,
  formatQrIdentityPayload,
  generateDeviceKeyMaterial,
  generateEpochKey,
  generateRecoveryKey,
  generateRootIdentityKeyPair,
  importP256PrivateKey,
  isWebCryptoAvailable,
  parseE2eeMessageEnvelope,
  parseQrIdentityPayload,
  randomBytes,
  randomUuid,
  signDeviceRoot,
  unwrapEpochKey,
  utf8Decode,
  utf8Encode,
  verifyDeviceRootSignature,
  wrapEpochKey,
} from './crypto.ts'
import {
  makeVaultAccountKey,
  withVaultAccountLock,
  type E2eeVaultRecord,
  type E2eeVaultStore,
} from './store.ts'
import {
  E2EE_MESSAGE_CONTENT_TYPE,
  E2EE_ROTATION_MAX_AGE_MS,
  E2EE_ROTATION_MAX_MESSAGES,
  MAX_IMAGE_BYTES,
  type ConversationSecurityState,
  type DecryptedMessageInfo,
  type E2eeAttachmentDescriptor,
  type E2eeBootstrapStatus,
  type EpochLocalMeta,
  type HistoricalEnvelopeInput,
  type KeyBackupPayloadV1,
  type NewEpochEnvelopeInput,
  type PinnedIdentity,
  type UserDevice,
  type UserE2eeBundle,
  type VerifiedContactState,
} from './types.ts'

const MAX_BACKUP_RETRY_ATTEMPTS = 4
const MAX_EPOCH_ROTATE_ATTEMPTS = 3
const MAX_BUNDLE_BATCH_SIZE = 128
const MAX_BACKFILL_BATCH_SIZE = 128

export interface E2eeEngineOptions {
  api: MessengerApi
  serverUrl: string
  userId: string
  getToken: () => string | null
  store: E2eeVaultStore
  onChange?: () => void
  now?: () => number
}

export interface E2eeSetupResult {
  recoveryKey: string
  deviceId: string
  identityPub: string
}

export interface QrVerifyResult {
  userId: string
  identityPub: string
  outcome: 'pinned_day0' | 'verified_match' | 'mismatch_alarm'
  previousIdentityPub?: string
  safetyNumber: string | null
}

function localSealAad(userId: string): Uint8Array<ArrayBuffer> {
  return utf8Encode(`e2ee:local-root:v1:${userId}`)
}

async function sealRootPrivD(
  backupKey: CryptoKey,
  userId: string,
  rootPrivDB64: string,
): Promise<{ nonce: string; ciphertext: string }> {
  const nonce = randomBytes(12)
  const ct = new Uint8Array(
    await globalThis.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: localSealAad(userId), tagLength: 128 },
      backupKey,
      utf8Encode(rootPrivDB64),
    ),
  )
  return { nonce: encodeBase64(nonce), ciphertext: encodeBase64(ct) }
}

async function unsealRootPrivD(
  backupKey: CryptoKey,
  userId: string,
  sealed: { nonce: string; ciphertext: string },
): Promise<string> {
  const plain = new Uint8Array(
    await globalThis.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: decodeBase64(sealed.nonce),
        additionalData: localSealAad(userId),
        tagLength: 128,
      },
      backupKey,
      decodeBase64(sealed.ciphertext),
    ),
  )
  return utf8Decode(plain)
}

function defaultDeviceLabel(): string {
  if (typeof navigator === 'undefined' || !navigator.userAgent) {
    return 'Web Browser'
  }
  const ua = navigator.userAgent
  let browser = 'Browser'
  if (/Edg\//i.test(ua)) browser = 'Edge'
  else if (/Firefox\//i.test(ua)) browser = 'Firefox'
  else if (/Chrome\//i.test(ua) && !/Chromium/i.test(ua)) browser = 'Chrome'
  else if (/Safari\//i.test(ua) && !/Chrome|Chromium/i.test(ua)) browser = 'Safari'

  let os = 'Web'
  if (/iPhone|iPad|iPod/i.test(ua)) os = 'iOS'
  else if (/Android/i.test(ua)) os = 'Android'
  else if (/Mac OS X/i.test(ua)) os = 'macOS'
  else if (/Windows/i.test(ua)) os = 'Windows'
  else if (/Linux/i.test(ua)) os = 'Linux'

  return `${browser} on ${os}`
}

function setsEqual(a: readonly string[] | undefined, b: readonly string[]): boolean {
  if (!a || a.length !== b.length) return false
  const setA = new Set(a)
  if (setA.size !== b.length) return false
  for (const item of b) {
    if (!setA.has(item)) return false
  }
  return true
}

function hasRemovedItem(prev: readonly string[] | undefined, next: readonly string[]): boolean {
  if (!prev || prev.length === 0) return false
  const nextSet = new Set(next)
  return prev.some((item) => !nextSet.has(item))
}

function deviceCacheKey(userId: string, deviceId: string): string {
  return `${userId}:${deviceId}`
}

function verifiedContactEquals(
  a: VerifiedContactState | undefined,
  b: VerifiedContactState,
): boolean {
  if (!a) return false
  if (
    a.userId !== b.userId ||
    a.status !== b.status ||
    a.pinnedIdentityPub !== b.pinnedIdentityPub ||
    a.serverIdentityPub !== b.serverIdentityPub ||
    (a.qrMismatchIdentityPub ?? null) !== (b.qrMismatchIdentityPub ?? null) ||
    (a.qrMismatchSafetyNumber ?? null) !== (b.qrMismatchSafetyNumber ?? null) ||
    a.rejectedDeviceCount !== b.rejectedDeviceCount ||
    a.safetyNumber !== b.safetyNumber ||
    a.verifiedDevices.length !== b.verifiedDevices.length
  ) {
    return false
  }
  for (let i = 0; i < a.verifiedDevices.length; i += 1) {
    const da = a.verifiedDevices[i]
    const db = b.verifiedDevices[i]
    if (
      da.device_id !== db.device_id ||
      da.sign_pub !== db.sign_pub ||
      da.dh_pub !== db.dh_pub ||
      da.revoked_at !== db.revoked_at
    ) {
      return false
    }
  }
  return true
}

function mergeEpochMaps(
  local: Record<string, Record<string, EpochLocalMeta>>,
  remote: Record<string, Record<string, string>>,
  nowMs: number,
): boolean {
  let changed = false
  for (const [convId, epochMap] of Object.entries(remote)) {
    if (!local[convId]) local[convId] = {}
    for (const [epochStr, keyB64] of Object.entries(epochMap)) {
      if (!local[convId][epochStr]) {
        local[convId][epochStr] = {
          key_b64: keyB64,
          created_at_ms: nowMs,
          messages_sent: 0,
        }
        changed = true
      }
    }
  }
  return changed
}

function mergeEpochMetaMaps(
  target: Record<string, Record<string, EpochLocalMeta>>,
  incoming: Record<string, Record<string, EpochLocalMeta>>,
): boolean {
  let changed = false
  for (const [convId, epMap] of Object.entries(incoming)) {
    if (!target[convId]) target[convId] = {}
    for (const [epStr, meta] of Object.entries(epMap)) {
      const existing = target[convId][epStr]
      if (!existing) {
        target[convId][epStr] = { ...meta }
        changed = true
      } else if (meta.messages_sent > existing.messages_sent) {
        existing.messages_sent = meta.messages_sent
        changed = true
      }
    }
  }
  return changed
}

const MAX_PREVIOUS_IDENTITY_PUBS = 8

function mergePreviousIdentityPubs(
  a?: readonly string[],
  b?: readonly string[],
  extra?: string,
  excludePub?: string,
): string[] | undefined {
  const seen = new Set<string>()
  const out: string[] = []
  const push = (pub?: string) => {
    if (!pub || pub === excludePub || seen.has(pub)) return
    seen.add(pub)
    out.push(pub)
  }
  // Keep newest archived keys first so the cap retains the most recent historical keys.
  push(extra)
  if (a) for (const p of a) push(p)
  if (b) for (const p of b) push(p)
  if (out.length === 0) return undefined
  return out.slice(0, MAX_PREVIOUS_IDENTITY_PUBS)
}

function mergePinnedIdentities(
  local: Record<string, PinnedIdentity>,
  remote: Record<string, PinnedIdentity>,
  skipUserIds?: ReadonlySet<string>,
): boolean {
  let changed = false
  for (const [uid, rem] of Object.entries(remote)) {
    if (skipUserIds?.has(uid)) continue
    const existing = local[uid]
    if (!existing) {
      local[uid] = structuredClone(rem)
      changed = true
    } else if (existing.identity_pub === rem.identity_pub) {
      const next: PinnedIdentity = { ...existing }
      let entryChanged = false
      if (existing.trust !== 'verified' && rem.trust === 'verified') {
        next.trust = 'verified'
        next.verified_at = rem.verified_at ?? existing.verified_at ?? new Date().toISOString()
        entryChanged = true
      }
      if (
        !existing.mismatch_alarm &&
        rem.mismatch_alarm &&
        isNewerTimestamp(rem.mismatch_alarm.detected_at, existing.pinned_at) &&
        (!existing.verified_at ||
          isNewerTimestamp(rem.mismatch_alarm.detected_at, existing.verified_at))
      ) {
        next.mismatch_alarm = { ...rem.mismatch_alarm }
        entryChanged = true
      } else if (
        existing.mismatch_alarm &&
        !rem.mismatch_alarm &&
        (isNewerTimestamp(rem.pinned_at, existing.mismatch_alarm.detected_at) ||
          isNewerTimestamp(rem.verified_at ?? undefined, existing.mismatch_alarm.detected_at))
      ) {
        next.mismatch_alarm = null
        if (isNewerTimestamp(rem.pinned_at, existing.pinned_at)) {
          next.pinned_at = rem.pinned_at
        }
        entryChanged = true
      }
      const mergedPrev = mergePreviousIdentityPubs(
        existing.previous_identity_pubs,
        rem.previous_identity_pubs,
        undefined,
        existing.identity_pub,
      )
      if (
        (mergedPrev?.length ?? 0) !== (existing.previous_identity_pubs?.length ?? 0) ||
        mergedPrev?.some((p, idx) => p !== existing.previous_identity_pubs?.[idx])
      ) {
        next.previous_identity_pubs = mergedPrev
        entryChanged = true
      }
      if (entryChanged) {
        local[uid] = next
        changed = true
      }
    } else if (Date.parse(rem.pinned_at) > Date.parse(existing.pinned_at)) {
      // Newer explicit key-change acceptance on another tab/device supersedes an older pin.
      // Only preserve explicitly archived `previous_identity_pubs` (never auto-archive the
      // superseded `identity_pub`, which may have been a rejected TOFU/MitM key).
      const next = structuredClone(rem)
      next.previous_identity_pubs = mergePreviousIdentityPubs(
        rem.previous_identity_pubs,
        existing.previous_identity_pubs,
        undefined,
        rem.identity_pub,
      )
      local[uid] = next
      changed = true
    } else {
      const mergedPrev = mergePreviousIdentityPubs(
        existing.previous_identity_pubs,
        rem.previous_identity_pubs,
        undefined,
        existing.identity_pub,
      )
      if (
        (mergedPrev?.length ?? 0) !== (existing.previous_identity_pubs?.length ?? 0) ||
        mergedPrev?.some((p, idx) => p !== existing.previous_identity_pubs?.[idx])
      ) {
        local[uid] = { ...existing, previous_identity_pubs: mergedPrev }
        changed = true
      }
    }
  }
  return changed
}

function isNewerTimestamp(candidate?: string, current?: string): boolean {
  if (!candidate) return false
  if (!current) return true
  const candMs = Date.parse(candidate)
  const currMs = Date.parse(current)
  if (Number.isNaN(candMs)) return false
  if (Number.isNaN(currMs)) return true
  return candMs > currMs
}

/**
 * Returns an ISO-8601 timestamp strictly greater than every valid prior timestamp
 * (and at least `nowMs`), so explicit user mutations like QR mismatch alarms or
 * Strict Mode toggles cannot be silently overwritten by clock-skewed sibling devices.
 */
function monotonicNextIso(nowMs: number, ...priorIsos: (string | null | undefined)[]): string {
  let maxPrior = Number.NEGATIVE_INFINITY
  for (const iso of priorIsos) {
    if (!iso) continue
    const ms = Date.parse(iso)
    if (!Number.isNaN(ms) && ms > maxPrior) {
      maxPrior = ms
    }
  }
  const effectiveMs = maxPrior === Number.NEGATIVE_INFINITY ? nowMs : Math.max(nowMs, maxPrior + 1)
  return new Date(effectiveMs).toISOString()
}

function linkAbortSignals(primary: AbortSignal, secondary?: AbortSignal): AbortSignal {
  if (!secondary) return primary
  if (primary.aborted) return primary
  if (secondary.aborted) return secondary
  if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.any === 'function') {
    return AbortSignal.any([primary, secondary])
  }
  const controller = new AbortController()
  const onAbort = () => controller.abort()
  primary.addEventListener('abort', onAbort, { once: true })
  secondary.addEventListener('abort', onAbort, { once: true })
  return controller.signal
}

function mergeStrictSettings(
  local: {
    strictVerifiedOnly: boolean
    strictUpdatedAt?: string
    strictConversations: Record<string, boolean>
    strictConversationsUpdatedAt?: Record<string, string>
  },
  remote: {
    strict_verified_only: boolean
    strict_updated_at?: string
    strict_conversations: Record<string, boolean>
    strict_conversations_updated_at?: Record<string, string>
  },
): boolean {
  let changed = false
  if (remote.strict_updated_at || local.strictUpdatedAt) {
    if (isNewerTimestamp(remote.strict_updated_at, local.strictUpdatedAt)) {
      if (local.strictVerifiedOnly !== remote.strict_verified_only) {
        local.strictVerifiedOnly = remote.strict_verified_only
        changed = true
      }
      local.strictUpdatedAt = remote.strict_updated_at
    }
  } else if (remote.strict_verified_only && !local.strictVerifiedOnly) {
    local.strictVerifiedOnly = true
    changed = true
  }

  const allConvIds = new Set<string>([
    ...Object.keys(local.strictConversations),
    ...Object.keys(remote.strict_conversations),
    ...Object.keys(local.strictConversationsUpdatedAt ?? {}),
    ...Object.keys(remote.strict_conversations_updated_at ?? {}),
  ])
  for (const cid of allConvIds) {
    const localTs = local.strictConversationsUpdatedAt?.[cid]
    const remoteTs = remote.strict_conversations_updated_at?.[cid]
    const remoteVal = Boolean(remote.strict_conversations[cid])
    const localVal = Boolean(local.strictConversations[cid])
    if (remoteTs || localTs) {
      if (isNewerTimestamp(remoteTs, localTs)) {
        if (remoteVal) {
          local.strictConversations[cid] = true
        } else {
          delete local.strictConversations[cid]
        }
        if (!local.strictConversationsUpdatedAt) local.strictConversationsUpdatedAt = {}
        if (remoteTs) local.strictConversationsUpdatedAt[cid] = remoteTs
        if (localVal !== remoteVal) changed = true
      }
    } else if (remoteVal && !localVal) {
      local.strictConversations[cid] = true
      changed = true
    }
  }
  return changed
}

function flattenEpochsForBackup(
  epochs: Record<string, Record<string, EpochLocalMeta>>,
): Record<string, Record<string, string>> {
  const out: Record<string, Record<string, string>> = {}
  for (const [convId, map] of Object.entries(epochs)) {
    const inner: Record<string, string> = {}
    for (const [ep, meta] of Object.entries(map)) {
      inner[ep] = meta.key_b64
    }
    if (Object.keys(inner).length > 0) {
      out[convId] = inner
    }
  }
  return out
}

/**
 * Stateful, framework-agnostic E2EE client orchestrator:
 * - Zero-trust Root Identity TOFU/QR pinning + cross-signed device verification
 * - Hard key-change & downgrade MitM alarms + optional Strict Verified-Only mode
 * - Atomic per-epoch key rotation (with 409 CAS race recovery & membership triggers)
 * - Encrypted message bodies (`application/x-e2ee-v1`) & encrypted attachment blobs
 * - Optimistic-locking Recovery Key backup with 409 merge-retry
 */
export class E2eeEngine {
  private readonly api: MessengerApi
  private readonly userId: string
  private readonly accountKey: string
  private readonly getToken: () => string | null
  private readonly store: E2eeVaultStore
  private readonly onChange?: () => void
  private readonly now: () => number
  private readonly disposeController = new AbortController()
  private disposed = false

  private status: E2eeBootstrapStatus = 'loading'
  private hasServerBackup = false
  private vault: E2eeVaultRecord | null = null
  private myDevices: UserDevice[] = []

  /** Verified contact bundles keyed by userId. */
  private readonly verifiedContacts = new Map<string, VerifiedContactState>()
  /** Cache of active-identity verified devices by `${userId}:${deviceId}`. */
  private readonly verifiedDevicesById = new Map<string, UserDevice>()
  /**
   * Devices authenticated solely against a contact's archived `previous_identity_pubs`,
   * kept isolated from `verifiedDevicesById` so they are never used for sending or new epochs.
   */
  private readonly historicalDevicesById = new Map<string, UserDevice>()
  /**
   * User IDs for which this device raised a QR `mismatch_alarm` that has not yet been
   * uploaded to the server backup — prevents clock-skewed remote `verified_at` timestamps
   * from wiping the local alarm during a `409 Conflict` merge in `syncBackupToServer`.
   */
  private readonly locallyRaisedAlarms = new Set<string>()
  /** Serialized backup upload queue so concurrent writes never collide locally. */
  private backupSyncChain: Promise<void> = Promise.resolve()
  /** In-flight envelope syncs per conversation to coalesce bursts. */
  private readonly envelopeSyncInFlight = new Map<string, Promise<number>>()

  constructor(opts: E2eeEngineOptions) {
    this.api = opts.api
    this.userId = opts.userId
    this.accountKey = makeVaultAccountKey(opts.serverUrl, opts.userId)
    this.getToken = opts.getToken
    this.store = opts.store
    this.onChange = opts.onChange
    this.now = opts.now ?? Date.now
  }

  /**
   * Permanently cancels in-flight and queued network/storage work for this engine
   * instance (must be called on logout, account switch, or hook unmount so orphaned
   * background backup syncs can never execute under a subsequent user's session).
   */
  dispose(): void {
    if (this.disposed) return
    this.disposed = true
    this.disposeController.abort()
    this.vault = null
    this.myDevices = []
    this.verifiedContacts.clear()
    this.verifiedDevicesById.clear()
    this.historicalDevicesById.clear()
    this.locallyRaisedAlarms.clear()
    this.envelopeSyncInFlight.clear()
  }

  isDisposed(): boolean {
    return this.disposed
  }

  private effectiveSignal(signal?: AbortSignal): AbortSignal {
    return linkAbortSignals(this.disposeController.signal, signal)
  }

  private assertNotDisposed(): void {
    if (this.disposed) {
      throw new DOMException('E2EE engine has been disposed', 'AbortError')
    }
  }

  getStatus(): E2eeBootstrapStatus {
    return this.status
  }

  getHasServerBackup(): boolean {
    return this.hasServerBackup
  }

  getDeviceId(): string | null {
    return this.vault?.deviceId ?? null
  }

  getDeviceLabel(): string | null {
    return this.vault?.deviceLabel ?? null
  }

  getIdentityPub(): string | null {
    return this.vault?.rootIdentityPub ?? null
  }

  getMyQrPayload(): string | null {
    if (!this.vault) return null
    return formatQrIdentityPayload(this.userId, this.vault.rootIdentityPub)
  }

  getMyDevices(): UserDevice[] {
    return [...this.myDevices]
  }

  getStrictVerifiedOnly(): boolean {
    return this.vault?.strictVerifiedOnly ?? false
  }

  isStrictForConversation(convId: string): boolean {
    if (!this.vault) return false
    return this.vault.strictVerifiedOnly || Boolean(this.vault.strictConversations[convId])
  }

  getPinnedIdentities(): Record<string, PinnedIdentity> {
    return this.vault ? structuredClone(this.vault.pinnedIdentities) : {}
  }

  getVerifiedContact(userId: string): VerifiedContactState | null {
    return this.verifiedContacts.get(userId) ?? null
  }

  hasEpochKey(conversationId: string, epoch: number): boolean {
    return Boolean(this.vault?.epochs[conversationId]?.[String(epoch)])
  }

  getKnownEpochs(conversationId: string): number[] {
    const map = this.vault?.epochs[conversationId]
    if (!map) return []
    return Object.keys(map)
      .map((k) => Number(k))
      .filter((n) => Number.isInteger(n) && n > 0)
      .sort((a, b) => a - b)
  }

  private emit(): void {
    if (this.disposed) return
    this.onChange?.()
  }

  /**
   * Serializes vault writes across tabs using `withVaultAccountLock`, merging any
   * concurrent epochs, pins, or strict-mode updates written by sibling tabs for the
   * same `(rootIdentityPub, deviceId)` before persisting to IndexedDB.
   */
  private async persistVault(
    opts: {
      replace?: boolean
      overwritePinUserIds?: readonly string[]
      overwriteStrictGlobal?: boolean
      overwriteStrictConvIds?: readonly string[]
    } = {},
  ): Promise<void> {
    if (this.disposed || !this.vault) return
    const skipPins = opts.overwritePinUserIds ? new Set(opts.overwritePinUserIds) : undefined
    await withVaultAccountLock(this.accountKey, async () => {
      if (this.disposed) return
      const current = this.vault
      if (!current) return
      if (!opts.replace) {
        let onDisk: E2eeVaultRecord | null
        try {
          onDisk = await this.store.get(this.accountKey)
        } catch {
          // Never overwrite IndexedDB blindly when we cannot verify current on-disk state.
          return
        }
        if (this.disposed || this.vault !== current) return
        if (!onDisk) {
          this.transitionToSelfRevokedOrReset('device_revoked')
          return
        }
        if (onDisk.rootIdentityPub !== current.rootIdentityPub) {
          this.transitionToSelfRevokedOrReset('needs_recovery')
          return
        }
        if (onDisk.deviceId !== current.deviceId) {
          this.transitionToSelfRevokedOrReset('device_revoked')
          return
        }
        // Ensure explicit local mutations monotonically beat clock-skewed on-disk timestamps
        // before merging so both IndexedDB and subsequent backup uploads preserve them.
        if (skipPins) {
          for (const uid of skipPins) {
            const localPin = current.pinnedIdentities[uid]
            const diskPin = onDisk.pinnedIdentities[uid]
            if (!localPin || !diskPin) continue
            if (localPin.mismatch_alarm) {
              localPin.mismatch_alarm = {
                ...localPin.mismatch_alarm,
                detected_at: monotonicNextIso(
                  this.now(),
                  localPin.mismatch_alarm.detected_at,
                  localPin.pinned_at,
                  localPin.verified_at,
                  diskPin.pinned_at,
                  diskPin.verified_at,
                  diskPin.mismatch_alarm?.detected_at,
                ),
              }
            } else {
              if (localPin.verified_at) {
                localPin.verified_at = monotonicNextIso(
                  this.now(),
                  localPin.verified_at,
                  diskPin.verified_at,
                  diskPin.mismatch_alarm?.detected_at,
                )
              }
              if (
                localPin.identity_pub !== diskPin.identity_pub ||
                Boolean(diskPin.mismatch_alarm)
              ) {
                localPin.pinned_at = monotonicNextIso(
                  this.now(),
                  localPin.pinned_at,
                  diskPin.pinned_at,
                  diskPin.mismatch_alarm?.detected_at,
                )
              }
            }
          }
        }
        if (opts.overwriteStrictGlobal) {
          current.strictUpdatedAt = monotonicNextIso(
            this.now(),
            current.strictUpdatedAt,
            onDisk.strictUpdatedAt,
          )
        }
        if (opts.overwriteStrictConvIds) {
          if (!current.strictConversationsUpdatedAt) current.strictConversationsUpdatedAt = {}
          for (const cid of opts.overwriteStrictConvIds) {
            current.strictConversationsUpdatedAt[cid] = monotonicNextIso(
              this.now(),
              current.strictConversationsUpdatedAt[cid],
              onDisk.strictConversationsUpdatedAt?.[cid],
            )
          }
        }

        mergeEpochMetaMaps(current.epochs, onDisk.epochs)
        mergePinnedIdentities(current.pinnedIdentities, onDisk.pinnedIdentities, skipPins)
        mergeStrictSettings(current, {
          strict_verified_only: onDisk.strictVerifiedOnly,
          strict_updated_at: onDisk.strictUpdatedAt,
          strict_conversations: onDisk.strictConversations,
          strict_conversations_updated_at: onDisk.strictConversationsUpdatedAt,
        })
        if (onDisk.syncedEnvelopesUpToEpoch) {
          if (!current.syncedEnvelopesUpToEpoch) {
            current.syncedEnvelopesUpToEpoch = {}
          }
          for (const [cid, ep] of Object.entries(onDisk.syncedEnvelopesUpToEpoch)) {
            const prev = current.syncedEnvelopesUpToEpoch[cid] ?? 0
            if (ep > prev) current.syncedEnvelopesUpToEpoch[cid] = ep
          }
        }
        if (onDisk.backupVersion > current.backupVersion) {
          current.backupVersion = onDisk.backupVersion
        }
      }
      if (this.disposed || this.vault !== current) return
      current.updatedAt = new Date(this.now()).toISOString()
      await this.store.put(current)
    })
  }

  // ---- Lifecycle: Bootstrap, Setup, Restore, Reset, Device Revocation ----

  async bootstrap(signal?: AbortSignal): Promise<E2eeBootstrapStatus> {
    this.assertNotDisposed()
    const sig = this.effectiveSignal(signal)
    if (!isWebCryptoAvailable()) {
      this.status = 'unsupported'
      this.emit()
      return this.status
    }

    const token = this.getToken()
    const [local, myBundle, backupCheck] = await Promise.all([
      this.store.get(this.accountKey).catch(() => null),
      this.api.getUserE2eeBundle(token, this.userId, sig),
      this.api
        .getE2eeBackup(token, sig)
        .then((bak) => bak)
        .catch((err: unknown) => {
          if (err instanceof ApiClientError && err.status === 404) return null
          throw err
        }),
    ])
    if (this.disposed || sig.aborted) return this.status

    this.hasServerBackup = backupCheck !== null

    if (local) {
      if (!myBundle.identity || myBundle.identity.identity_pub !== local.rootIdentityPub) {
        // Never wipe local QR pins/strict settings automatically on a server mismatch or
        // unexpected null identity; keep local vault intact in IndexedDB until the user
        // explicitly unlocks with Recovery Key or resets their identity.
        this.vault = null
        this.status = 'needs_recovery'
        this.emit()
        return this.status
      }

      const activeDevice = myBundle.devices.find(
        (d) => d.device_id === local.deviceId && !d.revoked_at,
      )
      if (!activeDevice) {
        // This device is no longer active on the server; preserve local vault in IndexedDB
        // so pinned identities and strict flags survive Recovery Key restoration.
        this.vault = null
        this.status = 'device_revoked'
        this.emit()
        return this.status
      }

      this.vault = local
      this.myDevices = myBundle.devices
      this.status = 'ready'

      // Pull newer Recovery Key backup epochs & pinned identities if another device updated backup.
      if (backupCheck && local.backupKey && backupCheck.version > local.backupVersion) {
        try {
          const remote = await decryptKeyBackup({
            backupKey: local.backupKey,
            userId: this.userId,
            nonceB64: backupCheck.nonce,
            ciphertextB64: backupCheck.ciphertext,
          })
          if (remote.root_id_pub === local.rootIdentityPub) {
            mergeEpochMaps(local.epochs, remote.epochs, this.now())
            mergePinnedIdentities(local.pinnedIdentities, remote.pinned_identities)
            mergeStrictSettings(local, remote)
            local.backupVersion = backupCheck.version
            await this.persistVault()
          }
        } catch {
          // Non-fatal: backup may have been re-keyed; local keys still work.
        }
      }

      if (this.disposed || sig.aborted || !this.vault) return this.status
      await this.processBundles([myBundle], sig)
      this.emit()
      return this.status
    }

    // No local vault yet
    if (this.hasServerBackup || Boolean(myBundle.identity)) {
      this.status = 'needs_recovery'
    } else {
      this.status = 'uninitialized'
    }
    this.emit()
    return this.status
  }

  async setupNewIdentity(label?: string, signal?: AbortSignal): Promise<E2eeSetupResult> {
    this.assertNotDisposed()
    const sig = this.effectiveSignal(signal)
    if (!isWebCryptoAvailable()) {
      throw new Error('Web Crypto API is unavailable in this context')
    }
    const deviceLabel = (label?.trim() || defaultDeviceLabel()).slice(0, 64)

    const rootKp = await generateRootIdentityKeyPair()
    const devMat = await generateDeviceKeyMaterial()
    const deviceId = randomUuid()
    const recovery = generateRecoveryKey()
    const backupKey = await deriveBackupKey(recovery.raw, this.userId)
    const sealedRootPrivD = await sealRootPrivD(backupKey, this.userId, rootKp.privateScalarB64)
    const rootSig = await signDeviceRoot(
      rootKp.privateKey,
      this.userId,
      deviceId,
      devMat.signPubB64,
      devMat.dhPubB64,
    )
    this.assertNotDisposed()

    await this.api.putE2eeIdentity(
      this.getToken(),
      { identity_pub: rootKp.publicKeyB64, reset: false },
      sig,
    )
    this.assertNotDisposed()
    const registeredDev = await this.api.registerE2eeDevice(
      this.getToken(),
      {
        device_id: deviceId,
        label: deviceLabel,
        sign_pub: devMat.signPubB64,
        dh_pub: devMat.dhPubB64,
        root_signature: rootSig,
      },
      sig,
    )

    const record: E2eeVaultRecord = {
      version: 1,
      accountKey: this.accountKey,
      userId: this.userId,
      deviceId,
      deviceLabel: registeredDev.label,
      rootIdentityPub: rootKp.publicKeyB64,
      rootIdentityPrivateKey: rootKp.privateKey,
      deviceSignPub: devMat.signPubB64,
      deviceSignPrivateKey: devMat.signPrivateKey,
      deviceDhPub: devMat.dhPubB64,
      deviceDhPrivateKey: devMat.dhPrivateKey,
      backupKey,
      sealedRootPrivD,
      backupVersion: 0,
      epochs: {},
      syncedEnvelopesUpToEpoch: {},
      pinnedIdentities: {},
      strictVerifiedOnly: false,
      strictConversations: {},
      updatedAt: new Date(this.now()).toISOString(),
    }

    // Persist locally immediately after registerE2eeDevice succeeds so a transient
    // backup upload failure never leaves the user stranded in needs_recovery without
    // seeing their one-time Recovery Key.
    this.assertNotDisposed()
    this.vault = record
    await this.persistVault({ replace: true })
    if (this.disposed) {
      throw new DOMException('E2EE engine has been disposed', 'AbortError')
    }
    this.myDevices = [registeredDev]
    this.verifiedContacts.clear()
    this.verifiedDevicesById.clear()
    this.historicalDevicesById.clear()
    this.locallyRaisedAlarms.clear()
    this.verifiedDevicesById.set(
      deviceCacheKey(registeredDev.user_id, registeredDev.device_id),
      registeredDev,
    )
    this.status = 'ready'

    const backupPayload: KeyBackupPayloadV1 = {
      v: 1,
      user_id: this.userId,
      root_id_priv_d: rootKp.privateScalarB64,
      root_id_pub: rootKp.publicKeyB64,
      epochs: {},
      pinned_identities: {},
      strict_verified_only: false,
      strict_conversations: {},
    }
    try {
      const encBak = await encryptKeyBackup({
        backupKey,
        userId: this.userId,
        payload: backupPayload,
      })
      if (!this.disposed) {
        const bakMeta = await this.api.putE2eeBackup(
          this.getToken(),
          { expected_version: 0, nonce: encBak.nonce, ciphertext: encBak.ciphertext },
          sig,
        )
        if (!this.disposed) {
          record.backupVersion = bakMeta.version
          await this.persistVault()
          this.hasServerBackup = true
        }
      }
    } catch {
      if (!this.disposed) {
        this.hasServerBackup = false
        this.scheduleBackupSync()
      }
    }

    if (!this.disposed) {
      await this.refreshMyDevices(sig).catch(() => {})
      this.emit()
    }

    return {
      recoveryKey: recovery.formatted,
      deviceId,
      identityPub: rootKp.publicKeyB64,
    }
  }

  async restoreFromRecoveryKey(
    recoveryKeyFormatted: string,
    label?: string,
    signal?: AbortSignal,
  ): Promise<{ deviceId: string; restoredEpochsCount: number }> {
    this.assertNotDisposed()
    const sig = this.effectiveSignal(signal)
    if (!isWebCryptoAvailable()) {
      throw new Error('Web Crypto API is unavailable in this context')
    }
    const rawRecKey = decodeRecoveryKey(recoveryKeyFormatted)
    const token = this.getToken()
    const [backupResp, myBundle, preservedLocal] = await Promise.all([
      this.api.getE2eeBackup(token, sig),
      this.api.getUserE2eeBundle(token, this.userId, sig),
      this.store.get(this.accountKey).catch(() => null),
    ])
    this.assertNotDisposed()

    const backupKey = await deriveBackupKey(rawRecKey, this.userId)
    let payload: KeyBackupPayloadV1
    try {
      payload = await decryptKeyBackup({
        backupKey,
        userId: this.userId,
        nonceB64: backupResp.nonce,
        ciphertextB64: backupResp.ciphertext,
      })
    } catch {
      throw new Error('Invalid Recovery Key — could not decrypt your E2EE key backup.')
    }

    if (myBundle.identity && myBundle.identity.identity_pub !== payload.root_id_pub) {
      throw new Error(
        'Server identity key does not match your Recovery Key backup. Possible server tampering or identity reset.',
      )
    }

    const rootPrivateKey = await importP256PrivateKey(
      payload.root_id_priv_d,
      payload.root_id_pub,
      'ECDSA',
      false,
    )
    const sealedRootPrivD = await sealRootPrivD(backupKey, this.userId, payload.root_id_priv_d)

    // Ensure server identity exists (idempotent if already present)
    if (!myBundle.identity) {
      await this.api.putE2eeIdentity(
        this.getToken(),
        { identity_pub: payload.root_id_pub, reset: false },
        sig,
      )
    }

    const devMat = await generateDeviceKeyMaterial()
    const deviceId = randomUuid()
    const deviceLabel = (label?.trim() || defaultDeviceLabel()).slice(0, 64)
    const rootSig = await signDeviceRoot(
      rootPrivateKey,
      this.userId,
      deviceId,
      devMat.signPubB64,
      devMat.dhPubB64,
    )
    const registeredDev = await this.api.registerE2eeDevice(
      this.getToken(),
      {
        device_id: deviceId,
        label: deviceLabel,
        sign_pub: devMat.signPubB64,
        dh_pub: devMat.dhPubB64,
        root_signature: rootSig,
      },
      sig,
    )

    const epochs: Record<string, Record<string, EpochLocalMeta>> = {}
    let restoredEpochsCount = 0
    const nowMs = this.now()
    for (const [convId, epMap] of Object.entries(payload.epochs)) {
      epochs[convId] = {}
      for (const [epStr, keyB64] of Object.entries(epMap)) {
        epochs[convId][epStr] = {
          key_b64: keyB64,
          created_at_ms: nowMs,
          messages_sent: 0,
        }
        restoredEpochsCount += 1
      }
    }

    const pinnedIdentities: Record<string, PinnedIdentity> = structuredClone(
      payload.pinned_identities,
    )
    const strictHolder = {
      strictVerifiedOnly: payload.strict_verified_only,
      strictUpdatedAt: payload.strict_updated_at,
      strictConversations: { ...payload.strict_conversations },
      strictConversationsUpdatedAt: payload.strict_conversations_updated_at
        ? { ...payload.strict_conversations_updated_at }
        : undefined,
    }
    let mergedLocalExtras = false

    // Preserve any local QR pins, strict settings, or unbacked-up epochs from the same Root Identity.
    if (preservedLocal && preservedLocal.rootIdentityPub === payload.root_id_pub) {
      if (mergePinnedIdentities(pinnedIdentities, preservedLocal.pinnedIdentities)) {
        mergedLocalExtras = true
      }
      if (
        mergeStrictSettings(strictHolder, {
          strict_verified_only: preservedLocal.strictVerifiedOnly,
          strict_updated_at: preservedLocal.strictUpdatedAt,
          strict_conversations: preservedLocal.strictConversations,
          strict_conversations_updated_at: preservedLocal.strictConversationsUpdatedAt,
        })
      ) {
        mergedLocalExtras = true
      }
      if (mergeEpochMetaMaps(epochs, preservedLocal.epochs)) {
        mergedLocalExtras = true
      }
    }

    const record: E2eeVaultRecord = {
      version: 1,
      accountKey: this.accountKey,
      userId: this.userId,
      deviceId,
      deviceLabel: registeredDev.label,
      rootIdentityPub: payload.root_id_pub,
      rootIdentityPrivateKey: rootPrivateKey,
      deviceSignPub: devMat.signPubB64,
      deviceSignPrivateKey: devMat.signPrivateKey,
      deviceDhPub: devMat.dhPubB64,
      deviceDhPrivateKey: devMat.dhPrivateKey,
      backupKey,
      sealedRootPrivD,
      backupVersion: backupResp.version,
      epochs,
      pinnedIdentities,
      strictVerifiedOnly: strictHolder.strictVerifiedOnly,
      strictUpdatedAt: strictHolder.strictUpdatedAt,
      strictConversations: strictHolder.strictConversations,
      strictConversationsUpdatedAt: strictHolder.strictConversationsUpdatedAt,
      updatedAt: new Date(nowMs).toISOString(),
    }

    this.assertNotDisposed()
    this.vault = record
    await this.persistVault({ replace: true })
    this.assertNotDisposed()
    this.verifiedContacts.clear()
    this.verifiedDevicesById.clear()
    this.historicalDevicesById.clear()
    this.locallyRaisedAlarms.clear()
    this.verifiedDevicesById.set(
      deviceCacheKey(registeredDev.user_id, registeredDev.device_id),
      registeredDev,
    )
    this.hasServerBackup = true
    this.status = 'ready'
    if (mergedLocalExtras) {
      this.scheduleBackupSync()
    }
    await this.refreshMyDevices(sig).catch(() => {})
    this.emit()

    return { deviceId, restoredEpochsCount }
  }

  async resetIdentity(
    currentPassword: string,
    label?: string,
    signal?: AbortSignal,
  ): Promise<E2eeSetupResult> {
    this.assertNotDisposed()
    const sig = this.effectiveSignal(signal)
    if (!isWebCryptoAvailable()) {
      throw new Error('Web Crypto API is unavailable in this context')
    }
    if (!currentPassword) {
      throw new Error('Current password is required to reset your E2EE identity.')
    }
    const token = this.getToken()
    const deviceLabel = (label?.trim() || defaultDeviceLabel()).slice(0, 64)

    const rootKp = await generateRootIdentityKeyPair()
    const devMat = await generateDeviceKeyMaterial()
    const deviceId = randomUuid()
    const recovery = generateRecoveryKey()
    const backupKey = await deriveBackupKey(recovery.raw, this.userId)
    const sealedRootPrivD = await sealRootPrivD(backupKey, this.userId, rootKp.privateScalarB64)
    const rootSig = await signDeviceRoot(
      rootKp.privateKey,
      this.userId,
      deviceId,
      devMat.signPubB64,
      devMat.dhPubB64,
    )
    this.assertNotDisposed()

    // Atomic server-side reset: verifies current_password, replaces identity_pub, revokes all old devices, clears stale backup.
    await this.api.putE2eeIdentity(
      token,
      { identity_pub: rootKp.publicKeyB64, reset: true, current_password: currentPassword },
      sig,
    )
    this.assertNotDisposed()
    const registeredDev = await this.api.registerE2eeDevice(
      this.getToken(),
      {
        device_id: deviceId,
        label: deviceLabel,
        sign_pub: devMat.signPubB64,
        dh_pub: devMat.dhPubB64,
        root_signature: rootSig,
      },
      sig,
    )

    const record: E2eeVaultRecord = {
      version: 1,
      accountKey: this.accountKey,
      userId: this.userId,
      deviceId,
      deviceLabel: registeredDev.label,
      rootIdentityPub: rootKp.publicKeyB64,
      rootIdentityPrivateKey: rootKp.privateKey,
      deviceSignPub: devMat.signPubB64,
      deviceSignPrivateKey: devMat.signPrivateKey,
      deviceDhPub: devMat.dhPubB64,
      deviceDhPrivateKey: devMat.dhPrivateKey,
      backupKey,
      sealedRootPrivD,
      backupVersion: 0,
      epochs: {},
      syncedEnvelopesUpToEpoch: {},
      pinnedIdentities: {},
      strictVerifiedOnly: false,
      strictConversations: {},
      updatedAt: new Date(this.now()).toISOString(),
    }

    this.assertNotDisposed()
    this.vault = record
    await this.persistVault({ replace: true })
    this.assertNotDisposed()
    this.myDevices = [registeredDev]
    this.verifiedContacts.clear()
    this.verifiedDevicesById.clear()
    this.historicalDevicesById.clear()
    this.locallyRaisedAlarms.clear()
    this.verifiedDevicesById.set(
      deviceCacheKey(registeredDev.user_id, registeredDev.device_id),
      registeredDev,
    )
    this.status = 'ready'

    const backupPayload: KeyBackupPayloadV1 = {
      v: 1,
      user_id: this.userId,
      root_id_priv_d: rootKp.privateScalarB64,
      root_id_pub: rootKp.publicKeyB64,
      epochs: {},
      pinned_identities: {},
      strict_verified_only: false,
      strict_conversations: {},
    }
    try {
      const encBak = await encryptKeyBackup({
        backupKey,
        userId: this.userId,
        payload: backupPayload,
      })
      if (!this.disposed) {
        const bakMeta = await this.api.putE2eeBackup(
          this.getToken(),
          { expected_version: 0, nonce: encBak.nonce, ciphertext: encBak.ciphertext },
          sig,
        )
        if (!this.disposed) {
          record.backupVersion = bakMeta.version
          await this.persistVault()
          this.hasServerBackup = true
        }
      }
    } catch {
      if (!this.disposed) {
        this.hasServerBackup = false
        this.scheduleBackupSync()
      }
    }

    this.emit()

    return {
      recoveryKey: recovery.formatted,
      deviceId,
      identityPub: rootKp.publicKeyB64,
    }
  }

  /**
   * Transitions an already-open tab out of `'ready'` when a remote device revokes
   * this device or resets this user's Root Identity. Clears the in-memory vault and
   * trust caches so subsequent sends/decrypts fail closed while preserving IndexedDB
   * pins for recovery.
   */
  private transitionToSelfRevokedOrReset(nextStatus: 'device_revoked' | 'needs_recovery'): void {
    this.vault = null
    this.verifiedContacts.clear()
    this.verifiedDevicesById.clear()
    this.historicalDevicesById.clear()
    this.locallyRaisedAlarms.clear()
    this.status = nextStatus
    this.emit()
  }

  async refreshMyDevices(signal?: AbortSignal): Promise<UserDevice[]> {
    const sig = this.effectiveSignal(signal)
    if (this.disposed || sig.aborted) return []
    const res = await this.api.listMyE2eeDevices(this.getToken(), true, sig)
    if (this.disposed || sig.aborted) return []
    this.myDevices = res.devices
    if (this.vault) {
      const myDev = res.devices.find((d) => d.device_id === this.vault?.deviceId)
      if (!myDev || Boolean(myDev.revoked_at)) {
        this.transitionToSelfRevokedOrReset('device_revoked')
        return this.myDevices
      }
    }
    this.emit()
    return this.myDevices
  }

  async revokeDevice(deviceId: string, signal?: AbortSignal): Promise<{ revokedSelf: boolean }> {
    this.assertNotDisposed()
    const sig = this.effectiveSignal(signal)
    await this.api.revokeE2eeDevice(this.getToken(), deviceId, sig)
    const revokedSelf = this.vault?.deviceId === deviceId
    if (this.disposed) return { revokedSelf }
    if (revokedSelf) {
      await withVaultAccountLock(this.accountKey, () => this.store.delete(this.accountKey)).catch(
        () => {},
      )
      if (this.disposed) return { revokedSelf }
      this.vault = null
      this.verifiedContacts.clear()
      this.verifiedDevicesById.clear()
      this.historicalDevicesById.clear()
      this.locallyRaisedAlarms.clear()
      // Always transition to `device_revoked` (never `uninitialized`) so the server-side
      // identity is respected and epoch-0 chats cannot silently fall back to plaintext.
      this.status = 'device_revoked'
    } else {
      this.verifiedDevicesById.delete(deviceCacheKey(this.userId, deviceId))
      await this.refreshMyDevices(sig).catch(() => {})
    }
    if (!this.disposed) {
      this.emit()
    }
    return { revokedSelf }
  }

  async clearLocalVault(): Promise<void> {
    if (this.disposed) return
    const hadVault = this.vault !== null
    await withVaultAccountLock(this.accountKey, () => this.store.delete(this.accountKey)).catch(
      () => {},
    )
    if (this.disposed) return
    this.vault = null
    this.verifiedContacts.clear()
    this.verifiedDevicesById.clear()
    this.historicalDevicesById.clear()
    this.locallyRaisedAlarms.clear()
    this.status =
      hadVault ||
      this.hasServerBackup ||
      this.status === 'needs_recovery' ||
      this.status === 'device_revoked'
        ? 'needs_recovery'
        : 'uninitialized'
    this.emit()
  }

  // ---- Zero-Trust Contact Verification, QR Pinning & Strict Mode ----

  async fetchAndVerifyBundles(
    userIds: readonly string[],
    signal?: AbortSignal,
  ): Promise<Record<string, VerifiedContactState>> {
    const sig = this.effectiveSignal(signal)
    if (this.disposed || sig.aborted) return {}
    const uniqueIds = Array.from(new Set(userIds.filter(Boolean)))
    if (uniqueIds.length === 0) return {}
    const requestedIds = new Set(uniqueIds)

    const allBundles: UserE2eeBundle[] = []
    for (let i = 0; i < uniqueIds.length; i += MAX_BUNDLE_BATCH_SIZE) {
      if (this.disposed || sig.aborted) return {}
      const slice = uniqueIds.slice(i, i + MAX_BUNDLE_BATCH_SIZE)
      const res = await this.api.batchGetE2eeBundles(this.getToken(), slice, sig)
      if (this.disposed || sig.aborted) return {}
      allBundles.push(...res.bundles)
    }

    // Filter strictly to requested userIds so a compromised server cannot inject
    // unsolicited bundles to pre-poison TOFU pins or bloat backups, while still
    // evaluating every requested userId even if omitted by the server.
    const byId = new Map<string, UserE2eeBundle>()
    for (const b of allBundles) {
      if (requestedIds.has(b.user_id)) {
        byId.set(b.user_id, b)
      }
    }
    for (const uid of uniqueIds) {
      if (!byId.has(uid)) {
        byId.set(uid, { user_id: uid, identity: null, devices: [] })
      }
    }

    return this.processBundles(Array.from(byId.values()), sig)
  }

  private evictCachedDevicesForUser(userId: string): void {
    const prefix = `${userId}:`
    for (const key of this.verifiedDevicesById.keys()) {
      if (key.startsWith(prefix)) {
        this.verifiedDevicesById.delete(key)
      }
    }
  }

  private async processBundles(
    bundles: readonly UserE2eeBundle[],
    signal?: AbortSignal,
  ): Promise<Record<string, VerifiedContactState>> {
    const out: Record<string, VerifiedContactState> = {}
    if (this.disposed || signal?.aborted) return out
    let vaultDirty = false
    let stateChanged = false
    const nowIso = new Date(this.now()).toISOString()

    for (const bundle of bundles) {
      if (this.disposed || signal?.aborted) return out
      const uid = bundle.user_id
      const serverPub = bundle.identity?.identity_pub ?? null
      const isSelf = uid === this.userId

      // Self bundle is always anchored to our own local Root Identity key!
      const pinned: PinnedIdentity | undefined = isSelf
        ? this.vault
          ? {
              identity_pub: this.vault.rootIdentityPub,
              trust: 'verified',
              pinned_at: this.vault.updatedAt,
              verified_at: this.vault.updatedAt,
            }
          : undefined
        : this.vault?.pinnedIdentities[uid]

      const activeQrAlarm = !isSelf ? (pinned?.mismatch_alarm ?? null) : null

      const candidatePub = pinned
        ? !activeQrAlarm && serverPub && serverPub === pinned.identity_pub
          ? pinned.identity_pub
          : null
        : serverPub

      const verifiedDevices: UserDevice[] = []
      let rejectedDeviceCount = 0

      if (candidatePub) {
        for (const dev of bundle.devices) {
          if (Boolean(dev.revoked_at) || dev.user_id !== uid) {
            continue
          }
          const ok = await verifyDeviceRootSignature(
            candidatePub,
            uid,
            dev.device_id,
            dev.sign_pub,
            dev.dh_pub,
            dev.root_signature,
          )
          if (this.disposed || signal?.aborted) return out
          if (ok) {
            verifiedDevices.push(dev)
          } else {
            // Silently reject unsigned/forged device injected by a compromised server!
            rejectedDeviceCount += 1
          }
        }
      }
      if (this.disposed || signal?.aborted) return out

      // If this open tab's own identity was reset or this device was revoked remotely,
      // immediately drop out of 'ready' (preserving IndexedDB pins for recovery) and
      // stop processing the batch so caches cannot be re-populated with unpinned state.
      if (isSelf && this.vault) {
        if (!serverPub || serverPub !== this.vault.rootIdentityPub) {
          this.transitionToSelfRevokedOrReset('needs_recovery')
          return out
        }
        if (!verifiedDevices.some((d) => d.device_id === this.vault?.deviceId)) {
          this.transitionToSelfRevokedOrReset('device_revoked')
          return out
        }
      }

      let status: VerifiedContactState['status']
      let trustedPub: string | null = null

      if (pinned) {
        if (!serverPub) {
          // HARD ANTI-DOWNGRADE ALARM: previously pinned contact suddenly lost E2EE on server!
          status = 'downgrade_blocked'
          trustedPub = null
          this.evictCachedDevicesForUser(uid)
        } else if (activeQrAlarm || serverPub !== pinned.identity_pub) {
          // HARD KEY-CHANGE MITM ALARM: server returned a different Root Identity key,
          // OR an unresolved persisted QR-mismatch alarm is active!
          status = 'key_changed'
          trustedPub = null
          this.evictCachedDevicesForUser(uid)
        } else if (!isSelf && verifiedDevices.length === 0) {
          // HARD ANTI-DOWNGRADE ALARM: server stripped all valid active devices for a pinned contact!
          status = 'downgrade_blocked'
          trustedPub = null
          this.evictCachedDevicesForUser(uid)
        } else {
          status = pinned.trust === 'verified' ? 'verified' : 'tofu'
          trustedPub = pinned.identity_pub
        }
      } else if (!serverPub || (!isSelf && verifiedDevices.length === 0)) {
        status = 'uninitialized'
        trustedPub = null
        this.evictCachedDevicesForUser(uid)
      } else {
        // First contact TOFU pinning (only when contact has at least one root-signed active device)
        status = 'tofu'
        trustedPub = serverPub
        if (this.vault && !isSelf) {
          this.vault.pinnedIdentities[uid] = {
            identity_pub: serverPub,
            trust: 'tofu',
            pinned_at: nowIso,
            verified_at: null,
            mismatch_alarm: null,
          }
          vaultDirty = true
        }
      }

      if (trustedPub) {
        // Evict any previously cached devices for this user that were revoked or removed from the active bundle.
        const activeDeviceIds = new Set(verifiedDevices.map((d) => d.device_id))
        const prefix = `${uid}:`
        for (const [key, cachedDev] of this.verifiedDevicesById.entries()) {
          if (key.startsWith(prefix) && !activeDeviceIds.has(cachedDev.device_id)) {
            this.verifiedDevicesById.delete(key)
          }
        }
        for (const dev of verifiedDevices) {
          this.verifiedDevicesById.set(deviceCacheKey(dev.user_id, dev.device_id), dev)
        }
      }

      let safetyNumber: string | null = null
      // On key_changed, display the Safety Number for the NEW server key so users can verify it out-of-band!
      const safetyTargetPub =
        status === 'key_changed'
          ? (serverPub ?? pinned?.identity_pub ?? null)
          : (pinned?.identity_pub ?? trustedPub)
      if (this.vault && safetyTargetPub && !isSelf) {
        try {
          safetyNumber = await computeSafetyNumber(this.vault.rootIdentityPub, safetyTargetPub)
        } catch {
          safetyNumber = null
        }
      }
      if (this.disposed || signal?.aborted) return out

      let qrMismatchSafetyNumber: string | null = null
      if (this.vault && activeQrAlarm && !isSelf) {
        try {
          qrMismatchSafetyNumber = await computeSafetyNumber(
            this.vault.rootIdentityPub,
            activeQrAlarm.qr_identity_pub,
          )
        } catch {
          qrMismatchSafetyNumber = null
        }
      }
      if (this.disposed || signal?.aborted) return out

      const state: VerifiedContactState = {
        userId: uid,
        status,
        pinnedIdentityPub: pinned?.identity_pub ?? trustedPub,
        serverIdentityPub: serverPub,
        qrMismatchIdentityPub: activeQrAlarm?.qr_identity_pub ?? null,
        qrMismatchSafetyNumber,
        verifiedDevices: trustedPub ? verifiedDevices : [],
        rejectedDeviceCount,
        safetyNumber,
      }
      const prev = this.verifiedContacts.get(uid)
      if (!verifiedContactEquals(prev, state)) {
        stateChanged = true
      }
      this.verifiedContacts.set(uid, state)
      out[uid] = state
    }

    if (this.disposed || signal?.aborted) return out
    if (vaultDirty && this.vault) {
      await this.persistVault()
      if (this.disposed || signal?.aborted || !this.vault) return out
      this.scheduleBackupSync()
    }
    if ((vaultDirty || stateChanged) && !this.disposed) {
      this.emit()
    }
    return out
  }

  /**
   * Direct Public-Key QR Verification (supports both Day-0 Direct Pinning before contacting
   * the server AND Post-Chat byte-for-byte verification with persisted MitM mismatch alarm).
   */
  async verifyContactByQr(
    qrPayload: string,
    expectedUserId?: string,
  ): Promise<QrVerifyResult> {
    this.assertNotDisposed()
    if (!this.vault) {
      throw new Error('Enable end-to-end encryption first before verifying contacts.')
    }
    const parsed = await parseQrIdentityPayload(qrPayload)
    if (expectedUserId && parsed.userId !== expectedUserId.toLowerCase()) {
      throw new Error('This QR code belongs to a different user.')
    }
    if (parsed.userId === this.userId.toLowerCase()) {
      throw new Error('You scanned your own QR code.')
    }

    this.assertNotDisposed()
    if (!this.vault) {
      throw new Error('Enable end-to-end encryption first before verifying contacts.')
    }
    const existingPin = this.vault.pinnedIdentities[parsed.userId]
    const qrSafetyNumber = await computeSafetyNumber(this.vault.rootIdentityPub, parsed.identityPub)
    this.assertNotDisposed()
    if (!this.vault) {
      throw new Error('Enable end-to-end encryption first before verifying contacts.')
    }

    if (existingPin && existingPin.identity_pub !== parsed.identityPub) {
      // Mismatch between server-supplied TOFU key (or old pin) and in-person QR key ->
      // persist hard alarm in IndexedDB + backup so it survives bundle refreshes, clock skew & reloads!
      const detectedAt = monotonicNextIso(
        this.now(),
        existingPin.pinned_at,
        existingPin.verified_at,
        existingPin.mismatch_alarm?.detected_at,
      )
      existingPin.mismatch_alarm = {
        qr_identity_pub: parsed.identityPub,
        detected_at: detectedAt,
      }
      this.locallyRaisedAlarms.add(parsed.userId)
      await this.persistVault({ overwritePinUserIds: [parsed.userId] })
      this.assertNotDisposed()
      if (!this.vault) {
        throw new Error('Enable end-to-end encryption first before verifying contacts.')
      }
      this.scheduleBackupSync()

      this.evictCachedDevicesForUser(parsed.userId)
      const existingContact = this.verifiedContacts.get(parsed.userId)
      const serverPub = existingContact?.serverIdentityPub ?? existingPin.identity_pub
      const serverSafetyNumber = serverPub
        ? await computeSafetyNumber(this.vault.rootIdentityPub, serverPub).catch(() => null)
        : null
      if (this.disposed) {
        throw new DOMException('E2EE engine has been disposed', 'AbortError')
      }
      this.verifiedContacts.set(parsed.userId, {
        userId: parsed.userId,
        status: 'key_changed',
        pinnedIdentityPub: existingPin.identity_pub,
        serverIdentityPub: serverPub,
        qrMismatchIdentityPub: parsed.identityPub,
        qrMismatchSafetyNumber: qrSafetyNumber,
        verifiedDevices: [],
        rejectedDeviceCount: existingContact?.rejectedDeviceCount ?? 0,
        safetyNumber: serverSafetyNumber,
      })
      this.emit()
      return {
        userId: parsed.userId,
        identityPub: parsed.identityPub,
        outcome: 'mismatch_alarm',
        previousIdentityPub: existingPin.identity_pub,
        safetyNumber: qrSafetyNumber,
      }
    }

    const outcome: QrVerifyResult['outcome'] = existingPin ? 'verified_match' : 'pinned_day0'
    const effectiveVerifiedIso = monotonicNextIso(
      this.now(),
      existingPin?.pinned_at,
      existingPin?.verified_at,
      existingPin?.mismatch_alarm?.detected_at,
    )
    this.locallyRaisedAlarms.delete(parsed.userId)
    this.vault.pinnedIdentities[parsed.userId] = {
      identity_pub: parsed.identityPub,
      trust: 'verified',
      pinned_at: existingPin?.pinned_at ?? effectiveVerifiedIso,
      verified_at: effectiveVerifiedIso,
      mismatch_alarm: null,
      previous_identity_pubs: existingPin?.previous_identity_pubs,
    }
    await this.persistVault({ overwritePinUserIds: [parsed.userId] })
    this.assertNotDisposed()
    if (!this.vault) {
      throw new Error('Enable end-to-end encryption first before verifying contacts.')
    }
    this.scheduleBackupSync()

    const prevContact = this.verifiedContacts.get(parsed.userId)
    if (
      prevContact &&
      prevContact.status === 'tofu' &&
      prevContact.serverIdentityPub === parsed.identityPub &&
      prevContact.verifiedDevices.length > 0
    ) {
      this.verifiedContacts.set(parsed.userId, {
        ...prevContact,
        status: 'verified',
        pinnedIdentityPub: parsed.identityPub,
        qrMismatchIdentityPub: null,
        qrMismatchSafetyNumber: null,
        safetyNumber: qrSafetyNumber,
      })
      this.emit()
    } else {
      // Never promote a `downgrade_blocked`, `key_changed`, or empty-device contact to
      // `verified` inline with `verifiedDevices: []`; re-fetch and verify live bundles.
      this.emit()
      await this.fetchAndVerifyBundles([parsed.userId]).catch(() => {})
    }
    return { userId: parsed.userId, identityPub: parsed.identityPub, outcome, safetyNumber: qrSafetyNumber }
  }

  /** Marks a TOFU-pinned contact as Verified ✓ after comparing Safety Numbers out-of-band. */
  async markContactVerified(userId: string): Promise<void> {
    if (!this.vault) throw new Error('E2EE is not initialized')
    const pin = this.vault.pinnedIdentities[userId]
    if (!pin) {
      throw new Error('No pinned identity key found for this contact yet.')
    }
    if (pin.mismatch_alarm) {
      throw new Error('Resolve the active QR key mismatch alarm before marking this contact verified.')
    }
    const contact = this.verifiedContacts.get(userId)
    if (contact && (contact.status === 'key_changed' || contact.status === 'downgrade_blocked')) {
      throw new Error('Resolve the active key-change alarm before marking this contact verified.')
    }
    pin.trust = 'verified'
    pin.verified_at = monotonicNextIso(this.now(), pin.pinned_at, pin.verified_at)
    await this.persistVault({ overwritePinUserIds: [userId] })
    if (this.disposed || !this.vault) return
    this.scheduleBackupSync()

    if (contact && contact.status === 'tofu') {
      this.verifiedContacts.set(userId, { ...contact, status: 'verified' })
    }
    this.emit()
  }

  /**
   * Explicitly accepts a contact's new `identity_pub` (e.g., after an intentional
   * identity reset, or switching to a scanned in-person QR key during a mismatch alarm).
   * Retains the superseded `identity_pub` in a bounded `previous_identity_pubs` list
   * solely so historical messages sent before an intentional reset remain verifiable —
   * except when resolving a QR `mismatch_alarm` to the scanned QR key, where the
   * rejected TOFU/MitM key is discarded and never archived.
   */
  async acceptKeyChange(
    userId: string,
    newIdentityPub: string,
    markVerified = false,
    opts?: { archivePrevious?: boolean },
  ): Promise<void> {
    this.assertNotDisposed()
    if (!this.vault) throw new Error('E2EE is not initialized')
    this.evictCachedDevicesForUser(userId)
    const prevPin = this.vault.pinnedIdentities[userId]
    const nowIso = monotonicNextIso(
      this.now(),
      prevPin?.pinned_at,
      prevPin?.verified_at,
      prevPin?.mismatch_alarm?.detected_at,
    )
    const isResolvingQrMismatchToQrKey = Boolean(
      prevPin?.mismatch_alarm && prevPin.mismatch_alarm.qr_identity_pub === newIdentityPub,
    )
    const shouldArchivePrev = opts?.archivePrevious ?? !isResolvingQrMismatchToQrKey
    const previousIdentityPubs = mergePreviousIdentityPubs(
      prevPin?.previous_identity_pubs,
      undefined,
      shouldArchivePrev && prevPin && prevPin.identity_pub !== newIdentityPub
        ? prevPin.identity_pub
        : undefined,
      newIdentityPub,
    )
    this.locallyRaisedAlarms.delete(userId)
    this.vault.pinnedIdentities[userId] = {
      identity_pub: newIdentityPub,
      trust: markVerified ? 'verified' : 'tofu',
      pinned_at: nowIso,
      verified_at: markVerified ? nowIso : null,
      mismatch_alarm: null,
      previous_identity_pubs: previousIdentityPubs,
    }
    await this.persistVault({ overwritePinUserIds: [userId] })
    this.assertNotDisposed()
    if (!this.vault) return
    this.scheduleBackupSync()
    await this.fetchAndVerifyBundles([userId])
  }

  async setStrictVerifiedOnly(enabled: boolean, conversationId?: string): Promise<void> {
    if (!this.vault) throw new Error('E2EE is not initialized')
    if (conversationId) {
      if (enabled) {
        this.vault.strictConversations[conversationId] = true
      } else {
        delete this.vault.strictConversations[conversationId]
      }
      if (!this.vault.strictConversationsUpdatedAt) {
        this.vault.strictConversationsUpdatedAt = {}
      }
      this.vault.strictConversationsUpdatedAt[conversationId] = monotonicNextIso(
        this.now(),
        this.vault.strictConversationsUpdatedAt[conversationId],
      )
      await this.persistVault({ overwriteStrictConvIds: [conversationId] })
    } else {
      this.vault.strictVerifiedOnly = enabled
      this.vault.strictUpdatedAt = monotonicNextIso(this.now(), this.vault.strictUpdatedAt)
      await this.persistVault({ overwriteStrictGlobal: true })
    }
    if (this.disposed || !this.vault) return
    this.scheduleBackupSync()
    this.emit()
  }

  // ---- Conversation Security Inspection ----

  inspectConversationSecurity(conv: Conversation): ConversationSecurityState {
    const currentEpoch = conv.current_e2ee_epoch ?? 0
    const strictMode = this.isStrictForConversation(conv.id)
    const contacts: Record<string, VerifiedContactState> = {}
    const missingE2eeUserIds: string[] = []
    const changedUserIds: string[] = []
    const downgradedUserIds: string[] = []
    const unverifiedUserIds: string[] = []

    if (this.status !== 'ready' || !this.vault) {
      return {
        kind: 'e2ee_not_ready',
        currentEpoch,
        strictMode,
        missingE2eeUserIds,
        changedUserIds,
        downgradedUserIds,
        unverifiedUserIds,
        contacts,
      }
    }

    for (const memberId of conv.members) {
      const state = this.verifiedContacts.get(memberId)
      if (state) {
        contacts[memberId] = state
      }
      if (memberId === this.userId) continue

      if (!state) {
        missingE2eeUserIds.push(memberId)
        continue
      }
      if (state.status === 'downgrade_blocked') {
        downgradedUserIds.push(memberId)
      } else if (state.status === 'key_changed') {
        changedUserIds.push(memberId)
      } else if (state.status === 'uninitialized' || state.verifiedDevices.length === 0) {
        missingE2eeUserIds.push(memberId)
      } else if (state.status === 'tofu') {
        unverifiedUserIds.push(memberId)
      }
    }

    let kind: ConversationSecurityState['kind']
    if (downgradedUserIds.length > 0) {
      kind = 'downgrade_blocked'
    } else if (changedUserIds.length > 0) {
      kind = 'key_changed'
    } else if (strictMode && (missingE2eeUserIds.length > 0 || unverifiedUserIds.length > 0)) {
      kind = 'unverified_strict_blocked'
    } else if (missingE2eeUserIds.length > 0) {
      kind = 'unencrypted_peers'
    } else if (unverifiedUserIds.length === 0) {
      kind = 'verified'
    } else {
      kind = 'encrypted'
    }

    return {
      kind,
      currentEpoch,
      strictMode,
      missingE2eeUserIds,
      changedUserIds,
      downgradedUserIds,
      unverifiedUserIds,
      contacts,
    }
  }

  // ---- Envelope Sync, Epoch Rotation & Message/Attachment Encryption ----

  async syncConversationEnvelopes(
    conversationId: string,
    memberIds: readonly string[],
    signal?: AbortSignal,
    opts?: { fromEpoch?: number },
  ): Promise<number> {
    const sig = this.effectiveSignal(signal)
    if (this.disposed || sig.aborted || this.status !== 'ready' || !this.vault) return 0
    const existingFlight = this.envelopeSyncInFlight.get(conversationId)
    if (existingFlight && opts?.fromEpoch === undefined) return existingFlight

    const run = (async () => {
      if (this.disposed || sig.aborted || !this.vault) return 0
      // Ensure we have verified bundles for all current members first.
      const uncachedMembers = memberIds.filter((uid) => !this.verifiedContacts.has(uid))
      if (uncachedMembers.length > 0) {
        await this.fetchAndVerifyBundles(uncachedMembers, sig)
        if (this.disposed || sig.aborted || !this.vault) return 0
      }

      const allowedUserIds = new Set<string>([...memberIds, this.userId])
      const requireVerified = this.isStrictForConversation(conversationId)

      const knownEpochs = this.getKnownEpochs(conversationId)
      let contiguous = 0
      for (const ep of knownEpochs) {
        if (ep === contiguous + 1) contiguous = ep
        else break
      }
      const prevHighWater = this.vault.syncedEnvelopesUpToEpoch?.[conversationId] ?? 0
      let afterEpoch =
        opts?.fromEpoch !== undefined
          ? Math.max(0, opts.fromEpoch)
          : Math.max(contiguous, prevHighWater)
      let highestSeenEpoch = prevHighWater

      let newlyUnwrapped = 0
      let hasMore = true
      let pages = 0
      let encounteredFailure = false

      while (hasMore && pages < 50) {
        if (this.disposed || sig.aborted || !this.vault) return newlyUnwrapped
        pages += 1
        const res = await this.api.listConversationEnvelopes(
          this.getToken(),
          conversationId,
          { device_id: this.vault.deviceId, after_epoch: afterEpoch, limit: 200 },
          sig,
        )
        if (this.disposed || sig.aborted || !this.vault) return newlyUnwrapped
        for (const env of res.envelopes) {
          if (this.disposed || sig.aborted || !this.vault) return newlyUnwrapped
          if (!Number.isInteger(env.epoch) || env.epoch < 1) {
            encounteredFailure = true
            continue
          }
          afterEpoch = Math.max(afterEpoch, env.epoch)
          if (this.hasEpochKey(conversationId, env.epoch)) {
            if (!encounteredFailure) {
              highestSeenEpoch = Math.max(highestSeenEpoch, env.epoch)
            }
            continue
          }

          const senderDevice = await this.resolveVerifiedDevice(env.sender_device_id, {
            allowedUserIds,
            requireVerified,
            signal: sig,
          })
          if (this.disposed || sig.aborted || !this.vault) return newlyUnwrapped
          if (!senderDevice) {
            encounteredFailure = true
            continue
          }

          try {
            const rawEpochKey = await unwrapEpochKey({
              conversationId,
              epoch: env.epoch,
              senderDeviceId: env.sender_device_id,
              senderSignPubB64: senderDevice.sign_pub,
              targetDeviceId: this.vault.deviceId,
              targetDhPrivateKey: this.vault.deviceDhPrivateKey,
              ephemeralPubB64: env.ephemeral_pub,
              wrappedKeyB64: env.wrapped_key,
              signatureB64: env.signature,
            })
            if (this.disposed || sig.aborted || !this.vault) return newlyUnwrapped
            if (!this.vault.epochs[conversationId]) {
              this.vault.epochs[conversationId] = {}
            }
            // Leave `covered_member_ids` and `covered_device_ids` undefined on unwrapped
            // epochs because we cannot verify who else received this epoch key on the
            // server. The first send by this client rotates once to its own verified
            // recipient list, ensuring removed members can never read future messages.
            this.vault.epochs[conversationId][String(env.epoch)] = {
              key_b64: encodeBase64(rawEpochKey),
              created_at_ms: Date.parse(env.created_at) || this.now(),
              messages_sent: 0,
            }
            newlyUnwrapped += 1
            if (!encounteredFailure) {
              highestSeenEpoch = Math.max(highestSeenEpoch, env.epoch)
            }
          } catch {
            // Invalid signature, squatted slot, or corrupted ciphertext — stop advancing
            // the high-water mark so future retries/backfills can still recover this epoch.
            encounteredFailure = true
          }
        }
        hasMore = Boolean(res.has_more && res.envelopes.length > 0)
      }

      if (this.disposed || sig.aborted || !this.vault) return newlyUnwrapped

      let highWaterChanged = false
      if (highestSeenEpoch > prevHighWater) {
        if (!this.vault.syncedEnvelopesUpToEpoch) {
          this.vault.syncedEnvelopesUpToEpoch = {}
        }
        this.vault.syncedEnvelopesUpToEpoch[conversationId] = highestSeenEpoch
        highWaterChanged = true
      }

      if ((newlyUnwrapped > 0 || highWaterChanged) && this.vault) {
        await this.persistVault()
        if (this.disposed || sig.aborted || !this.vault) return newlyUnwrapped
        if (newlyUnwrapped > 0) {
          this.scheduleBackupSync()
          this.emit()
        }
      }
      return newlyUnwrapped
    })()

    this.envelopeSyncInFlight.set(conversationId, run)
    try {
      return await run
    } finally {
      if (this.envelopeSyncInFlight.get(conversationId) === run) {
        this.envelopeSyncInFlight.delete(conversationId)
      }
    }
  }

  private findCachedVerifiedDevice(
    deviceId: string,
    allowedUserIds?: ReadonlySet<string>,
  ): UserDevice | undefined {
    if (allowedUserIds) {
      for (const uid of allowedUserIds) {
        const hit = this.verifiedDevicesById.get(deviceCacheKey(uid, deviceId))
        if (hit) return hit
      }
      return undefined
    }
    for (const dev of this.verifiedDevicesById.values()) {
      if (dev.device_id === deviceId) return dev
    }
    return undefined
  }

  private findCachedHistoricalDevice(
    deviceId: string,
    allowedUserIds?: ReadonlySet<string>,
  ): UserDevice | undefined {
    if (allowedUserIds) {
      for (const uid of allowedUserIds) {
        const hit = this.historicalDevicesById.get(deviceCacheKey(uid, deviceId))
        if (hit) return hit
      }
      return undefined
    }
    for (const dev of this.historicalDevicesById.values()) {
      if (dev.device_id === deviceId) return dev
    }
    return undefined
  }

  private async resolveVerifiedDevice(
    deviceId: string,
    opts: {
      allowedUserIds?: ReadonlySet<string>
      requireVerified?: boolean
      allowPreviousIdentityPubs?: boolean
      signal?: AbortSignal
    } = {},
  ): Promise<UserDevice | null> {
    const resolved = await this.resolveVerifiedDeviceDetailed(deviceId, opts)
    return resolved?.device ?? null
  }

  private async resolveVerifiedDeviceDetailed(
    deviceId: string,
    opts: {
      allowedUserIds?: ReadonlySet<string>
      requireVerified?: boolean
      /**
       * Only set to `true` when authenticating `sender_device_id` on an already-decrypted
       * historical message so messages sent prior to a contact's intentional identity reset
       * remain readable. Never enabled for sending or unwrapping new epochs.
       */
      allowPreviousIdentityPubs?: boolean
      signal?: AbortSignal
    } = {},
  ): Promise<{ device: UserDevice; matchedPreviousIdentity: boolean } | null> {
    if (this.disposed) return null
    const {
      allowedUserIds,
      requireVerified = false,
      allowPreviousIdentityPubs = false,
      signal,
    } = opts
    const sig = this.effectiveSignal(signal)
    const cached = this.findCachedVerifiedDevice(deviceId, allowedUserIds)
    if (cached) {
      const cacheKey = deviceCacheKey(cached.user_id, cached.device_id)
      if (allowedUserIds && !allowedUserIds.has(cached.user_id)) return null
      const contact = this.verifiedContacts.get(cached.user_id)
      const isSelf = cached.user_id === this.userId
      if (isSelf && this.vault) {
        const validSelf = await verifyDeviceRootSignature(
          this.vault.rootIdentityPub,
          cached.user_id,
          cached.device_id,
          cached.sign_pub,
          cached.dh_pub,
          cached.root_signature,
        )
        if (!validSelf) {
          this.verifiedDevicesById.delete(cacheKey)
          return null
        }
        return { device: cached, matchedPreviousIdentity: false }
      }
      if (!contact || !contact.pinnedIdentityPub) return null
      if (contact.status !== 'verified' && contact.status !== 'tofu') {
        this.verifiedDevicesById.delete(cacheKey)
        return null
      }
      if (requireVerified && contact.status !== 'verified') return null
      return { device: cached, matchedPreviousIdentity: false }
    }

    if (allowPreviousIdentityPubs) {
      const histCached = this.findCachedHistoricalDevice(deviceId, allowedUserIds)
      if (histCached) {
        const prevPubs = this.vault?.pinnedIdentities[histCached.user_id]?.previous_identity_pubs ?? []
        for (const prevPub of prevPubs) {
          const ok = await verifyDeviceRootSignature(
            prevPub,
            histCached.user_id,
            histCached.device_id,
            histCached.sign_pub,
            histCached.dh_pub,
            histCached.root_signature,
          )
          if (ok) return { device: histCached, matchedPreviousIdentity: true }
        }
        this.historicalDevicesById.delete(deviceCacheKey(histCached.user_id, histCached.device_id))
      }
    }

    let dev: UserDevice
    try {
      dev = await this.api.getE2eeDevice(this.getToken(), deviceId, sig)
    } catch {
      return null
    }
    if (this.disposed) return null

    // Bind returned device record strictly to the requested `deviceId` so a compromised
    // server cannot substitute another honest member's legitimately signed device to spoof
    // `msg.sender_id`.
    if (dev.device_id !== deviceId) {
      return null
    }

    // Enforce caller-supplied membership/sender allowlist BEFORE fetching or TOFU-pinning any bundle.
    if (allowedUserIds && !allowedUserIds.has(dev.user_id)) {
      return null
    }

    const isSelf = dev.user_id === this.userId
    if (isSelf && this.vault) {
      const validSelf = await verifyDeviceRootSignature(
        this.vault.rootIdentityPub,
        dev.user_id,
        dev.device_id,
        dev.sign_pub,
        dev.dh_pub,
        dev.root_signature,
      )
      if (!validSelf) return null
      this.verifiedDevicesById.set(deviceCacheKey(dev.user_id, dev.device_id), dev)
      return { device: dev, matchedPreviousIdentity: false }
    }

    // Ensure owner's identity is pinned & trusted before trusting this historical/active device.
    let contact = this.verifiedContacts.get(dev.user_id)
    if (!contact) {
      // Never auto-TOFU an arbitrary unknown user if caller did not provide an explicit allowlist.
      if (!allowedUserIds && !this.vault?.pinnedIdentities[dev.user_id]) {
        return null
      }
      await this.fetchAndVerifyBundles([dev.user_id], sig)
      contact = this.verifiedContacts.get(dev.user_id)
    }
    if (
      !contact ||
      (contact.status !== 'verified' && contact.status !== 'tofu') ||
      !contact.pinnedIdentityPub
    ) {
      return null
    }
    if (requireVerified && contact.status !== 'verified') {
      return null
    }

    const valid = await verifyDeviceRootSignature(
      contact.pinnedIdentityPub,
      dev.user_id,
      dev.device_id,
      dev.sign_pub,
      dev.dh_pub,
      dev.root_signature,
    )
    if (valid) {
      this.verifiedDevicesById.set(deviceCacheKey(dev.user_id, dev.device_id), dev)
      return { device: dev, matchedPreviousIdentity: false }
    }

    if (allowPreviousIdentityPubs) {
      const prevPubs = this.vault?.pinnedIdentities[dev.user_id]?.previous_identity_pubs ?? []
      for (const prevPub of prevPubs) {
        const validPrev = await verifyDeviceRootSignature(
          prevPub,
          dev.user_id,
          dev.device_id,
          dev.sign_pub,
          dev.dh_pub,
          dev.root_signature,
        )
        if (validPrev) {
          this.historicalDevicesById.set(deviceCacheKey(dev.user_id, dev.device_id), dev)
          return { device: dev, matchedPreviousIdentity: true }
        }
      }
    }
    return null
  }

  /**
   * Best-effort historical epoch backfill for newly joined group members or newly linked devices
   * when `share_history_with_new_members === true`. Decoupled from `createConversationEpoch` so
   * a restricted member's `min_e2ee_epoch` 403 or batch-size limit can never block epoch rotation.
   */
  private async backfillHistoricalEpochs(
    conv: Conversation,
    upToEpoch: number,
    targetDevices: readonly UserDevice[],
    signal?: AbortSignal,
  ): Promise<void> {
    const sig = this.effectiveSignal(signal)
    if (
      this.disposed ||
      sig.aborted ||
      !this.vault ||
      conv.kind !== 'group' ||
      !conv.share_history_with_new_members ||
      upToEpoch <= 0
    ) {
      return
    }
    const known = this.vault.epochs[conv.id] ?? {}
    const sortedEpochs = Object.keys(known)
      .map((k) => Number(k))
      .filter((ep) => Number.isInteger(ep) && ep >= 1 && ep <= upToEpoch)
      .sort((a, b) => a - b)
    if (sortedEpochs.length === 0) return

    // Group by target device so a 403 for one restricted member does not block eligible devices.
    for (const dev of targetDevices) {
      if (this.disposed || sig.aborted || !this.vault) return
      const perDeviceEnvelopes: HistoricalEnvelopeInput[] = []
      for (const ep of sortedEpochs) {
        if (this.disposed || sig.aborted || !this.vault) return
        const meta = known[String(ep)]
        if (!meta || meta.covered_device_ids?.includes(dev.device_id)) continue
        const prevKey = decodeBase64(meta.key_b64)
        const wrapped = await wrapEpochKey({
          epochKey: prevKey,
          conversationId: conv.id,
          epoch: ep,
          senderDeviceId: this.vault.deviceId,
          senderSignPrivateKey: this.vault.deviceSignPrivateKey,
          targetDeviceId: dev.device_id,
          targetDhPubB64: dev.dh_pub,
        })
        if (this.disposed || sig.aborted || !this.vault) return
        perDeviceEnvelopes.push({ epoch: ep, ...wrapped })
      }
      if (perDeviceEnvelopes.length === 0) continue
      for (let i = 0; i < perDeviceEnvelopes.length; i += MAX_BACKFILL_BATCH_SIZE) {
        if (this.disposed || sig.aborted || !this.vault) return
        const batch = perDeviceEnvelopes.slice(i, i + MAX_BACKFILL_BATCH_SIZE)
        try {
          await this.api.backfillConversationEnvelopes(
            this.getToken(),
            conv.id,
            {
              sender_device_id: this.vault.deviceId,
              envelopes: batch,
            },
            sig,
          )
        } catch {
          // Non-fatal: target member may have a min_e2ee_epoch restriction (403) or already have keys.
          break
        }
      }
    }
  }

  private assertConversationSendAllowed(conv: Conversation): void {
    if (this.status !== 'ready' || !this.vault) {
      throw new Error('End-to-end encryption is not initialized on this device.')
    }
    const sec = this.inspectConversationSecurity(conv)
    if (sec.kind === 'downgrade_blocked') {
      throw new Error(
        'Security alarm: a previously verified contact no longer advertises an E2EE key. Sending blocked to prevent downgrade attack.',
      )
    }
    if (sec.kind === 'key_changed') {
      throw new Error(
        'Security alarm: a contact’s identity key changed. Verify out-of-band before sending.',
      )
    }
    if (sec.kind === 'unverified_strict_blocked') {
      throw new Error(
        'Strict Verified-Only mode is enabled: verify every participant’s Safety Number or QR code before sending.',
      )
    }
    if (sec.kind === 'unencrypted_peers') {
      throw new Error('NOT_ALL_MEMBERS_E2EE')
    }
  }

  /**
   * Ensures a writable, verified E2EE epoch exists for `conv`, rotating automatically when:
   * - `current_e2ee_epoch === 0` (first encrypted message)
   * - `forceRotate` is requested (e.g., member removed/added)
   * - local device lacks the key for `current_e2ee_epoch`
   * - active verified devices changed (device revoked or new member/device added)
   * - periodic rotation thresholds (500 messages or 7 days) are reached
   */
  async ensureWritableEpoch(
    conv: Conversation,
    opts: { forceRotate?: boolean; backfillUserIds?: readonly string[]; signal?: AbortSignal } = {},
  ): Promise<{ epoch: number; epochKey: Uint8Array<ArrayBuffer>; rotated: boolean }> {
    this.assertNotDisposed()
    const sig = this.effectiveSignal(opts.signal)
    if (this.status !== 'ready' || !this.vault) {
      throw new Error('End-to-end encryption is not initialized on this device.')
    }

    // Refresh bundles for all members so revoked/added devices & key changes are detected immediately.
    await this.fetchAndVerifyBundles(conv.members, sig)
    this.assertNotDisposed()
    this.assertConversationSendAllowed(conv)

    let currentEpoch = Math.max(conv.current_e2ee_epoch ?? 0, this.getKnownEpochs(conv.id).at(-1) ?? 0)
    if (currentEpoch > 0 && !this.hasEpochKey(conv.id, currentEpoch)) {
      await this.syncConversationEnvelopes(conv.id, conv.members, sig)
      this.assertNotDisposed()
      if (!this.vault) throw new Error('E2EE vault unavailable')
      currentEpoch = Math.max(currentEpoch, this.getKnownEpochs(conv.id).at(-1) ?? 0)
    }

    const collectTargetDevices = (members: readonly string[]): UserDevice[] => {
      const targets: UserDevice[] = []
      const seen = new Set<string>()
      for (const uid of members) {
        const contact = this.verifiedContacts.get(uid)
        if (!contact) continue
        for (const dev of contact.verifiedDevices) {
          if (!seen.has(dev.device_id)) {
            seen.add(dev.device_id)
            targets.push(dev)
          }
        }
      }
      return targets
    }

    if (!this.vault) throw new Error('E2EE vault unavailable')
    let targetDevices = collectTargetDevices(conv.members)
    let targetDeviceIds = targetDevices.map((d) => d.device_id)
    const existingMeta =
      currentEpoch > 0 ? this.vault.epochs[conv.id]?.[String(currentEpoch)] : undefined

    const needsRotation = (() => {
      if (opts.forceRotate) return true
      if (currentEpoch <= 0 || !existingMeta) return true
      if (existingMeta.messages_sent >= E2EE_ROTATION_MAX_MESSAGES) return true
      if (this.now() - existingMeta.created_at_ms >= E2EE_ROTATION_MAX_AGE_MS) return true
      if (!existingMeta.covered_member_ids || !setsEqual(existingMeta.covered_member_ids, conv.members)) {
        return true
      }
      if (
        !existingMeta.covered_device_ids ||
        hasRemovedItem(existingMeta.covered_device_ids, targetDeviceIds) ||
        !setsEqual(existingMeta.covered_device_ids, targetDeviceIds)
      ) {
        return true
      }
      return false
    })()

    if (!needsRotation && existingMeta) {
      return {
        epoch: currentEpoch,
        epochKey: decodeBase64(existingMeta.key_b64),
        rotated: false,
      }
    }

    // Attempt atomic CAS epoch rotation with 409 Conflict race recovery.
    let activeConv = conv
    for (let attempt = 0; attempt < MAX_EPOCH_ROTATE_ATTEMPTS; attempt += 1) {
      this.assertNotDisposed()
      if (!this.vault) throw new Error('E2EE vault unavailable')
      if (attempt > 0) {
        await this.fetchAndVerifyBundles(activeConv.members, sig)
        this.assertNotDisposed()
        // Re-check all security invariants (key_changed / downgrade_blocked / strict / self revocation)
        // before wrapping any epoch key on a retry attempt!
        this.assertConversationSendAllowed(activeConv)
        targetDevices = collectTargetDevices(activeConv.members)
        targetDeviceIds = targetDevices.map((d) => d.device_id)
      }

      const nextEpoch = currentEpoch + 1
      const freshEpochKey = generateEpochKey()
      const envelopes: NewEpochEnvelopeInput[] = []
      for (const dev of targetDevices) {
        this.assertNotDisposed()
        if (!this.vault) throw new Error('E2EE vault unavailable')
        const wrapped = await wrapEpochKey({
          epochKey: freshEpochKey,
          conversationId: activeConv.id,
          epoch: nextEpoch,
          senderDeviceId: this.vault.deviceId,
          senderSignPrivateKey: this.vault.deviceSignPrivateKey,
          targetDeviceId: dev.device_id,
          targetDhPubB64: dev.dh_pub,
        })
        envelopes.push(wrapped)
      }
      this.assertNotDisposed()
      if (!this.vault) throw new Error('E2EE vault unavailable')

      try {
        const res = await this.api.createConversationEpoch(
          this.getToken(),
          activeConv.id,
          {
            expected_current_epoch: currentEpoch,
            sender_device_id: this.vault.deviceId,
            envelopes,
          },
          sig,
        )
        this.assertNotDisposed()
        if (!this.vault) throw new Error('E2EE vault unavailable')
        if (!Number.isInteger(res.epoch) || res.epoch !== nextEpoch) {
          throw new Error(
            `Server returned unexpected E2EE epoch ${String(res.epoch)} (expected ${nextEpoch}).`,
          )
        }

        const previousEpoch = currentEpoch
        if (!this.vault.epochs[activeConv.id]) this.vault.epochs[activeConv.id] = {}
        this.vault.epochs[activeConv.id][String(nextEpoch)] = {
          key_b64: encodeBase64(freshEpochKey),
          created_at_ms: this.now(),
          messages_sent: 0,
          covered_device_ids: targetDeviceIds,
          covered_member_ids: [...activeConv.members],
        }
        await this.persistVault()
        this.assertNotDisposed()
        if (!this.vault) throw new Error('E2EE vault unavailable')
        this.scheduleBackupSync()
        this.emit()

        // Only backfill historical epoch keys to the exact user(s) explicitly added by this
        // user (never to all server-returned `activeConv.members`, preventing a malicious
        // server from smuggling an attacker into `updated.members` or `listConversations`
        // to harvest past group epoch keys).
        const backfillSet = opts.backfillUserIds?.length ? new Set(opts.backfillUserIds) : null
        if (backfillSet && previousEpoch > 0) {
          const allowedBackfillDevices = targetDevices.filter((dev) => backfillSet.has(dev.user_id))
          if (allowedBackfillDevices.length > 0) {
            await this.backfillHistoricalEpochs(
              activeConv,
              previousEpoch,
              allowedBackfillDevices,
              sig,
            )
          }
        }

        return { epoch: nextEpoch, epochKey: freshEpochKey, rotated: true }
      } catch (err) {
        if (err instanceof ApiClientError && err.status === 409) {
          // Another member rotated concurrently OR a new device was registered concurrently.
          await this.syncConversationEnvelopes(activeConv.id, activeConv.members, sig)
          this.assertNotDisposed()
          const known = this.getKnownEpochs(activeConv.id)
          const highestKnown = known.at(-1) ?? currentEpoch
          if (highestKnown > currentEpoch) {
            currentEpoch = highestKnown
            // Never return a newly synced epoch without local verified coverage (covered_member_ids
            // is undefined on unwrapped envelopes from other senders, which could still include a
            // recently removed member). Continue the loop to rotate cleanly to highestKnown + 1.
            const winningMeta = this.vault?.epochs[activeConv.id]?.[String(currentEpoch)]
            if (
              winningMeta &&
              !opts.forceRotate &&
              winningMeta.covered_member_ids &&
              winningMeta.covered_device_ids &&
              setsEqual(winningMeta.covered_member_ids, activeConv.members) &&
              setsEqual(winningMeta.covered_device_ids, targetDeviceIds)
            ) {
              return {
                epoch: currentEpoch,
                epochKey: decodeBase64(winningMeta.key_b64),
                rotated: false,
              }
            }
          } else {
            // If `activeConv.current_e2ee_epoch` was stale and this device has no envelope
            // for the winning epoch yet, refresh server conversation metadata so the retry
            // uses the true current epoch (and member list) instead of repeating a stale CAS.
            const freshList = await this.api
              .listConversations(this.getToken(), sig)
              .catch(() => null)
            this.assertNotDisposed()
            const freshConv = freshList?.find((c) => c.id === activeConv.id)
            if (freshConv) {
              activeConv = freshConv
              if ((freshConv.current_e2ee_epoch ?? 0) > currentEpoch) {
                currentEpoch = freshConv.current_e2ee_epoch!
              }
            }
          }
          continue
        }
        throw err
      }
    }

    throw new Error('Could not complete E2EE epoch rotation after concurrent conflicts; please retry.')
  }

  /**
   * Triggers immediate mandatory epoch rotation after adding/removing a group member
   * when E2EE is already active on the conversation. Returns `{ epoch, error }` so
   * callers can surface a clear warning if rotation failed.
   */
  async rotateAfterMembershipChange(
    conv: Conversation,
    opts: { backfillUserIds?: readonly string[]; signal?: AbortSignal } = {},
  ): Promise<{ epoch: number | null; error?: string }> {
    if (this.status !== 'ready' || !this.vault) return { epoch: null }
    if ((conv.current_e2ee_epoch ?? 0) <= 0) return { epoch: null }
    try {
      const res = await this.ensureWritableEpoch(conv, {
        forceRotate: true,
        backfillUserIds: opts.backfillUserIds,
        signal: opts.signal,
      })
      return { epoch: res.epoch }
    } catch (err) {
      const msg =
        err instanceof Error && err.message === 'NOT_ALL_MEMBERS_E2EE'
          ? 'Group key rotation deferred: a member has not enabled E2EE yet.'
          : err instanceof Error
            ? `Group E2EE key rotation failed: ${err.message}`
            : 'Group E2EE key rotation failed; keys will rotate on the next message.'
      return { epoch: null, error: msg }
    }
  }

  async encryptOutgoingMessage(
    conv: Conversation,
    text: string,
    attachment?: E2eeAttachmentDescriptor,
    signal?: AbortSignal,
  ): Promise<{ wireBody: string; epoch: number; senderDeviceId: string }> {
    this.assertNotDisposed()
    if (!this.vault) throw new Error('E2EE is not initialized')
    const { epoch, epochKey } = await this.ensureWritableEpoch(conv, { signal })
    this.assertNotDisposed()
    if (!this.vault) throw new Error('E2EE vault unavailable')
    const senderDeviceId = this.vault.deviceId
    const wireBody = await encryptMessageBody({
      epochKey,
      conversationId: conv.id,
      epoch,
      senderDeviceId,
      plaintext: attachment ? { text, attachment } : { text },
    })
    this.assertNotDisposed()
    const meta = this.vault?.epochs[conv.id]?.[String(epoch)]
    if (meta) {
      meta.messages_sent += 1
      await this.persistVault()
      this.assertNotDisposed()
      if (!this.vault) throw new Error('E2EE vault unavailable')
    }
    return { wireBody, epoch, senderDeviceId }
  }

  async encryptAndUploadAttachment(
    conv: Conversation,
    file: File,
    signal?: AbortSignal,
  ): Promise<{ uploaded: AttachmentMeta; descriptor: E2eeAttachmentDescriptor }> {
    this.assertNotDisposed()
    if (file.size <= 0) {
      throw new Error('Image payload cannot be empty.')
    }
    if (file.size > MAX_IMAGE_BYTES) {
      throw new Error(`Image exceeds maximum size of ${MAX_IMAGE_BYTES} bytes.`)
    }
    const rawBytes = new Uint8Array(await file.arrayBuffer())
    const enc = await encryptAttachmentBlob({
      conversationId: conv.id,
      plaintextBytes: rawBytes,
      filename: file.name,
    })
    const uploaded = await this.api.uploadEncryptedBlob(
      this.getToken(),
      conv.id,
      enc.ciphertext,
      this.effectiveSignal(signal),
    )
    const descriptor: E2eeAttachmentDescriptor = {
      attachment_id: uploaded.id,
      file_key: enc.fileKeyB64,
      file_nonce: enc.fileNonceB64,
      mime_type: enc.mimeType,
      filename: file.name || 'image',
      byte_size: rawBytes.length,
      plaintext_sha256: enc.plaintextSha256,
      // Always authenticate against the locally computed ciphertext digest, never the untrusted server response.
      ciphertext_sha256: enc.ciphertextSha256,
    }
    return { uploaded, descriptor }
  }

  async decryptMessage(msg: Message): Promise<DecryptedMessageInfo | null> {
    if (msg.content_type !== E2EE_MESSAGE_CONTENT_TYPE) return null
    let envelope
    try {
      envelope = parseE2eeMessageEnvelope(msg.body)
    } catch (err) {
      return {
        status: 'failed',
        epoch: 0,
        senderDeviceId: '',
        text: '',
        error: err instanceof Error ? err.message : 'Malformed encrypted message',
        senderVerified: false,
      }
    }

    const epochMeta = this.vault?.epochs[msg.conversation_id]?.[String(envelope.epoch)]
    if (!epochMeta) {
      return {
        status: 'failed',
        epoch: envelope.epoch,
        senderDeviceId: envelope.sender_device_id,
        text: '',
        error:
          this.status === 'ready'
            ? `Missing encryption key for epoch ${envelope.epoch}.`
            : 'Unlock your E2EE Recovery Key to read this message.',
        senderVerified: false,
      }
    }

    // Authenticate AES-GCM ciphertext FIRST (binding conversation_id, epoch, and sender_device_id
    // in AAD) so a compromised server without the epochKey cannot trigger network lookups or
    // auto-TOFU pinning via forged garbage frames.
    let plaintext
    try {
      plaintext = await decryptMessageBody({
        epochKey: decodeBase64(epochMeta.key_b64),
        conversationId: msg.conversation_id,
        envelope,
      })
    } catch {
      return {
        status: 'failed',
        epoch: envelope.epoch,
        senderDeviceId: envelope.sender_device_id,
        text: '',
        error: `Could not decrypt message (epoch ${envelope.epoch} authentication failed).`,
        senderVerified: false,
      }
    }

    // Authenticate sender device ownership so a compromised server cannot spoof msg.sender_id.
    let matchedPreviousIdentity = false
    const isOwnCurrentDevice =
      msg.sender_id === this.userId && envelope.sender_device_id === this.vault?.deviceId
    if (!isOwnCurrentDevice) {
      const resolved = await this.resolveVerifiedDeviceDetailed(envelope.sender_device_id, {
        allowedUserIds: new Set([msg.sender_id]),
        allowPreviousIdentityPubs: true,
      })
      if (
        !resolved ||
        resolved.device.user_id !== msg.sender_id ||
        resolved.device.device_id !== envelope.sender_device_id
      ) {
        return {
          status: 'failed',
          epoch: envelope.epoch,
          senderDeviceId: envelope.sender_device_id,
          text: '',
          error: 'Could not verify sender device identity (possible sender spoofing).',
          senderVerified: false,
        }
      }
      matchedPreviousIdentity = resolved.matchedPreviousIdentity
    }

    const senderContact = this.verifiedContacts.get(msg.sender_id)
    // Messages authenticated only against an archived pre-reset key must never display
    // as Verified under the contact's current identity key.
    const senderVerified =
      msg.sender_id === this.userId ||
      (!matchedPreviousIdentity && senderContact?.status === 'verified')

    return {
      status: 'decrypted',
      epoch: envelope.epoch,
      senderDeviceId: envelope.sender_device_id,
      text: plaintext.text,
      attachment: plaintext.attachment,
      senderVerified,
    }
  }

  async decryptDownloadedAttachment(
    conversationId: string,
    descriptor: E2eeAttachmentDescriptor,
    encryptedBlob: Blob,
    serverSha256: string | null,
  ): Promise<{ blob: Blob; sha256: string; contentType: string }> {
    const ctBytes = new Uint8Array(await encryptedBlob.arrayBuffer())
    const { plaintext, mimeType } = await decryptAttachmentBlob({
      conversationId,
      ciphertext: ctBytes,
      descriptor,
      expectedCiphertextSha256: serverSha256,
    })
    return {
      blob: new Blob([plaintext], { type: mimeType }),
      sha256: descriptor.plaintext_sha256,
      contentType: mimeType,
    }
  }

  // ---- Incremental Optimistic-Locking Recovery Key Backup Sync ----

  scheduleBackupSync(): void {
    if (this.disposed) return
    this.backupSyncChain = this.backupSyncChain
      .then(() => {
        if (this.disposed) return
        return this.syncBackupToServer(this.disposeController.signal)
      })
      .catch(() => {
        // Non-fatal background sync error (or aborted on dispose); next mutation retries cleanly.
      })
  }

  async flushBackupSync(): Promise<void> {
    await this.backupSyncChain
  }

  async syncBackupToServer(signal?: AbortSignal): Promise<void> {
    const sig = this.effectiveSignal(signal)
    if (this.disposed || sig.aborted) return
    if (!this.vault || !this.vault.backupKey || !this.vault.sealedRootPrivD) return

    for (let attempt = 0; attempt < MAX_BACKUP_RETRY_ATTEMPTS; attempt += 1) {
      if (this.disposed || sig.aborted) return
      const vault: E2eeVaultRecord | null = this.vault
      if (!vault || !vault.backupKey || !vault.sealedRootPrivD) return

      const rootPrivD = await unsealRootPrivD(vault.backupKey, this.userId, vault.sealedRootPrivD)
      if (this.disposed || sig.aborted || this.vault !== vault) return
      const includedLocalAlarms = Array.from(this.locallyRaisedAlarms)
      const payload: KeyBackupPayloadV1 = {
        v: 1,
        user_id: this.userId,
        root_id_priv_d: rootPrivD,
        root_id_pub: vault.rootIdentityPub,
        epochs: flattenEpochsForBackup(vault.epochs),
        pinned_identities: structuredClone(vault.pinnedIdentities),
        strict_verified_only: vault.strictVerifiedOnly,
        strict_updated_at: vault.strictUpdatedAt,
        strict_conversations: { ...vault.strictConversations },
        strict_conversations_updated_at: vault.strictConversationsUpdatedAt
          ? { ...vault.strictConversationsUpdatedAt }
          : undefined,
      }
      const enc = await encryptKeyBackup({
        backupKey: vault.backupKey,
        userId: this.userId,
        payload,
      })
      if (this.disposed || sig.aborted || this.vault !== vault) return
      try {
        const token = this.getToken()
        const meta = await this.api.putE2eeBackup(
          token,
          {
            expected_version: vault.backupVersion,
            nonce: enc.nonce,
            ciphertext: enc.ciphertext,
          },
          sig,
        )
        if (this.disposed || sig.aborted || this.vault !== vault) return
        for (const uid of includedLocalAlarms) {
          const uploadedAlarmAt = payload.pinned_identities[uid]?.mismatch_alarm?.detected_at
          const currentAlarmAt = vault.pinnedIdentities[uid]?.mismatch_alarm?.detected_at
          if (!currentAlarmAt || currentAlarmAt === uploadedAlarmAt) {
            this.locallyRaisedAlarms.delete(uid)
          }
        }
        vault.backupVersion = meta.version
        const backupStateChanged = !this.hasServerBackup
        this.hasServerBackup = true
        await this.persistVault()
        if (this.disposed || sig.aborted || this.vault !== vault) return
        if (backupStateChanged) {
          this.emit()
        }
        return
      } catch (err) {
        if (this.disposed || sig.aborted || this.vault !== vault) return
        if (err instanceof ApiClientError && err.status === 409) {
          // Another device updated the backup concurrently: download, merge, and retry!
          const remoteResp = await this.api.getE2eeBackup(this.getToken(), sig)
          if (this.disposed || sig.aborted || this.vault !== vault) return
          const remotePayload = await decryptKeyBackup({
            backupKey: vault.backupKey,
            userId: this.userId,
            nonceB64: remoteResp.nonce,
            ciphertextB64: remoteResp.ciphertext,
          })
          if (this.disposed || sig.aborted || this.vault !== vault) return
          if (remotePayload.root_id_pub !== vault.rootIdentityPub) {
            return
          }
          // Protect locally raised QR mismatch alarms that have not yet been uploaded
          // against clock-skewed remote `verified_at` / `pinned_at` timestamps.
          for (const uid of this.locallyRaisedAlarms) {
            const localPin = vault.pinnedIdentities[uid]
            const remotePin = remotePayload.pinned_identities[uid]
            if (
              localPin?.mismatch_alarm &&
              remotePin &&
              remotePin.identity_pub === localPin.identity_pub &&
              !remotePin.mismatch_alarm
            ) {
              localPin.mismatch_alarm = {
                ...localPin.mismatch_alarm,
                detected_at: monotonicNextIso(
                  this.now(),
                  localPin.mismatch_alarm.detected_at,
                  localPin.pinned_at,
                  localPin.verified_at,
                  remotePin.pinned_at,
                  remotePin.verified_at,
                ),
              }
            }
          }
          mergeEpochMaps(vault.epochs, remotePayload.epochs, this.now())
          mergePinnedIdentities(vault.pinnedIdentities, remotePayload.pinned_identities)
          mergeStrictSettings(vault, remotePayload)
          vault.backupVersion = remoteResp.version
          await this.persistVault()
          if (this.disposed || sig.aborted || this.vault !== vault) return
          continue
        }
        throw err
      }
    }
  }
}
