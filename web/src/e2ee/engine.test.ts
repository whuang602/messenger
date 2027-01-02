import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { ApiClientError, type MessengerApi } from '../api.ts'
import type { AttachmentMeta, Conversation, Message } from '../types.ts'
import {
  computeSafetyNumber,
  encodeBase64,
  formatQrIdentityPayload,
  generateDeviceKeyMaterial,
  generateEpochKey,
  randomUuid,
  sha256Hex,
  wrapEpochKey,
} from './crypto.ts'
import { E2eeEngine } from './engine.ts'
import { MemoryE2eeVaultStore, makeVaultAccountKey } from './store.ts'
import {
  E2EE_MESSAGE_CONTENT_TYPE,
  type BackfillEnvelopesRequest,
  type ConversationKeyEnvelope,
  type CreateEpochRequest,
  type E2eeBackupResponse,
  type PutBackupRequest,
  type RegisterDeviceRequest,
  type UserDevice,
  type UserIdentity,
} from './types.ts'

const SAMPLE_PNG = new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
  0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
  0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
  0x42, 0x60, 0x82,
])

/**
 * In-memory simulation of the E2EE backend so we can test full multi-user,
 * multi-device, compromised-server MitM, group rotation, and 409 conflict scenarios.
 */
class MockE2eeBackend {
  identities = new Map<string, UserIdentity>()
  devices = new Map<string, UserDevice>()
  backups = new Map<string, E2eeBackupResponse>()
  convEpochs = new Map<string, number>()
  envelopes: ConversationKeyEnvelope[] = []
  blobs = new Map<string, { bytes: Uint8Array; meta: AttachmentMeta }>()
  conversations = new Map<string, Conversation>()
  restrictedBackfillDeviceIds = new Set<string>()
  backfillCalls = 0
  lastResetPassword: string | undefined
  tamperUploadSha256 = false
  lastListAfterEpoch: number | undefined
  failNextPutBackup = false

  apiFor(userId: string): MessengerApi {
    const partial: Partial<MessengerApi> = {
      listConversations: async () =>
        Array.from(this.conversations.values()).map((c) => ({
          ...c,
          current_e2ee_epoch: this.convEpochs.get(c.id) ?? c.current_e2ee_epoch ?? 0,
        })),
      putE2eeIdentity: async (_t, { identity_pub, reset, current_password }) => {
        const existing = this.identities.get(userId)
        if (existing && existing.identity_pub !== identity_pub && !reset) {
          throw new ApiClientError(409, 'conflict', 'identity already exists')
        }
        if (reset) {
          if (!current_password) {
            throw new ApiClientError(400, 'bad_request', 'current_password is required for reset')
          }
          this.lastResetPassword = current_password
        }
        const now = new Date().toISOString()
        let revokedCount = 0
        let backupCleared = false
        if (reset) {
          for (const d of this.devices.values()) {
            if (d.user_id === userId && !d.revoked_at) {
              d.revoked_at = now
              revokedCount += 1
            }
          }
          backupCleared = this.backups.delete(userId)
        }
        const id: UserIdentity = {
          user_id: userId,
          identity_pub,
          created_at: existing?.created_at ?? now,
          updated_at: now,
        }
        this.identities.set(userId, id)
        return { ...id, revoked_devices_count: revokedCount, backup_cleared: backupCleared }
      },

      getUserE2eeBundle: async (_t, targetUid) => {
        const identity = this.identities.get(targetUid)
        const devices = Array.from(this.devices.values()).filter(
          (d) => d.user_id === targetUid && !d.revoked_at,
        )
        return identity ? { user_id: targetUid, identity, devices } : { user_id: targetUid, devices }
      },

      batchGetE2eeBundles: async (_t, userIds) => ({
        bundles: userIds.map((uid) => {
          const identity = this.identities.get(uid)
          const devices = Array.from(this.devices.values()).filter(
            (d) => d.user_id === uid && !d.revoked_at,
          )
          return identity ? { user_id: uid, identity, devices } : { user_id: uid, devices }
        }),
      }),

      registerE2eeDevice: async (_t, req: RegisterDeviceRequest) => {
        const dev: UserDevice = {
          device_id: req.device_id,
          user_id: userId,
          label: req.label,
          sign_pub: req.sign_pub,
          dh_pub: req.dh_pub,
          root_signature: req.root_signature,
          created_at: new Date().toISOString(),
        }
        this.devices.set(dev.device_id, dev)
        return dev
      },

      listMyE2eeDevices: async (_t, includeRevoked) => {
        const devices = Array.from(this.devices.values()).filter(
          (d) => d.user_id === userId && (includeRevoked || !d.revoked_at),
        )
        return { devices }
      },

      getE2eeDevice: async (_t, deviceId) => {
        const dev = this.devices.get(deviceId)
        if (!dev) throw new ApiClientError(404, 'not_found', 'device not found')
        return dev
      },

      revokeE2eeDevice: async (_t, deviceId) => {
        const dev = this.devices.get(deviceId)
        if (!dev || dev.user_id !== userId) {
          throw new ApiClientError(404, 'not_found', 'device not found')
        }
        dev.revoked_at = new Date().toISOString()
        return dev
      },

      createConversationEpoch: async (_t, convId, req: CreateEpochRequest) => {
        const cur = this.convEpochs.get(convId) ?? 0
        if (cur !== req.expected_current_epoch) {
          throw new ApiClientError(
            409,
            'conflict',
            `expected ${req.expected_current_epoch}, actual ${cur}`,
          )
        }
        const nextEpoch = cur + 1
        this.convEpochs.set(convId, nextEpoch)
        const now = new Date().toISOString()
        let count = 0
        for (const e of req.envelopes) {
          this.envelopes.push({
            conversation_id: convId,
            epoch: nextEpoch,
            target_device_id: e.target_device_id,
            sender_device_id: req.sender_device_id,
            ephemeral_pub: e.ephemeral_pub,
            wrapped_key: e.wrapped_key,
            signature: e.signature,
            created_at: now,
          })
          count += 1
        }
        for (const h of req.historical_envelopes ?? []) {
          const exists = this.envelopes.some(
            (x) =>
              x.conversation_id === convId &&
              x.epoch === h.epoch &&
              x.target_device_id === h.target_device_id,
          )
          if (!exists) {
            this.envelopes.push({
              conversation_id: convId,
              epoch: h.epoch,
              target_device_id: h.target_device_id,
              sender_device_id: req.sender_device_id,
              ephemeral_pub: h.ephemeral_pub,
              wrapped_key: h.wrapped_key,
              signature: h.signature,
              created_at: now,
            })
            count += 1
          }
        }
        return { conversation_id: convId, epoch: nextEpoch, envelopes_created: count }
      },

      backfillConversationEnvelopes: async (_t, convId, req: BackfillEnvelopesRequest) => {
        this.backfillCalls += 1
        let count = 0
        const now = new Date().toISOString()
        for (const h of req.envelopes) {
          if (this.restrictedBackfillDeviceIds.has(h.target_device_id)) {
            throw new ApiClientError(403, 'forbidden', 'target member cannot receive pre-join epoch')
          }
          this.envelopes.push({
            conversation_id: convId,
            epoch: h.epoch,
            target_device_id: h.target_device_id,
            sender_device_id: req.sender_device_id,
            ephemeral_pub: h.ephemeral_pub,
            wrapped_key: h.wrapped_key,
            signature: h.signature,
            created_at: now,
          })
          count += 1
        }
        return { conversation_id: convId, envelopes_created: count }
      },

      listConversationEnvelopes: async (_t, convId, opts) => {
        const after = opts.after_epoch ?? 0
        this.lastListAfterEpoch = after
        const filtered = this.envelopes
          .filter(
            (e) =>
              e.conversation_id === convId &&
              e.target_device_id === opts.device_id &&
              e.epoch > after,
          )
          .sort((a, b) => a.epoch - b.epoch)
        return {
          conversation_id: convId,
          device_id: opts.device_id,
          envelopes: filtered,
          has_more: false,
        }
      },

      putE2eeBackup: async (_t, req: PutBackupRequest) => {
        if (this.failNextPutBackup) {
          this.failNextPutBackup = false
          throw new ApiClientError(503, 'service_unavailable', 'transient backup error')
        }
        const existing = this.backups.get(userId)
        const curVer = existing?.version ?? 0
        if (curVer !== req.expected_version) {
          throw new ApiClientError(
            409,
            'conflict',
            `expected version ${req.expected_version}, actual ${curVer}`,
          )
        }
        const nextVer = curVer + 1
        const sha = await sha256Hex(new TextEncoder().encode(req.ciphertext))
        const resp: E2eeBackupResponse = {
          user_id: userId,
          version: nextVer,
          nonce: req.nonce,
          ciphertext: req.ciphertext,
          byte_size: req.ciphertext.length,
          sha256: sha,
          updated_at: new Date().toISOString(),
        }
        this.backups.set(userId, resp)
        return {
          user_id: resp.user_id,
          version: resp.version,
          nonce: resp.nonce,
          byte_size: resp.byte_size,
          sha256: resp.sha256,
          updated_at: resp.updated_at,
        }
      },

      getE2eeBackup: async () => {
        const bak = this.backups.get(userId)
        if (!bak) throw new ApiClientError(404, 'not_found', 'no backup')
        return bak
      },

      deleteE2eeBackup: async () => ({ deleted: this.backups.delete(userId) }),

      uploadEncryptedBlob: async (_t, convId, ciphertext) => {
        const id = randomUuid()
        const sha = this.tamperUploadSha256 ? 'f'.repeat(64) : await sha256Hex(ciphertext)
        const meta: AttachmentMeta = {
          id,
          conversation_id: convId,
          uploader_id: userId,
          content_type: 'application/octet-stream',
          filename: 'encrypted.bin',
          byte_size: ciphertext.byteLength,
          sha256: sha,
          created_at: new Date().toISOString(),
        }
        this.blobs.set(id, { bytes: new Uint8Array(ciphertext), meta })
        return meta
      },
    }
    return partial as MessengerApi
  }
}

describe('E2eeEngine end-to-end protocol & zero-trust defenses', () => {
  it('encrypts & decrypts 1-1 messages and attachments and rejects forged rogue server devices', async () => {
    const backend = new MockE2eeBackend()
    const aliceId = randomUuid()
    const bobId = randomUuid()
    const convId = randomUuid()

    const alice = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: new MemoryE2eeVaultStore(),
    })
    const bob = new E2eeEngine({
      api: backend.apiFor(bobId),
      serverUrl: '',
      userId: bobId,
      getToken: () => 'tok-bob',
      store: new MemoryE2eeVaultStore(),
    })

    assert.equal(await alice.bootstrap(), 'uninitialized')
    assert.equal(await bob.bootstrap(), 'uninitialized')
    await alice.setupNewIdentity('Alice Laptop')
    await bob.setupNewIdentity('Bob Phone')

    // Compromised server injects a rogue forged device into Bob's directory!
    const rogueMat = await generateDeviceKeyMaterial()
    const rogueDevId = randomUuid()
    backend.devices.set(rogueDevId, {
      device_id: rogueDevId,
      user_id: bobId,
      label: 'Evil Pi Wiretap',
      sign_pub: rogueMat.signPubB64,
      dh_pub: rogueMat.dhPubB64,
      root_signature: encodeBase64(new Uint8Array(64).fill(7)),
      created_at: new Date().toISOString(),
      revoked_at: null,
    })

    const conv: Conversation = {
      id: convId,
      kind: 'direct',
      direct_key: `${aliceId}:${bobId}`,
      members: [aliceId, bobId],
      last_seq: 0,
      current_e2ee_epoch: 0,
      created_at: new Date().toISOString(),
    }

    // Alice uploads encrypted image + sends E2EE message
    const pngFile = new File([SAMPLE_PNG], 'secret-cat.png', { type: 'image/png' })
    const { uploaded, descriptor } = await alice.encryptAndUploadAttachment(conv, pngFile)
    assert.equal(uploaded.filename, 'encrypted.bin')
    assert.equal(uploaded.content_type, 'application/octet-stream')

    const enc = await alice.encryptOutgoingMessage(conv, 'Check out this secret photo!', descriptor)
    assert.equal(enc.epoch, 1)

    // Verify Alice silently rejected the forged rogue device and NEVER wrapped a key for it!
    const bobContact = alice.getVerifiedContact(bobId)
    assert.equal(bobContact?.rejectedDeviceCount, 1)
    assert.equal(
      backend.envelopes.some((e) => e.target_device_id === rogueDevId),
      false,
    )

    // Bob syncs envelopes and decrypts message + image attachment byte-for-byte!
    const synced = await bob.syncConversationEnvelopes(convId, [aliceId, bobId])
    assert.equal(synced, 1)

    const wireMsg: Message = {
      id: randomUuid(),
      conversation_id: convId,
      seq: 1,
      sender_id: aliceId,
      recipient_id: bobId,
      content_type: E2EE_MESSAGE_CONTENT_TYPE,
      body: enc.wireBody,
      attachment: uploaded,
      created_at: new Date().toISOString(),
      delivered_at: null,
    }
    const dec = await bob.decryptMessage(wireMsg)
    assert.equal(dec?.status, 'decrypted')
    assert.equal(dec?.text, 'Check out this secret photo!')
    assert.equal(dec?.attachment?.filename, 'secret-cat.png')

    const storedBlob = backend.blobs.get(uploaded.id)!
    const decImg = await bob.decryptDownloadedAttachment(
      convId,
      dec!.attachment!,
      new Blob([new Uint8Array(storedBlob.bytes)]),
      storedBlob.meta.sha256,
    )
    assert.equal(decImg.contentType, 'image/png')
    assert.deepEqual(new Uint8Array(await decImg.blob.arrayBuffer()), SAMPLE_PNG)
  })

  it('triggers hard alarms on key-change and downgrade MitM, supports Day-0 QR pinning & strict mode', async () => {
    const backend = new MockE2eeBackend()
    const aliceId = randomUuid()
    const bobId = randomUuid()
    const convId = randomUuid()

    const alice = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: new MemoryE2eeVaultStore(),
    })
    const bob = new E2eeEngine({
      api: backend.apiFor(bobId),
      serverUrl: '',
      userId: bobId,
      getToken: () => 'tok-bob',
      store: new MemoryE2eeVaultStore(),
    })
    await alice.setupNewIdentity('Alice')
    await bob.setupNewIdentity('Bob')

    const conv: Conversation = {
      id: convId,
      kind: 'direct',
      direct_key: `${aliceId}:${bobId}`,
      members: [aliceId, bobId],
      last_seq: 0,
      current_e2ee_epoch: 0,
      created_at: new Date().toISOString(),
    }

    // 1. Strict Verified-Only blocks TOFU contact before verification
    await alice.setStrictVerifiedOnly(true)
    await alice.fetchAndVerifyBundles([aliceId, bobId])
    assert.equal(alice.inspectConversationSecurity(conv).kind, 'unverified_strict_blocked')
    await assert.rejects(() => alice.ensureWritableEpoch(conv), /Strict Verified-Only/)

    // 2. Post-chat QR verification upgrades Bob to verified -> sending succeeds!
    const bobQr = bob.getMyQrPayload()!
    const qrRes = await alice.verifyContactByQr(bobQr, bobId)
    assert.equal(qrRes.outcome, 'verified_match')
    assert.equal(alice.inspectConversationSecurity(conv).kind, 'verified')

    // 3. Key-change MitM: Bob resets identity (or server swaps key) -> hard key_changed alarm!
    const bobOldPub = bob.getIdentityPub()!
    await bob.resetIdentity('bob-secret-password', 'Bob Reset')
    assert.equal(backend.lastResetPassword, 'bob-secret-password')
    const bobNewPub = bob.getIdentityPub()!
    await alice.fetchAndVerifyBundles([bobId])
    assert.equal(alice.inspectConversationSecurity(conv).kind, 'key_changed')
    const bobChanged = alice.getVerifiedContact(bobId)
    assert.equal(
      bobChanged?.safetyNumber,
      await computeSafetyNumber(alice.getIdentityPub()!, bobNewPub),
    )
    assert.notEqual(
      bobChanged?.safetyNumber,
      await computeSafetyNumber(alice.getIdentityPub()!, bobOldPub),
    )
    await assert.rejects(() => alice.ensureWritableEpoch(conv), /identity key changed/i)

    // 4. Anti-downgrade MitM: Server removes Bob's identity completely -> hard downgrade_blocked alarm!
    backend.identities.delete(bobId)
    await alice.fetchAndVerifyBundles([bobId])
    assert.equal(alice.inspectConversationSecurity(conv).kind, 'downgrade_blocked')
    await assert.rejects(() => alice.ensureWritableEpoch(conv), /downgrade attack/i)
  })

  it('handles Recovery Key restore across devices and merges concurrent 409 backup updates cleanly', async () => {
    const backend = new MockE2eeBackend()
    const aliceId = randomUuid()
    const bobId = randomUuid()
    const convA = randomUuid()
    const convB = randomUuid()

    const aliceDev1 = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: new MemoryE2eeVaultStore(),
    })
    const bob = new E2eeEngine({
      api: backend.apiFor(bobId),
      serverUrl: '',
      userId: bobId,
      getToken: () => 'tok-bob',
      store: new MemoryE2eeVaultStore(),
    })

    const { recoveryKey } = await aliceDev1.setupNewIdentity('Alice Desktop')
    await bob.setupNewIdentity('Bob Desktop')

    const cA: Conversation = {
      id: convA,
      kind: 'direct',
      direct_key: `${aliceId}:${bobId}`,
      members: [aliceId, bobId],
      last_seq: 0,
      current_e2ee_epoch: 0,
      created_at: new Date().toISOString(),
    }
    const msgA = await aliceDev1.encryptOutgoingMessage(cA, 'History before Device 2 existed!')
    await aliceDev1.flushBackupSync()

    // Alice opens a brand-new browser (empty IndexedDB) -> sees needs_recovery -> restores via Recovery Key!
    const aliceDev2 = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: new MemoryE2eeVaultStore(),
    })
    assert.equal(await aliceDev2.bootstrap(), 'needs_recovery')
    const restored = await aliceDev2.restoreFromRecoveryKey(recoveryKey, 'Alice Mobile')
    assert.equal(restored.restoredEpochsCount, 1)

    // Device 2 immediately decrypts historical message sent BEFORE Device 2 existed!
    const decHistory = await aliceDev2.decryptMessage({
      id: randomUuid(),
      conversation_id: convA,
      seq: 1,
      sender_id: aliceId,
      recipient_id: bobId,
      content_type: E2EE_MESSAGE_CONTENT_TYPE,
      body: msgA.wireBody,
      created_at: new Date().toISOString(),
      delivered_at: null,
    })
    assert.equal(decHistory?.status, 'decrypted')
    assert.equal(decHistory?.text, 'History before Device 2 existed!')

    // Concurrent 409 backup merge-retry: Device 2 creates convB epoch (advancing backup version)
    // while Device 1 still holds stale backupVersion -> Device 1 creates convA epoch 2 ->
    // Device 1 hits 409, downloads & merges convB epoch, and succeeds without clobbering convB!
    const cB: Conversation = {
      id: convB,
      kind: 'group',
      name: 'Group B',
      direct_key: null,
      members: [aliceId, bobId],
      last_seq: 0,
      current_e2ee_epoch: 0,
      created_at: new Date().toISOString(),
    }
    await aliceDev2.encryptOutgoingMessage(cB, 'From Mobile in Group B')
    await aliceDev2.flushBackupSync()

    // Now Device 1 forces epoch 2 in convA with stale backupVersion
    cA.current_e2ee_epoch = 1
    await aliceDev1.ensureWritableEpoch(cA, { forceRotate: true })
    await aliceDev1.flushBackupSync()

    // Device 1 should now have BOTH convA epoch 2 AND convB epoch 1 merged from backup!
    assert.equal(aliceDev1.hasEpochKey(convA, 2), true)
    assert.equal(aliceDev1.hasEpochKey(convB, 1), true)
  })

  it('excludes removed group members on immediate rotation and respects share_history_with_new_members', async () => {
    const backend = new MockE2eeBackend()
    const aliceId = randomUuid()
    const bobId = randomUuid()
    const carolId = randomUuid()
    const groupId = randomUuid()

    const makeEngine = (uid: string) =>
      new E2eeEngine({
        api: backend.apiFor(uid),
        serverUrl: '',
        userId: uid,
        getToken: () => `tok-${uid}`,
        store: new MemoryE2eeVaultStore(),
      })

    const alice = makeEngine(aliceId)
    const bob = makeEngine(bobId)
    const carol = makeEngine(carolId)
    await alice.setupNewIdentity('Alice')
    await bob.setupNewIdentity('Bob')
    await carol.setupNewIdentity('Carol')

    const group: Conversation = {
      id: groupId,
      kind: 'group',
      name: 'Team',
      direct_key: null,
      members: [aliceId, bobId],
      share_history_with_new_members: false,
      last_seq: 0,
      current_e2ee_epoch: 0,
      created_at: new Date().toISOString(),
    }

    // Epoch 1 with Alice + Bob
    const ep1 = await alice.encryptOutgoingMessage(group, 'Pre-join secret')
    assert.equal(ep1.epoch, 1)
    group.current_e2ee_epoch = 1

    // Add Carol with share_history_with_new_members = false -> rotates to epoch 2, Carol does NOT get epoch 1!
    group.members = [aliceId, bobId, carolId]
    const rotatedTo2 = await alice.rotateAfterMembershipChange(group, {
      backfillUserIds: [carolId],
    })
    assert.equal(rotatedTo2.epoch, 2)
    assert.equal(rotatedTo2.error, undefined)
    group.current_e2ee_epoch = 2

    await carol.syncConversationEnvelopes(groupId, group.members)
    assert.equal(carol.hasEpochKey(groupId, 1), false)
    assert.equal(carol.hasEpochKey(groupId, 2), true)

    // Remove Bob -> rotates to epoch 3, Bob gets ZERO envelope for epoch 3!
    group.members = [aliceId, carolId]
    const rotatedTo3 = await alice.rotateAfterMembershipChange(group)
    assert.equal(rotatedTo3.epoch, 3)
    assert.equal(rotatedTo3.error, undefined)
    assert.equal(
      backend.envelopes.some(
        (e) =>
          e.conversation_id === groupId &&
          e.epoch === 3 &&
          e.target_device_id === bob.getDeviceId(),
      ),
      false,
    )
  })

  it('rejects non-member forged envelopes (C1) and avoids spurious onChange emissions (H1)', async () => {
    const backend = new MockE2eeBackend()
    const aliceId = randomUuid()
    const bobId = randomUuid()
    const malloryId = randomUuid()
    const convId = randomUuid()

    let changeCount = 0
    const alice = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: new MemoryE2eeVaultStore(),
      onChange: () => {
        changeCount += 1
      },
    })
    const bob = new E2eeEngine({
      api: backend.apiFor(bobId),
      serverUrl: '',
      userId: bobId,
      getToken: () => 'tok-bob',
      store: new MemoryE2eeVaultStore(),
    })
    const malloryStore = new MemoryE2eeVaultStore()
    const mallory = new E2eeEngine({
      api: backend.apiFor(malloryId),
      serverUrl: '',
      userId: malloryId,
      getToken: () => 'tok-mallory',
      store: malloryStore,
    })

    await alice.setupNewIdentity('Alice')
    await bob.setupNewIdentity('Bob')
    await mallory.setupNewIdentity('Mallory')

    // H1: repeated identical bundle fetches must NOT emit redundant onChange notifications.
    await alice.fetchAndVerifyBundles([aliceId, bobId])
    const countAfterFirst = changeCount
    await alice.fetchAndVerifyBundles([aliceId, bobId])
    assert.equal(changeCount, countAfterFirst)

    // C1: compromised server injects an envelope signed by non-member Mallory's real key!
    const malloryVault = (await malloryStore.get(`same-origin::${malloryId.toLowerCase()}`))!
    const aliceDev = backend.devices.get(alice.getDeviceId()!)!
    const bogusEpochKey = generateEpochKey()
    const forged = await wrapEpochKey({
      epochKey: bogusEpochKey,
      conversationId: convId,
      epoch: 1,
      senderDeviceId: malloryVault.deviceId,
      senderSignPrivateKey: malloryVault.deviceSignPrivateKey,
      targetDeviceId: aliceDev.device_id,
      targetDhPubB64: aliceDev.dh_pub,
    })
    backend.envelopes.push({
      conversation_id: convId,
      epoch: 1,
      target_device_id: aliceDev.device_id,
      sender_device_id: malloryVault.deviceId,
      ephemeral_pub: forged.ephemeral_pub,
      wrapped_key: forged.wrapped_key,
      signature: forged.signature,
      created_at: new Date().toISOString(),
    })

    const unwrapped = await alice.syncConversationEnvelopes(convId, [aliceId, bobId])
    assert.equal(unwrapped, 0)
    assert.equal(alice.hasEpochKey(convId, 1), false)
    // Mallory must NOT have been auto-TOFU-pinned!
    assert.equal(alice.getPinnedIdentities()[malloryId], undefined)
  })

  it('blocks empty-device downgrade on pinned contacts and enforces strict mode on unencrypted peers (H2)', async () => {
    const backend = new MockE2eeBackend()
    const aliceId = randomUuid()
    const bobId = randomUuid()
    const carolId = randomUuid()

    const alice = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: new MemoryE2eeVaultStore(),
    })
    const bob = new E2eeEngine({
      api: backend.apiFor(bobId),
      serverUrl: '',
      userId: bobId,
      getToken: () => 'tok-bob',
      store: new MemoryE2eeVaultStore(),
    })
    await alice.setupNewIdentity('Alice')
    await bob.setupNewIdentity('Bob')

    const dmBob: Conversation = {
      id: randomUuid(),
      kind: 'direct',
      direct_key: `${aliceId}:${bobId}`,
      members: [aliceId, bobId],
      last_seq: 0,
      current_e2ee_epoch: 0,
      created_at: new Date().toISOString(),
    }

    // Pin Bob first
    await alice.fetchAndVerifyBundles([aliceId, bobId])
    assert.equal(alice.inspectConversationSecurity(dmBob).kind, 'encrypted')

    // Compromised server keeps Bob's identity_pub but strips all of Bob's active devices!
    backend.devices.delete(bob.getDeviceId()!)
    await alice.fetchAndVerifyBundles([bobId])
    assert.equal(alice.inspectConversationSecurity(dmBob).kind, 'downgrade_blocked')
    await assert.rejects(() => alice.ensureWritableEpoch(dmBob), /downgrade attack/i)

    // Strict mode blocks unencrypted peer Carol instead of falling back to plaintext confirmation
    await alice.setStrictVerifiedOnly(true)
    const dmCarol: Conversation = {
      id: randomUuid(),
      kind: 'direct',
      direct_key: `${aliceId}:${carolId}`,
      members: [aliceId, carolId],
      last_seq: 0,
      current_e2ee_epoch: 0,
      created_at: new Date().toISOString(),
    }
    await alice.fetchAndVerifyBundles([aliceId, carolId])
    assert.equal(alice.inspectConversationSecurity(dmCarol).kind, 'unverified_strict_blocked')
  })

  it('preserves local IndexedDB pins when server wipes identity or revokes device on bootstrap (H4)', async () => {
    const backend = new MockE2eeBackend()
    const aliceId = randomUuid()
    const bobId = randomUuid()
    const aliceStore = new MemoryE2eeVaultStore()

    const alice = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: aliceStore,
    })
    const bob = new E2eeEngine({
      api: backend.apiFor(bobId),
      serverUrl: '',
      userId: bobId,
      getToken: () => 'tok-bob',
      store: new MemoryE2eeVaultStore(),
    })

    const { recoveryKey } = await alice.setupNewIdentity('Alice')
    await bob.setupNewIdentity('Bob')
    await alice.verifyContactByQr(bob.getMyQrPayload()!, bobId)
    await alice.setStrictVerifiedOnly(true)

    // Compromised server wipes Alice's identity AND backup before Alice reloads!
    const savedBackup = backend.backups.get(aliceId)!
    const savedIdentity = backend.identities.get(aliceId)!
    backend.identities.delete(aliceId)
    backend.backups.delete(aliceId)

    const aliceReloaded = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: aliceStore,
    })
    // Must transition to needs_recovery (NEVER uninitialized) and preserve local IndexedDB vault!
    assert.equal(await aliceReloaded.bootstrap(), 'needs_recovery')
    const preserved = await aliceStore.get(`same-origin::${aliceId.toLowerCase()}`)
    assert.ok(preserved, 'local vault must remain intact in IndexedDB')
    assert.equal(preserved.pinnedIdentities[bobId]?.trust, 'verified')
    assert.equal(preserved.strictVerifiedOnly, true)

    // Once server is honest again, Recovery Key restore merges preserved local pins seamlessly.
    backend.identities.set(aliceId, savedIdentity)
    backend.backups.set(aliceId, savedBackup)
    await aliceReloaded.restoreFromRecoveryKey(recoveryKey, 'Alice Recovered')
    assert.equal(aliceReloaded.getPinnedIdentities()[bobId]?.trust, 'verified')
    assert.equal(aliceReloaded.getStrictVerifiedOnly(), true)
  })

  it('rejects server-rewritten msg.sender_id attribution in groups (H5) and decouples historical backfill 403s (M2)', async () => {
    const backend = new MockE2eeBackend()
    const aliceId = randomUuid()
    const bobId = randomUuid()
    const carolId = randomUuid()
    const groupId = randomUuid()

    const makeEngine = (uid: string) =>
      new E2eeEngine({
        api: backend.apiFor(uid),
        serverUrl: '',
        userId: uid,
        getToken: () => `tok-${uid}`,
        store: new MemoryE2eeVaultStore(),
      })

    const alice = makeEngine(aliceId)
    const bob = makeEngine(bobId)
    const carol = makeEngine(carolId)
    await alice.setupNewIdentity('Alice')
    await bob.setupNewIdentity('Bob')
    await carol.setupNewIdentity('Carol')

    const group: Conversation = {
      id: groupId,
      kind: 'group',
      name: 'Ops',
      direct_key: null,
      members: [aliceId, bobId],
      share_history_with_new_members: true,
      last_seq: 0,
      current_e2ee_epoch: 0,
      created_at: new Date().toISOString(),
    }

    const ep1 = await alice.encryptOutgoingMessage(group, 'Epoch 1 message')
    assert.equal(ep1.epoch, 1)
    group.current_e2ee_epoch = 1

    // M2: Add Carol whose device is restricted from pre-join backfill (403) — rotation to epoch 2 MUST still succeed!
    group.members = [aliceId, bobId, carolId]
    backend.restrictedBackfillDeviceIds.add(carol.getDeviceId()!)
    const ep2 = await alice.encryptOutgoingMessage(group, 'Epoch 2 message')
    assert.equal(ep2.epoch, 2)
    group.current_e2ee_epoch = 2

    await bob.syncConversationEnvelopes(groupId, group.members)
    await carol.syncConversationEnvelopes(groupId, group.members)
    assert.equal(carol.hasEpochKey(groupId, 2), true)
    assert.equal(carol.hasEpochKey(groupId, 1), false)

    // H5: Carol verifies Alice via QR, then compromised server rewrites Bob's message sender_id to Alice!
    // Because Bob unwrapped epoch 2 from Alice (unknown covered_member_ids), Bob rotates to epoch 3 on
    // his first send so he never trusts unauthenticated membership metadata.
    await carol.verifyContactByQr(alice.getMyQrPayload()!, aliceId)
    const bobEnc = await bob.encryptOutgoingMessage(group, 'Actually from Bob')
    assert.equal(bobEnc.epoch, 3)
    group.current_e2ee_epoch = 3
    await carol.syncConversationEnvelopes(groupId, group.members)
    const spoofedMsg: Message = {
      id: randomUuid(),
      conversation_id: groupId,
      seq: 3,
      sender_id: aliceId, // Compromised server rewrote sender_id from bobId -> aliceId!
      recipient_id: null,
      content_type: E2EE_MESSAGE_CONTENT_TYPE,
      body: bobEnc.wireBody,
      created_at: new Date().toISOString(),
      delivered_at: null,
    }
    const decSpoofed = await carol.decryptMessage(spoofedMsg)
    assert.equal(decSpoofed?.status, 'failed')
    assert.equal(decSpoofed?.senderVerified, false)
    assert.match(decSpoofed?.error ?? '', /sender spoofing/i)

    // Unauthenticated server-forged ciphertext referencing a non-member (Dave) MUST fail AEAD
    // immediately without triggering any bundle fetch or auto-TOFU pinning of Dave.
    const daveId = randomUuid()
    const dave = makeEngine(daveId)
    await dave.setupNewIdentity('Dave')
    const forgedGarbage: Message = {
      id: randomUuid(),
      conversation_id: groupId,
      seq: 4,
      sender_id: daveId,
      recipient_id: null,
      content_type: E2EE_MESSAGE_CONTENT_TYPE,
      body: JSON.stringify({
        v: 1,
        epoch: 3,
        sender_device_id: dave.getDeviceId(),
        nonce: encodeBase64(new Uint8Array(12).fill(9)),
        ct: encodeBase64(new Uint8Array(32).fill(5)),
      }),
      created_at: new Date().toISOString(),
      delivered_at: null,
    }
    const decGarbage = await carol.decryptMessage(forgedGarbage)
    assert.equal(decGarbage?.status, 'failed')
    assert.equal(carol.getPinnedIdentities()[daveId], undefined)
  })

  it('persists QR mismatch alarms, gates historical backfill, preserves strict OFF across 409 merges, evicts revoked devices, and hardens attachment uploads', async () => {
    const backend = new MockE2eeBackend()
    const aliceId = randomUuid()
    const bobId = randomUuid()
    const carolId = randomUuid()
    const groupId = randomUuid()

    const aliceStore = new MemoryE2eeVaultStore()
    const alice = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: aliceStore,
    })
    const bob = new E2eeEngine({
      api: backend.apiFor(bobId),
      serverUrl: '',
      userId: bobId,
      getToken: () => 'tok-bob',
      store: new MemoryE2eeVaultStore(),
    })
    const carol = new E2eeEngine({
      api: backend.apiFor(carolId),
      serverUrl: '',
      userId: carolId,
      getToken: () => 'tok-carol',
      store: new MemoryE2eeVaultStore(),
    })

    const { recoveryKey } = await alice.setupNewIdentity('Alice 1')
    const { recoveryKey: bobRecoveryKey } = await bob.setupNewIdentity('Bob 1')
    await carol.setupNewIdentity('Carol 1')

    // 1. Persisted QR mismatch alarm survives bundle refreshes and blocks sends until explicitly resolved.
    const dmBob: Conversation = {
      id: randomUuid(),
      kind: 'direct',
      direct_key: `${aliceId}:${bobId}`,
      members: [aliceId, bobId],
      last_seq: 0,
      current_e2ee_epoch: 0,
      created_at: new Date().toISOString(),
    }
    await alice.fetchAndVerifyBundles([aliceId, bobId])
    const fakeBobPub = carol.getIdentityPub()!
    const fakeBobQr = `messenger:id:v1:${bobId}:${fakeBobPub}`
    const mismatchRes = await alice.verifyContactByQr(fakeBobQr, bobId)
    assert.equal(mismatchRes.outcome, 'mismatch_alarm')

    // Refreshing bundles while server still returns old Bob key MUST keep key_changed active!
    await alice.fetchAndVerifyBundles([bobId])
    assert.equal(alice.inspectConversationSecurity(dmBob).kind, 'key_changed')
    const bobState = alice.getVerifiedContact(bobId)
    assert.equal(bobState?.qrMismatchIdentityPub, fakeBobPub)
    assert.equal(
      bobState?.qrMismatchSafetyNumber,
      await computeSafetyNumber(alice.getIdentityPub()!, fakeBobPub),
    )
    await assert.rejects(() => alice.ensureWritableEpoch(dmBob), /identity key changed/i)

    // Resolving mismatch by keeping the current server key clears the alarm.
    await alice.acceptKeyChange(bobId, bob.getIdentityPub()!, false)
    await alice.fetchAndVerifyBundles([bobId])
    assert.equal(alice.inspectConversationSecurity(dmBob).kind, 'encrypted')
    assert.equal(alice.getVerifiedContact(bobId)?.qrMismatchIdentityPub ?? null, null)

    // 2. Passive sends never trigger historical backfill; explicit member-add rotation does.
    const group: Conversation = {
      id: groupId,
      kind: 'group',
      name: 'History Test',
      direct_key: null,
      members: [aliceId, bobId],
      share_history_with_new_members: true,
      last_seq: 0,
      current_e2ee_epoch: 0,
      created_at: new Date().toISOString(),
    }
    await alice.encryptOutgoingMessage(group, 'Epoch 1 secret')
    group.current_e2ee_epoch = 1
    assert.equal(backend.backfillCalls, 0)

    // Passive send after Carol joins rotates to epoch 2 WITHOUT calling backfillConversationEnvelopes.
    group.members = [aliceId, bobId, carolId]
    const ep2 = await alice.encryptOutgoingMessage(group, 'Passive send on epoch 2')
    assert.equal(ep2.epoch, 2)
    group.current_e2ee_epoch = 2
    assert.equal(backend.backfillCalls, 0)
    await carol.syncConversationEnvelopes(groupId, group.members)
    assert.equal(carol.hasEpochKey(groupId, 1), false)
    assert.equal(carol.hasEpochKey(groupId, 2), true)

    // Explicit member-add rotation with backfillUserIds: [carolId] DOES backfill epoch 1 to Carol.
    const rot = await alice.rotateAfterMembershipChange(group, { backfillUserIds: [carolId] })
    assert.equal(rot.epoch, 3)
    assert.equal(backend.backfillCalls, 1)
    // Normal incremental sync starts from Carol's high-water mark (epoch 2), never re-scanning from 0!
    await carol.syncConversationEnvelopes(groupId, group.members)
    assert.equal(backend.lastListAfterEpoch, 2)
    assert.equal(carol.hasEpochKey(groupId, 3), true)
    // Targeted rescan (used by ensureMessagesDecrypted on missing_epoch) fetches late epoch-1 backfill.
    await carol.syncConversationEnvelopes(groupId, group.members, undefined, { fromEpoch: 0 })
    assert.equal(carol.hasEpochKey(groupId, 1), true)

    // 3. Turning Strict Mode OFF survives a 409 backup merge from another device that still had strict=true.
    await alice.setStrictVerifiedOnly(true)
    await alice.flushBackupSync()
    const alice2 = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: new MemoryE2eeVaultStore(),
    })
    await alice2.restoreFromRecoveryKey(recoveryKey, 'Alice 2')
    assert.equal(alice2.getStrictVerifiedOnly(), true)
    // Advance server backup version from alice2 while strict is still true
    await alice2.setStrictVerifiedOnly(true, groupId)
    await alice2.flushBackupSync()
    // Now alice (stale backupVersion) turns global strict OFF -> 409 merge MUST keep strict=false!
    await new Promise((r) => setTimeout(r, 10))
    await alice.setStrictVerifiedOnly(false)
    await alice.flushBackupSync()
    assert.equal(alice.getStrictVerifiedOnly(), false)
    // Also verify a fresh restore sees strict=false (proving decryptKeyBackup preserved strict_updated_at!).
    const alice3 = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: new MemoryE2eeVaultStore(),
    })
    await alice3.restoreFromRecoveryKey(recoveryKey, 'Alice 3')
    assert.equal(alice3.getStrictVerifiedOnly(), false)

    // 4. Revoked devices are evicted from verifiedDevicesById on bundle refresh.
    const bobDevId = bob.getDeviceId()!
    const bobMsg = await bob.encryptOutgoingMessage(group, 'From Bob before revoke')
    group.current_e2ee_epoch = bobMsg.epoch
    await alice.syncConversationEnvelopes(groupId, group.members)
    const bob2 = new E2eeEngine({
      api: backend.apiFor(bobId),
      serverUrl: '',
      userId: bobId,
      getToken: () => 'tok-bob',
      store: new MemoryE2eeVaultStore(),
    })
    await bob2.restoreFromRecoveryKey(bobRecoveryKey, 'Bob 2')
    const bobDevRecord = backend.devices.get(bobDevId)!
    bobDevRecord.revoked_at = new Date().toISOString()
    // Refresh Alice's bundle cache for Bob -> revoked bobDevId must be evicted from active verifiedDevicesById
    await alice.fetchAndVerifyBundles([bobId])
    const aliceContactForBob = alice.getVerifiedContact(bobId)
    assert.equal(
      aliceContactForBob?.verifiedDevices.some((d) => d.device_id === bobDevId),
      false,
    )
    assert.equal(
      aliceContactForBob?.verifiedDevices.some((d) => d.device_id === bob2.getDeviceId()),
      true,
    )

    // 5. Attachment upload checks file.size BEFORE arrayBuffer() and trusts local ciphertextSha256 over server response.
    let arrayBufferCalled = false
    const fakeHugeFile = {
      name: 'huge.png',
      size: 20 * 1024 * 1024,
      arrayBuffer: async () => {
        arrayBufferCalled = true
        return new ArrayBuffer(0)
      },
    } as unknown as File
    await assert.rejects(
      () => alice.encryptAndUploadAttachment(group, fakeHugeFile),
      /exceeds maximum/i,
    )
    assert.equal(arrayBufferCalled, false)

    backend.tamperUploadSha256 = true
    const pngFile = new File([SAMPLE_PNG], 'local-hash.png', { type: 'image/png' })
    const { uploaded, descriptor } = await alice.encryptAndUploadAttachment(group, pngFile)
    assert.equal(uploaded.sha256, 'f'.repeat(64))
    assert.notEqual(descriptor.ciphertext_sha256, 'f'.repeat(64))
    const storedBytes = backend.blobs.get(uploaded.id)!.bytes
    assert.equal(descriptor.ciphertext_sha256, await sha256Hex(storedBytes))
  })

  it('hardens 409 rotation recovery, open-tab self revocation/reset, historical messages after contact reset, and transient setup backup failures', async () => {
    const backend = new MockE2eeBackend()
    const aliceId = randomUuid()
    const bobId = randomUuid()
    const carolId = randomUuid()
    const groupId = randomUuid()

    const aliceStore = new MemoryE2eeVaultStore()
    const alice = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: aliceStore,
    })
    const bob = new E2eeEngine({
      api: backend.apiFor(bobId),
      serverUrl: '',
      userId: bobId,
      getToken: () => 'tok-bob',
      store: new MemoryE2eeVaultStore(),
    })
    const carol = new E2eeEngine({
      api: backend.apiFor(carolId),
      serverUrl: '',
      userId: carolId,
      getToken: () => 'tok-carol',
      store: new MemoryE2eeVaultStore(),
    })

    // 1. Transient putE2eeBackup failure during setupNewIdentity MUST still persist vault,
    //    transition to 'ready', return the Recovery Key, and succeed on retry!
    backend.failNextPutBackup = true
    const aliceSetup = await alice.setupNewIdentity('Alice Tab 1')
    assert.equal(alice.getStatus(), 'ready')
    assert.ok(aliceSetup.recoveryKey.length >= 40)
    assert.ok(await aliceStore.get(`same-origin::${aliceId.toLowerCase()}`))
    await alice.flushBackupSync()
    assert.equal(alice.getHasServerBackup(), true)

    await bob.setupNewIdentity('Bob 1')
    await carol.setupNewIdentity('Carol 1')

    const group: Conversation = {
      id: groupId,
      kind: 'group',
      name: 'Race Group',
      direct_key: null,
      members: [aliceId, bobId, carolId],
      last_seq: 0,
      current_e2ee_epoch: 0,
      created_at: new Date().toISOString(),
    }

    // Epoch 1 created by Alice with [Alice, Bob, Carol]
    const ep1 = await alice.encryptOutgoingMessage(group, 'Hello all 3')
    assert.equal(ep1.epoch, 1)
    group.current_e2ee_epoch = 1
    await bob.syncConversationEnvelopes(groupId, group.members)

    // 2. 409 rotation recovery: Alice rotates to epoch 2 WITH Carol still included, while Bob
    //    has a post-removal view [Alice, Bob] (stale expected_current_epoch = 1). Bob hits 409,
    //    unwraps Alice's epoch 2 (which has no local coverage!), and MUST rotate to epoch 3
    //    excluding Carol rather than returning epoch 2!
    const aliceEp2 = await alice.ensureWritableEpoch(group, { forceRotate: true })
    assert.equal(aliceEp2.epoch, 2)
    const bobPostRemovalView: Conversation = {
      ...group,
      members: [aliceId, bobId],
      current_e2ee_epoch: 1,
    }
    const bobPostRemoval = await bob.ensureWritableEpoch(bobPostRemovalView)
    assert.equal(bobPostRemoval.epoch, 3)
    assert.equal(bobPostRemoval.rotated, true)
    assert.equal(
      backend.envelopes.some(
        (e) =>
          e.conversation_id === groupId &&
          e.epoch === 3 &&
          e.target_device_id === carol.getDeviceId(),
      ),
      false,
    )

    // 3. Historical message decryption survives a contact's intentional identity reset via previous_identity_pubs!
    const bobHistorical = await bob.encryptOutgoingMessage(bobPostRemovalView, 'Message before Bob reset')
    await alice.syncConversationEnvelopes(groupId, [aliceId, bobId])
    const histWireMsg: Message = {
      id: randomUuid(),
      conversation_id: groupId,
      seq: 10,
      sender_id: bobId,
      recipient_id: null,
      content_type: E2EE_MESSAGE_CONTENT_TYPE,
      body: bobHistorical.wireBody,
      created_at: new Date().toISOString(),
      delivered_at: null,
    }
    const decBeforeReset = await alice.decryptMessage(histWireMsg)
    assert.equal(decBeforeReset?.status, 'decrypted')

    // Bob resets his identity -> Alice sees key_changed -> Alice accepts Bob's new key ->
    // Alice can STILL decrypt & authenticate Bob's historical message!
    await bob.resetIdentity('bob-password-123', 'Bob Reset Device')
    await alice.fetchAndVerifyBundles([bobId])
    assert.equal(alice.getVerifiedContact(bobId)?.status, 'key_changed')
    await alice.acceptKeyChange(bobId, bob.getIdentityPub()!, false)
    const decAfterReset = await alice.decryptMessage(histWireMsg)
    assert.equal(decAfterReset?.status, 'decrypted')
    assert.equal(decAfterReset?.text, 'Message before Bob reset')

    // 4. Open-tab self-device revocation & self-identity reset immediately transition status out of 'ready'
    //    while preserving IndexedDB pins!
    const aliceTab2 = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: new MemoryE2eeVaultStore(),
    })
    await aliceTab2.restoreFromRecoveryKey(aliceSetup.recoveryKey, 'Alice Tab 2')
    // Tab 2 revokes Tab 1's device remotely
    await aliceTab2.revokeDevice(alice.getDeviceId()!)
    // Tab 1 refreshes its own devices/bundle (triggered by WS e2ee_device_changed) -> drops to device_revoked!
    await alice.refreshMyDevices()
    assert.equal(alice.getStatus(), 'device_revoked')
    assert.ok(await aliceStore.get(`same-origin::${aliceId.toLowerCase()}`))

    // Tab 2 also transitions to needs_recovery if another session resets Alice's identity remotely!
    const aliceTab3 = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: new MemoryE2eeVaultStore(),
    })
    await aliceTab3.resetIdentity('alice-password-123', 'Alice Reset Tab 3')
    await aliceTab2.fetchAndVerifyBundles([aliceId])
    assert.equal(aliceTab2.getStatus(), 'needs_recovery')
  })

  it('prevents orphaned backup overwrite on dispose, survives clock skew, avoids archiving MitM keys, clears stale caches, and recovers 409 without winning envelope', async () => {
    const backend = new MockE2eeBackend()
    const aliceId = randomUuid()
    const bobId = randomUuid()
    const carolId = randomUuid()
    const convId = randomUuid()

    // 1. Dispose cancels queued backup sync so logout/account-switch never overwrites User B's backup.
    const aliceStore = new MemoryE2eeVaultStore()
    let backupWritesAfterDispose = 0
    const rawAliceApi = backend.apiFor(aliceId)
    let disposedFlag = false
    const instrumentedApi = {
      ...rawAliceApi,
      putE2eeBackup: async (
        token: string | null | undefined,
        req: PutBackupRequest,
        signal?: AbortSignal,
      ) => {
        if (disposedFlag) backupWritesAfterDispose += 1
        return rawAliceApi.putE2eeBackup(token, req, signal)
      },
    } as unknown as MessengerApi
    const alice = new E2eeEngine({
      api: instrumentedApi,
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: aliceStore,
    })
    const aliceSetup = await alice.setupNewIdentity('Alice 1')
    const bob = new E2eeEngine({
      api: backend.apiFor(bobId),
      serverUrl: '',
      userId: bobId,
      getToken: () => 'tok-bob',
      store: new MemoryE2eeVaultStore(),
    })
    await bob.setupNewIdentity('Bob 1')
    const carol = new E2eeEngine({
      api: backend.apiFor(carolId),
      serverUrl: '',
      userId: carolId,
      getToken: () => 'tok-carol',
      store: new MemoryE2eeVaultStore(),
    })
    await carol.setupNewIdentity('Carol 1')

    // Queue a backup sync and immediately dispose before microtask executes.
    disposedFlag = true
    alice.scheduleBackupSync()
    alice.dispose()
    await alice.flushBackupSync()
    assert.equal(alice.isDisposed(), true)
    assert.equal(backupWritesAfterDispose, 0)

    // 2. Clock-skewed on-disk vault cannot wipe QR mismatch_alarm or Strict Mode toggles in persistVault.
    const fakeClockMs = Date.now()
    const skewStore = new MemoryE2eeVaultStore()
    const aliceSkew = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: skewStore,
      now: () => fakeClockMs,
    })
    await aliceSkew.restoreFromRecoveryKey(aliceSetup.recoveryKey, 'Alice Skew')
    await aliceSkew.fetchAndVerifyBundles([bobId])
    await aliceSkew.markContactVerified(bobId)
    await aliceSkew.setStrictVerifiedOnly(true)
    await aliceSkew.setStrictVerifiedOnly(true, convId)

    // Simulate another device's clock being +5 minutes ahead on disk!
    const skewedRecord = await skewStore.get(`same-origin::${aliceId.toLowerCase()}`)
    assert.ok(skewedRecord)
    const futureIso = new Date(fakeClockMs + 5 * 60_000).toISOString()
    skewedRecord.pinnedIdentities[bobId].verified_at = futureIso
    skewedRecord.pinnedIdentities[bobId].pinned_at = futureIso
    skewedRecord.strictUpdatedAt = futureIso
    skewedRecord.strictConversationsUpdatedAt = { [convId]: futureIso }
    await skewStore.put(skewedRecord)

    // Scan a mismatching QR code (Carol's key formatted as Bob's userId -> QR mismatch alarm).
    const mismatchQr = formatQrIdentityPayload(bobId, carol.getIdentityPub()!)
    const qrRes = await aliceSkew.verifyContactByQr(mismatchQr, bobId)
    assert.equal(qrRes.outcome, 'mismatch_alarm')
    const afterAlarmDisk = await skewStore.get(`same-origin::${aliceId.toLowerCase()}`)
    assert.ok(
      afterAlarmDisk?.pinnedIdentities[bobId]?.mismatch_alarm,
      'mismatch_alarm must survive persistVault even when on-disk verified_at is clock-skewed ahead',
    )
    assert.ok(
      Date.parse(afterAlarmDisk!.pinnedIdentities[bobId].mismatch_alarm!.detected_at) >
        Date.parse(futureIso),
    )

    // Disable global + per-conv strict mode under clock skew -> must persist false, not revert to true!
    await aliceSkew.setStrictVerifiedOnly(false)
    await aliceSkew.setStrictVerifiedOnly(false, convId)
    assert.equal(aliceSkew.getStrictVerifiedOnly(), false)
    assert.equal(aliceSkew.isStrictForConversation(convId), false)
    const afterStrictDisk = await skewStore.get(`same-origin::${aliceId.toLowerCase()}`)
    assert.equal(afterStrictDisk?.strictVerifiedOnly, false)
    assert.equal(Boolean(afterStrictDisk?.strictConversations[convId]), false)

    // 3. Resolving QR mismatch_alarm to the scanned QR key must NOT archive the rejected TOFU/MitM key.
    const rejectedKey = aliceSkew.getPinnedIdentities()[bobId].identity_pub
    await aliceSkew.acceptKeyChange(bobId, carol.getIdentityPub()!, true)
    const resolvedPin = aliceSkew.getPinnedIdentities()[bobId]
    assert.equal(resolvedPin.identity_pub, carol.getIdentityPub()!)
    assert.equal(resolvedPin.mismatch_alarm, null)
    assert.equal(
      resolvedPin.previous_identity_pubs?.includes(rejectedKey) ?? false,
      false,
      'rejected MitM/TOFU key must NOT be archived in previous_identity_pubs',
    )

    // 4. Historical messages authenticated via previous_identity_pubs decrypt cleanly,
    //    but MUST report senderVerified: false even if the contact's NEW identity is Verified ✓!
    const daveId = randomUuid()
    const dave = new E2eeEngine({
      api: backend.apiFor(daveId),
      serverUrl: '',
      userId: daveId,
      getToken: () => 'tok-dave',
      store: new MemoryE2eeVaultStore(),
    })
    await dave.setupNewIdentity('Dave 1')
    const aliceHist = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: new MemoryE2eeVaultStore(),
    })
    await aliceHist.restoreFromRecoveryKey(aliceSetup.recoveryKey, 'Alice Hist')
    const dm: Conversation = {
      id: convId,
      kind: 'direct',
      name: null,
      direct_key: `${aliceId}:${daveId}`,
      members: [aliceId, daveId],
      last_seq: 0,
      current_e2ee_epoch: 0,
      created_at: new Date().toISOString(),
    }
    backend.conversations.set(convId, dm)
    const daveFirst = await dave.encryptOutgoingMessage(dm, 'Before reset')
    dm.current_e2ee_epoch = daveFirst.epoch
    await aliceHist.syncConversationEnvelopes(convId, dm.members)
    const histMsg: Message = {
      id: randomUuid(),
      conversation_id: convId,
      seq: 1,
      sender_id: daveId,
      recipient_id: aliceId,
      content_type: E2EE_MESSAGE_CONTENT_TYPE,
      body: daveFirst.wireBody,
      created_at: new Date().toISOString(),
      delivered_at: null,
    }
    // Dave resets his identity -> Alice accepts & marks Dave's NEW key Verified ✓.
    await dave.resetIdentity('dave-password-123', 'Dave Reset')
    await aliceHist.fetchAndVerifyBundles([daveId])
    assert.equal(aliceHist.getVerifiedContact(daveId)?.status, 'key_changed')
    await aliceHist.acceptKeyChange(daveId, dave.getIdentityPub()!, true)
    assert.equal(aliceHist.getVerifiedContact(daveId)?.status, 'verified')

    const decOld = await aliceHist.decryptMessage(histMsg)
    assert.equal(decOld?.status, 'decrypted')
    assert.equal(decOld?.text, 'Before reset')
    assert.equal(
      decOld?.senderVerified,
      false,
      'message verified only via archived previous_identity_pubs must not display as Verified',
    )

    // 5. Stale verifiedContacts cache populated BEFORE restoreFromRecoveryKey MUST be cleared on restore
    //    (and on transitionToSelfRevokedOrReset).
    const preRestoreTab = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: new MemoryE2eeVaultStore(),
    })
    // Populate verifiedContacts before vault init (e.g., user opened Encryption Info modal first).
    await preRestoreTab.fetchAndVerifyBundles([bobId])
    assert.ok(preRestoreTab.getVerifiedContact(bobId))
    await preRestoreTab.restoreFromRecoveryKey(aliceSetup.recoveryKey, 'Alice PreRestore')
    assert.equal(
      preRestoreTab.getVerifiedContact(bobId),
      null,
      'verifiedContacts cache must be cleared on restoreFromRecoveryKey',
    )

    // Remote self-revocation also clears verifiedContacts cache.
    await preRestoreTab.fetchAndVerifyBundles([bobId])
    assert.ok(preRestoreTab.getVerifiedContact(bobId))
    await aliceHist.revokeDevice(preRestoreTab.getDeviceId()!)
    await preRestoreTab.refreshMyDevices()
    assert.equal(preRestoreTab.getStatus(), 'device_revoked')
    assert.equal(
      preRestoreTab.getVerifiedContact(bobId),
      null,
      'verifiedContacts cache must be cleared on transitionToSelfRevokedOrReset',
    )

    // 6. 409 recovery when server advanced epoch AND this device has NO envelope for the winning epoch:
    //    `ensureWritableEpoch` refreshes server conversation state via `listConversations` instead
    //    of stalling on stale `expected_current_epoch`.
    const curEpoch = backend.convEpochs.get(convId) ?? 1
    backend.convEpochs.set(convId, curEpoch + 1) // Server advanced without an envelope for aliceHist!
    const staleConvView: Conversation = {
      ...dm,
      current_e2ee_epoch: curEpoch,
    }
    const recovered = await aliceHist.ensureWritableEpoch(staleConvView, { forceRotate: true })
    assert.equal(recovered.rotated, true)
    assert.equal(recovered.epoch, curEpoch + 2)
  })

  it('preserves local QR mismatch alarm on 409 clock skew, never re-archives rejected MitM keys on merge, and clears clock-skewed disk alarms on Keep Server Key', async () => {
    const backend = new MockE2eeBackend()
    const aliceId = randomUuid()
    const bobId = randomUuid()
    const carolId = randomUuid()

    const baseMs = Date.UTC(2027, 0, 1, 14, 0, 0)
    const fastClockMs = baseMs + 5 * 60 * 1000 // +5m skewed sibling device

    const aliceFastStore = new MemoryE2eeVaultStore()
    const aliceSlowStore = new MemoryE2eeVaultStore()
    const aliceFast = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: aliceFastStore,
      now: () => fastClockMs,
    })
    const bob = new E2eeEngine({
      api: backend.apiFor(bobId),
      serverUrl: '',
      userId: bobId,
      getToken: () => 'tok-bob',
      store: new MemoryE2eeVaultStore(),
      now: () => baseMs,
    })
    const carol = new E2eeEngine({
      api: backend.apiFor(carolId),
      serverUrl: '',
      userId: carolId,
      getToken: () => 'tok-carol',
      store: new MemoryE2eeVaultStore(),
      now: () => baseMs,
    })

    const aliceSetup = await aliceFast.setupNewIdentity('Alice Fast')
    await bob.setupNewIdentity('Bob')
    await carol.setupNewIdentity('Carol')

    // Alice Slow restores from Recovery Key at backup version 1, then both pin Bob via TOFU.
    const aliceSlow = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: aliceSlowStore,
      now: () => baseMs,
    })
    await aliceSlow.restoreFromRecoveryKey(aliceSetup.recoveryKey, 'Alice Slow')
    await aliceSlow.fetchAndVerifyBundles([bobId])
    await aliceSlow.flushBackupSync()

    // Alice Fast (clock +5m) marks Bob verified and uploads backup (advancing server backup version).
    await aliceFast.fetchAndVerifyBundles([bobId])
    await aliceFast.markContactVerified(bobId)
    await aliceFast.flushBackupSync()

    // 1. Alice Slow (stale backupVersion + slower clock) scans Carol's key as Bob's QR -> raises
    //    mismatch_alarm -> backup upload hits 409 and merges Alice Fast's +5m verified_at.
    //    The locally raised QR mismatch alarm MUST survive the 409 merge!
    const bobQrDifferentKey = formatQrIdentityPayload(bobId, carol.getIdentityPub()!)
    const qrRes = await aliceSlow.verifyContactByQr(bobQrDifferentKey, bobId)
    assert.equal(qrRes.outcome, 'mismatch_alarm')
    await aliceSlow.flushBackupSync()

    const pinAfter409 = aliceSlow.getPinnedIdentities()[bobId]
    assert.ok(
      pinAfter409?.mismatch_alarm,
      'locally raised QR mismatch alarm must survive 409 merge with clock-skewed remote verified_at',
    )
    assert.equal(pinAfter409?.mismatch_alarm?.qr_identity_pub, carol.getIdentityPub())

    // 2. Alice Slow resolves the QR mismatch to the scanned QR key (Carol's key), rejecting Bob's old TOFU key.
    //    Then Alice Fast (still holding Bob's old key) uploads a backup causing a 409 merge on Alice Slow
    //    (or vice versa): the rejected old key must NEVER be re-archived into `previous_identity_pubs`!
    await aliceSlow.acceptKeyChange(bobId, carol.getIdentityPub()!, true)
    await aliceSlow.flushBackupSync()
    assert.ok(
      !(aliceSlow.getPinnedIdentities()[bobId]?.previous_identity_pubs ?? []).includes(
        bob.getIdentityPub()!,
      ),
      'rejected MitM key must not be archived locally',
    )
    // Trigger merge on Alice Fast (which still has Bob's old key as its active pin) against server backup.
    await aliceFast.setStrictVerifiedOnly(true)
    await aliceFast.flushBackupSync()
    assert.equal(aliceFast.getPinnedIdentities()[bobId]?.identity_pub, carol.getIdentityPub())
    assert.ok(
      !(aliceFast.getPinnedIdentities()[bobId]?.previous_identity_pubs ?? []).includes(
        bob.getIdentityPub()!,
      ),
      'mergePinnedIdentities must never re-archive rejected MitM key into previous_identity_pubs',
    )

    // 3. Shared IndexedDB tab scenario: Tab A writes a clock-skewed (+5m) mismatch_alarm on disk;
    //    Tab B (slower clock) clicks "Keep Server Key (Unverified)" (`acceptKeyChange(uid, sameKey, false)`).
    //    Tab B's persistVault must bump `pinned_at` past the skewed on-disk `detected_at` so the alarm clears.
    const sharedStore = new MemoryE2eeVaultStore()
    const tabA = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: sharedStore,
      now: () => fastClockMs,
    })
    await tabA.restoreFromRecoveryKey(aliceSetup.recoveryKey, 'Shared Tab')
    await tabA.fetchAndVerifyBundles([carolId])
    const tabB = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: sharedStore,
      now: () => baseMs,
    })
    await tabB.bootstrap()
    // Tab A (+5m) raises a QR mismatch alarm for Carol and writes it to sharedStore.
    const fakeCarolQr = formatQrIdentityPayload(carolId, bob.getIdentityPub()!)
    const tabAQr = await tabA.verifyContactByQr(fakeCarolQr, carolId)
    assert.equal(tabAQr.outcome, 'mismatch_alarm')
    // Tab B (baseMs) resolves by keeping server key (unverified): same identity_pub, markVerified=false.
    await tabB.acceptKeyChange(carolId, carol.getIdentityPub()!, false)
    assert.equal(
      tabB.getPinnedIdentities()[carolId]?.mismatch_alarm,
      null,
      'Keep Server Key (Unverified) must clear a clock-skewed on-disk mismatch_alarm',
    )
    assert.equal(tabB.getVerifiedContact(carolId)?.status, 'tofu')
  })

  it('defends against compromised-server device_id spoofing, multi-tab vault clobbering, res.epoch overwrite, unsolicited bundles, backfill smuggling, downgrade QR masking, no-backup status fallback, and NaN env.epoch', async () => {
    const backend = new MockE2eeBackend()
    const aliceId = randomUuid()
    const bobId = randomUuid()
    const carolId = randomUuid()
    const malloryId = randomUuid()

    const aliceStore = new MemoryE2eeVaultStore()
    const alice = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: aliceStore,
    })
    const bob = new E2eeEngine({
      api: backend.apiFor(bobId),
      serverUrl: '',
      userId: bobId,
      getToken: () => 'tok-bob',
      store: new MemoryE2eeVaultStore(),
    })
    const carol = new E2eeEngine({
      api: backend.apiFor(carolId),
      serverUrl: '',
      userId: carolId,
      getToken: () => 'tok-carol',
      store: new MemoryE2eeVaultStore(),
    })
    const mallory = new E2eeEngine({
      api: backend.apiFor(malloryId),
      serverUrl: '',
      userId: malloryId,
      getToken: () => 'tok-mallory',
      store: new MemoryE2eeVaultStore(),
    })

    const aliceSetup = await alice.setupNewIdentity('Alice')
    await bob.setupNewIdentity('Bob')
    await carol.setupNewIdentity('Carol')
    await mallory.setupNewIdentity('Mallory')

    // 1. High #1: Compromised server swaps GET /e2ee/devices/${D_carol} to return Bob's
    //    legitimately cross-signed device while rewriting `msg.sender_id = bobId`.
    //    `decryptMessage` MUST fail closed (never spoof Verified ✓ Bob!).
    const groupId = randomUuid()
    const group: Conversation = {
      id: groupId,
      kind: 'group',
      direct_key: null,
      name: 'Audit Group',
      creator_id: aliceId,
      share_history_with_new_members: true,
      current_e2ee_epoch: 0,
      members: [aliceId, bobId, carolId],
      last_seq: 0,
      created_at: new Date().toISOString(),
    }
    backend.conversations.set(groupId, group)
    const bobDevice = backend.devices.get(bob.getDeviceId()!)!
    const spoofedApiBase = backend.apiFor(aliceId)
    const spoofedApi = {
      ...spoofedApiBase,
      getE2eeDevice: async (token: string | null, deviceId: string, signal?: AbortSignal) => {
        if (deviceId === carol.getDeviceId()) {
          // Malicious server substitutes Bob's legitimately signed device for Carol's device_id!
          return structuredClone(bobDevice)
        }
        return spoofedApiBase.getE2eeDevice(token, deviceId, signal)
      },
    } as unknown as MessengerApi
    const aliceVictim = new E2eeEngine({
      api: spoofedApi,
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: new MemoryE2eeVaultStore(),
    })
    await aliceVictim.restoreFromRecoveryKey(aliceSetup.recoveryKey, 'Alice Victim')
    await aliceVictim.fetchAndVerifyBundles([bobId])
    await aliceVictim.markContactVerified(bobId)
    const carolSent = await carol.encryptOutgoingMessage(group, 'From Carol, forged as Bob')
    group.current_e2ee_epoch = carolSent.epoch
    await aliceVictim.syncConversationEnvelopes(groupId, group.members)
    // Simulate cache miss for Carol's device while Bob is already Verified ✓.
    const spoofedMsg: Message = {
      id: randomUuid(),
      conversation_id: groupId,
      seq: 1,
      sender_id: bobId, // Compromised server rewrote sender_id from Carol -> Bob
      recipient_id: null,
      content_type: E2EE_MESSAGE_CONTENT_TYPE,
      body: carolSent.wireBody, // AAD still binds Carol's sender_device_id
      created_at: new Date().toISOString(),
      delivered_at: null,
    }
    const spoofRes = await aliceVictim.decryptMessage(spoofedMsg)
    assert.equal(spoofRes?.status, 'failed')
    assert.equal(spoofRes?.senderVerified, false)

    // 2. High #2: Multi-tab persistVault() MUST NOT clobber Tab B's new device/identity
    //    or resurrect a deleted vault in IndexedDB; instead transitions stale Tab A out of 'ready'.
    const sharedStore = new MemoryE2eeVaultStore()
    const tabA = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: sharedStore,
    })
    await tabA.restoreFromRecoveryKey(aliceSetup.recoveryKey, 'Tab A')
    const tabADeviceId = tabA.getDeviceId()!

    // Case 2a: Tab B restores a new device (different deviceId, same rootIdentityPub) into sharedStore.
    const tabB = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: sharedStore,
    })
    await tabB.restoreFromRecoveryKey(aliceSetup.recoveryKey, 'Tab B')
    const tabBDeviceId = tabB.getDeviceId()!
    assert.notEqual(tabBDeviceId, tabADeviceId)

    // Stale Tab A attempts a non-replace persistVault (e.g. setStrictVerifiedOnly) -> must abort & preserve Tab B!
    await tabA.setStrictVerifiedOnly(true)
    assert.equal(tabA.getStatus(), 'device_revoked')
    const storedAfter2a = await sharedStore.get(makeVaultAccountKey('', aliceId))
    assert.equal(storedAfter2a?.deviceId, tabBDeviceId, 'Tab B device keys must not be clobbered by stale Tab A')

    // Case 2b: Tab B deletes local vault (onDisk === null) -> stale Tab C must NOT resurrect it!
    const tabC = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: sharedStore,
    })
    await tabC.bootstrap()
    assert.equal(tabC.getStatus(), 'ready')
    await sharedStore.delete(makeVaultAccountKey('', aliceId))
    await tabC.setStrictVerifiedOnly(true)
    assert.equal(tabC.getStatus(), 'device_revoked')
    assert.equal(
      await sharedStore.get(makeVaultAccountKey('', aliceId)),
      null,
      'stale tab must never resurrect a deleted vault in IndexedDB',
    )

    // Case 2c: Tab B resets identity (different rootIdentityPub) -> stale Tab D transitions to needs_recovery!
    const tabD = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: sharedStore,
    })
    await tabD.restoreFromRecoveryKey(aliceSetup.recoveryKey, 'Tab D')
    const tabE = new E2eeEngine({
      api: backend.apiFor(aliceId),
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: sharedStore,
    })
    const resetRes = await tabE.resetIdentity('alice-password-123', 'Tab E Reset')
    await tabD.setStrictVerifiedOnly(true)
    assert.equal(tabD.getStatus(), 'needs_recovery')
    const storedAfter2c = await sharedStore.get(makeVaultAccountKey('', aliceId))
    assert.equal(
      storedAfter2c?.rootIdentityPub,
      resetRes.identityPub,
      'Tab E new identity keys must not be overwritten by stale Tab D',
    )

    // 3. Medium #1: Compromised server returning wrong `res.epoch` (e.g. `1` on a `1 -> 2` rotation)
    //    MUST throw and NOT overwrite epoch 1's key in IndexedDB!
    const badEpochConvId = randomUuid()
    const badEpochConv: Conversation = {
      id: badEpochConvId,
      kind: 'direct',
      direct_key: null,
      name: null,
      creator_id: null,
      share_history_with_new_members: false,
      current_e2ee_epoch: 0,
      members: [aliceId, bobId],
      last_seq: 0,
      created_at: new Date().toISOString(),
    }
    backend.conversations.set(badEpochConvId, badEpochConv)
    let forgeEpochOne = false
    const badEpochApiBase = backend.apiFor(aliceId)
    const badEpochApi = {
      ...badEpochApiBase,
      createConversationEpoch: async (
        token: string | null,
        convId: string,
        req: Parameters<MessengerApi['createConversationEpoch']>[2],
        signal?: AbortSignal,
      ) => {
        const res = await badEpochApiBase.createConversationEpoch(token, convId, req, signal)
        if (forgeEpochOne) {
          return { ...res, epoch: 1 }
        }
        return res
      },
    } as unknown as MessengerApi
    const badEpochStore = new MemoryE2eeVaultStore()
    const aliceBadEpoch = new E2eeEngine({
      api: badEpochApi,
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: badEpochStore,
    })
    await aliceBadEpoch.restoreFromRecoveryKey(resetRes.recoveryKey, 'Alice Epoch Guard')
    const ep1Msg = await aliceBadEpoch.encryptOutgoingMessage(badEpochConv, 'Epoch 1 original')
    assert.equal(ep1Msg.epoch, 1)
    badEpochConv.current_e2ee_epoch = 1
    const savedEp1Key = (await badEpochStore.get(makeVaultAccountKey('', aliceId)))?.epochs[
      badEpochConvId
    ]?.['1']?.key_b64
    assert.ok(savedEp1Key)
    forgeEpochOne = true
    await assert.rejects(
      () => aliceBadEpoch.ensureWritableEpoch(badEpochConv, { forceRotate: true }),
      /unexpected E2EE epoch 1 \(expected 2\)/i,
    )
    const ep1KeyAfter = (await badEpochStore.get(makeVaultAccountKey('', aliceId)))?.epochs[
      badEpochConvId
    ]?.['1']?.key_b64
    assert.equal(ep1KeyAfter, savedEp1Key, 'epoch 1 key must not be overwritten by untrusted res.epoch')
    forgeEpochOne = false

    // 4. Medium #2: Unsolicited bundles appended by compromised server to batchGetE2eeBundles
    //    MUST NOT be TOFU-pinned or stored in verifiedContacts!
    const strangerId = randomUuid()
    const stranger = new E2eeEngine({
      api: backend.apiFor(strangerId),
      serverUrl: '',
      userId: strangerId,
      getToken: () => 'tok-stranger',
      store: new MemoryE2eeVaultStore(),
    })
    await stranger.setupNewIdentity('Stranger')
    const unsolicitedApiBase = backend.apiFor(aliceId)
    const unsolicitedApi = {
      ...unsolicitedApiBase,
      batchGetE2eeBundles: async (
        token: string | null,
        userIds: string[],
        signal?: AbortSignal,
      ) => {
        const res = await unsolicitedApiBase.batchGetE2eeBundles(token, userIds, signal)
        const extra = await unsolicitedApiBase.batchGetE2eeBundles(token, [strangerId], signal)
        return { bundles: [...res.bundles, ...extra.bundles] }
      },
    } as unknown as MessengerApi
    const aliceFilter = new E2eeEngine({
      api: unsolicitedApi,
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: new MemoryE2eeVaultStore(),
    })
    await aliceFilter.restoreFromRecoveryKey(resetRes.recoveryKey, 'Alice Bundle Filter')
    await aliceFilter.fetchAndVerifyBundles([bobId])
    assert.ok(aliceFilter.getPinnedIdentities()[bobId])
    assert.equal(
      aliceFilter.getPinnedIdentities()[strangerId],
      undefined,
      'unsolicited bundle must not be TOFU-pinned',
    )
    assert.equal(aliceFilter.getVerifiedContact(strangerId), null)

    // 5. Medium #3: Historical backfill restricted strictly to `backfillUserIds` — a smuggled
    //    attacker (`malloryId`) in `conv.members` must receive ZERO historical epoch-1 envelopes!
    const backfillConvId = randomUuid()
    const backfillConv: Conversation = {
      id: backfillConvId,
      kind: 'group',
      direct_key: null,
      name: 'Backfill Scope Group',
      creator_id: aliceId,
      share_history_with_new_members: true,
      current_e2ee_epoch: 0,
      members: [aliceId, bobId],
      last_seq: 0,
      created_at: new Date().toISOString(),
    }
    backend.conversations.set(backfillConvId, backfillConv)
    const ep1Bf = await aliceBadEpoch.encryptOutgoingMessage(backfillConv, 'Historic secret')
    backfillConv.current_e2ee_epoch = ep1Bf.epoch
    // Compromised server returns BOTH legitimate new member Carol AND smuggled attacker Mallory!
    backfillConv.members = [aliceId, bobId, carolId, malloryId]
    const rotScoped = await aliceBadEpoch.rotateAfterMembershipChange(backfillConv, {
      backfillUserIds: [carolId],
    })
    assert.equal(rotScoped.epoch, 2)
    // Carol had pinned Alice's pre-reset key in step 1; accept Alice's post-reset key before syncing.
    await carol.acceptKeyChange(aliceId, resetRes.identityPub)
    await carol.syncConversationEnvelopes(backfillConvId, backfillConv.members, undefined, {
      fromEpoch: 0,
    })
    await mallory.syncConversationEnvelopes(backfillConvId, backfillConv.members, undefined, {
      fromEpoch: 0,
    })
    assert.equal(carol.hasEpochKey(backfillConvId, 1), true, 'explicitly added Carol receives epoch 1')
    assert.equal(
      mallory.hasEpochKey(backfillConvId, 1),
      false,
      'smuggled attacker Mallory must NOT receive historical epoch 1',
    )

    // 6. Medium #4: verifyContactByQr when contact is `downgrade_blocked` (0 active devices)
    //    MUST NOT promote inline to `'verified'` with `verifiedDevices: []`!
    let stripBobDevices = false
    const dgApiBase = backend.apiFor(aliceId)
    const dgApi = {
      ...dgApiBase,
      batchGetE2eeBundles: async (
        token: string | null,
        userIds: string[],
        signal?: AbortSignal,
      ) => {
        const res = await dgApiBase.batchGetE2eeBundles(token, userIds, signal)
        if (!stripBobDevices) return res
        return {
          bundles: res.bundles.map((b) => (b.user_id === bobId ? { ...b, devices: [] } : b)),
        }
      },
    } as unknown as MessengerApi
    const aliceDg = new E2eeEngine({
      api: dgApi,
      serverUrl: '',
      userId: aliceId,
      getToken: () => 'tok-alice',
      store: new MemoryE2eeVaultStore(),
    })
    await aliceDg.restoreFromRecoveryKey(resetRes.recoveryKey, 'Alice Downgrade QR')
    await aliceDg.fetchAndVerifyBundles([bobId])
    assert.equal(aliceDg.getVerifiedContact(bobId)?.status, 'tofu')
    stripBobDevices = true
    await aliceDg.fetchAndVerifyBundles([bobId])
    assert.equal(aliceDg.getVerifiedContact(bobId)?.status, 'downgrade_blocked')
    const bobQr = formatQrIdentityPayload(bobId, bob.getIdentityPub()!)
    await aliceDg.verifyContactByQr(bobQr, bobId)
    assert.equal(
      aliceDg.getVerifiedContact(bobId)?.status,
      'downgrade_blocked',
      'scanning QR on an empty-device downgrade_blocked contact must preserve downgrade_blocked',
    )
    stripBobDevices = false

    // 7. Low #1: revokeDevice(self) and clearLocalVault fail closed even when hasServerBackup === false.
    const noBakUserId = randomUuid()
    const noBakApiBase = backend.apiFor(noBakUserId)
    const noBakApi = {
      ...noBakApiBase,
      putE2eeBackup: async () => {
        throw new Error('simulated backup upload failure')
      },
    } as unknown as MessengerApi
    const noBakRevoke = new E2eeEngine({
      api: noBakApi,
      serverUrl: '',
      userId: noBakUserId,
      getToken: () => 'tok-nobak',
      store: new MemoryE2eeVaultStore(),
    })
    await noBakRevoke.setupNewIdentity('NoBak Device')
    assert.equal(noBakRevoke.getHasServerBackup(), false)
    await noBakRevoke.revokeDevice(noBakRevoke.getDeviceId()!)
    assert.equal(
      noBakRevoke.getStatus(),
      'device_revoked',
      'revokeDevice(self) must always transition to device_revoked even without a server backup',
    )

    const noBakClearUserId = randomUuid()
    const noBakClearBase = backend.apiFor(noBakClearUserId)
    const noBakClearApi = {
      ...noBakClearBase,
      putE2eeBackup: async () => {
        throw new Error('simulated backup upload failure')
      },
    } as unknown as MessengerApi
    const noBakClear = new E2eeEngine({
      api: noBakClearApi,
      serverUrl: '',
      userId: noBakClearUserId,
      getToken: () => 'tok-nobak2',
      store: new MemoryE2eeVaultStore(),
    })
    await noBakClear.setupNewIdentity('NoBak Clear Device')
    assert.equal(noBakClear.getHasServerBackup(), false)
    await noBakClear.clearLocalVault()
    assert.equal(
      noBakClear.getStatus(),
      'needs_recovery',
      'clearLocalVault with an existing vault must transition to needs_recovery even without a server backup',
    )

    // 8. Low #2: Non-integer / < 1 `env.epoch` in listConversationEnvelopes is skipped without
    //    poisoning `afterEpoch` to `NaN`.
    const nanAfterEpochs: number[] = []
    let injectedBadEpoch = false
    const nanUserId = randomUuid()
    const nanUserBase = backend.apiFor(nanUserId)
    const nanUserApi = {
      ...nanUserBase,
      listConversationEnvelopes: async (
        token: string | null,
        convId: string,
        params: Parameters<MessengerApi['listConversationEnvelopes']>[2],
        signal?: AbortSignal,
      ) => {
        nanAfterEpochs.push(params.after_epoch ?? 0)
        const real = await nanUserBase.listConversationEnvelopes(token, convId, params, signal)
        if (!injectedBadEpoch) {
          injectedBadEpoch = true
          return {
            envelopes: [
              {
                conversation_id: convId,
                epoch: Number.NaN,
                target_device_id: params.device_id,
                sender_device_id: aliceBadEpoch.getDeviceId()!,
                ephemeral_pub: 'bad',
                wrapped_key: 'bad',
                signature: 'bad',
                created_at: new Date().toISOString(),
              },
              {
                conversation_id: convId,
                epoch: -3,
                target_device_id: params.device_id,
                sender_device_id: aliceBadEpoch.getDeviceId()!,
                ephemeral_pub: 'bad',
                wrapped_key: 'bad',
                signature: 'bad',
                created_at: new Date().toISOString(),
              },
              ...real.envelopes,
            ],
            has_more: true,
          }
        }
        return { envelopes: [], has_more: false }
      },
    } as unknown as MessengerApi
    injectedBadEpoch = false
    nanAfterEpochs.length = 0
    const nanUser = new E2eeEngine({
      api: nanUserApi,
      serverUrl: '',
      userId: nanUserId,
      getToken: () => 'tok-nan',
      store: new MemoryE2eeVaultStore(),
    })
    await nanUser.setupNewIdentity('NaN User')
    const nanConvId = randomUuid()
    const nanConv: Conversation = {
      id: nanConvId,
      kind: 'direct',
      direct_key: null,
      name: null,
      creator_id: null,
      share_history_with_new_members: false,
      current_e2ee_epoch: 0,
      members: [aliceId, nanUserId],
      last_seq: 0,
      created_at: new Date().toISOString(),
    }
    backend.conversations.set(nanConvId, nanConv)
    await aliceBadEpoch.encryptOutgoingMessage(nanConv, 'Valid epoch 1')
    const unwrappedNan = await nanUser.syncConversationEnvelopes(nanConvId, nanConv.members)
    assert.equal(unwrappedNan, 1)
    assert.equal(nanUser.hasEpochKey(nanConvId, 1), true)
    assert.ok(
      nanAfterEpochs.every((v) => Number.isInteger(v) && v >= 0),
      `after_epoch must never become NaN: ${JSON.stringify(nanAfterEpochs)}`,
    )
    assert.equal(nanAfterEpochs[1], 1)
  })
})
