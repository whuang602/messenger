import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { ApiClientError, type MessengerApi } from '../api.ts'
import type { AttachmentMeta, Conversation, Message } from '../types.ts'
import {
  encodeBase64,
  generateDeviceKeyMaterial,
  generateEpochKey,
  randomUuid,
  sha256Hex,
  wrapEpochKey,
} from './crypto.ts'
import { E2eeEngine } from './engine.ts'
import { MemoryE2eeVaultStore } from './store.ts'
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
  restrictedBackfillDeviceIds = new Set<string>()

  apiFor(userId: string): MessengerApi {
    const partial: Partial<MessengerApi> = {
      putE2eeIdentity: async (_t, { identity_pub, reset }) => {
        const existing = this.identities.get(userId)
        if (existing && existing.identity_pub !== identity_pub && !reset) {
          throw new ApiClientError(409, 'conflict', 'identity already exists')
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
        const sha = await sha256Hex(ciphertext)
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
    await bob.resetIdentity('Bob Reset')
    await alice.fetchAndVerifyBundles([bobId])
    assert.equal(alice.inspectConversationSecurity(conv).kind, 'key_changed')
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
    const rotatedTo2 = await alice.rotateAfterMembershipChange(group)
    assert.equal(rotatedTo2, 2)
    group.current_e2ee_epoch = 2

    await carol.syncConversationEnvelopes(groupId, group.members)
    assert.equal(carol.hasEpochKey(groupId, 1), false)
    assert.equal(carol.hasEpochKey(groupId, 2), true)

    // Remove Bob -> rotates to epoch 3, Bob gets ZERO envelope for epoch 3!
    group.members = [aliceId, carolId]
    const rotatedTo3 = await alice.rotateAfterMembershipChange(group)
    assert.equal(rotatedTo3, 3)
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
    await carol.verifyContactByQr(alice.getMyQrPayload()!, aliceId)
    const bobEnc = await bob.encryptOutgoingMessage(group, 'Actually from Bob')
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
        epoch: 2,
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
})
