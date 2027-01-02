import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { describe, it } from 'node:test'
import {
  computeSafetyNumber,
  decodeBase64,
  decodeRecoveryKey,
  decryptAttachmentBlob,
  decryptKeyBackup,
  decryptMessageBody,
  deriveBackupKey,
  encodeBase64,
  encodeRecoveryKey,
  encryptAttachmentBlob,
  encryptKeyBackup,
  encryptMessageBody,
  formatQrIdentityPayload,
  generateDeviceKeyMaterial,
  generateEpochKey,
  generateRecoveryKey,
  generateRootIdentityKeyPair,
  importP256PrivateKey,
  parseE2eeMessageEnvelope,
  parseQrIdentityPayload,
  signDeviceRoot,
  sniffSafeImageMime,
  unwrapEpochKey,
  verifyDeviceRootSignature,
  wrapEpochKey,
} from './crypto.ts'
import { generateQrMatrix, qrMatrixToSvgPath } from './qr.ts'

const GOLDEN_PATH = path.resolve(import.meta.dirname, '../../../tests/e2ee_golden_vectors.json')

const SAMPLE_PNG = new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
  0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
  0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
  0x42, 0x60, 0x82,
])

describe('shared E2EE golden vectors (WebCrypto TS <-> Rust)', () => {
  it('verifies every primitive in tests/e2ee_golden_vectors.json identically', async () => {
    const v = JSON.parse(fs.readFileSync(GOLDEN_PATH, 'utf8'))

    // 1. Safety number symmetry
    const safetyAB = await computeSafetyNumber(
      v.identities.alice.root_pub,
      v.identities.bob.root_pub,
    )
    const safetyBA = await computeSafetyNumber(
      v.identities.bob.root_pub,
      v.identities.alice.root_pub,
    )
    assert.equal(safetyAB, v.identities.safety_number)
    assert.equal(safetyBA, safetyAB)
    assert.match(safetyAB, /^(\d{5} ){11}\d{5}$/)

    // 2. QR payload parse & curve check
    const qrParsed = await parseQrIdentityPayload(v.identities.alice_qr_payload)
    assert.equal(qrParsed.userId, v.ids.alice_user_id)
    assert.equal(qrParsed.identityPub, v.identities.alice.root_pub)

    // 3. Device root cross-signatures
    assert.equal(
      await verifyDeviceRootSignature(
        v.identities.alice.root_pub,
        v.ids.alice_user_id,
        v.devices.alice.device_id,
        v.devices.alice.sign_pub,
        v.devices.alice.dh_pub,
        v.devices.alice.root_signature,
      ),
      true,
    )
    assert.equal(
      await verifyDeviceRootSignature(
        v.identities.bob.root_pub,
        v.ids.bob_user_id,
        v.devices.bob.device_id,
        v.devices.bob.sign_pub,
        v.devices.bob.dh_pub,
        v.devices.bob.root_signature,
      ),
      true,
    )

    // 4. Epoch key unwrap
    const bobDhPriv = await importP256PrivateKey(
      v.devices.bob.dh_priv_d,
      v.devices.bob.dh_pub,
      'ECDH',
      false,
    )
    const unwrapped = await unwrapEpochKey({
      conversationId: v.ids.conversation_id,
      epoch: v.epoch_wrap.epoch,
      senderDeviceId: v.ids.alice_device_id,
      senderSignPubB64: v.devices.alice.sign_pub,
      targetDeviceId: v.ids.bob_device_id,
      targetDhPrivateKey: bobDhPriv,
      ephemeralPubB64: v.epoch_wrap.ephemeral_pub,
      wrappedKeyB64: v.epoch_wrap.wrapped_key,
      signatureB64: v.epoch_wrap.signature,
    })
    assert.equal(encodeBase64(unwrapped), v.epoch_wrap.epoch_key_b64)

    // 5. E2EE message body decryption
    const env = parseE2eeMessageEnvelope(v.message.wire_body)
    const decryptedMsg = await decryptMessageBody({
      epochKey: unwrapped,
      conversationId: v.ids.conversation_id,
      envelope: env,
    })
    assert.deepEqual(decryptedMsg, v.message.plaintext)

    // 6. Encrypted attachment blob decryption
    const decBlob = await decryptAttachmentBlob({
      conversationId: v.ids.conversation_id,
      ciphertext: decodeBase64(v.attachment_blob.ciphertext_b64),
      descriptor: v.attachment_blob.descriptor,
    })
    assert.equal(decBlob.mimeType, 'image/png')
    assert.equal(encodeBase64(decBlob.plaintext), v.attachment_blob.plaintext_b64)

    // 7. Recovery Key Crockford Base32 & encrypted backup decryption
    const recRaw = decodeRecoveryKey(v.recovery_backup.recovery_key_formatted)
    assert.equal(encodeBase64(recRaw), v.recovery_backup.recovery_key_raw_b64)
    const bakKey = await deriveBackupKey(recRaw, v.ids.alice_user_id)
    const decBackup = await decryptKeyBackup({
      backupKey: bakKey,
      userId: v.ids.alice_user_id,
      nonceB64: v.recovery_backup.nonce,
      ciphertextB64: v.recovery_backup.ciphertext,
    })
    assert.deepEqual(decBackup, v.recovery_backup.plaintext)

    // 8. Negative tamper checks directly against golden vectors
    const flipByteB64 = (b64: string): string => {
      const bytes = decodeBase64(b64)
      bytes[bytes.length - 1] ^= 0xff
      return encodeBase64(bytes)
    }
    const wrongConvId = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee'

    assert.equal(
      await verifyDeviceRootSignature(
        v.identities.alice.root_pub,
        v.ids.alice_user_id,
        v.devices.alice.device_id,
        v.devices.alice.sign_pub,
        v.devices.alice.dh_pub,
        flipByteB64(v.devices.alice.root_signature),
      ),
      false,
    )
    await assert.rejects(() =>
      unwrapEpochKey({
        conversationId: v.ids.conversation_id,
        epoch: v.epoch_wrap.epoch,
        senderDeviceId: v.ids.alice_device_id,
        senderSignPubB64: v.devices.alice.sign_pub,
        targetDeviceId: v.ids.bob_device_id,
        targetDhPrivateKey: bobDhPriv,
        ephemeralPubB64: v.epoch_wrap.ephemeral_pub,
        wrappedKeyB64: flipByteB64(v.epoch_wrap.wrapped_key),
        signatureB64: v.epoch_wrap.signature,
      }),
    )
    await assert.rejects(() =>
      decryptMessageBody({
        epochKey: unwrapped,
        conversationId: wrongConvId,
        envelope: env,
      }),
    )
    await assert.rejects(() =>
      decryptMessageBody({
        epochKey: unwrapped,
        conversationId: v.ids.conversation_id,
        envelope: { ...env, ct: flipByteB64(env.ct) },
      }),
    )
    await assert.rejects(() =>
      decryptAttachmentBlob({
        conversationId: wrongConvId,
        ciphertext: decodeBase64(v.attachment_blob.ciphertext_b64),
        descriptor: v.attachment_blob.descriptor,
      }),
    )
    await assert.rejects(() =>
      decryptKeyBackup({
        backupKey: bakKey,
        userId: v.ids.alice_user_id,
        nonceB64: v.recovery_backup.nonce,
        ciphertextB64: flipByteB64(v.recovery_backup.ciphertext),
      }),
    )
  })
})

describe('E2EE crypto primitives & negative security guards', () => {
  it('encodes and decodes Crockford Base32 recovery keys with alias tolerance and rejects bad input', () => {
    const gen = generateRecoveryKey()
    assert.equal(gen.raw.length, 32)
    assert.equal(gen.formatted.split('-').length, 13)
    assert.deepEqual(decodeRecoveryKey(gen.formatted), gen.raw)

    // Tolerates lowercase, spaces, O->0, I/L->1
    const mutated = gen.formatted
      .toLowerCase()
      .replace(/-/g, ' ')
      .replace(/0/g, 'o')
      .replace(/1/g, 'l')
    assert.deepEqual(decodeRecoveryKey(mutated), gen.raw)

    // Rejects invalid length, 'U', or non-zero trailing padding bits
    assert.throws(() => decodeRecoveryKey('ABCD-1234'))
    assert.throws(() => decodeRecoveryKey('UUUU-'.repeat(13).slice(0, -1)))
    const zeroKey = encodeRecoveryKey(new Uint8Array(32))
    assert.equal(zeroKey.replace(/-/g, ''), '0'.repeat(52))
    // Flip last char from 0 to 1 -> invalid trailing 4 padding bits
    assert.throws(() => decodeRecoveryKey(`${zeroKey.slice(0, -1)}1`))
  })

  it('rejects tampered envelope signatures, wrong AAD, and cross-conversation message replay', async () => {
    const aliceRoot = await generateRootIdentityKeyPair()
    const aliceDev = await generateDeviceKeyMaterial()
    const bobDev = await generateDeviceKeyMaterial()
    const convA = '11111111-1111-4111-8111-111111111111'
    const convB = '22222222-2222-4222-8222-222222222222'
    const aliceDevId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
    const bobDevId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'

    const sig = await signDeviceRoot(
      aliceRoot.privateKey,
      convA,
      aliceDevId,
      aliceDev.signPubB64,
      aliceDev.dhPubB64,
    )
    assert.equal(
      await verifyDeviceRootSignature(
        aliceRoot.publicKeyB64,
        convB, // wrong userId!
        aliceDevId,
        aliceDev.signPubB64,
        aliceDev.dhPubB64,
        sig,
      ),
      false,
    )

    const epochKey = generateEpochKey()
    const wrapped = await wrapEpochKey({
      epochKey,
      conversationId: convA,
      epoch: 1,
      senderDeviceId: aliceDevId,
      senderSignPrivateKey: aliceDev.signPrivateKey,
      targetDeviceId: bobDevId,
      targetDhPubB64: bobDev.dhPubB64,
    })

    // Reject wrong conversationId AAD/signature
    await assert.rejects(() =>
      unwrapEpochKey({
        conversationId: convB,
        epoch: 1,
        senderDeviceId: aliceDevId,
        senderSignPubB64: aliceDev.signPubB64,
        targetDeviceId: bobDevId,
        targetDhPrivateKey: bobDev.dhPrivateKey,
        ephemeralPubB64: wrapped.ephemeral_pub,
        wrappedKeyB64: wrapped.wrapped_key,
        signatureB64: wrapped.signature,
      }),
    )

    // Message replay across conversations fails GCM AAD auth
    const wire = await encryptMessageBody({
      epochKey,
      conversationId: convA,
      epoch: 1,
      senderDeviceId: aliceDevId,
      plaintext: { text: 'secret' },
    })
    const parsed = parseE2eeMessageEnvelope(wire)
    await assert.rejects(() =>
      decryptMessageBody({ epochKey, conversationId: convB, envelope: parsed }),
    )
  })

  it('sniffs safe raster magic bytes and rejects SVG/HTML/arbitrary payloads', async () => {
    assert.equal(sniffSafeImageMime(SAMPLE_PNG), 'image/png')
    assert.equal(sniffSafeImageMime(new Uint8Array([0xff, 0xd8, 0xff, 0xe0])), 'image/jpeg')
    assert.equal(sniffSafeImageMime(new TextEncoder().encode('GIF89a...')), 'image/gif')
    assert.equal(sniffSafeImageMime(new TextEncoder().encode('RIFFxxxxWEBP')), 'image/webp')
    assert.equal(sniffSafeImageMime(new TextEncoder().encode('<svg onload=alert(1)>')), null)

    await assert.rejects(() =>
      encryptAttachmentBlob({
        conversationId: '11111111-1111-4111-8111-111111111111',
        plaintextBytes: new TextEncoder().encode('<svg></svg>'),
        filename: 'xss.svg',
      }),
    )
  })

  it('generates valid QR code matrices and SVG paths for 141-byte messenger:id:v1 payloads', async () => {
    const root = await generateRootIdentityKeyPair()
    const qrPayload = formatQrIdentityPayload(
      '11111111-1111-4111-8111-111111111111',
      root.publicKeyB64,
    )
    assert.equal(qrPayload.length, 141)
    const matrix = generateQrMatrix(qrPayload)
    assert.equal(matrix.version, 8)
    assert.equal(matrix.size, 49)
    assert.equal(matrix.modules.length, 49 * 49)
    // Verify top-left finder pattern center (3,3) is dark and separator (7,0..7) is light
    assert.equal(matrix.modules[3 * 49 + 3], 1)
    assert.equal(matrix.modules[7 * 49 + 3], 0)
    // Verify bottom-left dark module (size - 8, 8) is always 1
    assert.equal(matrix.modules[(49 - 8) * 49 + 8], 1)

    const svg = qrMatrixToSvgPath(matrix, 4)
    assert.equal(svg.viewBoxSize, 57)
    assert.ok(svg.pathD.length > 500)
  })

  it('enforces authenticated descriptor ciphertext_sha256 even if server header matches (M4) and sanitizes attachment metadata (L2)', async () => {
    const convId = '33333333-3333-4333-8333-333333333333'
    const enc = await encryptAttachmentBlob({
      conversationId: convId,
      plaintextBytes: SAMPLE_PNG,
      filename: 'cat.png',
    })

    // M4: Even if the server header matches the downloaded ciphertext SHA-256, mismatching
    // descriptor.ciphertext_sha256 must fail closed.
    await assert.rejects(
      () =>
        decryptAttachmentBlob({
          conversationId: convId,
          ciphertext: enc.ciphertext,
          descriptor: {
            attachment_id: '44444444-4444-4444-8444-444444444444',
            file_key: enc.fileKeyB64,
            file_nonce: enc.fileNonceB64,
            mime_type: enc.mimeType,
            filename: 'cat.png',
            byte_size: SAMPLE_PNG.length,
            plaintext_sha256: enc.plaintextSha256,
            ciphertext_sha256: '0'.repeat(64),
          },
          expectedCiphertextSha256: enc.ciphertextSha256,
        }),
      /ciphertext SHA-256 mismatch/i,
    )

    // L2: Attachment filename control/BiDi/path chars are stripped and oversized byte_size is rejected.
    const epochKey = generateEpochKey()
    const senderDeviceId = '55555555-5555-4555-8555-555555555555'
    const dirtyWire = await encryptMessageBody({
      epochKey,
      conversationId: convId,
      epoch: 1,
      senderDeviceId,
      plaintext: {
        text: 'look',
        attachment: {
          attachment_id: '44444444-4444-4444-8444-444444444444',
          file_key: enc.fileKeyB64,
          file_nonce: enc.fileNonceB64,
          mime_type: enc.mimeType,
          filename: '../../\u202eevil\nphoto.png',
          byte_size: SAMPLE_PNG.length,
          plaintext_sha256: enc.plaintextSha256,
          ciphertext_sha256: enc.ciphertextSha256,
        },
      },
    })
    const decDirty = await decryptMessageBody({
      epochKey,
      conversationId: convId,
      envelope: parseE2eeMessageEnvelope(dirtyWire),
    })
    assert.equal(decDirty.attachment?.filename, '.._..__evil_photo.png')

    const oversizedWire = await encryptMessageBody({
      epochKey,
      conversationId: convId,
      epoch: 1,
      senderDeviceId,
      plaintext: {
        text: 'boom',
        attachment: {
          attachment_id: '44444444-4444-4444-8444-444444444444',
          file_key: enc.fileKeyB64,
          file_nonce: enc.fileNonceB64,
          mime_type: enc.mimeType,
          filename: 'huge.png',
          byte_size: 100 * 1024 * 1024,
          plaintext_sha256: enc.plaintextSha256,
          ciphertext_sha256: enc.ciphertextSha256,
        },
      },
    })
    await assert.rejects(
      () =>
        decryptMessageBody({
          epochKey,
          conversationId: convId,
          envelope: parseE2eeMessageEnvelope(oversizedWire),
        }),
      /malformed encrypted attachment descriptor/i,
    )
  })

  it('preserves strict_updated_at, strict_conversations_updated_at, and previous_identity_pubs through encryptKeyBackup/decryptKeyBackup', async () => {
    const userId = '11111111-1111-4111-8111-111111111111'
    const peerId = '22222222-2222-4222-8222-222222222222'
    const convId = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc'
    const root = await generateRootIdentityKeyPair()
    const peer1 = await generateRootIdentityKeyPair()
    const peer2 = await generateRootIdentityKeyPair()
    const rec = generateRecoveryKey()
    const bakKey = await deriveBackupKey(rec.raw, userId)

    const enc = await encryptKeyBackup({
      backupKey: bakKey,
      userId,
      payload: {
        v: 1,
        user_id: userId,
        root_id_priv_d: root.privateScalarB64,
        root_id_pub: root.publicKeyB64,
        epochs: {},
        pinned_identities: {
          [peerId]: {
            identity_pub: peer2.publicKeyB64,
            trust: 'tofu',
            pinned_at: '2026-12-31T02:00:00.000Z',
            verified_at: null,
            mismatch_alarm: null,
            previous_identity_pubs: [peer1.publicKeyB64],
          },
        },
        strict_verified_only: false,
        strict_updated_at: '2026-12-31T02:05:00.000Z',
        strict_conversations: { [convId]: false },
        strict_conversations_updated_at: { [convId]: '2026-12-31T02:06:00.000Z' },
      },
    })
    const dec = await decryptKeyBackup({
      backupKey: bakKey,
      userId,
      nonceB64: enc.nonce,
      ciphertextB64: enc.ciphertext,
    })
    assert.equal(dec.strict_verified_only, false)
    assert.equal(dec.strict_updated_at, '2026-12-31T02:05:00.000Z')
    assert.deepEqual(dec.strict_conversations_updated_at, {
      [convId]: '2026-12-31T02:06:00.000Z',
    })
    assert.deepEqual(dec.pinned_identities[peerId]?.previous_identity_pubs, [peer1.publicKeyB64])
  })
})
