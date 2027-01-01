#!/usr/bin/env node
/**
 * Regenerates `tests/e2ee_golden_vectors.json` deterministically using the production
 * WebCrypto primitives in `web/src/e2ee/crypto.ts` (requires Node 22+).
 *
 * Usage:
 *   node scripts/generate_e2ee_golden_vectors.mjs
 */
import { writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, resolve } from 'node:path'

import {
  attachmentBlobAad,
  backupAad,
  backupKeySalt,
  computeSafetyNumber,
  decodeBase64,
  deriveBackupKey,
  deviceRootSignatureMessage,
  encodeBase64,
  encodeRecoveryKey,
  encryptAttachmentBlob,
  encryptKeyBackup,
  encryptMessageBody,
  envelopeSignatureMessage,
  envelopeWrapAad,
  envelopeWrapSalt,
  formatQrIdentityPayload,
  generateRootIdentityKeyPair,
  importP256PrivateKey,
  messageAad,
  signDeviceRoot,
  utf8Decode,
  wrapEpochKey,
} from '../web/src/e2ee/crypto.ts'

const __dirname = dirname(fileURLToPath(import.meta.url))
const outPath = process.argv[2]
  ? resolve(process.argv[2])
  : resolve(__dirname, '../tests/e2ee_golden_vectors.json')

const IDS = {
  alice_user_id: '11111111-1111-4111-8111-111111111111',
  bob_user_id: '22222222-2222-4222-8222-222222222222',
  alice_device_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
  bob_device_id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
  conversation_id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
  attachment_id: 'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
}

const SAMPLE_PNG_B64 =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAACklEQVR4nGMAAQAABQABDQottAAAAABJRU5ErkJggg=='

async function generateExtractableDeviceKeys() {
  const signKp = await generateRootIdentityKeyPair()
  const dhKp = await generateRootIdentityKeyPair()
  const dhPrivateKey = await importP256PrivateKey(dhKp.privateScalarB64, dhKp.publicKeyB64, 'ECDH', false)
  return {
    signPrivateKey: signKp.privateKey,
    signPrivD: signKp.privateScalarB64,
    signPubB64: signKp.publicKeyB64,
    dhPrivateKey,
    dhPrivD: dhKp.privateScalarB64,
    dhPubB64: dhKp.publicKeyB64,
  }
}

async function main() {
  const aliceRoot = await generateRootIdentityKeyPair()
  const bobRoot = await generateRootIdentityKeyPair()
  const safetyNumber = await computeSafetyNumber(aliceRoot.publicKeyB64, bobRoot.publicKeyB64)
  const aliceQrPayload = formatQrIdentityPayload(IDS.alice_user_id, aliceRoot.publicKeyB64)

  const aliceDev = await generateExtractableDeviceKeys()
  const bobDev = await generateExtractableDeviceKeys()

  const aliceRootSig = await signDeviceRoot(
    aliceRoot.privateKey,
    IDS.alice_user_id,
    IDS.alice_device_id,
    aliceDev.signPubB64,
    aliceDev.dhPubB64,
  )
  const bobRootSig = await signDeviceRoot(
    bobRoot.privateKey,
    IDS.bob_user_id,
    IDS.bob_device_id,
    bobDev.signPubB64,
    bobDev.dhPubB64,
  )

  // Deterministic 32-byte epoch key & 12-byte nonces for reproducible bidirectional checks.
  const epochKey = Uint8Array.from({ length: 32 }, (_, i) => (i * 7 + 3) & 0xff)
  const wrapNonce = Uint8Array.from({ length: 12 }, (_, i) => 0x10 + i)
  const ephKp = await generateRootIdentityKeyPair()
  const ephDhPriv = await importP256PrivateKey(ephKp.privateScalarB64, ephKp.publicKeyB64, 'ECDH', false)

  const wrapped = await wrapEpochKey({
    epochKey,
    conversationId: IDS.conversation_id,
    epoch: 1,
    senderDeviceId: IDS.alice_device_id,
    senderSignPrivateKey: aliceDev.signPrivateKey,
    targetDeviceId: IDS.bob_device_id,
    targetDhPubB64: bobDev.dhPubB64,
    ephemeralKeyPairOverride: { privateKey: ephDhPriv, publicKeyB64: ephKp.publicKeyB64 },
    nonceOverride: wrapNonce,
  })

  const pngBytes = decodeBase64(SAMPLE_PNG_B64)
  const fileKey = new Uint8Array(32).fill(0x5a)
  const fileNonce = new Uint8Array(12).fill(0xa5)
  const encBlob = await encryptAttachmentBlob({
    conversationId: IDS.conversation_id,
    plaintextBytes: pngBytes,
    filename: 'pixel.png',
    fileKeyOverride: fileKey,
    fileNonceOverride: fileNonce,
  })
  const attachmentDescriptor = {
    attachment_id: IDS.attachment_id,
    file_key: encBlob.fileKeyB64,
    file_nonce: encBlob.fileNonceB64,
    mime_type: encBlob.mimeType,
    filename: 'pixel.png',
    byte_size: pngBytes.length,
    plaintext_sha256: encBlob.plaintextSha256,
    ciphertext_sha256: encBlob.ciphertextSha256,
  }

  const msgNonce = Uint8Array.from({ length: 12 }, (_, i) => 0x20 + i)
  const msgPlaintext = {
    text: 'Hello Bob — verified E2EE golden vector! 🔐',
    attachment: attachmentDescriptor,
  }
  const wireBody = await encryptMessageBody({
    epochKey,
    conversationId: IDS.conversation_id,
    epoch: 1,
    senderDeviceId: IDS.alice_device_id,
    plaintext: msgPlaintext,
    nonceOverride: msgNonce,
  })

  const recoveryRaw = Uint8Array.from({ length: 32 }, (_, i) => (i * 13 + 5) & 0xff)
  const recoveryFormatted = encodeRecoveryKey(recoveryRaw)
  const backupKey = await deriveBackupKey(recoveryRaw, IDS.alice_user_id)
  const backupNonce = Uint8Array.from({ length: 12 }, (_, i) => 0x30 + i)
  const backupPlaintext = {
    v: 1,
    user_id: IDS.alice_user_id,
    root_id_priv_d: aliceRoot.privateScalarB64,
    root_id_pub: aliceRoot.publicKeyB64,
    epochs: {
      [IDS.conversation_id]: {
        '1': encodeBase64(epochKey),
      },
    },
    pinned_identities: {
      [IDS.bob_user_id]: {
        identity_pub: bobRoot.publicKeyB64,
        trust: 'verified',
        pinned_at: '2026-12-31T00:00:00.000Z',
        verified_at: '2026-12-31T00:01:00.000Z',
      },
    },
    strict_verified_only: false,
    strict_conversations: {},
  }
  const encBackup = await encryptKeyBackup({
    backupKey,
    userId: IDS.alice_user_id,
    payload: backupPlaintext,
    nonceOverride: backupNonce,
  })

  const asUtf8 = (v) => (typeof v === 'string' ? v : utf8Decode(v))

  const vectors = {
    version: 1,
    description:
      'Cross-platform E2EE golden test vectors shared by WebCrypto (web/src/e2ee/) and Rust (src/e2ee.rs + CLI).',
    ids: IDS,
    identities: {
      alice: { root_priv_d: aliceRoot.privateScalarB64, root_pub: aliceRoot.publicKeyB64 },
      bob: { root_priv_d: bobRoot.privateScalarB64, root_pub: bobRoot.publicKeyB64 },
      safety_number: safetyNumber,
      alice_qr_payload: aliceQrPayload,
    },
    devices: {
      alice: {
        device_id: IDS.alice_device_id,
        sign_priv_d: aliceDev.signPrivD,
        sign_pub: aliceDev.signPubB64,
        dh_priv_d: aliceDev.dhPrivD,
        dh_pub: aliceDev.dhPubB64,
        root_sig_message: asUtf8(
          deviceRootSignatureMessage(
            IDS.alice_user_id,
            IDS.alice_device_id,
            aliceDev.signPubB64,
            aliceDev.dhPubB64,
          ),
        ),
        root_signature: aliceRootSig,
      },
      bob: {
        device_id: IDS.bob_device_id,
        sign_priv_d: bobDev.signPrivD,
        sign_pub: bobDev.signPubB64,
        dh_priv_d: bobDev.dhPrivD,
        dh_pub: bobDev.dhPubB64,
        root_sig_message: asUtf8(
          deviceRootSignatureMessage(
            IDS.bob_user_id,
            IDS.bob_device_id,
            bobDev.signPubB64,
            bobDev.dhPubB64,
          ),
        ),
        root_signature: bobRootSig,
      },
    },
    epoch_wrap: {
      epoch: 1,
      epoch_key_b64: encodeBase64(epochKey),
      ephemeral_priv_d: ephKp.privateScalarB64,
      ephemeral_pub: wrapped.ephemeral_pub,
      wrap_nonce_b64: encodeBase64(wrapNonce),
      wrapped_key: wrapped.wrapped_key,
      signature_message: asUtf8(
        envelopeSignatureMessage(
          IDS.conversation_id,
          1,
          IDS.alice_device_id,
          IDS.bob_device_id,
          wrapped.ephemeral_pub,
          wrapped.wrapped_key,
        ),
      ),
      signature: wrapped.signature,
      aad: asUtf8(
        envelopeWrapAad(
          IDS.conversation_id,
          1,
          IDS.alice_device_id,
          IDS.bob_device_id,
          wrapped.ephemeral_pub,
        ),
      ),
      hkdf_salt: asUtf8(
        envelopeWrapSalt(IDS.conversation_id, 1, IDS.alice_device_id, IDS.bob_device_id),
      ),
      hkdf_info: 'messenger:wrap:key:v1',
    },
    message: {
      content_type: 'application/x-e2ee-v1',
      aad: asUtf8(messageAad(IDS.conversation_id, 1, IDS.alice_device_id)),
      nonce_b64: encodeBase64(msgNonce),
      plaintext: msgPlaintext,
      wire_body: wireBody,
    },
    attachment_blob: {
      aad: asUtf8(attachmentBlobAad(IDS.conversation_id)),
      plaintext_b64: SAMPLE_PNG_B64,
      ciphertext_b64: encodeBase64(encBlob.ciphertext),
      descriptor: attachmentDescriptor,
    },
    recovery_backup: {
      recovery_key_raw_b64: encodeBase64(recoveryRaw),
      recovery_key_formatted: recoveryFormatted,
      hkdf_salt: asUtf8(backupKeySalt(IDS.alice_user_id)),
      hkdf_info: 'messenger:backup:key:v1',
      aad: asUtf8(backupAad(IDS.alice_user_id)),
      nonce: encBackup.nonce,
      ciphertext: encBackup.ciphertext,
      plaintext: backupPlaintext,
    },
  }

  writeFileSync(outPath, `${JSON.stringify(vectors, null, 2)}\n`, 'utf8')
  console.log(`Wrote ${outPath}`)
}

main().catch((err) => {
  console.error(err)
  process.exit(1)
})
