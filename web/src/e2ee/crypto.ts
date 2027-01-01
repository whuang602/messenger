import {
  MAX_E2EE_MESSAGE_BYTES,
  MAX_IMAGE_BYTES,
  type E2eeAttachmentDescriptor,
  type E2eeMessageEnvelope,
  type E2eeMessagePlaintext,
  type KeyBackupPayloadV1,
} from './types.ts'

const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder('utf-8', { fatal: true })

const P256_PUBKEY_BYTES = 65
const P256_SCALAR_BYTES = 32
const P256_SIG_BYTES = 64
const AES_KEY_BYTES = 32
const AES_GCM_NONCE_BYTES = 12
const AES_GCM_TAG_BYTES = 16
const WRAPPED_KEY_BYTES = AES_GCM_NONCE_BYTES + AES_KEY_BYTES + AES_GCM_TAG_BYTES // 60 bytes

const CROCKFORD_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'
const CROCKFORD_DECODE_MAP: Record<string, number> = (() => {
  const map: Record<string, number> = {}
  for (let i = 0; i < CROCKFORD_ALPHABET.length; i += 1) {
    map[CROCKFORD_ALPHABET[i]] = i
  }
  // Standard Crockford aliases for human-typed recovery keys.
  map.O = 0
  map.I = 1
  map.L = 1
  return map
})()

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/** True when native WebCrypto (`crypto.subtle` + `crypto.getRandomValues`) is available. */
export function isWebCryptoAvailable(): boolean {
  return (
    typeof globalThis.crypto !== 'undefined' &&
    typeof globalThis.crypto.subtle !== 'undefined' &&
    typeof globalThis.crypto.getRandomValues === 'function'
  )
}

function getSubtle(): SubtleCrypto {
  if (!isWebCryptoAvailable()) {
    throw new Error(
      'Web Crypto API is unavailable. Serve Messenger over HTTPS (or localhost) to use end-to-end encryption.',
    )
  }
  return globalThis.crypto.subtle
}

/** Copies into a standalone `Uint8Array<ArrayBuffer>` for strict DOM BufferSource compatibility. */
function toBuf(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(bytes.byteLength)
  copy.set(bytes)
  return copy
}

export function utf8Encode(str: string): Uint8Array<ArrayBuffer> {
  return toBuf(textEncoder.encode(str))
}

export function utf8Decode(bytes: Uint8Array): string {
  return textDecoder.decode(bytes)
}

export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(length)
  globalThis.crypto.getRandomValues(out)
  return out
}

export function randomUuid(): string {
  if (typeof globalThis.crypto?.randomUUID === 'function') {
    return globalThis.crypto.randomUUID()
  }
  const bytes = randomBytes(16)
  bytes[6] = (bytes[6] & 0x0f) | 0x40
  bytes[8] = (bytes[8] & 0x3f) | 0x80
  const hex = bytesToHex(bytes)
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`
}

export function encodeBase64(bytes: Uint8Array): string {
  let binary = ''
  const chunkSize = 0x2000
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, Math.min(i + chunkSize, bytes.length))
    binary += String.fromCharCode(...chunk)
  }
  return btoa(binary)
}

export function decodeBase64(raw: string): Uint8Array<ArrayBuffer> {
  if (!raw || /[^A-Za-z0-9+/=]/.test(raw)) {
    throw new Error('Invalid base64 encoding')
  }
  let binary: string
  try {
    binary = atob(raw)
  } catch {
    throw new Error('Invalid base64 encoding')
  }
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i)
  }
  if (encodeBase64(out) !== raw) {
    throw new Error('Non-canonical base64 encoding')
  }
  return out
}

export function encodeBase64Url(bytes: Uint8Array): string {
  return encodeBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '')
}

export function decodeBase64Url(raw: string): Uint8Array<ArrayBuffer> {
  const padded = raw.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (raw.length % 4)) % 4)
  return decodeBase64(padded)
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = ''
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, '0')
  }
  return out
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i]
  }
  return diff === 0
}

export function compareBytesLex(a: Uint8Array, b: Uint8Array): number {
  const len = Math.min(a.length, b.length)
  for (let i = 0; i < len; i += 1) {
    if (a[i] !== b[i]) return a[i] - b[i]
  }
  return a.length - b.length
}

export async function sha256Bytes(data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const digest = await getSubtle().digest('SHA-256', toBuf(data))
  return new Uint8Array(digest)
}

export async function sha256Hex(data: Uint8Array): Promise<string> {
  return bytesToHex(await sha256Bytes(data))
}

function pad32(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  if (bytes.length === 32) return toBuf(bytes)
  if (bytes.length > 32) {
    throw new Error(`Expected at most 32-byte P-256 coordinate, got ${bytes.length}`)
  }
  const out = new Uint8Array(32)
  out.set(bytes, 32 - bytes.length)
  return out
}

// ---- Recovery Key (256-bit Crockford Base32) ----

export function encodeRecoveryKey(rawKey32: Uint8Array): string {
  if (rawKey32.length !== 32) {
    throw new Error('Recovery key must be exactly 32 bytes')
  }
  let bits = 0
  let bitCount = 0
  let chars = ''
  for (let i = 0; i < rawKey32.length; i += 1) {
    bits = (bits << 8) | rawKey32[i]
    bitCount += 8
    while (bitCount >= 5) {
      bitCount -= 5
      chars += CROCKFORD_ALPHABET[(bits >>> bitCount) & 0x1f]
    }
  }
  if (bitCount > 0) {
    chars += CROCKFORD_ALPHABET[(bits << (5 - bitCount)) & 0x1f]
  }
  // 52 chars -> 13 groups of 4 chars joined by hyphens
  const groups: string[] = []
  for (let i = 0; i < chars.length; i += 4) {
    groups.push(chars.slice(i, i + 4))
  }
  return groups.join('-')
}

export function decodeRecoveryKey(formatted: string): Uint8Array<ArrayBuffer> {
  const cleaned = formatted.trim().toUpperCase().replace(/[\s-]+/g, '')
  if (cleaned.length !== 52) {
    throw new Error('Recovery key must be 52 Crockford Base32 characters (13 groups of 4)')
  }
  const out = new Uint8Array(32)
  let outIdx = 0
  let bits = 0
  let bitCount = 0
  for (let i = 0; i < cleaned.length; i += 1) {
    const ch = cleaned[i]
    const val = CROCKFORD_DECODE_MAP[ch]
    if (val === undefined) {
      throw new Error(`Invalid character '${ch}' in recovery key`)
    }
    bits = (bits << 5) | val
    bitCount += 5
    if (bitCount >= 8) {
      bitCount -= 8
      if (outIdx >= 32) {
        throw new Error('Recovery key overflow')
      }
      out[outIdx++] = (bits >>> bitCount) & 0xff
    }
  }
  const leftoverMask = (1 << bitCount) - 1
  if (outIdx !== 32 || (bits & leftoverMask) !== 0) {
    throw new Error('Invalid recovery key padding bits')
  }
  return out
}

export function generateRecoveryKey(): { raw: Uint8Array<ArrayBuffer>; formatted: string } {
  const raw = randomBytes(32)
  return { raw, formatted: encodeRecoveryKey(raw) }
}

// ---- P-256 ECDSA & ECDH Key Management ----

export interface ExportableP256KeyPair {
  privateKey: CryptoKey
  publicKey: CryptoKey
  publicKeyB64: string
  privateScalarB64: string
}

export interface DeviceKeyMaterial {
  signPrivateKey: CryptoKey
  signPublicKey: CryptoKey
  signPubB64: string
  dhPrivateKey: CryptoKey
  dhPublicKey: CryptoKey
  dhPubB64: string
}

export async function exportP256PublicKeyB64(publicKey: CryptoKey): Promise<string> {
  const raw = new Uint8Array(await getSubtle().exportKey('raw', publicKey))
  if (raw.length !== P256_PUBKEY_BYTES || raw[0] !== 0x04) {
    throw new Error('Unexpected P-256 public key format')
  }
  return encodeBase64(raw)
}

export async function generateRootIdentityKeyPair(): Promise<ExportableP256KeyPair> {
  const subtle = getSubtle()
  const kp = await subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  )
  const publicKeyB64 = await exportP256PublicKeyB64(kp.publicKey)
  const jwk = await subtle.exportKey('jwk', kp.privateKey)
  if (!jwk.d) throw new Error('Failed to export Root Identity scalar')
  const privateScalarB64 = encodeBase64(pad32(decodeBase64Url(jwk.d)))
  // Re-import as non-extractable for local IndexedDB vault storage
  const nonExtractablePriv = await importP256PrivateKey(
    privateScalarB64,
    publicKeyB64,
    'ECDSA',
    false,
  )
  return {
    privateKey: nonExtractablePriv,
    publicKey: kp.publicKey,
    publicKeyB64,
    privateScalarB64,
  }
}

export async function importP256PrivateKey(
  privateScalarB64: string,
  publicKeyB64: string,
  usage: 'ECDSA' | 'ECDH',
  extractable = false,
): Promise<CryptoKey> {
  const dBytes = decodeBase64(privateScalarB64)
  if (dBytes.length !== P256_SCALAR_BYTES) {
    throw new Error('P-256 private scalar must be 32 bytes')
  }
  const pubBytes = decodeBase64(publicKeyB64)
  if (pubBytes.length !== P256_PUBKEY_BYTES || pubBytes[0] !== 0x04) {
    throw new Error('P-256 public key must be 65-byte uncompressed SEC1')
  }
  const x = encodeBase64Url(pubBytes.subarray(1, 33))
  const y = encodeBase64Url(pubBytes.subarray(33, 65))
  const d = encodeBase64Url(dBytes)
  const jwk: JsonWebKey = {
    kty: 'EC',
    crv: 'P-256',
    x,
    y,
    d,
    ext: extractable,
  }
  if (usage === 'ECDSA') {
    return getSubtle().importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, extractable, [
      'sign',
    ])
  }
  return getSubtle().importKey('jwk', jwk, { name: 'ECDH', namedCurve: 'P-256' }, extractable, [
    'deriveBits',
  ])
}

export async function importP256PublicKey(
  publicKeyB64: string,
  usage: 'ECDSA' | 'ECDH',
): Promise<CryptoKey> {
  const raw = decodeBase64(publicKeyB64)
  if (raw.length !== P256_PUBKEY_BYTES || raw[0] !== 0x04) {
    throw new Error('Invalid uncompressed SEC1 P-256 public key')
  }
  if (usage === 'ECDSA') {
    return getSubtle().importKey('raw', raw, { name: 'ECDSA', namedCurve: 'P-256' }, true, [
      'verify',
    ])
  }
  return getSubtle().importKey('raw', raw, { name: 'ECDH', namedCurve: 'P-256' }, true, [])
}

export async function generateDeviceKeyMaterial(): Promise<DeviceKeyMaterial> {
  const subtle = getSubtle()
  // Device private keys are non-extractable so they can never be exported out of WebCrypto / IndexedDB.
  const signKp = await subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign', 'verify'],
  )
  const dhKp = await subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits'],
  )
  const [signPubB64, dhPubB64] = await Promise.all([
    exportP256PublicKeyB64(signKp.publicKey),
    exportP256PublicKeyB64(dhKp.publicKey),
  ])
  return {
    signPrivateKey: signKp.privateKey,
    signPublicKey: signKp.publicKey,
    signPubB64,
    dhPrivateKey: dhKp.privateKey,
    dhPublicKey: dhKp.publicKey,
    dhPubB64,
  }
}

// ---- Device Cross-Signing (Matches Backend src/e2ee.rs) ----

export function deviceRootSignatureMessage(
  userId: string,
  deviceId: string,
  signPubB64: string,
  dhPubB64: string,
): string {
  return `messenger:device:v1:${userId}:${deviceId}:${signPubB64}:${dhPubB64}`
}

export async function signP256(privateKey: CryptoKey, message: Uint8Array): Promise<string> {
  const sig = new Uint8Array(
    await getSubtle().sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, toBuf(message)),
  )
  if (sig.length !== P256_SIG_BYTES) {
    throw new Error(`Expected 64-byte IEEE P1363 signature, got ${sig.length}`)
  }
  return encodeBase64(sig)
}

export async function verifyP256(
  publicKeyB64: string,
  message: Uint8Array,
  signatureB64: string,
): Promise<boolean> {
  try {
    const sigBytes = decodeBase64(signatureB64)
    if (sigBytes.length !== P256_SIG_BYTES) return false
    const pubKey = await importP256PublicKey(publicKeyB64, 'ECDSA')
    return await getSubtle().verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      pubKey,
      sigBytes,
      toBuf(message),
    )
  } catch {
    return false
  }
}

export async function signDeviceRoot(
  rootIdentityPrivateKey: CryptoKey,
  userId: string,
  deviceId: string,
  signPubB64: string,
  dhPubB64: string,
): Promise<string> {
  const msg = deviceRootSignatureMessage(userId, deviceId, signPubB64, dhPubB64)
  return signP256(rootIdentityPrivateKey, utf8Encode(msg))
}

export async function verifyDeviceRootSignature(
  identityPubB64: string,
  userId: string,
  deviceId: string,
  signPubB64: string,
  dhPubB64: string,
  rootSignatureB64: string,
): Promise<boolean> {
  const msg = deviceRootSignatureMessage(userId, deviceId, signPubB64, dhPubB64)
  return verifyP256(identityPubB64, utf8Encode(msg), rootSignatureB64)
}

// ---- Conversation Epoch Key Wrapping (ECDH P-256 + HKDF-SHA256 + AES-256-GCM + ECDSA) ----

export function envelopeWrapSalt(
  conversationId: string,
  epoch: number,
  senderDeviceId: string,
  targetDeviceId: string,
): Uint8Array<ArrayBuffer> {
  return utf8Encode(
    `messenger:wrap:v1:${conversationId}:${epoch}:${senderDeviceId}:${targetDeviceId}`,
  )
}

const ENVELOPE_WRAP_INFO = utf8Encode('messenger:wrap:key:v1')

export function envelopeWrapAad(
  conversationId: string,
  epoch: number,
  senderDeviceId: string,
  targetDeviceId: string,
  ephemeralPubB64: string,
): Uint8Array<ArrayBuffer> {
  return utf8Encode(
    `e2ee:env:v1:${conversationId}:${epoch}:${senderDeviceId}:${targetDeviceId}:${ephemeralPubB64}`,
  )
}

export function envelopeSignatureMessage(
  conversationId: string,
  epoch: number,
  senderDeviceId: string,
  targetDeviceId: string,
  ephemeralPubB64: string,
  wrappedKeyB64: string,
): string {
  return `messenger:env:v1:${conversationId}:${epoch}:${senderDeviceId}:${targetDeviceId}:${ephemeralPubB64}:${wrappedKeyB64}`
}

async function deriveAesKeyFromHkdf(
  sharedSecret: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  usages: KeyUsage[],
): Promise<CryptoKey> {
  const subtle = getSubtle()
  const baseKey = await subtle.importKey('raw', toBuf(sharedSecret), 'HKDF', false, ['deriveKey'])
  return subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: toBuf(salt),
      info: toBuf(info),
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    usages,
  )
}

export function generateEpochKey(): Uint8Array<ArrayBuffer> {
  return randomBytes(AES_KEY_BYTES)
}

export interface WrapEpochKeyParams {
  epochKey: Uint8Array
  conversationId: string
  epoch: number
  senderDeviceId: string
  senderSignPrivateKey: CryptoKey
  targetDeviceId: string
  targetDhPubB64: string
  /** Optional deterministic ephemeral keypair + nonce for golden-vector tests only. */
  ephemeralKeyPairOverride?: { privateKey: CryptoKey; publicKeyB64: string }
  nonceOverride?: Uint8Array
}

export interface WrappedEpochEnvelope {
  target_device_id: string
  ephemeral_pub: string
  wrapped_key: string
  signature: string
}

export async function wrapEpochKey(params: WrapEpochKeyParams): Promise<WrappedEpochEnvelope> {
  if (params.epochKey.length !== AES_KEY_BYTES) {
    throw new Error('Epoch key must be 32 bytes')
  }
  const subtle = getSubtle()
  let ephPriv: CryptoKey
  let ephemeralPubB64: string
  if (params.ephemeralKeyPairOverride) {
    ephPriv = params.ephemeralKeyPairOverride.privateKey
    ephemeralPubB64 = params.ephemeralKeyPairOverride.publicKeyB64
  } else {
    const ephKp = await subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      ['deriveBits'],
    )
    ephPriv = ephKp.privateKey
    ephemeralPubB64 = await exportP256PublicKeyB64(ephKp.publicKey)
  }

  const targetDhPub = await importP256PublicKey(params.targetDhPubB64, 'ECDH')
  const sharedBits = new Uint8Array(
    await subtle.deriveBits({ name: 'ECDH', public: targetDhPub }, ephPriv, 256),
  )
  const wrapKey = await deriveAesKeyFromHkdf(
    sharedBits,
    envelopeWrapSalt(params.conversationId, params.epoch, params.senderDeviceId, params.targetDeviceId),
    ENVELOPE_WRAP_INFO,
    ['encrypt'],
  )

  const wrapNonce = params.nonceOverride ? toBuf(params.nonceOverride) : randomBytes(AES_GCM_NONCE_BYTES)
  if (wrapNonce.length !== AES_GCM_NONCE_BYTES) {
    throw new Error('Wrap nonce must be 12 bytes')
  }
  const aad = envelopeWrapAad(
    params.conversationId,
    params.epoch,
    params.senderDeviceId,
    params.targetDeviceId,
    ephemeralPubB64,
  )
  const ct = new Uint8Array(
    await subtle.encrypt(
      { name: 'AES-GCM', iv: wrapNonce, additionalData: aad, tagLength: 128 },
      wrapKey,
      toBuf(params.epochKey),
    ),
  )

  const combined = new Uint8Array(wrapNonce.length + ct.length)
  combined.set(wrapNonce, 0)
  combined.set(ct, wrapNonce.length)
  const wrappedKeyB64 = encodeBase64(combined)

  const sigMsg = envelopeSignatureMessage(
    params.conversationId,
    params.epoch,
    params.senderDeviceId,
    params.targetDeviceId,
    ephemeralPubB64,
    wrappedKeyB64,
  )
  const signature = await signP256(params.senderSignPrivateKey, utf8Encode(sigMsg))

  return {
    target_device_id: params.targetDeviceId,
    ephemeral_pub: ephemeralPubB64,
    wrapped_key: wrappedKeyB64,
    signature,
  }
}

export interface UnwrapEpochKeyParams {
  conversationId: string
  epoch: number
  senderDeviceId: string
  senderSignPubB64: string
  targetDeviceId: string
  targetDhPrivateKey: CryptoKey
  ephemeralPubB64: string
  wrappedKeyB64: string
  signatureB64: string
}

export async function unwrapEpochKey(params: UnwrapEpochKeyParams): Promise<Uint8Array<ArrayBuffer>> {
  // 1. Verify sender device signature BEFORE touching ECDH/AES unwrap!
  const sigMsg = envelopeSignatureMessage(
    params.conversationId,
    params.epoch,
    params.senderDeviceId,
    params.targetDeviceId,
    params.ephemeralPubB64,
    params.wrappedKeyB64,
  )
  const sigValid = await verifyP256(params.senderSignPubB64, utf8Encode(sigMsg), params.signatureB64)
  if (!sigValid) {
    throw new Error('Envelope signature verification failed')
  }

  const wrappedBytes = decodeBase64(params.wrappedKeyB64)
  if (wrappedBytes.length !== WRAPPED_KEY_BYTES) {
    throw new Error(`Invalid wrapped key length: ${wrappedBytes.length}`)
  }
  const wrapNonce = wrappedBytes.subarray(0, AES_GCM_NONCE_BYTES)
  const ct = wrappedBytes.subarray(AES_GCM_NONCE_BYTES)

  const subtle = getSubtle()
  const ephemeralPub = await importP256PublicKey(params.ephemeralPubB64, 'ECDH')
  const sharedBits = new Uint8Array(
    await subtle.deriveBits(
      { name: 'ECDH', public: ephemeralPub },
      params.targetDhPrivateKey,
      256,
    ),
  )
  const wrapKey = await deriveAesKeyFromHkdf(
    sharedBits,
    envelopeWrapSalt(params.conversationId, params.epoch, params.senderDeviceId, params.targetDeviceId),
    ENVELOPE_WRAP_INFO,
    ['decrypt'],
  )
  const aad = envelopeWrapAad(
    params.conversationId,
    params.epoch,
    params.senderDeviceId,
    params.targetDeviceId,
    params.ephemeralPubB64,
  )
  const epochKey = new Uint8Array(
    await subtle.decrypt(
      { name: 'AES-GCM', iv: toBuf(wrapNonce), additionalData: aad, tagLength: 128 },
      wrapKey,
      toBuf(ct),
    ),
  )
  if (epochKey.length !== AES_KEY_BYTES) {
    throw new Error(`Unwrapped epoch key had unexpected length: ${epochKey.length}`)
  }
  return epochKey
}

// ---- Message Encryption & Decryption (application/x-e2ee-v1) ----

export function messageAad(
  conversationId: string,
  epoch: number,
  senderDeviceId: string,
): Uint8Array<ArrayBuffer> {
  return utf8Encode(`e2ee:msg:v1:${conversationId}:${epoch}:${senderDeviceId}`)
}

async function importAesGcmKey(rawKey32: Uint8Array, usages: KeyUsage[]): Promise<CryptoKey> {
  if (rawKey32.length !== AES_KEY_BYTES) {
    throw new Error('AES-256-GCM key must be 32 bytes')
  }
  return getSubtle().importKey('raw', toBuf(rawKey32), { name: 'AES-GCM', length: 256 }, false, usages)
}

export async function encryptMessageBody(params: {
  epochKey: Uint8Array
  conversationId: string
  epoch: number
  senderDeviceId: string
  plaintext: E2eeMessagePlaintext
  nonceOverride?: Uint8Array
}): Promise<string> {
  const nonce = params.nonceOverride
    ? toBuf(params.nonceOverride)
    : randomBytes(AES_GCM_NONCE_BYTES)
  if (nonce.length !== AES_GCM_NONCE_BYTES) {
    throw new Error('Message nonce must be 12 bytes')
  }
  const aesKey = await importAesGcmKey(params.epochKey, ['encrypt'])
  const aad = messageAad(params.conversationId, params.epoch, params.senderDeviceId)
  const payloadObj: E2eeMessagePlaintext = params.plaintext.attachment
    ? { text: params.plaintext.text, attachment: params.plaintext.attachment }
    : { text: params.plaintext.text }
  const plainBytes = utf8Encode(JSON.stringify(payloadObj))
  const ct = new Uint8Array(
    await getSubtle().encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
      aesKey,
      plainBytes,
    ),
  )
  const envelope: E2eeMessageEnvelope = {
    v: 1,
    epoch: params.epoch,
    sender_device_id: params.senderDeviceId,
    nonce: encodeBase64(nonce),
    ct: encodeBase64(ct),
  }
  const wire = JSON.stringify(envelope)
  if (utf8Encode(wire).length > MAX_E2EE_MESSAGE_BYTES) {
    throw new Error('Encrypted message exceeds 32 KiB wire limit')
  }
  return wire
}

export function parseE2eeMessageEnvelope(body: string): E2eeMessageEnvelope {
  let parsed: unknown
  try {
    parsed = JSON.parse(body)
  } catch {
    throw new Error('Malformed E2EE message envelope JSON')
  }
  if (!parsed || typeof parsed !== 'object') {
    throw new Error('Invalid E2EE message envelope')
  }
  const obj = parsed as Record<string, unknown>
  if (obj.v !== 1) {
    throw new Error(`Unsupported E2EE message version: ${String(obj.v)}`)
  }
  if (typeof obj.epoch !== 'number' || !Number.isInteger(obj.epoch) || obj.epoch < 1) {
    throw new Error('Invalid E2EE epoch in message envelope')
  }
  if (typeof obj.sender_device_id !== 'string' || !UUID_REGEX.test(obj.sender_device_id)) {
    throw new Error('Invalid sender_device_id in E2EE message envelope')
  }
  if (typeof obj.nonce !== 'string' || typeof obj.ct !== 'string') {
    throw new Error('Missing nonce or ciphertext in E2EE message envelope')
  }
  return {
    v: 1,
    epoch: obj.epoch,
    sender_device_id: obj.sender_device_id,
    nonce: obj.nonce,
    ct: obj.ct,
  }
}

function isDisallowedFilenameCodePoint(cp: number): boolean {
  return (
    (cp >= 0x0000 && cp <= 0x001f) ||
    (cp >= 0x007f && cp <= 0x009f) ||
    (cp >= 0x202a && cp <= 0x202e) ||
    (cp >= 0x2066 && cp <= 0x2069) ||
    cp === 0x002f || // '/'
    cp === 0x005c // '\\'
  )
}

function sanitizeAttachmentFilename(raw: string): string {
  // Strip control characters, BiDi overrides/isolates, and path separators to prevent filename spoofing.
  let out = ''
  for (const ch of raw) {
    const cp = ch.codePointAt(0)
    out += cp !== undefined && isDisallowedFilenameCodePoint(cp) ? '_' : ch
  }
  const cleaned = out.trim().slice(0, 128)
  return cleaned || 'image'
}

function validateAttachmentDescriptor(raw: unknown): E2eeAttachmentDescriptor {
  if (!raw || typeof raw !== 'object') {
    throw new Error('Invalid encrypted attachment descriptor')
  }
  const obj = raw as Record<string, unknown>
  if (
    typeof obj.attachment_id !== 'string' ||
    !UUID_REGEX.test(obj.attachment_id) ||
    typeof obj.file_key !== 'string' ||
    typeof obj.file_nonce !== 'string' ||
    typeof obj.mime_type !== 'string' ||
    typeof obj.filename !== 'string' ||
    typeof obj.byte_size !== 'number' ||
    !Number.isInteger(obj.byte_size) ||
    obj.byte_size <= 0 ||
    obj.byte_size > MAX_IMAGE_BYTES ||
    typeof obj.plaintext_sha256 !== 'string' ||
    !/^[0-9a-f]{64}$/i.test(obj.plaintext_sha256)
  ) {
    throw new Error('Incomplete or malformed encrypted attachment descriptor')
  }
  const desc: E2eeAttachmentDescriptor = {
    attachment_id: obj.attachment_id,
    file_key: obj.file_key,
    file_nonce: obj.file_nonce,
    mime_type: obj.mime_type,
    filename: sanitizeAttachmentFilename(obj.filename),
    byte_size: obj.byte_size,
    plaintext_sha256: obj.plaintext_sha256.toLowerCase(),
  }
  if (typeof obj.ciphertext_sha256 === 'string' && /^[0-9a-f]{64}$/i.test(obj.ciphertext_sha256)) {
    desc.ciphertext_sha256 = obj.ciphertext_sha256.toLowerCase()
  }
  return desc
}

export async function decryptMessageBody(params: {
  epochKey: Uint8Array
  conversationId: string
  envelope: E2eeMessageEnvelope
}): Promise<E2eeMessagePlaintext> {
  const nonce = decodeBase64(params.envelope.nonce)
  if (nonce.length !== AES_GCM_NONCE_BYTES) {
    throw new Error('Invalid E2EE message nonce length')
  }
  const ct = decodeBase64(params.envelope.ct)
  if (ct.length < AES_GCM_TAG_BYTES) {
    throw new Error('Truncated E2EE message ciphertext')
  }
  const aesKey = await importAesGcmKey(params.epochKey, ['decrypt'])
  const aad = messageAad(
    params.conversationId,
    params.envelope.epoch,
    params.envelope.sender_device_id,
  )
  const plainBytes = new Uint8Array(
    await getSubtle().decrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
      aesKey,
      ct,
    ),
  )
  const parsed = JSON.parse(utf8Decode(plainBytes)) as Record<string, unknown>
  if (!parsed || typeof parsed !== 'object' || typeof parsed.text !== 'string') {
    throw new Error('Malformed decrypted E2EE message payload')
  }
  const result: E2eeMessagePlaintext = { text: parsed.text }
  if (parsed.attachment !== undefined && parsed.attachment !== null) {
    result.attachment = validateAttachmentDescriptor(parsed.attachment)
  }
  return result
}

// ---- Encrypted Attachment Blobs (POST /api/v1/conversations/{id}/blobs) ----

export function attachmentBlobAad(conversationId: string): Uint8Array<ArrayBuffer> {
  return utf8Encode(`e2ee:blob:v1:${conversationId}`)
}

/** Magic-byte raster sniffer matching the server's safe image whitelist (PNG/JPEG/GIF/WebP). */
export function sniffSafeImageMime(bytes: Uint8Array): string | null {
  if (bytes.length >= 8) {
    // PNG: 89 50 4E 47 0D 0A 1A 0A
    if (
      bytes[0] === 0x89 &&
      bytes[1] === 0x50 &&
      bytes[2] === 0x4e &&
      bytes[3] === 0x47 &&
      bytes[4] === 0x0d &&
      bytes[5] === 0x0a &&
      bytes[6] === 0x1a &&
      bytes[7] === 0x0a
    ) {
      return 'image/png'
    }
  }
  if (bytes.length >= 3) {
    // JPEG: FF D8 FF
    if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
      return 'image/jpeg'
    }
  }
  if (bytes.length >= 6) {
    // GIF87a / GIF89a
    if (
      bytes[0] === 0x47 &&
      bytes[1] === 0x49 &&
      bytes[2] === 0x46 &&
      bytes[3] === 0x38 &&
      (bytes[4] === 0x37 || bytes[4] === 0x39) &&
      bytes[5] === 0x61
    ) {
      return 'image/gif'
    }
  }
  if (bytes.length >= 12) {
    // RIFF....WEBP
    if (
      bytes[0] === 0x52 &&
      bytes[1] === 0x49 &&
      bytes[2] === 0x46 &&
      bytes[3] === 0x46 &&
      bytes[8] === 0x57 &&
      bytes[9] === 0x45 &&
      bytes[10] === 0x42 &&
      bytes[11] === 0x50
    ) {
      return 'image/webp'
    }
  }
  return null
}

export async function encryptAttachmentBlob(params: {
  conversationId: string
  plaintextBytes: Uint8Array
  filename: string
  fileKeyOverride?: Uint8Array
  fileNonceOverride?: Uint8Array
}): Promise<{
  ciphertext: Uint8Array<ArrayBuffer>
  fileKeyB64: string
  fileNonceB64: string
  mimeType: string
  plaintextSha256: string
  ciphertextSha256: string
}> {
  const mimeType = sniffSafeImageMime(params.plaintextBytes)
  if (!mimeType) {
    throw new Error('Only PNG, JPEG, GIF, and WebP images can be encrypted and sent')
  }
  const fileKey = params.fileKeyOverride ? toBuf(params.fileKeyOverride) : randomBytes(AES_KEY_BYTES)
  const fileNonce = params.fileNonceOverride
    ? toBuf(params.fileNonceOverride)
    : randomBytes(AES_GCM_NONCE_BYTES)
  const plaintextSha256 = await sha256Hex(params.plaintextBytes)
  const aesKey = await importAesGcmKey(fileKey, ['encrypt'])
  const ciphertext = new Uint8Array(
    await getSubtle().encrypt(
      {
        name: 'AES-GCM',
        iv: fileNonce,
        additionalData: attachmentBlobAad(params.conversationId),
        tagLength: 128,
      },
      aesKey,
      toBuf(params.plaintextBytes),
    ),
  )
  const ciphertextSha256 = await sha256Hex(ciphertext)
  return {
    ciphertext,
    fileKeyB64: encodeBase64(fileKey),
    fileNonceB64: encodeBase64(fileNonce),
    mimeType,
    plaintextSha256,
    ciphertextSha256,
  }
}

export async function decryptAttachmentBlob(params: {
  conversationId: string
  ciphertext: Uint8Array
  descriptor: E2eeAttachmentDescriptor
  expectedCiphertextSha256?: string | null
}): Promise<{ plaintext: Uint8Array<ArrayBuffer>; mimeType: string }> {
  const authCtHash = params.descriptor.ciphertext_sha256?.toLowerCase() ?? null
  const headerCtHash = params.expectedCiphertextSha256?.toLowerCase() ?? null
  if (authCtHash || headerCtHash) {
    const actualCtHash = await sha256Hex(params.ciphertext)
    if (authCtHash && actualCtHash !== authCtHash) {
      throw new Error('Encrypted attachment ciphertext SHA-256 mismatch')
    }
    if (headerCtHash && actualCtHash !== headerCtHash) {
      throw new Error('Encrypted attachment ciphertext SHA-256 mismatch')
    }
  }
  const fileKey = decodeBase64(params.descriptor.file_key)
  const fileNonce = decodeBase64(params.descriptor.file_nonce)
  if (fileKey.length !== AES_KEY_BYTES || fileNonce.length !== AES_GCM_NONCE_BYTES) {
    throw new Error('Invalid encrypted attachment key or nonce length')
  }
  const aesKey = await importAesGcmKey(fileKey, ['decrypt'])
  const plaintext = new Uint8Array(
    await getSubtle().decrypt(
      {
        name: 'AES-GCM',
        iv: fileNonce,
        additionalData: attachmentBlobAad(params.conversationId),
        tagLength: 128,
      },
      aesKey,
      toBuf(params.ciphertext),
    ),
  )
  if (plaintext.length !== params.descriptor.byte_size) {
    throw new Error('Decrypted attachment size mismatch')
  }
  const actualPlainHash = await sha256Hex(plaintext)
  if (actualPlainHash !== params.descriptor.plaintext_sha256.toLowerCase()) {
    throw new Error('Decrypted attachment plaintext SHA-256 mismatch')
  }
  const sniffedMime = sniffSafeImageMime(plaintext)
  if (!sniffedMime) {
    throw new Error('Decrypted attachment is not a supported raster image (PNG/JPEG/GIF/WebP)')
  }
  return { plaintext, mimeType: sniffedMime }
}

// ---- Recovery Key Backup Encryption (HKDF-SHA256 + AES-256-GCM) ----

export function backupKeySalt(userId: string): Uint8Array<ArrayBuffer> {
  return utf8Encode(`messenger:backup:v1:${userId}`)
}

const BACKUP_KEY_INFO = utf8Encode('messenger:backup:key:v1')

export function backupAad(userId: string): Uint8Array<ArrayBuffer> {
  return utf8Encode(`e2ee:backup:v1:${userId}`)
}

export async function deriveBackupKey(
  recoveryKeyRaw32: Uint8Array,
  userId: string,
): Promise<CryptoKey> {
  if (recoveryKeyRaw32.length !== 32) {
    throw new Error('Recovery key must be 32 bytes')
  }
  return deriveAesKeyFromHkdf(
    recoveryKeyRaw32,
    backupKeySalt(userId),
    BACKUP_KEY_INFO,
    ['encrypt', 'decrypt'],
  )
}

export async function encryptKeyBackup(params: {
  backupKey: CryptoKey
  userId: string
  payload: KeyBackupPayloadV1
  nonceOverride?: Uint8Array
}): Promise<{ nonce: string; ciphertext: string }> {
  const nonce = params.nonceOverride
    ? toBuf(params.nonceOverride)
    : randomBytes(AES_GCM_NONCE_BYTES)
  if (nonce.length !== AES_GCM_NONCE_BYTES) {
    throw new Error('Backup nonce must be 12 bytes')
  }
  const plainBytes = utf8Encode(JSON.stringify(params.payload))
  const ct = new Uint8Array(
    await getSubtle().encrypt(
      {
        name: 'AES-GCM',
        iv: nonce,
        additionalData: backupAad(params.userId),
        tagLength: 128,
      },
      params.backupKey,
      plainBytes,
    ),
  )
  return {
    nonce: encodeBase64(nonce),
    ciphertext: encodeBase64(ct),
  }
}

export async function decryptKeyBackup(params: {
  backupKey: CryptoKey
  userId: string
  nonceB64: string
  ciphertextB64: string
}): Promise<KeyBackupPayloadV1> {
  const nonce = decodeBase64(params.nonceB64)
  if (nonce.length !== AES_GCM_NONCE_BYTES) {
    throw new Error('Invalid backup nonce length')
  }
  const ct = decodeBase64(params.ciphertextB64)
  const plainBytes = new Uint8Array(
    await getSubtle().decrypt(
      {
        name: 'AES-GCM',
        iv: nonce,
        additionalData: backupAad(params.userId),
        tagLength: 128,
      },
      params.backupKey,
      ct,
    ),
  )
  const parsed = JSON.parse(utf8Decode(plainBytes)) as Partial<KeyBackupPayloadV1>
  if (
    !parsed ||
    parsed.v !== 1 ||
    parsed.user_id !== params.userId ||
    typeof parsed.root_id_priv_d !== 'string' ||
    typeof parsed.root_id_pub !== 'string' ||
    !parsed.epochs ||
    typeof parsed.epochs !== 'object'
  ) {
    throw new Error('Invalid or corrupted Recovery Key backup payload')
  }
  const strictConversationsUpdatedAt: Record<string, string> = {}
  if (
    parsed.strict_conversations_updated_at &&
    typeof parsed.strict_conversations_updated_at === 'object'
  ) {
    for (const [convId, ts] of Object.entries(parsed.strict_conversations_updated_at)) {
      if (typeof ts === 'string') {
        strictConversationsUpdatedAt[convId] = ts
      }
    }
  }
  const result: KeyBackupPayloadV1 = {
    v: 1,
    user_id: parsed.user_id,
    root_id_priv_d: parsed.root_id_priv_d,
    root_id_pub: parsed.root_id_pub,
    epochs: parsed.epochs,
    pinned_identities: parsed.pinned_identities ?? {},
    strict_verified_only: Boolean(parsed.strict_verified_only),
    strict_conversations: parsed.strict_conversations ?? {},
  }
  if (typeof parsed.strict_updated_at === 'string') {
    result.strict_updated_at = parsed.strict_updated_at
  }
  if (Object.keys(strictConversationsUpdatedAt).length > 0) {
    result.strict_conversations_updated_at = strictConversationsUpdatedAt
  }
  return result
}

// ---- Safety Numbers (12x5 digits) & Direct Public-Key QR Payloads ----

const SAFETY_PREFIX = utf8Encode('messenger:safety:v1:')

/**
 * Computes a deterministic 60-digit (12 groups of 5) Safety Number from two users'
 * uncompressed 65-byte P-256 Root Identity public keys:
 * `H0 = SHA-256("messenger:safety:v1:" || min(pubA, pubB) || max(pubA, pubB))`,
 * `H1 = SHA-256(H0)`, then 12 big-endian uint32 slices mod 100000.
 */
export async function computeSafetyNumber(
  pubAB64: string,
  pubBB64: string,
): Promise<string> {
  const a = decodeBase64(pubAB64)
  const b = decodeBase64(pubBB64)
  if (a.length !== P256_PUBKEY_BYTES || a[0] !== 0x04) {
    throw new Error('Invalid P-256 public key A')
  }
  if (b.length !== P256_PUBKEY_BYTES || b[0] !== 0x04) {
    throw new Error('Invalid P-256 public key B')
  }
  const [first, second] = compareBytesLex(a, b) <= 0 ? [a, b] : [b, a]
  const input = new Uint8Array(SAFETY_PREFIX.length + first.length + second.length)
  input.set(SAFETY_PREFIX, 0)
  input.set(first, SAFETY_PREFIX.length)
  input.set(second, SAFETY_PREFIX.length + first.length)

  const h0 = await sha256Bytes(input)
  const h1 = await sha256Bytes(h0)
  const combined = new Uint8Array(64)
  combined.set(h0, 0)
  combined.set(h1, 32)
  const view = new DataView(combined.buffer, combined.byteOffset, combined.byteLength)

  const groups: string[] = []
  for (let i = 0; i < 12; i += 1) {
    const val = view.getUint32(i * 4, false) % 100_000
    groups.push(val.toString().padStart(5, '0'))
  }
  return groups.join(' ')
}

export function formatQrIdentityPayload(userId: string, identityPubB64: string): string {
  return `messenger:id:v1:${userId}:${identityPubB64}`
}

export interface ParsedQrIdentity {
  userId: string
  identityPub: string
}

export async function parseQrIdentityPayload(raw: string): Promise<ParsedQrIdentity> {
  const trimmed = raw.trim()
  const prefix = 'messenger:id:v1:'
  if (!trimmed.startsWith(prefix)) {
    throw new Error('Not a valid Messenger E2EE identity QR payload')
  }
  const rest = trimmed.slice(prefix.length)
  const colonIdx = rest.indexOf(':')
  if (colonIdx <= 0) {
    throw new Error('Malformed Messenger E2EE identity QR payload')
  }
  const userId = rest.slice(0, colonIdx)
  const identityPub = rest.slice(colonIdx + 1)
  if (!UUID_REGEX.test(userId)) {
    throw new Error('Invalid user ID in Messenger E2EE QR payload')
  }
  // Cryptographically validate the point lies on NIST P-256 via WebCrypto importKey!
  await importP256PublicKey(identityPub, 'ECDSA')
  return { userId: userId.toLowerCase(), identityPub }
}
