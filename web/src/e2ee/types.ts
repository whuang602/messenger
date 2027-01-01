export const E2EE_MESSAGE_CONTENT_TYPE = 'application/x-e2ee-v1'
export const MAX_E2EE_MESSAGE_BYTES = 32 * 1024
export const MAX_E2EE_PLAINTEXT_BYTES = 16 * 1024
export const MAX_IMAGE_BYTES = 10 * 1024 * 1024
export const MAX_ENCRYPTED_BLOB_BYTES = MAX_IMAGE_BYTES + 16
export const E2EE_ROTATION_MAX_MESSAGES = 500
export const E2EE_ROTATION_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000

// ---- Backend REST API Payloads ----

export interface UserIdentity {
  user_id: string
  identity_pub: string
  created_at: string
  updated_at: string
}

export interface E2eeIdentityResponse extends UserIdentity {
  revoked_devices_count?: number
  backup_cleared?: boolean
}

export interface UserDevice {
  device_id: string
  user_id: string
  label: string
  sign_pub: string
  dh_pub: string
  root_signature: string
  created_at: string
  revoked_at?: string | null
}

export interface UserE2eeBundle {
  user_id: string
  identity?: UserIdentity | null
  devices: UserDevice[]
}

export interface E2eeBundlesResponse {
  bundles: UserE2eeBundle[]
}

export interface E2eeDevicesResponse {
  devices: UserDevice[]
}

export interface RegisterDeviceRequest {
  device_id: string
  label: string
  sign_pub: string
  dh_pub: string
  root_signature: string
}

export interface NewEpochEnvelopeInput {
  target_device_id: string
  ephemeral_pub: string
  wrapped_key: string
  signature: string
}

export interface HistoricalEnvelopeInput extends NewEpochEnvelopeInput {
  epoch: number
}

export interface CreateEpochRequest {
  expected_current_epoch: number
  sender_device_id: string
  envelopes: NewEpochEnvelopeInput[]
  historical_envelopes?: HistoricalEnvelopeInput[]
}

export interface EpochRotationResponse {
  conversation_id: string
  epoch: number
  envelopes_created: number
}

export interface BackfillEnvelopesRequest {
  sender_device_id: string
  envelopes: HistoricalEnvelopeInput[]
}

export interface EnvelopesBackfillResponse {
  conversation_id: string
  envelopes_created: number
}

export interface ConversationKeyEnvelope {
  conversation_id: string
  epoch: number
  target_device_id: string
  sender_device_id: string
  ephemeral_pub: string
  wrapped_key: string
  signature: string
  created_at: string
}

export interface EnvelopesListResponse {
  conversation_id: string
  device_id: string
  envelopes: ConversationKeyEnvelope[]
  has_more?: boolean
}

export interface PutBackupRequest {
  expected_version: number
  nonce: string
  ciphertext: string
}

export interface UserKeyBackupMeta {
  user_id: string
  version: number
  nonce: string
  byte_size: number
  sha256: string
  updated_at: string
}

export interface E2eeBackupResponse extends UserKeyBackupMeta {
  ciphertext: string
}

export interface E2eeBackupDeleteResponse {
  deleted: boolean
}

// ---- Wire Formats (Interoperable WebCrypto TS <-> Rust CLI) ----

export interface E2eeMessageEnvelope {
  v: 1
  epoch: number
  sender_device_id: string
  nonce: string
  ct: string
}

export interface E2eeAttachmentDescriptor {
  attachment_id: string
  file_key: string
  file_nonce: string
  mime_type: string
  filename: string
  byte_size: number
  plaintext_sha256: string
  ciphertext_sha256?: string
}

export interface E2eeMessagePlaintext {
  text: string
  attachment?: E2eeAttachmentDescriptor
}

// ---- Local Trust, Backup & UI State ----

export type IdentityTrustLevel = 'tofu' | 'verified'

export interface PinnedIdentityMismatchAlarm {
  qr_identity_pub: string
  detected_at: string
}

export interface PinnedIdentity {
  identity_pub: string
  trust: IdentityTrustLevel
  pinned_at: string
  verified_at?: string | null
  /** Persisted when an in-person QR scan disagrees with the pinned/server identity key. */
  mismatch_alarm?: PinnedIdentityMismatchAlarm | null
  /**
   * Bounded list of previously accepted Root Identity public keys for this contact,
   * retained solely to authenticate historical `sender_device_id`s on old messages
   * after an intentional contact identity reset (never used for sending or new epochs).
   */
  previous_identity_pubs?: string[]
}

export interface KeyBackupPayloadV1 {
  v: 1
  user_id: string
  root_id_priv_d: string
  root_id_pub: string
  epochs: Record<string, Record<string, string>>
  pinned_identities: Record<string, PinnedIdentity>
  strict_verified_only: boolean
  strict_updated_at?: string
  strict_conversations: Record<string, boolean>
  strict_conversations_updated_at?: Record<string, string>
}

export interface EpochLocalMeta {
  key_b64: string
  created_at_ms: number
  messages_sent: number
  /** Device IDs known to be covered when this client created this epoch. */
  covered_device_ids?: string[]
  /** Member IDs known when this client created this epoch. */
  covered_member_ids?: string[]
}

export type E2eeBootstrapStatus =
  | 'loading'
  | 'unsupported'
  | 'error'
  | 'uninitialized'
  | 'needs_recovery'
  | 'device_revoked'
  | 'ready'

export type ContactVerificationStatus =
  | 'verified'
  | 'tofu'
  | 'uninitialized'
  | 'key_changed'
  | 'downgrade_blocked'

export interface VerifiedContactState {
  userId: string
  status: ContactVerificationStatus
  pinnedIdentityPub: string | null
  serverIdentityPub: string | null
  /** Present when a scanned QR code disagreed with the pinned/server identity key. */
  qrMismatchIdentityPub?: string | null
  /** Safety Number computed against `qrMismatchIdentityPub` when a QR mismatch alarm is active. */
  qrMismatchSafetyNumber?: string | null
  verifiedDevices: UserDevice[]
  rejectedDeviceCount: number
  safetyNumber: string | null
}

export type ConversationSecurityKind =
  | 'e2ee_not_ready'
  | 'verified'
  | 'encrypted'
  | 'unencrypted_peers'
  | 'key_changed'
  | 'downgrade_blocked'
  | 'unverified_strict_blocked'

export interface ConversationSecurityState {
  kind: ConversationSecurityKind
  currentEpoch: number
  strictMode: boolean
  missingE2eeUserIds: string[]
  changedUserIds: string[]
  downgradedUserIds: string[]
  unverifiedUserIds: string[]
  contacts: Record<string, VerifiedContactState>
}

export interface DecryptedMessageInfo {
  status: 'decrypted' | 'failed'
  epoch: number
  senderDeviceId: string
  text: string
  attachment?: E2eeAttachmentDescriptor
  error?: string
  senderVerified: boolean
}
