import type { DecryptedMessageInfo } from './e2ee/types.ts'

export interface User {
  id: string
  username: string
  created_at: string
}

export interface AuthResponse {
  user: User
  token?: string
}

export interface SessionInfo {
  id: string
  user_agent?: string | null
  created_at: string
  last_seen_at: string
  expires_at?: string | null
  is_current: boolean
}

export interface SessionsListResponse {
  sessions: SessionInfo[]
}

export interface RevokeSessionResponse {
  revoked_current: boolean
}

export interface LogoutAllResponse {
  revoked_sessions: number
}

export interface ChangePasswordResponse {
  revoked_sessions: number
  session_rotated: boolean
  token?: string
}

export type ConversationKind = 'direct' | 'group'

export interface Conversation {
  id: string
  kind: ConversationKind
  name?: string | null
  creator_id?: string | null
  direct_key: string | null
  members: string[]
  last_seq: number
  created_at: string
  share_history_with_new_members?: boolean
  current_e2ee_epoch?: number
  last_read_seq?: number
  unread_count?: number
  last_message?: Message | null
}

export interface ReadCursor {
  conversation_id: string
  user_id: string
  last_read_seq: number
}

export interface AttachmentMeta {
  id: string
  conversation_id: string
  uploader_id: string
  content_type: string
  filename: string
  byte_size: number
  sha256: string
  created_at: string
}

export interface Message {
  id: string
  conversation_id: string
  seq: number
  sender_id: string
  recipient_id: string | null
  content_type: string
  body: string
  attachment?: AttachmentMeta | null
  created_at: string
  delivered_at: string | null
}

/** UI representation combining persisted messages with optimistic in-flight sends. */
export interface UiMessage extends Message {
  client_msg_id?: string
  local_status?: 'sending' | 'failed'
  local_error?: string
  /** Decrypted plaintext / attachment view when `content_type === 'application/x-e2ee-v1'`. */
  e2ee?: DecryptedMessageInfo
}

export type RegistrationMode = 'open' | 'invite_only' | 'disabled'

export interface HealthResponse {
  status: 'ok' | 'degraded'
  postgres: string
  custom_db_file_bytes: number | null
  online_users: number
  tls?: boolean
  encryption_at_rest?: boolean
  registration_mode?: RegistrationMode
}

export interface MessagesListResponse {
  messages: Message[]
  has_more: boolean
}

export interface DiscrepancyEvent {
  timestamp: string
  operation: string
  kind: 'write_error' | 'read_error' | 'read_mismatch'
  key_or_id: string
  details: string
  postgres_value?: unknown
  custom_db_value?: unknown
}

export interface ValidationStats {
  writes_attempted: number
  writes_succeeded: number
  write_errors: number
  reads_checked: number
  reads_matched: number
  read_mismatches: number
  read_errors: number
  avg_postgres_write_ms: number
  avg_custom_db_write_ms: number
  avg_postgres_read_ms: number
  avg_custom_db_read_ms: number
  custom_db_file_bytes: number | null
  custom_db_live_bytes?: number
  custom_db_dead_bytes?: number
  custom_db_live_keys?: number
  custom_db_recovered_bytes?: number
  custom_db_compactions?: number
  mirror_mode?: 'sync' | 'async' | 'write_only' | 'disabled'
  custom_db_queue_depth?: number
  recent_discrepancies: DiscrepancyEvent[]
}

export interface AuditDiscrepancy {
  entity_type: string
  entity_id: string
  issue: string
  postgres_value?: unknown
  custom_db_value?: unknown
}

export interface AuditReport {
  checked_at: string
  in_sync: boolean
  users_checked: number
  sessions_checked: number
  conversations_checked: number
  messages_checked: number
  attachments_checked?: number
  discrepancies: AuditDiscrepancy[]
}

export type ServerWsMessage =
  | { type: 'connected'; user: User }
  | { type: 'message_ack'; client_msg_id?: string; message: Message }
  | { type: 'message'; message: Message }
  | {
      type: 'delivered'
      message_id: string
      conversation_id: string
      delivered_at: string
    }
  | {
      type: 'read_updated'
      conversation_id: string
      user_id: string
      last_read_seq: number
    }
  | { type: 'conversation_updated'; conversation: Conversation }
  | { type: 'conversation_removed'; conversation_id: string }
  | {
      type: 'epoch_rotated'
      conversation_id: string
      epoch: number
      sender_device_id: string
    }
  | {
      type: 'e2ee_identity_changed'
      user_id: string
      identity_pub: string
    }
  | {
      type: 'e2ee_device_changed'
      user_id: string
      device_id: string
      action: string
    }
  | { type: 'pong' }
  | {
      type: 'error'
      client_msg_id?: string
      code: string
      message: string
    }

export type SocketStatus = 'disconnected' | 'connecting' | 'connected' | 'reconnecting'
