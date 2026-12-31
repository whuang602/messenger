import type {
  BackfillEnvelopesRequest,
  CreateEpochRequest,
  E2eeBackupDeleteResponse,
  E2eeBackupResponse,
  E2eeBundlesResponse,
  E2eeDevicesResponse,
  E2eeIdentityResponse,
  EnvelopesBackfillResponse,
  EnvelopesListResponse,
  EpochRotationResponse,
  PutBackupRequest,
  RegisterDeviceRequest,
  UserDevice,
  UserE2eeBundle,
  UserKeyBackupMeta,
} from './e2ee/types.ts'
import type {
  AttachmentMeta,
  AuditReport,
  AuthResponse,
  ChangePasswordResponse,
  Conversation,
  HealthResponse,
  LogoutAllResponse,
  Message,
  MessagesListResponse,
  ReadCursor,
  RevokeSessionResponse,
  SessionInfo,
  SessionsListResponse,
  User,
  ValidationStats,
} from './types.ts'

export class ApiClientError extends Error {
  readonly status: number
  readonly code: string

  constructor(status: number, code: string, message: string) {
    super(message)
    this.name = 'ApiClientError'
    this.status = status
    this.code = code
  }
}

/** True for errors raised because a request's `AbortSignal` fired. */
export function isAbortError(err: unknown): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    'name' in err &&
    (err as { name?: unknown }).name === 'AbortError'
  )
}

export type BaseUrlValidation = { ok: true; url: string } | { ok: false; error: string }

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1'])

/**
 * Validates a user-supplied server base URL.
 *
 * - `""` (blank) means same-origin and is always allowed.
 * - Otherwise it must be an absolute `http:`/`https:` URL with no credentials, query or fragment.
 * - Plain `http:` is rejected from an `https:` page (mixed content) unless it targets loopback.
 *
 * On success returns the canonical `origin + pathname` with trailing slashes removed.
 */
export function validateBaseUrl(raw: string): BaseUrlValidation {
  const trimmed = (raw ?? '').trim()
  if (!trimmed) return { ok: true, url: '' }

  let u: URL
  try {
    u = new URL(trimmed)
  } catch {
    return {
      ok: false,
      error: 'Enter a full URL including http:// or https:// (for example http://localhost:8080).',
    }
  }

  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    return { ok: false, error: 'Server URL must start with http:// or https://.' }
  }
  if (u.username || u.password) {
    return { ok: false, error: 'Server URL must not contain a username or password.' }
  }
  if (u.search || u.hash) {
    return { ok: false, error: 'Server URL must not contain a query string (?) or fragment (#).' }
  }
  if (
    u.protocol === 'http:' &&
    typeof window !== 'undefined' &&
    window.location?.protocol === 'https:' &&
    !LOOPBACK_HOSTS.has(u.hostname)
  ) {
    return {
      ok: false,
      error: 'This page is served over HTTPS, so the server URL must use https:// (except localhost).',
    }
  }

  return { ok: true, url: `${u.origin}${u.pathname.replace(/\/+$/, '')}` }
}

/** Returns the canonical base URL, or `""` (same-origin) when the input is blank or invalid. */
export function normalizeBaseUrl(raw: string): string {
  const result = validateBaseUrl(raw)
  return result.ok ? result.url : ''
}

/** Builds the `/ws` URL using a single-use ticket. Throws when the base URL is invalid. */
export function buildWsUrl(baseUrl: string, ticket: string): string {
  const result = validateBaseUrl(baseUrl)
  if (!result.ok) {
    throw new Error(`Invalid server URL: ${result.error}`)
  }
  const encodedTicket = encodeURIComponent(ticket)
  if (!result.url) {
    if (typeof window === 'undefined' || !window.location) {
      throw new Error('A server URL is required outside a browser context.')
    }
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    return `${proto}//${window.location.host}/ws?ticket=${encodedTicket}`
  }
  const wsBase = result.url.replace(/^http:\/\//i, 'ws://').replace(/^https:\/\//i, 'wss://')
  return `${wsBase}/ws?ticket=${encodedTicket}`
}

interface RequestOptions {
  method?: string
  token?: string | null
  body?: unknown
  headers?: Record<string, string>
  signal?: AbortSignal
}

export interface SessionRequestOptions {
  token?: string | null
  signal?: AbortSignal
}

interface RawResponse {
  status: number
  ok: boolean
  parsed: unknown
}

function sanitizeConversation(conv: Conversation): Conversation {
  if (conv && conv.last_message && typeof conv.last_message === 'object') {
    stripClientOnlyMessageFields(conv.last_message as unknown as Record<string, unknown>)
  }
  return conv
}

export class MessengerApi {
  private readonly baseUrl: string

  constructor(baseUrl: string) {
    this.baseUrl = normalizeBaseUrl(baseUrl)
  }

  /**
   * True when requests target the page's own origin (default `""` or an explicit URL with the
   * same origin as `window.location.origin`), where HttpOnly `SameSite=Strict` cookies carry the
   * session so raw tokens never enter JavaScript.
   */
  usesCookieAuth(): boolean {
    if (!this.baseUrl) return true
    if (typeof window === 'undefined' || !window.location?.origin) return false
    try {
      return new URL(this.baseUrl).origin === window.location.origin
    } catch {
      return false
    }
  }

  private cookieModeHeaders(): Record<string, string> | undefined {
    return this.usesCookieAuth() ? { 'X-Auth-Mode': 'cookie' } : undefined
  }

  private async send(path: string, options: RequestOptions = {}): Promise<RawResponse> {
    const headers: Record<string, string> = { ...(options.headers ?? {}) }
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json'
    }
    if (options.token) {
      headers.Authorization = `Bearer ${options.token}`
    }

    let response: Response
    try {
      response = await fetch(`${this.baseUrl}${path}`, {
        method: options.method ?? 'GET',
        headers,
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
        credentials: this.usesCookieAuth() ? 'include' : 'omit',
        signal: options.signal,
      })
    } catch (err) {
      // Let cancellations propagate unchanged so callers can tell them apart from outages.
      if (options.signal?.aborted || isAbortError(err)) throw err
      throw new ApiClientError(
        0,
        'network_error',
        'Could not reach the server. Verify the server URL and that messenger-server is running.',
      )
    }

    if (response.status === 204) {
      return { status: 204, ok: true, parsed: undefined }
    }

    const text = await response.text()
    let parsed: unknown = null
    if (text) {
      try {
        parsed = JSON.parse(text)
      } catch {
        parsed = null
      }
    }
    return { status: response.status, ok: response.ok, parsed }
  }

  private static toError(raw: RawResponse): ApiClientError {
    const errObj = raw.parsed as { error?: { code?: string; message?: string } } | null
    const code = errObj?.error?.code ?? 'http_error'
    const message = errObj?.error?.message ?? `Request failed with HTTP ${raw.status}`
    return new ApiClientError(raw.status, code, message)
  }

  private async request<T>(path: string, options: RequestOptions = {}): Promise<T> {
    const raw = await this.send(path, options)
    if (!raw.ok) throw MessengerApi.toError(raw)
    return raw.parsed as T
  }

  /** Server health. A `503` carrying a `{ status: 'degraded' }` body is returned, not thrown. */
  async health(signal?: AbortSignal): Promise<HealthResponse> {
    const raw = await this.send('/health', { signal })
    if (raw.ok) return raw.parsed as HealthResponse
    const body = raw.parsed as Partial<HealthResponse> | null
    if (raw.status === 503 && body && typeof body === 'object' && body.status === 'degraded') {
      return body as HealthResponse
    }
    throw MessengerApi.toError(raw)
  }

  async register(
    username: string,
    password: string,
    inviteCode?: string,
    signal?: AbortSignal,
  ): Promise<AuthResponse> {
    const trimmedInvite = inviteCode?.trim()
    const body: { username: string; password: string; invite_code?: string } = {
      username,
      password,
    }
    if (trimmedInvite) {
      body.invite_code = trimmedInvite
    }
    return this.request<AuthResponse>('/api/v1/users/register', {
      method: 'POST',
      headers: this.cookieModeHeaders(),
      body,
      signal,
    })
  }

  async login(
    username: string,
    password: string,
    signal?: AbortSignal,
  ): Promise<AuthResponse> {
    return this.request<AuthResponse>('/api/v1/auth/login', {
      method: 'POST',
      headers: this.cookieModeHeaders(),
      body: { username, password },
      signal,
    })
  }

  async logout(token?: string | null, signal?: AbortSignal): Promise<void> {
    await this.request<void>('/api/v1/auth/logout', {
      method: 'POST',
      token,
      signal,
    })
  }

  async listSessions(opts?: SessionRequestOptions): Promise<SessionInfo[]> {
    const res = await this.request<SessionsListResponse>('/api/v1/sessions', {
      token: opts?.token,
      signal: opts?.signal,
    })
    return res.sessions
  }

  async revokeSession(
    sessionId: string,
    opts?: SessionRequestOptions,
  ): Promise<RevokeSessionResponse> {
    const res = await this.request<RevokeSessionResponse | undefined>(
      `/api/v1/sessions/${encodeURIComponent(sessionId)}`,
      {
        method: 'DELETE',
        token: opts?.token,
        signal: opts?.signal,
      },
    )
    return { revoked_current: Boolean(res?.revoked_current) }
  }

  async logoutAll(
    keepCurrent = false,
    opts?: SessionRequestOptions,
  ): Promise<LogoutAllResponse> {
    return this.request<LogoutAllResponse>('/api/v1/auth/logout-all', {
      method: 'POST',
      token: opts?.token,
      body: { keep_current: keepCurrent },
      signal: opts?.signal,
    })
  }

  async changePassword(
    currentPassword: string,
    newPassword: string,
    keepCurrentSession = true,
    opts?: SessionRequestOptions,
  ): Promise<ChangePasswordResponse> {
    return this.request<ChangePasswordResponse>('/api/v1/auth/change-password', {
      method: 'POST',
      token: opts?.token,
      headers: this.cookieModeHeaders(),
      body: {
        current_password: currentPassword,
        new_password: newPassword,
        keep_current_session: keepCurrentSession,
      },
      signal: opts?.signal,
    })
  }

  async createWsTicket(
    token?: string | null,
    signal?: AbortSignal,
  ): Promise<{ ticket: string; expires_in_seconds: number }> {
    return this.request<{ ticket: string; expires_in_seconds: number }>('/api/v1/auth/ws-ticket', {
      method: 'POST',
      token,
      signal,
    })
  }

  async getMe(token?: string | null, signal?: AbortSignal): Promise<User> {
    return this.request<User>('/api/v1/users/me', { token, signal })
  }

  async listUsers(token?: string | null, signal?: AbortSignal): Promise<User[]> {
    const res = await this.request<{ users: User[] }>('/api/v1/users', { token, signal })
    return res.users
  }

  async listConversations(token?: string | null, signal?: AbortSignal): Promise<Conversation[]> {
    const res = await this.request<{ conversations: Conversation[] }>(
      '/api/v1/conversations',
      { token, signal },
    )
    for (const conv of res.conversations) {
      sanitizeConversation(conv)
    }
    return res.conversations
  }

  async createDirectConversation(
    token: string | null | undefined,
    peer: { peer_user_id?: string; peer_username?: string },
    signal?: AbortSignal,
  ): Promise<Conversation> {
    const conv = await this.request<Conversation>('/api/v1/conversations/direct', {
      method: 'POST',
      token,
      body: peer,
      signal,
    })
    return sanitizeConversation(conv)
  }

  async createGroupConversation(
    token: string | null | undefined,
    payload: {
      name: string
      member_ids?: string[]
      member_usernames?: string[]
      share_history_with_new_members?: boolean
    },
    signal?: AbortSignal,
  ): Promise<Conversation> {
    const conv = await this.request<Conversation>('/api/v1/conversations/group', {
      method: 'POST',
      token,
      body: payload,
      signal,
    })
    return sanitizeConversation(conv)
  }

  async updateGroup(
    token: string | null | undefined,
    conversationId: string,
    patch: { name?: string; share_history_with_new_members?: boolean },
    signal?: AbortSignal,
  ): Promise<Conversation> {
    const conv = await this.request<Conversation>(
      `/api/v1/conversations/${encodeURIComponent(conversationId)}`,
      {
        method: 'PATCH',
        token,
        body: patch,
        signal,
      },
    )
    return sanitizeConversation(conv)
  }

  async addGroupMember(
    token: string | null | undefined,
    conversationId: string,
    member: { user_id?: string; username?: string },
    signal?: AbortSignal,
  ): Promise<Conversation> {
    const conv = await this.request<Conversation>(
      `/api/v1/conversations/${encodeURIComponent(conversationId)}/members`,
      {
        method: 'POST',
        token,
        body: member,
        signal,
      },
    )
    return sanitizeConversation(conv)
  }

  async removeGroupMember(
    token: string | null | undefined,
    conversationId: string,
    userId: string,
    signal?: AbortSignal,
  ): Promise<Conversation> {
    const conv = await this.request<Conversation>(
      `/api/v1/conversations/${encodeURIComponent(conversationId)}/members/${encodeURIComponent(userId)}`,
      {
        method: 'DELETE',
        token,
        signal,
      },
    )
    return sanitizeConversation(conv)
  }

  /**
   * Lists one page of messages. Supply at most one cursor: `beforeSeq` pages backwards
   * (newest first window), `afterSeq` pages forwards. Supplying both throws (the server rejects it).
   */
  async listMessages(
    token: string | null | undefined,
    conversationId: string,
    opts: { afterSeq?: number; beforeSeq?: number; limit?: number } = {},
    signal?: AbortSignal,
  ): Promise<MessagesListResponse> {
    if (opts.beforeSeq !== undefined && opts.afterSeq !== undefined) {
      throw new Error('listMessages: pass either beforeSeq or afterSeq, not both.')
    }
    const params = new URLSearchParams()
    if (opts.beforeSeq !== undefined) {
      params.set('before_seq', String(opts.beforeSeq))
    }
    if (opts.afterSeq !== undefined) {
      params.set('after_seq', String(opts.afterSeq))
    }
    if (opts.limit !== undefined) {
      params.set('limit', String(opts.limit))
    }
    const qs = params.toString()
    const res = await this.request<MessagesListResponse>(
      `/api/v1/conversations/${encodeURIComponent(conversationId)}/messages${qs ? `?${qs}` : ''}`,
      { token, signal },
    )
    for (const msg of res.messages) {
      stripClientOnlyMessageFields(msg as unknown as Record<string, unknown>)
    }
    return res
  }

  async sendMessageHttp(
    token: string | null | undefined,
    payload: {
      recipient_id?: string
      conversation_id?: string
      body: string
      content_type?: string
      client_msg_id?: string
      attachment_id?: string
    },
    signal?: AbortSignal,
  ): Promise<Message> {
    const msg = await this.request<Message>('/api/v1/messages', {
      method: 'POST',
      token,
      body: payload,
      signal,
    })
    stripClientOnlyMessageFields(msg as unknown as Record<string, unknown>)
    return msg
  }

  private async fetchRaw(
    path: string,
    init: { method: string; headers: Record<string, string>; body?: BodyInit; signal?: AbortSignal },
    networkFallback: string,
  ): Promise<Response> {
    try {
      return await fetch(`${this.baseUrl}${path}`, {
        method: init.method,
        headers: init.headers,
        body: init.body,
        credentials: this.usesCookieAuth() ? 'include' : 'omit',
        signal: init.signal,
      })
    } catch (err) {
      if (init.signal?.aborted || isAbortError(err)) throw err
      throw new ApiClientError(
        0,
        'network_error',
        err instanceof Error ? err.message : networkFallback,
      )
    }
  }

  /**
   * Uploads raw, unmodified image bytes (`File`/`Blob`) directly to the server
   * without canvas re-encoding so the image is stored byte-for-byte.
   */
  async uploadImage(
    token: string | null | undefined,
    conversationId: string,
    file: File,
    signal?: AbortSignal,
  ): Promise<AttachmentMeta> {
    const headers: Record<string, string> = {
      'Content-Type': file.type || 'application/octet-stream',
    }
    if (token) {
      headers.Authorization = `Bearer ${token}`
    }
    const safeAsciiName = file.name.replace(/[^\x20-\x7E]/g, '_')
    if (safeAsciiName) {
      headers['X-Filename'] = safeAsciiName
    }

    const resp = await this.fetchRaw(
      `/api/v1/conversations/${encodeURIComponent(conversationId)}/images`,
      { method: 'POST', headers, body: file, signal },
      'Network request failed',
    )

    if (!resp.ok) {
      const text = await resp.text().catch(() => '')
      let parsed: unknown = null
      if (text) {
        try {
          parsed = JSON.parse(text)
        } catch {
          throw new ApiClientError(resp.status, 'request_failed', text.slice(0, 200))
        }
      }
      if (parsed && typeof parsed === 'object' && 'error' in parsed) {
        throw MessengerApi.toError({ status: resp.status, ok: false, parsed })
      }
      throw new ApiClientError(resp.status, 'request_failed', `Image upload failed (${resp.status})`)
    }

    return (await resp.json()) as AttachmentMeta
  }

  /** Downloads exact stored image bytes using cookie or bearer auth for inline rendering & lossless saving. */
  async downloadAttachment(
    token: string | null | undefined,
    attachmentId: string,
    signal?: AbortSignal,
  ): Promise<{ blob: Blob; sha256: string | null; contentType: string }> {
    const headers: Record<string, string> = {}
    if (token) {
      headers.Authorization = `Bearer ${token}`
    }
    const resp = await this.fetchRaw(
      `/api/v1/attachments/${encodeURIComponent(attachmentId)}`,
      { method: 'GET', headers, signal },
      'Failed to load image',
    )

    if (!resp.ok) {
      throw new ApiClientError(resp.status, 'request_failed', `Failed to load image (${resp.status})`)
    }

    const blob = await resp.blob()
    return {
      blob,
      sha256: resp.headers.get('X-Content-SHA256'),
      contentType: resp.headers.get('Content-Type') ?? 'application/octet-stream',
    }
  }

  async markConversationRead(
    token: string | null | undefined,
    conversationId: string,
    seq: number,
    signal?: AbortSignal,
  ): Promise<ReadCursor> {
    return this.request<ReadCursor>(
      `/api/v1/conversations/${encodeURIComponent(conversationId)}/read`,
      {
        method: 'POST',
        token,
        body: { seq },
        signal,
      },
    )
  }

  async getStorageValidation(adminToken: string, signal?: AbortSignal): Promise<ValidationStats> {
    return this.request<ValidationStats>('/api/v1/storage/validation', {
      token: adminToken,
      signal,
    })
  }

  async runStorageAudit(adminToken: string, signal?: AbortSignal): Promise<AuditReport> {
    return this.request<AuditReport>('/api/v1/storage/audit', {
      method: 'POST',
      token: adminToken,
      signal,
    })
  }

  // ---- E2EE Endpoints ----

  /** Uploads opaque client-encrypted attachment bytes (`POST /api/v1/conversations/{id}/blobs`). */
  async uploadEncryptedBlob(
    token: string | null | undefined,
    conversationId: string,
    ciphertext: Uint8Array,
    signal?: AbortSignal,
  ): Promise<AttachmentMeta> {
    const headers: Record<string, string> = {
      'Content-Type': 'application/octet-stream',
    }
    if (token) {
      headers.Authorization = `Bearer ${token}`
    }
    const body = new Uint8Array(ciphertext.byteLength)
    body.set(ciphertext)

    const resp = await this.fetchRaw(
      `/api/v1/conversations/${encodeURIComponent(conversationId)}/blobs`,
      { method: 'POST', headers, body, signal },
      'Encrypted attachment upload failed',
    )

    if (!resp.ok) {
      const text = await resp.text().catch(() => '')
      let parsed: unknown = null
      if (text) {
        try {
          parsed = JSON.parse(text)
        } catch {
          throw new ApiClientError(resp.status, 'request_failed', text.slice(0, 200))
        }
      }
      if (parsed && typeof parsed === 'object' && 'error' in parsed) {
        throw MessengerApi.toError({ status: resp.status, ok: false, parsed })
      }
      throw new ApiClientError(
        resp.status,
        'request_failed',
        `Encrypted attachment upload failed (${resp.status})`,
      )
    }

    return (await resp.json()) as AttachmentMeta
  }

  async putE2eeIdentity(
    token: string | null | undefined,
    payload: { identity_pub: string; reset?: boolean; current_password?: string },
    signal?: AbortSignal,
  ): Promise<E2eeIdentityResponse> {
    const body: Record<string, unknown> = {
      identity_pub: payload.identity_pub,
      reset: Boolean(payload.reset),
    }
    if (payload.current_password !== undefined) {
      body.current_password = payload.current_password
    }
    return this.request<E2eeIdentityResponse>('/api/v1/e2ee/identity', {
      method: 'PUT',
      token,
      body,
      signal,
    })
  }

  async getUserE2eeBundle(
    token: string | null | undefined,
    userId: string,
    signal?: AbortSignal,
  ): Promise<UserE2eeBundle> {
    return this.request<UserE2eeBundle>(
      `/api/v1/e2ee/users/${encodeURIComponent(userId)}/bundle`,
      { token, signal },
    )
  }

  async batchGetE2eeBundles(
    token: string | null | undefined,
    userIds: string[],
    signal?: AbortSignal,
  ): Promise<E2eeBundlesResponse> {
    return this.request<E2eeBundlesResponse>('/api/v1/e2ee/bundles', {
      method: 'POST',
      token,
      body: { user_ids: userIds },
      signal,
    })
  }

  async registerE2eeDevice(
    token: string | null | undefined,
    payload: RegisterDeviceRequest,
    signal?: AbortSignal,
  ): Promise<UserDevice> {
    return this.request<UserDevice>('/api/v1/e2ee/devices', {
      method: 'POST',
      token,
      body: payload,
      signal,
    })
  }

  async listMyE2eeDevices(
    token: string | null | undefined,
    includeRevoked = false,
    signal?: AbortSignal,
  ): Promise<E2eeDevicesResponse> {
    const qs = includeRevoked ? '?include_revoked=true' : ''
    return this.request<E2eeDevicesResponse>(`/api/v1/e2ee/devices${qs}`, {
      token,
      signal,
    })
  }

  async getE2eeDevice(
    token: string | null | undefined,
    deviceId: string,
    signal?: AbortSignal,
  ): Promise<UserDevice> {
    return this.request<UserDevice>(`/api/v1/e2ee/devices/${encodeURIComponent(deviceId)}`, {
      token,
      signal,
    })
  }

  async revokeE2eeDevice(
    token: string | null | undefined,
    deviceId: string,
    signal?: AbortSignal,
  ): Promise<UserDevice> {
    return this.request<UserDevice>(`/api/v1/e2ee/devices/${encodeURIComponent(deviceId)}`, {
      method: 'DELETE',
      token,
      signal,
    })
  }

  async createConversationEpoch(
    token: string | null | undefined,
    conversationId: string,
    payload: CreateEpochRequest,
    signal?: AbortSignal,
  ): Promise<EpochRotationResponse> {
    return this.request<EpochRotationResponse>(
      `/api/v1/conversations/${encodeURIComponent(conversationId)}/e2ee/epochs`,
      {
        method: 'POST',
        token,
        body: payload,
        signal,
      },
    )
  }

  async backfillConversationEnvelopes(
    token: string | null | undefined,
    conversationId: string,
    payload: BackfillEnvelopesRequest,
    signal?: AbortSignal,
  ): Promise<EnvelopesBackfillResponse> {
    return this.request<EnvelopesBackfillResponse>(
      `/api/v1/conversations/${encodeURIComponent(conversationId)}/e2ee/envelopes`,
      {
        method: 'POST',
        token,
        body: payload,
        signal,
      },
    )
  }

  async listConversationEnvelopes(
    token: string | null | undefined,
    conversationId: string,
    opts: { device_id: string; after_epoch?: number; limit?: number },
    signal?: AbortSignal,
  ): Promise<EnvelopesListResponse> {
    const params = new URLSearchParams()
    params.set('device_id', opts.device_id)
    if (opts.after_epoch !== undefined) {
      params.set('after_epoch', String(opts.after_epoch))
    }
    if (opts.limit !== undefined) {
      params.set('limit', String(opts.limit))
    }
    return this.request<EnvelopesListResponse>(
      `/api/v1/conversations/${encodeURIComponent(conversationId)}/e2ee/envelopes?${params.toString()}`,
      { token, signal },
    )
  }

  async putE2eeBackup(
    token: string | null | undefined,
    payload: PutBackupRequest,
    signal?: AbortSignal,
  ): Promise<UserKeyBackupMeta> {
    return this.request<UserKeyBackupMeta>('/api/v1/e2ee/backup', {
      method: 'PUT',
      token,
      body: payload,
      signal,
    })
  }

  async getE2eeBackup(
    token: string | null | undefined,
    signal?: AbortSignal,
  ): Promise<E2eeBackupResponse> {
    return this.request<E2eeBackupResponse>('/api/v1/e2ee/backup', {
      token,
      signal,
    })
  }

  async deleteE2eeBackup(
    token: string | null | undefined,
    currentPassword: string,
    signal?: AbortSignal,
  ): Promise<E2eeBackupDeleteResponse> {
    return this.request<E2eeBackupDeleteResponse>('/api/v1/e2ee/backup', {
      method: 'DELETE',
      token,
      body: { current_password: currentPassword },
      signal,
    })
  }
}

/**
 * Strips client-only UI fields (`e2ee`, `local_status`, `local_error`) from server-supplied
 * message objects so a compromised server cannot inject forged decrypted plaintext payloads.
 */
export function stripClientOnlyMessageFields(obj: Record<string, unknown>): void {
  if (!obj || typeof obj !== 'object') return
  delete obj.e2ee
  delete obj.local_status
  delete obj.local_error
}
