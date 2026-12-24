import type {
  AuditReport,
  AuthResponse,
  Conversation,
  HealthResponse,
  Message,
  MessagesListResponse,
  User,
  ValidationStats,
} from './types'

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

export function normalizeBaseUrl(raw: string): string {
  const trimmed = raw.trim()
  if (!trimmed) return ''
  return trimmed.replace(/\/+$/, '')
}

export function buildWsUrl(baseUrl: string, token: string): string {
  const normalized = normalizeBaseUrl(baseUrl)
  const encodedToken = encodeURIComponent(token)
  if (!normalized) {
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    return `${proto}//${window.location.host}/ws?token=${encodedToken}`
  }
  const wsBase = normalized.replace(/^http:\/\//i, 'ws://').replace(/^https:\/\//i, 'wss://')
  return `${wsBase}/ws?token=${encodedToken}`
}

export class MessengerApi {
  private readonly baseUrl: string

  constructor(baseUrl: string) {
    this.baseUrl = normalizeBaseUrl(baseUrl)
  }

  private async request<T>(
    path: string,
    options: {
      method?: string
      token?: string
      body?: unknown
    } = {},
  ): Promise<T> {
    const headers: Record<string, string> = {}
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
      })
    } catch {
      throw new ApiClientError(
        0,
        'network_error',
        'Could not reach the server. Verify the server URL and that messenger-server is running.',
      )
    }

    if (response.status === 204) {
      return undefined as T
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

    if (!response.ok) {
      const errObj = parsed as { error?: { code?: string; message?: string } } | null
      const code = errObj?.error?.code ?? 'http_error'
      const message =
        errObj?.error?.message ?? `Request failed with HTTP ${response.status}`
      throw new ApiClientError(response.status, code, message)
    }

    return parsed as T
  }

  async health(): Promise<HealthResponse> {
    return this.request<HealthResponse>('/health')
  }

  async register(username: string): Promise<AuthResponse> {
    return this.request<AuthResponse>('/api/v1/users/register', {
      method: 'POST',
      body: { username },
    })
  }

  async login(username: string): Promise<AuthResponse> {
    return this.request<AuthResponse>('/api/v1/auth/login', {
      method: 'POST',
      body: { username },
    })
  }

  async logout(token: string): Promise<void> {
    await this.request<void>('/api/v1/auth/logout', {
      method: 'POST',
      token,
    })
  }

  async getMe(token: string): Promise<User> {
    return this.request<User>('/api/v1/users/me', { token })
  }

  async listUsers(token: string): Promise<User[]> {
    const res = await this.request<{ users: User[] }>('/api/v1/users', { token })
    return res.users
  }

  async listConversations(token: string): Promise<Conversation[]> {
    const res = await this.request<{ conversations: Conversation[] }>(
      '/api/v1/conversations',
      { token },
    )
    return res.conversations
  }

  async createDirectConversation(
    token: string,
    peer: { peer_user_id?: string; peer_username?: string },
  ): Promise<Conversation> {
    return this.request<Conversation>('/api/v1/conversations/direct', {
      method: 'POST',
      token,
      body: peer,
    })
  }

  async listMessages(
    token: string,
    conversationId: string,
    opts: { afterSeq?: number; beforeSeq?: number; limit?: number } = {},
  ): Promise<MessagesListResponse> {
    const params = new URLSearchParams()
    if (opts.beforeSeq !== undefined) {
      params.set('before_seq', String(opts.beforeSeq))
    } else if (opts.afterSeq !== undefined) {
      params.set('after_seq', String(opts.afterSeq))
    }
    if (opts.limit !== undefined) {
      params.set('limit', String(opts.limit))
    }
    const qs = params.toString()
    return this.request<MessagesListResponse>(
      `/api/v1/conversations/${encodeURIComponent(conversationId)}/messages${qs ? `?${qs}` : ''}`,
      { token },
    )
  }

  async sendMessageHttp(
    token: string,
    payload: {
      recipient_id?: string
      conversation_id?: string
      body: string
      content_type?: string
      client_msg_id?: string
    },
  ): Promise<Message> {
    return this.request<Message>('/api/v1/messages', {
      method: 'POST',
      token,
      body: payload,
    })
  }

  async getStorageValidation(adminToken: string): Promise<ValidationStats> {
    return this.request<ValidationStats>('/api/v1/storage/validation', {
      token: adminToken,
    })
  }

  async runStorageAudit(adminToken: string): Promise<AuditReport> {
    return this.request<AuditReport>('/api/v1/storage/audit', {
      method: 'POST',
      token: adminToken,
    })
  }
}
