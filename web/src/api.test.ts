import assert from 'node:assert/strict'
import { afterEach, describe, it } from 'node:test'
import { ApiClientError, MessengerApi, buildWsUrl, normalizeBaseUrl, validateBaseUrl } from './api.ts'

const realFetch = globalThis.fetch
const g = globalThis as unknown as { window?: unknown }

afterEach(() => {
  globalThis.fetch = realFetch
  delete g.window
})

interface Call {
  url: string
  init: RequestInit
}

function mockFetch(status: number, body: unknown): Call[] {
  const calls: Call[] = []
  globalThis.fetch = (async (url: string, init: RequestInit) => {
    calls.push({ url, init })
    const text = body === undefined ? '' : typeof body === 'string' ? body : JSON.stringify(body)
    return new Response(status === 204 ? null : text, { status })
  }) as typeof fetch
  return calls
}

describe('validateBaseUrl', () => {
  it('allows blank for same-origin', () => {
    assert.deepEqual(validateBaseUrl(''), { ok: true, url: '' })
    assert.deepEqual(validateBaseUrl('   '), { ok: true, url: '' })
  })

  it('canonicalizes origin + path and strips trailing slashes', () => {
    assert.deepEqual(validateBaseUrl(' http://Localhost:8080/ '), { ok: true, url: 'http://localhost:8080' })
    assert.deepEqual(validateBaseUrl('https://chat.example.com/api//'), {
      ok: true,
      url: 'https://chat.example.com/api',
    })
  })

  it('rejects other schemes, credentials, query and fragment', () => {
    for (const bad of [
      'javascript:alert(1)',
      'file:///etc/passwd',
      'ftp://h',
      'localhost:8080',
      'http://user:pw@h',
      'http://h?x=1',
      'http://h#x',
      'not a url',
    ]) {
      assert.equal(validateBaseUrl(bad).ok, false, bad)
    }
  })

  it('rejects http from an https page unless loopback', () => {
    g.window = { location: { protocol: 'https:', host: 'app.example.com' } }
    assert.equal(validateBaseUrl('http://chat.example.com').ok, false)
    assert.equal(validateBaseUrl('http://localhost:8080').ok, true)
    assert.equal(validateBaseUrl('http://127.0.0.1:8080').ok, true)
    assert.equal(validateBaseUrl('http://[::1]:8080').ok, true)
    assert.equal(validateBaseUrl('https://chat.example.com').ok, true)
  })

  it('normalizeBaseUrl falls back to same-origin on invalid input', () => {
    assert.equal(normalizeBaseUrl('http://h/'), 'http://h')
    assert.equal(normalizeBaseUrl('javascript:alert(1)'), '')
  })
})

describe('buildWsUrl', () => {
  it('maps http(s) to ws(s) and encodes the single-use ticket', () => {
    assert.equal(buildWsUrl('http://h:8080/', 'a b&c'), 'ws://h:8080/ws?ticket=a%20b%26c')
    assert.equal(buildWsUrl('https://h/base', 't'), 'wss://h/base/ws?ticket=t')
  })

  it('uses the page origin for same-origin', () => {
    g.window = { location: { protocol: 'https:', host: 'app.example.com' } }
    assert.equal(buildWsUrl('', 't'), 'wss://app.example.com/ws?ticket=t')
  })

  it('throws on invalid base URLs', () => {
    assert.throws(() => buildWsUrl('ftp://h', 't'))
  })
})

describe('MessengerApi', () => {
  it('sends bearer auth and JSON bodies', async () => {
    const calls = mockFetch(200, { id: 'c1', kind: 'direct', direct_key: null, members: [], last_seq: 0, created_at: '' })
    await new MessengerApi('http://h/').createDirectConversation('tok', { peer_user_id: 'u2' })
    assert.equal(calls[0].url, 'http://h/api/v1/conversations/direct')
    const headers = calls[0].init.headers as Record<string, string>
    assert.equal(headers.Authorization, 'Bearer tok')
    assert.equal(headers['Content-Type'], 'application/json')
    assert.equal(calls[0].init.body, JSON.stringify({ peer_user_id: 'u2' }))
  })

  it('sends username and password for register and login', async () => {
    const authRes = {
      user: { id: 'u1', username: 'alice', created_at: '2026-01-01T00:00:00Z' },
      token: 'tok-123',
    }
    const calls = mockFetch(200, authRes)
    const api = new MessengerApi('https://chat.example.com/')
    await api.register('alice', 'correct-horse-battery')
    await api.login('alice', 'correct-horse-battery')
    assert.equal(calls[0].url, 'https://chat.example.com/api/v1/users/register')
    assert.equal(
      calls[0].init.body,
      JSON.stringify({ username: 'alice', password: 'correct-horse-battery' }),
    )
    assert.equal(calls[1].url, 'https://chat.example.com/api/v1/auth/login')
    assert.equal(
      calls[1].init.body,
      JSON.stringify({ username: 'alice', password: 'correct-horse-battery' }),
    )
  })

  it('mints a single-use websocket ticket via POST /api/v1/auth/ws-ticket', async () => {
    const calls = mockFetch(200, { ticket: 'ws-ticket-1', expires_in_seconds: 30 })
    const res = await new MessengerApi('https://chat.example.com/').createWsTicket('tok')
    assert.deepEqual(res, { ticket: 'ws-ticket-1', expires_in_seconds: 30 })
    assert.equal(calls[0].url, 'https://chat.example.com/api/v1/auth/ws-ticket')
    assert.equal(calls[0].init.method, 'POST')
    const headers = calls[0].init.headers as Record<string, string>
    assert.equal(headers.Authorization, 'Bearer tok')
  })

  it('handles 204 responses', async () => {
    mockFetch(204, undefined)
    assert.equal(await new MessengerApi('').logout('tok'), undefined)
  })

  it('maps error envelopes to ApiClientError', async () => {
    mockFetch(401, { error: { code: 'unauthorized', message: 'bad token' } })
    await assert.rejects(new MessengerApi('').getMe('tok'), (err: unknown) => {
      assert.ok(err instanceof ApiClientError)
      assert.equal(err.status, 401)
      assert.equal(err.code, 'unauthorized')
      assert.equal(err.message, 'bad token')
      return true
    })
  })

  it('maps fetch failures to network_error', async () => {
    globalThis.fetch = (async () => {
      throw new TypeError('Failed to fetch')
    }) as typeof fetch
    await assert.rejects(new MessengerApi('').listUsers('t'), (err: unknown) => {
      assert.ok(err instanceof ApiClientError)
      assert.equal(err.code, 'network_error')
      return true
    })
  })

  it('propagates aborts unchanged', async () => {
    globalThis.fetch = (async (_url: string, init: RequestInit) => {
      assert.ok(init.signal)
      throw new DOMException('aborted', 'AbortError')
    }) as typeof fetch
    const ctrl = new AbortController()
    ctrl.abort()
    await assert.rejects(new MessengerApi('').listUsers('t', ctrl.signal), { name: 'AbortError' })
  })

  it('returns a degraded health body on 503', async () => {
    const degraded = { status: 'degraded', postgres: 'unreachable', custom_db_file_bytes: null, online_users: 0 }
    mockFetch(503, degraded)
    assert.deepEqual(await new MessengerApi('').health(), degraded)
  })

  it('still throws on non-degraded 503', async () => {
    mockFetch(503, { error: { code: 'unavailable', message: 'down' } })
    await assert.rejects(new MessengerApi('').health(), ApiClientError)
  })

  it('builds message cursors and rejects both at once', async () => {
    const calls = mockFetch(200, { messages: [], has_more: false })
    const api = new MessengerApi('')
    await api.listMessages('t', 'c/1', { beforeSeq: 10, limit: 50 })
    await api.listMessages('t', 'c/1', { afterSeq: 3 })
    assert.equal(calls[0].url, '/api/v1/conversations/c%2F1/messages?before_seq=10&limit=50')
    assert.equal(calls[1].url, '/api/v1/conversations/c%2F1/messages?after_seq=3')
    await assert.rejects(api.listMessages('t', 'c1', { beforeSeq: 1, afterSeq: 1 }))
    assert.equal(calls.length, 2)
  })

  it('uploads raw image bytes with X-Filename header', async () => {
    const raw = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff])
    const file = new File([raw], 'sample.png', { type: 'image/png' })
    const meta = {
      id: 'att-1',
      conversation_id: 'c1',
      uploader_id: 'u1',
      content_type: 'image/png',
      filename: 'sample.png',
      byte_size: raw.byteLength,
      sha256: 'deadbeef',
      created_at: '2026-01-01T00:00:00Z',
    }
    const calls = mockFetch(201, meta)
    const res = await new MessengerApi('http://h/').uploadImage('tok', 'c1', file)
    assert.deepEqual(res, meta)
    assert.equal(calls[0].url, 'http://h/api/v1/conversations/c1/images')
    assert.equal(calls[0].init.method, 'POST')
    const headers = calls[0].init.headers as Record<string, string>
    assert.equal(headers.Authorization, 'Bearer tok')
    assert.equal(headers['Content-Type'], 'image/png')
    assert.equal(headers['X-Filename'], 'sample.png')
    assert.equal(calls[0].init.body, file)
  })

  it('downloads exact raw attachment bytes with X-Content-SHA256 header', async () => {
    const expected = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01, 0xfe, 0xff])
    const calls: Call[] = []
    globalThis.fetch = (async (url: string, init: RequestInit) => {
      calls.push({ url, init })
      return new Response(expected, {
        status: 200,
        headers: {
          'Content-Type': 'image/png',
          'X-Content-SHA256': 'abcd1234',
        },
      })
    }) as typeof fetch

    const res = await new MessengerApi('http://h').downloadAttachment('tok', 'att/1')
    assert.equal(calls[0].url, 'http://h/api/v1/attachments/att%2F1')
    const headers = calls[0].init.headers as Record<string, string>
    assert.equal(headers.Authorization, 'Bearer tok')
    assert.equal(res.sha256, 'abcd1234')
    assert.equal(res.contentType, 'image/png')
    const actual = new Uint8Array(await res.blob.arrayBuffer())
    assert.deepEqual(actual, expected)
  })

  it('creates a group conversation via POST /api/v1/conversations/group', async () => {
    const groupConv = {
      id: 'g1',
      kind: 'group',
      name: 'Core Team',
      creator_id: 'u1',
      direct_key: null,
      members: ['u1', 'u2', 'u3'],
      last_seq: 0,
      created_at: '2026-01-01T00:00:00Z',
    }
    const calls = mockFetch(201, groupConv)
    const res = await new MessengerApi('http://h/').createGroupConversation('tok', {
      name: 'Core Team',
      member_ids: ['u2', 'u3'],
    })
    assert.deepEqual(res, groupConv)
    assert.equal(calls[0].url, 'http://h/api/v1/conversations/group')
    assert.equal(calls[0].init.method, 'POST')
    const headers = calls[0].init.headers as Record<string, string>
    assert.equal(headers.Authorization, 'Bearer tok')
    assert.equal(headers['Content-Type'], 'application/json')
    assert.equal(
      calls[0].init.body,
      JSON.stringify({ name: 'Core Team', member_ids: ['u2', 'u3'] }),
    )
  })

  it('renames a group conversation via PATCH /api/v1/conversations/{id}', async () => {
    const renamed = {
      id: 'g/1',
      kind: 'group',
      name: 'Platform Eng',
      creator_id: 'u1',
      direct_key: null,
      members: ['u1', 'u2'],
      last_seq: 4,
      created_at: '2026-01-01T00:00:00Z',
    }
    const calls = mockFetch(200, renamed)
    const res = await new MessengerApi('http://h').updateGroup('tok', 'g/1', { name: 'Platform Eng' })
    assert.deepEqual(res, renamed)
    assert.equal(calls[0].url, 'http://h/api/v1/conversations/g%2F1')
    assert.equal(calls[0].init.method, 'PATCH')
    const headers = calls[0].init.headers as Record<string, string>
    assert.equal(headers.Authorization, 'Bearer tok')
    assert.equal(headers['Content-Type'], 'application/json')
    assert.equal(calls[0].init.body, JSON.stringify({ name: 'Platform Eng' }))
  })

  it('adds a group member via POST /api/v1/conversations/{id}/members', async () => {
    const updated = {
      id: 'g/1',
      kind: 'group',
      name: 'Core Team',
      creator_id: 'u1',
      direct_key: null,
      members: ['u1', 'u2', 'u4'],
      last_seq: 4,
      created_at: '2026-01-01T00:00:00Z',
    }
    const calls = mockFetch(200, updated)
    const res = await new MessengerApi('http://h').addGroupMember('tok', 'g/1', { user_id: 'u4' })
    assert.deepEqual(res, updated)
    assert.equal(calls[0].url, 'http://h/api/v1/conversations/g%2F1/members')
    assert.equal(calls[0].init.method, 'POST')
    const headers = calls[0].init.headers as Record<string, string>
    assert.equal(headers.Authorization, 'Bearer tok')
    assert.equal(headers['Content-Type'], 'application/json')
    assert.equal(calls[0].init.body, JSON.stringify({ user_id: 'u4' }))
  })

  it('removes a group member via DELETE /api/v1/conversations/{id}/members/{userId}', async () => {
    const updated = {
      id: 'g/1',
      kind: 'group',
      name: 'Core Team',
      creator_id: 'u1',
      direct_key: null,
      members: ['u1', 'u2'],
      last_seq: 4,
      created_at: '2026-01-01T00:00:00Z',
    }
    const calls = mockFetch(200, updated)
    const res = await new MessengerApi('http://h').removeGroupMember('tok', 'g/1', 'u/3')
    assert.deepEqual(res, updated)
    assert.equal(calls[0].url, 'http://h/api/v1/conversations/g%2F1/members/u%2F3')
    assert.equal(calls[0].init.method, 'DELETE')
    const headers = calls[0].init.headers as Record<string, string>
    assert.equal(headers.Authorization, 'Bearer tok')
    assert.equal(calls[0].init.body, undefined)
  })

  it('includes trimmed invite_code in register only when non-empty', async () => {
    const authRes = {
      user: { id: 'u1', username: 'alice', created_at: '2026-01-01T00:00:00Z' },
      token: 'tok-123',
    }
    const calls = mockFetch(200, authRes)
    const api = new MessengerApi('https://chat.example.com')

    await api.register('alice', 'correct-horse-battery', '  INVITE-42  ')
    await api.register('bob', 'correct-horse-battery', '   ')
    await api.register('carol', 'correct-horse-battery')

    assert.equal(
      calls[0].init.body,
      JSON.stringify({
        username: 'alice',
        password: 'correct-horse-battery',
        invite_code: 'INVITE-42',
      }),
    )
    assert.equal(
      calls[1].init.body,
      JSON.stringify({ username: 'bob', password: 'correct-horse-battery' }),
    )
    assert.equal(
      calls[2].init.body,
      JSON.stringify({ username: 'carol', password: 'correct-horse-battery' }),
    )
  })

  it('passes share_history_with_new_members when creating a group conversation', async () => {
    const groupConv = {
      id: 'g2',
      kind: 'group',
      name: 'Launch Team',
      creator_id: 'u1',
      direct_key: null,
      members: ['u1', 'u2'],
      last_seq: 0,
      created_at: '2026-01-01T00:00:00Z',
      share_history_with_new_members: true,
    }
    const calls = mockFetch(201, groupConv)
    const api = new MessengerApi('http://h/')

    const resTrue = await api.createGroupConversation('tok', {
      name: 'Launch Team',
      member_ids: ['u2'],
      share_history_with_new_members: true,
    })
    assert.equal(resTrue.share_history_with_new_members, true)
    assert.equal(
      calls[0].init.body,
      JSON.stringify({
        name: 'Launch Team',
        member_ids: ['u2'],
        share_history_with_new_members: true,
      }),
    )

    await api.createGroupConversation('tok', {
      name: 'Private Team',
      member_ids: ['u2'],
      share_history_with_new_members: false,
    })
    assert.equal(
      calls[1].init.body,
      JSON.stringify({
        name: 'Private Team',
        member_ids: ['u2'],
        share_history_with_new_members: false,
      }),
    )
  })

  it('updates group name and share_history_with_new_members via updateGroup', async () => {
    const updated = {
      id: 'g/1',
      kind: 'group',
      name: 'Infra Ops',
      creator_id: 'u1',
      direct_key: null,
      members: ['u1', 'u2'],
      last_seq: 9,
      created_at: '2026-01-01T00:00:00Z',
      share_history_with_new_members: true,
    }
    const calls = mockFetch(200, updated)
    const api = new MessengerApi('http://h')

    const resToggle = await api.updateGroup('tok', 'g/1', {
      share_history_with_new_members: true,
    })
    assert.deepEqual(resToggle, updated)
    assert.equal(calls[0].url, 'http://h/api/v1/conversations/g%2F1')
    assert.equal(calls[0].init.method, 'PATCH')
    assert.equal(calls[0].init.body, JSON.stringify({ share_history_with_new_members: true }))

    await api.updateGroup('tok', 'g/1', {
      name: 'Infra Ops',
      share_history_with_new_members: false,
    })
    assert.equal(
      calls[1].init.body,
      JSON.stringify({ name: 'Infra Ops', share_history_with_new_members: false }),
    )
  })

  it('maps 507 storage quota and 429 rate-limit image upload errors to ApiClientError', async () => {
    const file = new File([new Uint8Array([1, 2, 3])], 'pic.png', { type: 'image/png' })
    const api = new MessengerApi('http://h')

    mockFetch(507, { error: { code: 'storage_quota_exceeded', message: 'disk full' } })
    await assert.rejects(api.uploadImage('tok', 'c1', file), (err: unknown) => {
      assert.ok(err instanceof ApiClientError)
      assert.equal(err.status, 507)
      assert.equal(err.code, 'storage_quota_exceeded')
      return true
    })

    mockFetch(429, { error: { code: 'rate_limited', message: 'slow down' } })
    await assert.rejects(api.uploadImage('tok', 'c1', file), (err: unknown) => {
      assert.ok(err instanceof ApiClientError)
      assert.equal(err.status, 429)
      assert.equal(err.code, 'rate_limited')
      return true
    })
  })

  it('uses HttpOnly cookie mode on same-origin requests and omits Bearer when token is empty', async () => {
    const authRes = {
      user: { id: 'u1', username: 'alice', created_at: '2026-01-01T00:00:00Z' },
    }
    const calls = mockFetch(200, authRes)
    const api = new MessengerApi('')

    assert.equal(api.usesCookieAuth(), true)

    await api.register('alice', 'correct-horse-battery')
    await api.login('alice', 'correct-horse-battery')
    await api.getMe(null)
    await api.createWsTicket(null)
    await api.logout(null)

    for (const call of calls) {
      assert.equal(call.init.credentials, 'include')
      const headers = call.init.headers as Record<string, string>
      assert.equal(headers.Authorization, undefined)
    }
    assert.equal((calls[0].init.headers as Record<string, string>)['X-Auth-Mode'], 'cookie')
    assert.equal((calls[1].init.headers as Record<string, string>)['X-Auth-Mode'], 'cookie')
    assert.equal((calls[2].init.headers as Record<string, string>)['X-Auth-Mode'], undefined)
    assert.equal(calls[3].url, '/api/v1/auth/ws-ticket')
    assert.equal(calls[3].init.method, 'POST')
    assert.equal(calls[4].url, '/api/v1/auth/logout')
  })

  it('detects same-origin vs cross-origin server URLs for X-Auth-Mode and fetch credentials', async () => {
    g.window = { location: { origin: 'https://chat.example.com', protocol: 'https:', host: 'chat.example.com' } }
    const sameOriginApi = new MessengerApi('https://chat.example.com/')
    const crossOriginApi = new MessengerApi('https://other.example.com/')
    assert.equal(sameOriginApi.usesCookieAuth(), true)
    assert.equal(crossOriginApi.usesCookieAuth(), false)

    const calls = mockFetch(200, {
      user: { id: 'u1', username: 'alice', created_at: '2026-01-01T00:00:00Z' },
    })
    await sameOriginApi.login('alice', 'correct-horse-battery')
    await crossOriginApi.login('alice', 'correct-horse-battery')

    assert.equal(calls[0].init.credentials, 'include')
    assert.equal((calls[0].init.headers as Record<string, string>)['X-Auth-Mode'], 'cookie')
    assert.equal(calls[1].init.credentials, 'omit')
    assert.equal((calls[1].init.headers as Record<string, string>)['X-Auth-Mode'], undefined)
  })

  it('sends credentials: include on same-origin and credentials: omit on cross-origin image upload and download', async () => {
    g.window = { location: { origin: 'https://chat.example.com', protocol: 'https:', host: 'chat.example.com' } }
    const file = new File([new Uint8Array([0x89, 0x50, 0x4e, 0x47])], 'pic.png', {
      type: 'image/png',
    })
    const meta = {
      id: 'att-1',
      conversation_id: 'c1',
      uploader_id: 'u1',
      content_type: 'image/png',
      filename: 'pic.png',
      byte_size: 4,
      sha256: 'abc',
      created_at: '2026-01-01T00:00:00Z',
    }
    const uploadCalls = mockFetch(201, meta)
    const sameOriginApi = new MessengerApi('')
    const crossOriginApi = new MessengerApi('https://other.example.com')

    await sameOriginApi.uploadImage(null, 'c1', file)
    await crossOriginApi.uploadImage('tok-cross', 'c1', file)
    assert.equal(uploadCalls[0].init.credentials, 'include')
    assert.equal((uploadCalls[0].init.headers as Record<string, string>).Authorization, undefined)
    assert.equal(uploadCalls[1].init.credentials, 'omit')
    assert.equal((uploadCalls[1].init.headers as Record<string, string>).Authorization, 'Bearer tok-cross')

    const downloadCalls: Call[] = []
    globalThis.fetch = (async (url: string, init: RequestInit) => {
      downloadCalls.push({ url, init })
      return new Response(new Uint8Array([1, 2, 3]), {
        status: 200,
        headers: { 'Content-Type': 'image/png', 'X-Content-SHA256': 'hash123' },
      })
    }) as typeof fetch
    await sameOriginApi.downloadAttachment(null, 'att-1')
    await crossOriginApi.downloadAttachment('tok-cross', 'att-1')
    assert.equal(downloadCalls[0].init.credentials, 'include')
    assert.equal((downloadCalls[0].init.headers as Record<string, string>).Authorization, undefined)
    assert.equal(downloadCalls[1].init.credentials, 'omit')
    assert.equal((downloadCalls[1].init.headers as Record<string, string>).Authorization, 'Bearer tok-cross')
  })

  it('lists and revokes sessions (200 JSON) and logs out other or all devices', async () => {
    const sessions = [
      {
        id: 'sess-1',
        user_agent: 'Mozilla/5.0 Chrome/131.0',
        created_at: '2026-12-28T10:00:00Z',
        last_seen_at: '2026-12-29T09:00:00Z',
        expires_at: '2027-01-27T10:00:00Z',
        is_current: true,
      },
      {
        id: 'sess/2',
        user_agent: 'messenger-cli/0.1.0',
        created_at: '2026-12-27T08:00:00Z',
        last_seen_at: '2026-12-28T12:00:00Z',
        expires_at: '2027-01-26T08:00:00Z',
        is_current: false,
      },
    ]
    const api = new MessengerApi('')

    const listCalls = mockFetch(200, { sessions })
    const fetched = await api.listSessions()
    assert.deepEqual(fetched, sessions)
    assert.equal(listCalls[0].url, '/api/v1/sessions')
    assert.equal(listCalls[0].init.method, 'GET')
    assert.equal(listCalls[0].init.credentials, 'include')
    assert.equal((listCalls[0].init.headers as Record<string, string>).Authorization, undefined)

    const revokeOtherCalls = mockFetch(200, { revoked_current: false })
    const revokeOther = await api.revokeSession('sess/2')
    assert.deepEqual(revokeOther, { revoked_current: false })
    assert.equal(revokeOtherCalls[0].url, '/api/v1/sessions/sess%2F2')
    assert.equal(revokeOtherCalls[0].init.method, 'DELETE')
    assert.equal(revokeOtherCalls[0].init.credentials, 'include')

    const revokeCurrentCalls = mockFetch(200, { revoked_current: true })
    const revokeCurrent = await api.revokeSession('sess-1')
    assert.deepEqual(revokeCurrent, { revoked_current: true })
    assert.equal(revokeCurrentCalls[0].url, '/api/v1/sessions/sess-1')
    assert.equal(revokeCurrentCalls[0].init.method, 'DELETE')

    const logoutAllCalls = mockFetch(200, { revoked_sessions: 2 })
    const keepRes = await api.logoutAll(true)
    const allRes = await api.logoutAll(false)
    assert.deepEqual(keepRes, { revoked_sessions: 2 })
    assert.deepEqual(allRes, { revoked_sessions: 2 })
    assert.equal(logoutAllCalls[0].url, '/api/v1/auth/logout-all')
    assert.equal(logoutAllCalls[0].init.method, 'POST')
    assert.equal(logoutAllCalls[0].init.body, JSON.stringify({ keep_current: true }))
    assert.equal(logoutAllCalls[1].init.body, JSON.stringify({ keep_current: false }))
  })

  it('changes password with X-Auth-Mode: cookie and credentials: include on same-origin and omit cross-origin', async () => {
    const cookieRes = { revoked_sessions: 2, session_rotated: true }
    const sameOriginCalls = mockFetch(200, cookieRes)
    const sameOriginApi = new MessengerApi('')
    const res = await sameOriginApi.changePassword('old-password', 'new-strong-password', true)
    assert.deepEqual(res, cookieRes)
    assert.equal(sameOriginCalls[0].url, '/api/v1/auth/change-password')
    assert.equal(sameOriginCalls[0].init.method, 'POST')
    assert.equal(sameOriginCalls[0].init.credentials, 'include')
    assert.equal(
      (sameOriginCalls[0].init.headers as Record<string, string>)['X-Auth-Mode'],
      'cookie',
    )
    assert.equal(
      (sameOriginCalls[0].init.headers as Record<string, string>).Authorization,
      undefined,
    )
    assert.equal(
      sameOriginCalls[0].init.body,
      JSON.stringify({
        current_password: 'old-password',
        new_password: 'new-strong-password',
        keep_current_session: true,
      }),
    )

    const crossOriginCalls = mockFetch(200, {
      revoked_sessions: 1,
      session_rotated: true,
      token: 'rotated-bearer-token',
    })
    const crossOriginApi = new MessengerApi('https://remote.example.com')
    const crossRes = await crossOriginApi.changePassword('old-password', 'new-strong-password', false, {
      token: 'old-bearer',
    })
    assert.equal(crossRes.token, 'rotated-bearer-token')
    assert.equal(crossOriginCalls[0].init.credentials, 'omit')
    assert.equal(
      (crossOriginCalls[0].init.headers as Record<string, string>)['X-Auth-Mode'],
      undefined,
    )
    assert.equal(
      (crossOriginCalls[0].init.headers as Record<string, string>).Authorization,
      'Bearer old-bearer',
    )

    mockFetch(403, {
      error: { code: 'invalid_current_password', message: 'Current password is incorrect' },
    })
    await assert.rejects(
      sameOriginApi.changePassword('wrong-password', 'new-strong-password', true),
      (err: unknown) => {
        assert.ok(err instanceof ApiClientError)
        assert.equal(err.status, 403)
        assert.equal(err.code, 'invalid_current_password')
        return true
      },
    )
  })

  it('keeps Authorization: Bearer on admin parity endpoints even in same-origin mode', async () => {
    const calls = mockFetch(200, {
      writes_attempted: 1,
      writes_succeeded: 1,
      write_errors: 0,
      reads_checked: 1,
      reads_matched: 1,
      read_mismatches: 0,
      read_errors: 0,
      avg_postgres_write_ms: 1,
      avg_custom_db_write_ms: 1,
      avg_postgres_read_ms: 1,
      avg_custom_db_read_ms: 1,
      custom_db_file_bytes: 1024,
      recent_discrepancies: [],
    })
    const api = new MessengerApi('')
    await api.getStorageValidation('admin-secret')
    assert.equal((calls[0].init.headers as Record<string, string>).Authorization, 'Bearer admin-secret')
  })

  it('rethrows AbortError without wrapping in ApiClientError for uploadImage and downloadAttachment', async () => {
    const controller = new AbortController()
    controller.abort()
    globalThis.fetch = (async () => {
      throw new DOMException('Aborted', 'AbortError')
    }) as typeof fetch

    const api = new MessengerApi('')
    const file = new File([new Uint8Array([1, 2, 3])], 'pic.png', { type: 'image/png' })

    await assert.rejects(
      api.uploadImage(null, 'c1', file, controller.signal),
      (err: unknown) => err instanceof DOMException && err.name === 'AbortError',
    )
    await assert.rejects(
      api.downloadAttachment(null, 'a1', controller.signal),
      (err: unknown) => err instanceof DOMException && err.name === 'AbortError',
    )
  })
})
