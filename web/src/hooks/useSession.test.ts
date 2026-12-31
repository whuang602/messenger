import assert from 'node:assert/strict'
import { afterEach, beforeEach, describe, it, mock } from 'node:test'
import { ApiClientError, MessengerApi } from '../api.ts'
import type { ChangePasswordResponse, SessionInfo, User } from '../types.ts'
import {
  LEGACY_STORAGE_SESSION,
  ROTATION_GRACE_WINDOW_MS,
  STORAGE_SERVER_URL,
  classifyPasswordChangeError,
  runPasswordChangeFlow,
} from './helpers.ts'
import type { ActiveSession, AuthSyncEvent, AuthSyncEventKind } from './helpers.ts'
import { executePasswordChange, hydrateCookieSession, processAuthSyncEvent } from './useSession.ts'
import { DisconnectProbeCoordinator } from './useWebSocketSync.ts'

const ALICE: User = {
  id: 'u-alice',
  username: 'alice',
  created_at: '2026-01-01T00:00:00Z',
}

const realFetch = globalThis.fetch
const originalWindow = (globalThis as { window?: unknown }).window

function makeStorage(initial: Record<string, string> = {}): Storage {
  const map = new Map(Object.entries(initial))
  return {
    get length() {
      return map.size
    },
    clear() {
      map.clear()
    },
    getItem(key: string) {
      return map.get(key) ?? null
    },
    key(index: number) {
      return Array.from(map.keys())[index] ?? null
    },
    removeItem(key: string) {
      map.delete(key)
    },
    setItem(key: string, value: string) {
      map.set(key, value)
    },
  }
}

async function flushMicrotasks(): Promise<void> {
  await Promise.resolve()
  await Promise.resolve()
  await Promise.resolve()
}

function deferred<T>() {
  let resolve!: (value: T) => void
  let reject!: (err: unknown) => void
  const promise = new Promise<T>((res, rej) => {
    resolve = res
    reject = rej
  })
  return { promise, resolve, reject }
}

beforeEach(() => {
  mock.timers.enable({ apis: ['setTimeout'] })
})

afterEach(() => {
  mock.timers.reset()
  globalThis.fetch = realFetch
  if (originalWindow === undefined) {
    delete (globalThis as { window?: unknown }).window
  } else {
    ;(globalThis as { window?: unknown }).window = originalWindow
  }
})

describe('multi-tab password rotation sync and disconnect probe deferral', () => {
  it('defers sibling-tab WS disconnect probe during session_rotating and rehydrates on session_rotated without signing out', async () => {
    let nowMs = 1_700_000_000_000
    const broadcasts: Array<{ kind: AuthSyncEventKind; serverUrl: string }> = []
    let tabASuppressed = false
    let tabAReconnects = 0
    const tabACleared: Array<{ reason?: string; broadcast?: boolean }> = []

    // Sibling Tab B state
    let tabBGraceUntil = 0
    let tabBHasSession = true
    let tabBSocketOpen = true
    let tabBProbeCalls = 0
    let tabBAuthErrors = 0
    let tabBRemoteRotated = 0
    const tabBSeenKeys = new Set<string>()

    const tabBCoordinator = new DisconnectProbeCoordinator({
      getEpoch: () => 1,
      isProbeSuppressed: () => false,
      getRotationGraceUntil: () => tabBGraceUntil,
      hasSession: () => tabBHasSession,
      isSocketOpen: () => tabBSocketOpen,
      probeSession: async () => {
        tabBProbeCalls += 1
        // During rotation, old cookie would 401 if probed prematurely.
        throw new ApiClientError(401, 'unauthorized', 'revoked')
      },
      onAuthError: () => {
        tabBAuthErrors += 1
      },
      now: () => nowMs,
    })

    let seqTs = nowMs
    const deliverToTabB = (kind: AuthSyncEventKind, serverUrl: string) => {
      const ev: AuthSyncEvent = { kind, serverUrl, senderId: 'tab-a', ts: ++seqTs }
      processAuthSyncEvent({
        event: ev,
        tabId: 'tab-b',
        serverUrl: '',
        handledSyncKeys: tabBSeenKeys,
        hasSession: tabBHasSession,
        usesCookieAuth: true,
        now: () => nowMs,
        setRotationGraceUntil: (until) => {
          tabBGraceUntil = until
        },
        onClearSession: () => {
          tabBHasSession = false
        },
        onRemoteLogin: () => {},
        onRemoteSessionRotated: () => {
          tabBRemoteRotated += 1
          // Rehydration succeeds with new cookie and reconnects WS, cancelling deferred probe.
          tabBCoordinator.cancelDeferred()
          tabBSocketOpen = true
        },
        onRemoteRotationAborted: () => {
          tabBCoordinator.onRotationAborted()
        },
      })
    }

    const changePwdRequest = deferred<ChangePasswordResponse>()
    const tabASession: ActiveSession = {
      token: null,
      user: ALICE,
      serverUrl: '',
      revision: 1,
    }

    const changePromise = executePasswordChange({
      current: tabASession,
      currentPassword: 'old-password-123',
      newPassword: 'new-password-456',
      keepCurrentSession: true,
      usesCookieAuth: true,
      changePassword: () => changePwdRequest.promise,
      getEpoch: () => 1,
      getSignal: () => new AbortController().signal,
      setSuppressDisconnectProbe: (suppressed) => {
        tabASuppressed = suppressed
      },
      broadcastAuthEvent: (kind, serverUrl) => {
        broadcasts.push({ kind, serverUrl })
        deliverToTabB(kind, serverUrl)
      },
      onRotatedToken: () => {
        assert.fail('cookie mode must never store a raw bearer token')
      },
      onReconnectWs: () => {
        tabAReconnects += 1
      },
      onClearSession: (opts) => {
        tabACleared.push(opts)
      },
      onHandleAuthError: () => false,
    })

    // Before HTTP 200 returns, Tab A already broadcast session_rotating and suppressed its probe.
    assert.equal(tabASuppressed, true)
    assert.deepEqual(broadcasts, [{ kind: 'session_rotating', serverUrl: '' }])
    assert.equal(tabBGraceUntil, nowMs + ROTATION_GRACE_WINDOW_MS)

    // Server closes Tab B's old WebSocket BEFORE Tab A's HTTP 200 + Set-Cookie arrives.
    tabBSocketOpen = false
    tabBCoordinator.handleDisconnect(1)
    await flushMicrotasks()

    // Tab B must defer probing instead of firing GET /users/me with the old cookie and broadcasting logout.
    assert.equal(tabBProbeCalls, 0)
    assert.equal(tabBAuthErrors, 0)
    assert.equal(tabBCoordinator.hasDeferredProbe(), true)

    // Tab A's HTTP 200 + Set-Cookie resolves.
    nowMs += 200
    changePwdRequest.resolve({ revoked_sessions: 1, session_rotated: true })
    const result = await changePromise

    assert.deepEqual(result, { revoked_sessions: 1, session_rotated: true, token: null })
    assert.equal(tabASuppressed, false)
    assert.equal(tabAReconnects, 1)
    assert.equal(tabACleared.length, 0)
    assert.deepEqual(broadcasts, [
      { kind: 'session_rotating', serverUrl: '' },
      { kind: 'session_rotated', serverUrl: '' },
    ])

    // Tab B cleared its grace window, rehydrated, and never probed with the old cookie or logged out.
    assert.equal(tabBGraceUntil, 0)
    assert.equal(tabBRemoteRotated, 1)
    assert.equal(tabBCoordinator.hasDeferredProbe(), false)

    // Even well past the grace window, no stale deferred probe fires.
    nowMs += ROTATION_GRACE_WINDOW_MS + 1_000
    mock.timers.tick(ROTATION_GRACE_WINDOW_MS + 1_000)
    await flushMicrotasks()
    assert.equal(tabBProbeCalls, 0)
    assert.equal(tabBAuthErrors, 0)
    assert.equal(tabBHasSession, true)
  })

  it('broadcasts session_rotation_aborted on failure, clears sibling grace window, and re-checks if disconnected', async () => {
    let nowMs = 1_700_000_000_000
    const broadcasts: Array<{ kind: AuthSyncEventKind; serverUrl: string }> = []
    let tabASuppressed = false
    let tabBGraceUntil = 0
    let tabBSocketOpen = false
    let tabBProbeCalls = 0
    let tabBAuthErrors = 0
    const tabBSeenKeys = new Set<string>()

    const tabBCoordinator = new DisconnectProbeCoordinator({
      getEpoch: () => 1,
      isProbeSuppressed: () => false,
      getRotationGraceUntil: () => tabBGraceUntil,
      hasSession: () => true,
      isSocketOpen: () => tabBSocketOpen,
      probeSession: async () => {
        tabBProbeCalls += 1
        throw new ApiClientError(401, 'unauthorized', 'session expired')
      },
      onAuthError: () => {
        tabBAuthErrors += 1
      },
      now: () => nowMs,
    })

    let seqTs = nowMs
    const deliverToTabB = (kind: AuthSyncEventKind, serverUrl: string) => {
      const ev: AuthSyncEvent = { kind, serverUrl, senderId: 'tab-a', ts: ++seqTs }
      processAuthSyncEvent({
        event: ev,
        tabId: 'tab-b',
        serverUrl: '',
        handledSyncKeys: tabBSeenKeys,
        hasSession: true,
        usesCookieAuth: true,
        now: () => nowMs,
        setRotationGraceUntil: (until) => {
          tabBGraceUntil = until
        },
        onClearSession: () => {},
        onRemoteLogin: () => {},
        onRemoteSessionRotated: () => {},
        onRemoteRotationAborted: () => {
          tabBCoordinator.onRotationAborted()
        },
      })
    }

    const changePwdRequest = deferred<ChangePasswordResponse>()
    const changePromise = executePasswordChange({
      current: { token: null, user: ALICE, serverUrl: '', revision: 1 },
      currentPassword: 'wrong-password',
      newPassword: 'new-password-456',
      keepCurrentSession: true,
      usesCookieAuth: true,
      changePassword: () => changePwdRequest.promise,
      getEpoch: () => 1,
      getSignal: () => new AbortController().signal,
      setSuppressDisconnectProbe: (suppressed) => {
        tabASuppressed = suppressed
      },
      broadcastAuthEvent: (kind, serverUrl) => {
        broadcasts.push({ kind, serverUrl })
        deliverToTabB(kind, serverUrl)
      },
      onRotatedToken: () => {},
      onReconnectWs: () => {},
      onClearSession: () => {
        assert.fail('wrong current password must not clear Tab A session')
      },
      onHandleAuthError: () => {
        assert.fail('wrong current password must not invoke handleAuthError')
      },
    })

    // Tab B disconnects while Tab A's changePassword is in flight -> deferred.
    tabBCoordinator.handleDisconnect(1)
    assert.equal(tabBProbeCalls, 0)
    assert.equal(tabBCoordinator.hasDeferredProbe(), true)

    // Tab A fails with wrong current password (403 invalid_current_password) -> broadcasts session_rotation_aborted.
    nowMs += 100
    changePwdRequest.reject(
      new ApiClientError(403, 'invalid_current_password', 'Current password is incorrect'),
    )
    await assert.rejects(changePromise, /Current password is incorrect/)

    await flushMicrotasks()
    assert.equal(tabASuppressed, false)
    assert.deepEqual(broadcasts, [
      { kind: 'session_rotating', serverUrl: '' },
      { kind: 'session_rotation_aborted', serverUrl: '' },
    ])
    // Tab B immediately cleared its grace window and ran its deferred disconnect probe.
    assert.equal(tabBGraceUntil, 0)
    assert.equal(tabBProbeCalls, 1)
    assert.equal(tabBAuthErrors, 1)
  })

  it('does not fire an unnecessary probe on session_rotation_aborted when sibling socket remained connected', async () => {
    const nowMs = 1_700_000_000_000
    let graceUntil = 0
    let probeCalls = 0
    const seen = new Set<string>()

    const coordinator = new DisconnectProbeCoordinator({
      getEpoch: () => 1,
      isProbeSuppressed: () => false,
      getRotationGraceUntil: () => graceUntil,
      hasSession: () => true,
      isSocketOpen: () => true,
      probeSession: async () => {
        probeCalls += 1
      },
      onAuthError: () => {},
      now: () => nowMs,
    })

    processAuthSyncEvent({
      event: { kind: 'session_rotating', serverUrl: '', senderId: 'tab-a', ts: 1 },
      tabId: 'tab-b',
      serverUrl: '',
      handledSyncKeys: seen,
      hasSession: true,
      usesCookieAuth: true,
      now: () => nowMs,
      setRotationGraceUntil: (until) => {
        graceUntil = until
      },
      onClearSession: () => {},
      onRemoteLogin: () => {},
      onRemoteSessionRotated: () => {},
      onRemoteRotationAborted: () => coordinator.onRotationAborted(),
    })
    assert.equal(graceUntil, nowMs + ROTATION_GRACE_WINDOW_MS)

    processAuthSyncEvent({
      event: { kind: 'session_rotation_aborted', serverUrl: '', senderId: 'tab-a', ts: 2 },
      tabId: 'tab-b',
      serverUrl: '',
      handledSyncKeys: seen,
      hasSession: true,
      usesCookieAuth: true,
      now: () => nowMs,
      setRotationGraceUntil: (until) => {
        graceUntil = until
      },
      onClearSession: () => {},
      onRemoteLogin: () => {},
      onRemoteSessionRotated: () => {},
      onRemoteRotationAborted: () => coordinator.onRotationAborted(),
    })

    await flushMicrotasks()
    assert.equal(graceUntil, 0)
    assert.equal(probeCalls, 0)
  })

  it('bounds the grace window so a deferred probe still fires if the rotating tab never finishes', async () => {
    let nowMs = 1_700_000_000_000
    const graceUntil = nowMs + ROTATION_GRACE_WINDOW_MS
    let probeCalls = 0
    let authErrors = 0

    const coordinator = new DisconnectProbeCoordinator({
      getEpoch: () => 1,
      isProbeSuppressed: () => false,
      getRotationGraceUntil: () => graceUntil,
      hasSession: () => true,
      isSocketOpen: () => false,
      probeSession: async () => {
        probeCalls += 1
        throw new ApiClientError(401, 'unauthorized', 'revoked')
      },
      onAuthError: () => {
        authErrors += 1
      },
      now: () => nowMs,
    })

    coordinator.handleDisconnect(1)
    assert.equal(probeCalls, 0)

    // Still inside grace window at 9.9s -> no probe yet.
    nowMs += ROTATION_GRACE_WINDOW_MS - 100
    mock.timers.tick(ROTATION_GRACE_WINDOW_MS - 100)
    await flushMicrotasks()
    assert.equal(probeCalls, 0)
    assert.equal(authErrors, 0)

    // At 10s grace expiry -> deferred probe fires and signs out on 401.
    nowMs += 100
    mock.timers.tick(100)
    await flushMicrotasks()
    assert.equal(probeCalls, 1)
    assert.equal(authErrors, 1)
  })

  it('preserves immediate sign-out on genuine session revocation when no session_rotating is active', async () => {
    let probeCalls = 0
    const authErrors: Array<{ err: unknown; epoch: number }> = []

    const coordinator = new DisconnectProbeCoordinator({
      getEpoch: () => 3,
      isProbeSuppressed: () => false,
      getRotationGraceUntil: () => 0,
      hasSession: () => true,
      isSocketOpen: () => false,
      probeSession: async () => {
        probeCalls += 1
        throw new ApiClientError(401, 'unauthorized', 'revoked')
      },
      onAuthError: (err, epoch) => {
        authErrors.push({ err, epoch })
      },
    })

    coordinator.handleDisconnect(3)
    await flushMicrotasks()

    assert.equal(probeCalls, 1)
    assert.equal(authErrors.length, 1)
    assert.equal(authErrors[0].epoch, 3)
    assert.equal(coordinator.hasDeferredProbe(), false)
  })

  it('ignores session_rotating events in cross-origin mode while still honoring remote logout', () => {
    let graceUntil = 123_456
    const cleared: Array<{ reason?: string; broadcast?: boolean }> = []
    const seen = new Set<string>()

    const rotRes = processAuthSyncEvent({
      event: { kind: 'session_rotating', serverUrl: 'https://chat.example.com', senderId: 'tab-a', ts: 1 },
      tabId: 'tab-b',
      serverUrl: 'https://chat.example.com',
      handledSyncKeys: seen,
      hasSession: true,
      usesCookieAuth: false,
      setRotationGraceUntil: (until) => {
        graceUntil = until
      },
      onClearSession: (opts) => cleared.push(opts),
      onRemoteLogin: () => {},
      onRemoteSessionRotated: () => {},
      onRemoteRotationAborted: () => {},
    })
    assert.equal(rotRes, 'ignored')
    assert.equal(graceUntil, 123_456)

    const logoutRes = processAuthSyncEvent({
      event: { kind: 'logout', serverUrl: 'https://chat.example.com', senderId: 'tab-a', ts: 2 },
      tabId: 'tab-b',
      serverUrl: 'https://chat.example.com',
      handledSyncKeys: seen,
      hasSession: true,
      usesCookieAuth: false,
      setRotationGraceUntil: (until) => {
        graceUntil = until
      },
      onClearSession: (opts) => cleared.push(opts),
      onRemoteLogin: () => {},
      onRemoteSessionRotated: () => {},
      onRemoteRotationAborted: () => {},
    })
    assert.equal(logoutRes, 'logout')
    assert.equal(graceUntil, 0)
    assert.deepEqual(cleared, [{ reason: 'remote_logout', broadcast: false }])
  })

  it('ignores cross-origin auth sync events whose serverUrl does not match the active server', () => {
    const seen = new Set<string>()
    let graceCalls = 0
    let clearCalls = 0
    let remoteCalls = 0

    const handled = processAuthSyncEvent({
      event: {
        kind: 'logout',
        serverUrl: 'https://other.example.com',
        senderId: 'tab-other',
        ts: Date.now(),
      },
      tabId: 'tab-self',
      serverUrl: '',
      handledSyncKeys: seen,
      hasSession: true,
      usesCookieAuth: true,
      setRotationGraceUntil: () => {
        graceCalls += 1
      },
      onClearSession: () => {
        clearCalls += 1
      },
      onRemoteLogin: () => {
        remoteCalls += 1
      },
      onRemoteSessionRotated: () => {
        remoteCalls += 1
      },
      onRemoteRotationAborted: () => {
        remoteCalls += 1
      },
    })

    assert.equal(handled, 'ignored')
    assert.equal(seen.size, 0)
    assert.equal(graceCalls, 0)
    assert.equal(clearCalls, 0)
    assert.equal(remoteCalls, 0)
  })

  it('defers an already-in-flight 401 probe if session_rotating arrives before the 401 resolves', async () => {
    let nowMs = 1_700_000_000_000
    let graceUntil = 0
    let authErrors = 0
    let probeCount = 0
    const firstProbe = deferred<void>()

    const coordinator = new DisconnectProbeCoordinator({
      getEpoch: () => 1,
      isProbeSuppressed: () => false,
      getRotationGraceUntil: () => graceUntil,
      hasSession: () => true,
      isSocketOpen: () => false,
      probeSession: () => {
        probeCount += 1
        if (probeCount === 1) return firstProbe.promise
        return Promise.resolve()
      },
      onAuthError: () => {
        authErrors += 1
      },
      now: () => nowMs,
    })

    // Probe starts before session_rotating arrives.
    coordinator.handleDisconnect(1)
    assert.equal(probeCount, 1)

    // Sibling tab starts rotating before the 401 returns.
    graceUntil = nowMs + ROTATION_GRACE_WINDOW_MS
    firstProbe.reject(new ApiClientError(401, 'unauthorized', 'revoked'))
    await flushMicrotasks()

    // Must defer instead of calling onAuthError (which would broadcast logout to Tab A).
    assert.equal(authErrors, 0)
    assert.equal(coordinator.hasDeferredProbe(), true)

    // When the grace window elapses, re-probe runs with the rotated cookie and succeeds.
    nowMs += ROTATION_GRACE_WINDOW_MS
    mock.timers.tick(ROTATION_GRACE_WINDOW_MS)
    await flushMicrotasks()
    assert.equal(probeCount, 2)
    assert.equal(authErrors, 0)
  })
})

describe('cross-origin rotated-token session refresh and password form cleanup', () => {
  it('returns the fresh rotated bearer token and refreshes GET /api/v1/sessions without ever sending the revoked token', async () => {
    const requests: Array<{ url: string; method: string; authHeader: string | undefined }> = []
    const activeSessions: SessionInfo[] = [
      {
        id: 'sess-new',
        user_agent: 'Mozilla/5.0',
        created_at: '2026-12-29T09:00:00Z',
        last_seen_at: '2026-12-29T09:00:01Z',
        is_current: true,
      },
    ]

    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
      const method = init?.method ?? 'GET'
      const headers = (init?.headers ?? {}) as Record<string, string>
      requests.push({ url, method, authHeader: headers.Authorization })

      if (url.endsWith('/api/v1/auth/change-password')) {
        assert.equal(headers.Authorization, 'Bearer tok-revoked-old')
        return new Response(
          JSON.stringify({
            revoked_sessions: 2,
            session_rotated: true,
            token: 'tok-fresh-new',
          }),
          { status: 200 },
        )
      }
      if (url.endsWith('/api/v1/sessions')) {
        if (headers.Authorization !== 'Bearer tok-fresh-new') {
          return new Response(
            JSON.stringify({ error: { code: 'unauthorized', message: 'revoked token' } }),
            { status: 401 },
          )
        }
        return new Response(JSON.stringify({ sessions: activeSessions }), { status: 200 })
      }
      throw new Error(`Unexpected request: ${method} ${url}`)
    }) as typeof fetch

    const api = new MessengerApi('https://chat.example.com')
    assert.equal(api.usesCookieAuth(), false)

    let currentSession: ActiveSession = {
      token: 'tok-revoked-old',
      user: ALICE,
      serverUrl: 'https://chat.example.com',
      revision: 1,
    }
    let formCleared = 0
    let successCalls = 0
    let refreshedSessions: SessionInfo[] = []
    let refreshPromise: Promise<void> | null = null
    let revokedCalls = 0

    // Simulate SecurityModal still closing over stale prop `sessionToken = 'tok-revoked-old'`
    // before React re-renders with `tok-fresh-new`.
    const stalePropToken = currentSession.token

    await runPasswordChangeFlow({
      onChangePassword: () =>
        executePasswordChange({
          current: currentSession,
          currentPassword: 'old-password-123',
          newPassword: 'new-password-456',
          keepCurrentSession: true,
          usesCookieAuth: api.usesCookieAuth(),
          changePassword: (cur, next, keep, opts) => api.changePassword(cur, next, keep, opts),
          getEpoch: () => 1,
          getSignal: () => new AbortController().signal,
          setSuppressDisconnectProbe: () => {},
          broadcastAuthEvent: () => {},
          onRotatedToken: (updated) => {
            currentSession = updated
          },
          onReconnectWs: () => {},
          onClearSession: () => {
            revokedCalls += 1
          },
          onHandleAuthError: () => false,
        }),
      keepCurrentSession: true,
      clearPasswordForm: () => {
        formCleared += 1
      },
      isMounted: () => true,
      onSuccessMessage: (res) => {
        successCalls += 1
        assert.equal(res.token, 'tok-fresh-new')
      },
      onRefreshSessions: (freshToken) => {
        assert.notEqual(freshToken, stalePropToken)
        assert.equal(freshToken, 'tok-fresh-new')
        refreshPromise = api.listSessions({ token: freshToken }).then((list) => {
          refreshedSessions = list
        })
      },
    })

    assert.ok(refreshPromise !== null)
    await refreshPromise

    assert.equal(currentSession.token, 'tok-fresh-new')
    assert.equal(formCleared, 1)
    assert.equal(successCalls, 1)
    assert.equal(revokedCalls, 0)
    assert.deepEqual(refreshedSessions, activeSessions)
    assert.deepEqual(requests, [
      {
        url: 'https://chat.example.com/api/v1/auth/change-password',
        method: 'POST',
        authHeader: 'Bearer tok-revoked-old',
      },
      {
        url: 'https://chat.example.com/api/v1/sessions',
        method: 'GET',
        authHeader: 'Bearer tok-fresh-new',
      },
    ])
  })

  it('keeps token null in same-origin cookie mode and refreshes GET /api/v1/sessions via cookies', async () => {
    const requests: Array<{ url: string; authHeader: string | undefined }> = []
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
      const headers = (init?.headers ?? {}) as Record<string, string>
      requests.push({ url, authHeader: headers.Authorization })
      if (url.endsWith('/api/v1/auth/change-password')) {
        return new Response(JSON.stringify({ revoked_sessions: 1, session_rotated: true }), {
          status: 200,
        })
      }
      if (url.endsWith('/api/v1/sessions')) {
        return new Response(JSON.stringify({ sessions: [] }), { status: 200 })
      }
      throw new Error(`Unexpected request: ${url}`)
    }) as typeof fetch

    const api = new MessengerApi('')
    assert.equal(api.usesCookieAuth(), true)

    let refreshPromise: Promise<void> | null = null
    let formCleared = 0

    await runPasswordChangeFlow({
      onChangePassword: () =>
        executePasswordChange({
          current: { token: null, user: ALICE, serverUrl: '', revision: 1 },
          currentPassword: 'old-password-123',
          newPassword: 'new-password-456',
          keepCurrentSession: true,
          usesCookieAuth: true,
          changePassword: (cur, next, keep, opts) => api.changePassword(cur, next, keep, opts),
          getEpoch: () => 1,
          getSignal: () => new AbortController().signal,
          setSuppressDisconnectProbe: () => {},
          broadcastAuthEvent: () => {},
          onRotatedToken: () => {
            assert.fail('cookie mode must never rotate an in-memory bearer token')
          },
          onReconnectWs: () => {},
          onClearSession: () => {},
          onHandleAuthError: () => false,
        }),
      keepCurrentSession: true,
      clearPasswordForm: () => {
        formCleared += 1
      },
      isMounted: () => true,
      onSuccessMessage: (res) => {
        assert.equal(res.token, null)
      },
      onRefreshSessions: (freshToken) => {
        assert.equal(freshToken, null)
        refreshPromise = api.listSessions({ token: freshToken }).then(() => {})
      },
    })

    assert.ok(refreshPromise !== null)
    await refreshPromise
    assert.equal(formCleared, 1)
    assert.deepEqual(requests, [
      { url: '/api/v1/auth/change-password', authHeader: undefined },
      { url: '/api/v1/sessions', authHeader: undefined },
    ])
  })

  it('clears password form defensively on keepCurrentSession === false without calling listSessions', async () => {
    const clearedSessions: Array<{ reason?: string; broadcast?: boolean }> = []
    let formCleared = 0
    let refreshCalled = 0
    let successCalled = 0

    const result = await runPasswordChangeFlow({
      onChangePassword: () =>
        executePasswordChange({
          current: {
            token: 'tok-old',
            user: ALICE,
            serverUrl: 'https://chat.example.com',
            revision: 1,
          },
          currentPassword: 'old-password-123',
          newPassword: 'new-password-456',
          keepCurrentSession: false,
          usesCookieAuth: false,
          changePassword: async () => ({ revoked_sessions: 3, session_rotated: false }),
          getEpoch: () => 1,
          getSignal: () => new AbortController().signal,
          setSuppressDisconnectProbe: () => {},
          broadcastAuthEvent: () => {},
          onRotatedToken: () => {
            assert.fail('must not rotate token when keepCurrentSession is false')
          },
          onReconnectWs: () => {
            assert.fail('must not reconnect WS when keepCurrentSession is false')
          },
          onClearSession: (opts) => {
            clearedSessions.push(opts)
          },
          onHandleAuthError: () => false,
        }),
      keepCurrentSession: false,
      clearPasswordForm: () => {
        formCleared += 1
      },
      isMounted: () => true,
      onSuccessMessage: () => {
        successCalled += 1
      },
      onRefreshSessions: () => {
        refreshCalled += 1
      },
    })

    assert.deepEqual(result, { revoked_sessions: 3, session_rotated: false, token: null })
    assert.deepEqual(clearedSessions, [{ reason: 'password_changed', broadcast: true }])
    assert.equal(formCleared, 1)
    assert.equal(successCalled, 0)
    assert.equal(refreshCalled, 0)
  })
})

describe('startup cookie session hydration', () => {
  it('skips GET /api/v1/users/me on cross-origin startup while purging legacy messenger.session', async () => {
    const localStorage = makeStorage({
      [LEGACY_STORAGE_SESSION]: JSON.stringify({ token: 'legacy-token' }),
      [STORAGE_SERVER_URL]: 'https://remote.example.com',
    })
    const sessionStorage = makeStorage({
      [LEGACY_STORAGE_SESSION]: JSON.stringify({ token: 'legacy-session-token' }),
    })
    ;(globalThis as { window?: unknown }).window = {
      location: { origin: 'https://app.example.com', protocol: 'https:', host: 'app.example.com' },
      localStorage,
      sessionStorage,
    }

    let fetchCalls = 0
    globalThis.fetch = (async () => {
      fetchCalls += 1
      throw new Error('GET /api/v1/users/me must not be called for cross-origin startup')
    }) as typeof fetch

    let adoptedUser: User | null = null
    let finishCalls = 0

    const adopted = await hydrateCookieSession({
      serverUrl: 'https://remote.example.com',
      signal: new AbortController().signal,
      isStale: () => false,
      hasSession: () => false,
      onAdoptUser: (user) => {
        adoptedUser = user
      },
      onFinishHydrating: () => {
        finishCalls += 1
      },
    })

    assert.equal(adopted, false)
    assert.equal(fetchCalls, 0)
    assert.equal(adoptedUser, null)
    assert.equal(finishCalls, 1)
    assert.equal(localStorage.getItem(LEGACY_STORAGE_SESSION), null)
    assert.equal(sessionStorage.getItem(LEGACY_STORAGE_SESSION), null)
    assert.equal(localStorage.getItem(STORAGE_SERVER_URL), 'https://remote.example.com')
  })

  it('probes GET /api/v1/users/me with credentials: include on same-origin startup and adopts the user', async () => {
    const localStorage = makeStorage({
      [LEGACY_STORAGE_SESSION]: JSON.stringify({ token: 'legacy-token' }),
    })
    ;(globalThis as { window?: unknown }).window = {
      location: { origin: 'https://app.example.com', protocol: 'https:', host: 'app.example.com' },
      localStorage,
      sessionStorage: makeStorage(),
    }

    const fetchCalls: Array<{ url: string; credentials: RequestCredentials | undefined }> = []
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
      fetchCalls.push({ url, credentials: init?.credentials })
      return new Response(JSON.stringify(ALICE), { status: 200 })
    }) as typeof fetch

    const adoptedUsers: Array<{ user: User; serverUrl: string }> = []
    let finishCalls = 0

    const adopted = await hydrateCookieSession({
      serverUrl: '',
      signal: new AbortController().signal,
      isStale: () => false,
      hasSession: () => false,
      onAdoptUser: (user, serverUrl) => {
        adoptedUsers.push({ user, serverUrl })
      },
      onFinishHydrating: () => {
        finishCalls += 1
      },
    })

    assert.equal(adopted, true)
    assert.deepEqual(fetchCalls, [{ url: '/api/v1/users/me', credentials: 'include' }])
    assert.deepEqual(adoptedUsers, [{ user: ALICE, serverUrl: '' }])
    assert.equal(finishCalls, 0)
    assert.equal(localStorage.getItem(LEGACY_STORAGE_SESSION), null)
  })
})

describe('password change structured error classification', () => {
  it('keeps user signed in and maps 403 invalid_current_password to inline field error regardless of message text', async () => {
    const broadcasts: Array<{ kind: AuthSyncEventKind; serverUrl: string }> = []
    let authErrorCalls = 0
    let clearSessionCalls = 0

    const wrongPwdErr = new ApiClientError(403, 'invalid_current_password', 'Verification failed')

    let caught: unknown
    try {
      await executePasswordChange({
        current: { token: null, user: ALICE, serverUrl: '', revision: 1 },
        currentPassword: 'wrong-password',
        newPassword: 'new-strong-password',
        keepCurrentSession: true,
        usesCookieAuth: true,
        changePassword: async () => {
          throw wrongPwdErr
        },
        getEpoch: () => 2,
        getSignal: () => new AbortController().signal,
        setSuppressDisconnectProbe: () => {},
        broadcastAuthEvent: (kind, serverUrl) => {
          broadcasts.push({ kind, serverUrl })
        },
        onRotatedToken: () => {
          assert.fail('must not rotate token on failure')
        },
        onReconnectWs: () => {
          assert.fail('must not reconnect WS on failure')
        },
        onClearSession: () => {
          clearSessionCalls += 1
        },
        onHandleAuthError: () => {
          authErrorCalls += 1
          return true
        },
      })
    } catch (err) {
      caught = err
    }

    assert.equal(caught, wrongPwdErr)
    assert.equal(authErrorCalls, 0)
    assert.equal(clearSessionCalls, 0)
    assert.deepEqual(broadcasts, [
      { kind: 'session_rotating', serverUrl: '' },
      { kind: 'session_rotation_aborted', serverUrl: '' },
    ])
    assert.deepEqual(classifyPasswordChangeError(caught), {
      kind: 'current_password',
      message: 'Current password is incorrect.',
    })
  })

  it('signs the user out on 401 unauthorized even when message text mentions current password or varies', async () => {
    for (const message of [
      'Session expired',
      'Current password check aborted: session revoked',
      'Token no longer valid',
    ]) {
      const broadcasts: Array<{ kind: AuthSyncEventKind; serverUrl: string }> = []
      const authErrors: Array<{ err: unknown; epoch: number }> = []
      const unauthorizedErr = new ApiClientError(401, 'unauthorized', message)

      let caught: unknown
      try {
        await executePasswordChange({
          current: { token: null, user: ALICE, serverUrl: '', revision: 1 },
          currentPassword: 'old-password-123',
          newPassword: 'new-strong-password',
          keepCurrentSession: true,
          usesCookieAuth: true,
          changePassword: async () => {
            throw unauthorizedErr
          },
          getEpoch: () => 5,
          getSignal: () => new AbortController().signal,
          setSuppressDisconnectProbe: () => {},
          broadcastAuthEvent: (kind, serverUrl) => {
            broadcasts.push({ kind, serverUrl })
          },
          onRotatedToken: () => {
            assert.fail('must not rotate token on 401')
          },
          onReconnectWs: () => {
            assert.fail('must not reconnect WS on 401')
          },
          onClearSession: () => {},
          onHandleAuthError: (err, epoch) => {
            authErrors.push({ err, epoch })
            return true
          },
        })
      } catch (err) {
        caught = err
      }

      assert.equal(caught, unauthorizedErr)
      assert.deepEqual(authErrors, [{ err: unauthorizedErr, epoch: 5 }])
      // Because willLogout is true, session_rotation_aborted is not broadcast after logout.
      assert.deepEqual(broadcasts, [{ kind: 'session_rotating', serverUrl: '' }])
      assert.deepEqual(classifyPasswordChangeError(caught), { kind: 'unauthorized' })
    }
  })

  it('maps non-auth errors to a form-level error message', () => {
    assert.deepEqual(
      classifyPasswordChangeError(new ApiClientError(429, 'rate_limited', 'slow down')),
      {
        kind: 'form',
        message: 'Too many requests — please wait a moment and try again.',
      },
    )
    assert.deepEqual(
      classifyPasswordChangeError(new ApiClientError(400, 'invalid_input', 'Password too short')),
      {
        kind: 'form',
        message: 'Password too short',
      },
    )
  })
})
