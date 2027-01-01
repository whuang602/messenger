import type { EpochLocalMeta, PinnedIdentity } from './types.ts'

/**
 * Persisted local E2EE state for one `(serverOrigin, userId)` account.
 *
 * Private key handles (`rootIdentityPrivateKey`, `deviceSignPrivateKey`, `deviceDhPrivateKey`,
 * `backupKey`) are stored as non-extractable WebCrypto `CryptoKey` objects via IndexedDB
 * structured clone. The raw Recovery Key string is NEVER persisted anywhere.
 * `sealedRootPrivD` holds the 32-byte Root Identity scalar encrypted under `backupKey`
 * (AES-256-GCM) so incremental Recovery Key backups can re-serialize without storing the
 * raw scalar in plaintext or re-prompting the user. Note that `backupKey` and `sealedRootPrivD`
 * coexist in the same origin's IndexedDB, so an active same-origin XSS payload could invoke
 * `subtle.decrypt`; defense relies on strict CSP, HttpOnly sessions, and React auto-escaping.
 */
export interface E2eeVaultRecord {
  version: 1
  accountKey: string
  userId: string
  deviceId: string
  deviceLabel: string
  rootIdentityPub: string
  rootIdentityPrivateKey: CryptoKey
  deviceSignPub: string
  deviceSignPrivateKey: CryptoKey
  deviceDhPub: string
  deviceDhPrivateKey: CryptoKey
  backupKey: CryptoKey | null
  sealedRootPrivD: { nonce: string; ciphertext: string } | null
  backupVersion: number
  /** `conversationId -> epochStr -> EpochLocalMeta` */
  epochs: Record<string, Record<string, EpochLocalMeta>>
  /** Per-conversation high-water mark of the highest epoch fetched via `listConversationEnvelopes`. */
  syncedEnvelopesUpToEpoch?: Record<string, number>
  /** `peerUserId -> PinnedIdentity` */
  pinnedIdentities: Record<string, PinnedIdentity>
  strictVerifiedOnly: boolean
  strictUpdatedAt?: string
  strictConversations: Record<string, boolean>
  strictConversationsUpdatedAt?: Record<string, string>
  updatedAt: string
}

export interface E2eeVaultStore {
  get(accountKey: string): Promise<E2eeVaultRecord | null>
  put(record: E2eeVaultRecord): Promise<void>
  delete(accountKey: string): Promise<void>
}

export function makeVaultAccountKey(serverUrl: string, userId: string): string {
  const origin = serverUrl.trim() || 'same-origin'
  return `${origin}::${userId.toLowerCase()}`
}

const inProcessVaultLocks = new Map<string, Promise<void>>()

/**
 * Serializes read-modify-write operations on an account's IndexedDB vault across
 * browser tabs via the Web Locks API (`navigator.locks`), falling back to an
 * in-process per-account promise queue in Node / environments without `navigator.locks`.
 */
export async function withVaultAccountLock<T>(
  accountKey: string,
  fn: () => Promise<T>,
): Promise<T> {
  const navLocks =
    typeof navigator !== 'undefined' &&
    'locks' in navigator &&
    typeof navigator.locks?.request === 'function'
      ? navigator.locks
      : null

  if (navLocks) {
    return navLocks.request(`messenger-e2ee-vault:${accountKey}`, { mode: 'exclusive' }, () => fn())
  }

  const prev = inProcessVaultLocks.get(accountKey) ?? Promise.resolve()
  let release!: () => void
  const next = new Promise<void>((resolve) => {
    release = resolve
  })
  const queued = prev.then(() => next)
  inProcessVaultLocks.set(accountKey, queued)
  await prev
  try {
    return await fn()
  } finally {
    release()
    if (inProcessVaultLocks.get(accountKey) === queued) {
      inProcessVaultLocks.delete(accountKey)
    }
  }
}

export class MemoryE2eeVaultStore implements E2eeVaultStore {
  private readonly records = new Map<string, E2eeVaultRecord>()

  async get(accountKey: string): Promise<E2eeVaultRecord | null> {
    const rec = this.records.get(accountKey)
    if (!rec) return null
    return {
      ...rec,
      epochs: structuredClone(rec.epochs),
      pinnedIdentities: structuredClone(rec.pinnedIdentities),
      strictConversations: { ...rec.strictConversations },
      strictConversationsUpdatedAt: rec.strictConversationsUpdatedAt
        ? { ...rec.strictConversationsUpdatedAt }
        : undefined,
      sealedRootPrivD: rec.sealedRootPrivD ? { ...rec.sealedRootPrivD } : null,
    }
  }

  async put(record: E2eeVaultRecord): Promise<void> {
    this.records.set(record.accountKey, {
      ...record,
      epochs: structuredClone(record.epochs),
      pinnedIdentities: structuredClone(record.pinnedIdentities),
      strictConversations: { ...record.strictConversations },
      strictConversationsUpdatedAt: record.strictConversationsUpdatedAt
        ? { ...record.strictConversationsUpdatedAt }
        : undefined,
      sealedRootPrivD: record.sealedRootPrivD ? { ...record.sealedRootPrivD } : null,
    })
  }

  async delete(accountKey: string): Promise<void> {
    this.records.delete(accountKey)
  }
}

const IDB_NAME = 'messenger-e2ee-v1'
const IDB_VERSION = 1
const IDB_STORE = 'accounts'

export class IndexedDbE2eeVaultStore implements E2eeVaultStore {
  private dbPromise: Promise<IDBDatabase> | null = null

  private openDb(): Promise<IDBDatabase> {
    if (this.dbPromise) return this.dbPromise
    if (typeof indexedDB === 'undefined') {
      return Promise.reject(new Error('IndexedDB is unavailable'))
    }
    this.dbPromise = new Promise<IDBDatabase>((resolve, reject) => {
      const req = indexedDB.open(IDB_NAME, IDB_VERSION)
      req.onupgradeneeded = () => {
        const db = req.result
        if (!db.objectStoreNames.contains(IDB_STORE)) {
          db.createObjectStore(IDB_STORE, { keyPath: 'accountKey' })
        }
      }
      req.onsuccess = () => {
        const db = req.result
        db.onversionchange = () => {
          db.close()
          this.dbPromise = null
        }
        resolve(db)
      }
      req.onerror = () => {
        this.dbPromise = null
        reject(req.error ?? new Error('Failed to open E2EE IndexedDB vault'))
      }
    })
    return this.dbPromise
  }

  async get(accountKey: string): Promise<E2eeVaultRecord | null> {
    const db = await this.openDb()
    return new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readonly')
      const req = tx.objectStore(IDB_STORE).get(accountKey)
      req.onsuccess = () => resolve((req.result as E2eeVaultRecord | undefined) ?? null)
      req.onerror = () => reject(req.error ?? new Error('Failed to read E2EE vault'))
    })
  }

  async put(record: E2eeVaultRecord): Promise<void> {
    const db = await this.openDb()
    return new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readwrite')
      tx.objectStore(IDB_STORE).put(record)
      tx.oncomplete = () => resolve()
      tx.onerror = () => reject(tx.error ?? new Error('Failed to save E2EE vault'))
    })
  }

  async delete(accountKey: string): Promise<void> {
    const db = await this.openDb()
    return new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readwrite')
      tx.objectStore(IDB_STORE).delete(accountKey)
      tx.oncomplete = () => resolve()
      tx.onerror = () => reject(tx.error ?? new Error('Failed to clear E2EE vault'))
    })
  }
}

export function createDefaultE2eeVaultStore(): E2eeVaultStore {
  if (typeof indexedDB !== 'undefined') {
    return new IndexedDbE2eeVaultStore()
  }
  return new MemoryE2eeVaultStore()
}
