/**
 * Where a persisted session keeps the passkey's PRF output between requests.
 *
 * `PasskeyVault` is the structural subset of keystore-core's `KeyStoreDriver`
 * that the adapter needs (`put`, `use`, `remove`, `getMeta`, `putMeta`,
 * `ready`), so a keystore-web driver can be passed as `session.storage`
 * without a shim. `extensions` is passkey-specific: it tells the adapter what
 * the next approval prompt must ask the authenticator for.
 *
 * Secrets are zeroed with `fill(0)` once they're used; dropping a reference
 * doesn't clear memory.
 */
import { PasskeyError } from './errors'
import { clientSupportsLargeBlob } from './webauthn'

/** Mirrors keystore-core's `Key`: the public description of a stored entry */
export interface PasskeyVaultKey {
  id: string
  type: string
  algorithm: string
  keyUsages?: KeyUsage[]
  extractable: boolean
  format?: string
  publicKey?: Uint8Array
  metadata?: Record<string, unknown>
  version?: number
}

/** Mirrors keystore-core's `DriverMaterial`; this vault stores byte material. */
export type PasskeyVaultMaterial =
  | { kind: 'bytes'; bytes: Uint8Array }
  | { kind: 'cryptokey'; privateKey: CryptoKey; publicKey?: CryptoKey }

/** What an approval prompt asks of the passkey's largeBlob */
export type PasskeyLargeBlobRequest = { read: true } | { write: Uint8Array }

/** What the approval prompt asked for, and what the authenticator answered */
export interface PasskeyVaultContext {
  request?: { largeBlob?: PasskeyLargeBlobRequest }
  /** The blob a `read` returned. The vault zeroes it. */
  largeBlob?: Uint8Array
  /** Whether a `write` was stored, when one was asked for */
  largeBlobWritten?: boolean
  /**
   * For `put`: whether the passkey can store a largeBlob, as its authenticator
   * reported when it was created. Absent when it isn't known, e.g. the passkey
   * was signed in with, so a `write` is the way to find out.
   */
  largeBlobSupported?: boolean
}

export interface PasskeyVault {
  /** Seal byte material under `id`, replacing any entry. Zeroes the bytes. */
  put(id: string, material: PasskeyVaultMaterial, context?: PasskeyVaultContext): Promise<void>
  /** Open the entry and run `callback` with its material, zeroed once it settles */
  use<T>(
    id: string,
    context: PasskeyVaultContext | undefined,
    callback: (material: PasskeyVaultMaterial) => T | Promise<T>
  ): Promise<T>
  remove(id: string): Promise<void>
  getMeta(id: string): Promise<PasskeyVaultKey | undefined>
  putMeta(key: PasskeyVaultKey): Promise<void>
  /**
   * What the next approval prompt for `id` must carry. Called synchronously
   * before the prompt (WebKit drops the user gesture across an await), so it
   * may not do I/O. The adapter zeroes a `write` key after the prompt.
   */
  extensions?(id: string): { largeBlob?: PasskeyLargeBlobRequest } | undefined
  readonly ready?: Promise<void>
}

export interface IndexedDbVaultOptions {
  /**
   * Keep the key that opens each entry in the passkey's largeBlob, so the
   * entry can't be opened without a passkey prompt. Default: `false`
   */
  largeBlob?: boolean
  /** Default: `@txnlab/use-wallet:passkey-vault:v1` */
  dbName?: string
}

interface SealedBlob {
  iv: Uint8Array<ArrayBuffer>
  ciphertext: ArrayBuffer
}

interface VaultRecord {
  id: string
  /** Non-extractable; it never leaves the browser's key storage */
  key: CryptoKey
  /** The material sealed under `key`. Absent once `wrapped`. */
  sealed?: SealedBlob
  /** `sealed`, packed and sealed again under the key in the passkey's largeBlob */
  wrapped?: SealedBlob
  /** Pending largeBlob key, sealed under `key` so every tab writes the same key */
  pendingBlobKey?: SealedBlob
  /** The passkey's provider declined a largeBlob write; don't ask again */
  blobUnsupported: boolean
  meta?: PasskeyVaultKey
}

const DEFAULT_DB_NAME = '@txnlab/use-wallet:passkey-vault:v1'
const STORE_NAME = 'vault'
const AES_GCM_IV_LENGTH = 12
const LARGE_BLOB_KEY_LENGTH = 32

function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  return crypto.getRandomValues(new Uint8Array(new ArrayBuffer(length)))
}

function copyBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return new Uint8Array(bytes)
}

function wipe(blob: SealedBlob): void {
  blob.iv.fill(0)
  new Uint8Array(blob.ciphertext).fill(0)
}

function requestResult<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error)
  })
}

function transactionDone(transaction: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    transaction.oncomplete = () => resolve()
    transaction.onabort = transaction.onerror = () =>
      reject(transaction.error ?? new Error('IndexedDB transaction failed.'))
  })
}

/** `iv || ciphertext`, so one AES-GCM layer can seal another */
function pack(blob: SealedBlob): Uint8Array<ArrayBuffer> {
  const packed = new Uint8Array(blob.iv.length + blob.ciphertext.byteLength)
  packed.set(blob.iv)
  packed.set(new Uint8Array(blob.ciphertext), blob.iv.length)
  return packed
}

function unpack(packed: Uint8Array): SealedBlob {
  if (packed.length <= AES_GCM_IV_LENGTH) {
    throw new PasskeyError('key-store-failed', 'The stored passkey session is malformed.')
  }
  return {
    iv: copyBytes(packed.subarray(0, AES_GCM_IV_LENGTH)),
    ciphertext: copyBytes(packed.subarray(AES_GCM_IV_LENGTH)).buffer
  }
}

/**
 * An IndexedDB vault. Each entry is sealed with AES-GCM under its own
 * non-extractable `CryptoKey`, stored in the same record, so one transaction
 * writes an entry and nothing is shared between entries or tabs.
 *
 * With `largeBlob`, the first approval prompt after `put` writes a random key
 * into the passkey's largeBlob and the sealed entry is sealed again under it;
 * from then on each prompt reads the blob back, so a copy of the browser
 * profile isn't enough to open the entry. Nothing is asked of a browser that
 * says it doesn't implement the extension, or of a passkey whose authenticator
 * reported at creation that it can't store a blob (`put`'s context). A
 * provider that declines the write leaves the entry as it is, and isn't asked
 * again until the next `put`.
 */
export class IndexedDbVault implements PasskeyVault {
  private readonly dbName: string
  private readonly useLargeBlob: boolean
  private readonly database: Promise<IDBDatabase>
  /** What `extensions` should ask for next, per entry, as last read or written */
  private readonly blobStates = new Map<
    string,
    { wrapped: boolean; unsupported: boolean; pendingBlobKey?: Uint8Array<ArrayBuffer> }
  >()
  /** What the browser says about the largeBlob extension, once `clientCheck` settles */
  private clientLargeBlob: boolean | undefined
  private readonly clientCheck: Promise<void>

  constructor(options: IndexedDbVaultOptions = {}) {
    this.dbName = options.dbName ?? DEFAULT_DB_NAME
    this.useLargeBlob = options.largeBlob ?? false
    this.database = this.openDatabase()
    // Every method awaits it and reports the failure; don't also report it unhandled
    this.database.catch(() => {})
    // Settled by the time `put` or `getMeta` returns, so `extensions` can read it synchronously
    this.clientCheck = this.useLargeBlob
      ? clientSupportsLargeBlob().then((supported) => {
          this.clientLargeBlob = supported
        })
      : Promise.resolve()
  }

  get ready(): Promise<void> {
    return Promise.all([this.database, this.clientCheck]).then(() => undefined)
  }

  extensions(id: string): { largeBlob?: PasskeyLargeBlobRequest } | undefined {
    if (!this.useLargeBlob || this.clientLargeBlob === false) return undefined
    const state = this.blobStates.get(id)
    if (!state || state.unsupported) return undefined
    if (state.wrapped) return { largeBlob: { read: true } }
    if (!state.pendingBlobKey) return undefined
    return { largeBlob: { write: copyBytes(state.pendingBlobKey) } }
  }

  async put(
    id: string,
    material: PasskeyVaultMaterial,
    context?: PasskeyVaultContext
  ): Promise<void> {
    const bytes = material.kind === 'bytes' ? material.bytes : undefined
    let pendingBlobKey: Uint8Array<ArrayBuffer> | undefined
    try {
      if (!bytes) {
        throw new PasskeyError('key-store-failed', 'This vault only stores byte material.')
      }
      const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, [
        'encrypt',
        'decrypt'
      ])
      const sealed = await this.seal(key, bytes)
      await this.clientCheck
      const blobUnsupported = this.useLargeBlob && context?.largeBlobSupported === false
      if (this.useLargeBlob && !blobUnsupported) {
        pendingBlobKey = randomBytes(LARGE_BLOB_KEY_LENGTH)
      }
      const record: VaultRecord = { id, key, sealed, blobUnsupported }
      if (pendingBlobKey) record.pendingBlobKey = await this.seal(key, pendingBlobKey)
      await this.writeRecord(record)
      this.setBlobState(id, {
        wrapped: false,
        unsupported: blobUnsupported,
        pendingBlobKey
      })
      pendingBlobKey = undefined
    } catch (error) {
      throw this.asError(error, 'The passkey session could not be stored.')
    } finally {
      bytes?.fill(0)
      pendingBlobKey?.fill(0)
    }
  }

  async use<T>(
    id: string,
    context: PasskeyVaultContext | undefined,
    callback: (material: PasskeyVaultMaterial) => T | Promise<T>
  ): Promise<T> {
    let bytes: Uint8Array<ArrayBuffer> | undefined
    try {
      const record = await this.readRecord(id)
      if (!record) throw new PasskeyError('key-store-failed', 'There is no stored passkey session.')

      bytes = await this.open(record, context)
      const request = context?.request?.largeBlob
      if (request && 'write' in request) await this.recordWrite(record, request.write, context)
      return await callback({ kind: 'bytes', bytes })
    } catch (error) {
      throw this.asError(error, 'The stored passkey session could not be opened.')
    } finally {
      bytes?.fill(0)
      context?.largeBlob?.fill(0)
      const request = context?.request?.largeBlob
      if (request && 'write' in request) request.write.fill(0)
    }
  }

  async remove(id: string): Promise<void> {
    this.clearBlobState(id)
    try {
      const db = await this.database
      const transaction = db.transaction(STORE_NAME, 'readwrite')
      transaction.objectStore(STORE_NAME).delete(id)
      await transactionDone(transaction)
    } catch (error) {
      throw this.asError(error, 'The stored passkey session could not be removed.')
    }
  }

  async getMeta(id: string): Promise<PasskeyVaultKey | undefined> {
    let record: VaultRecord | undefined
    try {
      await this.clientCheck
      record = await this.readRecord(id)
    } catch (error) {
      throw this.asError(error, 'The stored passkey session could not be read.')
    }
    if (!record) {
      this.clearBlobState(id)
      return undefined
    }
    await this.cacheBlobState(record)
    return record.meta ? copyMeta(record.meta) : undefined
  }

  async putMeta(key: PasskeyVaultKey): Promise<void> {
    try {
      const record = await this.readRecord(key.id)
      if (!record) {
        throw new PasskeyError('key-store-failed', 'There is no stored passkey session.')
      }
      record.meta = copyMeta(key)
      await this.writeRecord(record)
    } catch (error) {
      throw this.asError(error, 'The stored passkey session could not be updated.')
    }
  }

  // ---------- Sealing ----------------------------------------------- //

  private async seal(key: CryptoKey, bytes: Uint8Array): Promise<SealedBlob> {
    const iv = randomBytes(AES_GCM_IV_LENGTH)
    // WebCrypto wants a view of a plain ArrayBuffer; the copy is zeroed once sealed
    const plaintext = copyBytes(bytes)
    try {
      return {
        iv,
        ciphertext: await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintext)
      }
    } finally {
      plaintext.fill(0)
    }
  }

  private async unseal(key: CryptoKey, blob: SealedBlob): Promise<Uint8Array<ArrayBuffer>> {
    return new Uint8Array(
      await crypto.subtle.decrypt({ name: 'AES-GCM', iv: blob.iv }, key, blob.ciphertext)
    )
  }

  /** The record's material, opening the largeBlob layer first when there is one */
  private async open(
    record: VaultRecord,
    context: PasskeyVaultContext | undefined
  ): Promise<Uint8Array<ArrayBuffer>> {
    if (!record.wrapped) {
      if (!record.sealed) {
        throw new PasskeyError('key-store-failed', 'The stored passkey session is malformed.')
      }
      return this.unseal(record.key, record.sealed)
    }
    const request = context?.request?.largeBlob
    const largeBlob =
      context?.largeBlob ??
      (context?.largeBlobWritten && request && 'write' in request ? request.write : undefined)
    if (!largeBlob) {
      throw new PasskeyError(
        'key-store-failed',
        "The stored passkey session needs the passkey's largeBlob, which the prompt didn't return."
      )
    }
    const outerKey = await this.importBlobKey(largeBlob)
    const packed = await this.unseal(outerKey, record.wrapped)
    let sealed: SealedBlob
    try {
      sealed = unpack(packed)
    } finally {
      packed.fill(0)
    }
    // The inner layer opens with the key stored next to it; it's what the blob protects
    try {
      return await this.unseal(record.key, sealed)
    } finally {
      wipe(sealed)
    }
  }

  /**
   * Apply the outcome of a largeBlob write the prompt asked for: seal the
   * entry under the key the passkey now holds, dropping the copy that opens
   * without it, or remember that the provider declined.
   */
  private async recordWrite(
    record: VaultRecord,
    blobKey: Uint8Array,
    context: PasskeyVaultContext | undefined
  ): Promise<void> {
    if (!context?.largeBlobWritten) {
      record.blobUnsupported = true
      if (record.pendingBlobKey) wipe(record.pendingBlobKey)
      delete record.pendingBlobKey
      await this.writeRecord(record)
      this.setBlobState(record.id, { wrapped: !!record.wrapped, unsupported: true })
      return
    }
    if (!record.sealed) {
      if (!record.wrapped) {
        throw new PasskeyError('key-store-failed', 'The stored passkey session is malformed.')
      }
      if (record.pendingBlobKey) wipe(record.pendingBlobKey)
      delete record.pendingBlobKey
      this.setBlobState(record.id, { wrapped: true, unsupported: false })
      return // another tab wrapped the entry with this same pending key
    }
    const outerKey = await this.importBlobKey(blobKey)
    const packed = pack(record.sealed)
    try {
      record.wrapped = await this.seal(outerKey, packed)
    } finally {
      packed.fill(0)
    }
    wipe(record.sealed)
    delete record.sealed
    if (record.pendingBlobKey) wipe(record.pendingBlobKey)
    delete record.pendingBlobKey
    record.blobUnsupported = false
    await this.writeRecord(record)
    this.setBlobState(record.id, { wrapped: true, unsupported: false })
  }

  private setBlobState(
    id: string,
    state: { wrapped: boolean; unsupported: boolean; pendingBlobKey?: Uint8Array<ArrayBuffer> }
  ): void {
    this.clearBlobState(id)
    this.blobStates.set(id, state)
  }

  private clearBlobState(id: string): void {
    this.blobStates.get(id)?.pendingBlobKey?.fill(0)
    this.blobStates.delete(id)
  }

  private async cacheBlobState(record: VaultRecord): Promise<void> {
    if (record.wrapped || record.blobUnsupported || !record.pendingBlobKey) {
      this.setBlobState(record.id, {
        wrapped: !!record.wrapped,
        unsupported: record.blobUnsupported
      })
      return
    }
    const pendingBlobKey = await this.unseal(record.key, record.pendingBlobKey)
    this.setBlobState(record.id, { wrapped: false, unsupported: false, pendingBlobKey })
  }

  private async importBlobKey(bytes: Uint8Array): Promise<CryptoKey> {
    if (bytes.length !== LARGE_BLOB_KEY_LENGTH) {
      throw new PasskeyError(
        'key-store-failed',
        `The passkey's largeBlob holds ${bytes.length} bytes, not a ${LARGE_BLOB_KEY_LENGTH}-byte key.`
      )
    }
    const raw = copyBytes(bytes)
    try {
      return await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, [
        'encrypt',
        'decrypt'
      ])
    } finally {
      raw.fill(0)
    }
  }

  // ---------- IndexedDB --------------------------------------------- //

  private asError(error: unknown, message: string): PasskeyError {
    return error instanceof PasskeyError
      ? error
      : new PasskeyError('key-store-failed', message, { cause: error })
  }

  private async readRecord(id: string): Promise<VaultRecord | undefined> {
    const db = await this.database
    const transaction = db.transaction(STORE_NAME, 'readonly')
    const [record] = await Promise.all([
      requestResult(transaction.objectStore(STORE_NAME).get(id) as IDBRequest<VaultRecord>),
      transactionDone(transaction)
    ])
    return record ?? undefined
  }

  private async writeRecord(record: VaultRecord): Promise<void> {
    const db = await this.database
    const transaction = db.transaction(STORE_NAME, 'readwrite')
    transaction.objectStore(STORE_NAME).put(record)
    await transactionDone(transaction)
  }

  private openDatabase(): Promise<IDBDatabase> {
    if (typeof indexedDB === 'undefined') {
      return Promise.reject(
        new PasskeyError('key-store-failed', 'IndexedDB is not available in this browser.')
      )
    }
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(this.dbName, 1)
      request.onupgradeneeded = () => {
        if (!request.result.objectStoreNames.contains(STORE_NAME)) {
          request.result.createObjectStore(STORE_NAME, { keyPath: 'id' })
        }
      }
      request.onsuccess = () => resolve(request.result)
      request.onerror = () => reject(request.error)
      request.onblocked = () => reject(new Error('Opening the passkey vault was blocked.'))
    })
  }
}

function copyMeta(key: PasskeyVaultKey): PasskeyVaultKey {
  return {
    ...key,
    keyUsages: key.keyUsages ? [...key.keyUsages] : undefined,
    publicKey: key.publicKey ? copyBytes(key.publicKey) : undefined,
    metadata: key.metadata ? { ...key.metadata } : undefined
  }
}

/** The vault entry for a passkey account */
export function vaultId(address: string): string {
  return `passkey:${address}`
}

export function createVault(
  storage: 'indexeddb' | 'large-blob' | (() => PasskeyVault)
): PasskeyVault {
  if (typeof storage === 'function') return storage()
  return new IndexedDbVault({ largeBlob: storage === 'large-blob' })
}
