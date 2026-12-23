import { IDBFactory } from 'fake-indexeddb'
import { expectTypeOf } from 'vitest'
import {
  IndexedDbVault,
  vaultId,
  type PasskeyVault,
  type PasskeyVaultContext,
  type PasskeyVaultKey,
  type PasskeyVaultMaterial
} from './vault'

const ID = vaultId('account')
const DB_NAME = '@txnlab/use-wallet:passkey-vault:v1'

interface KeystoreCoreKey {
  id: string
  type: string
  algorithm: string
  keyUsages?: KeyUsage[]
  publicKey?: Uint8Array
  format?: string
  extractable: boolean
  metadata?: Record<string, unknown>
  version?: number
}

type KeystoreCoreMaterial =
  | { kind: 'cryptokey'; privateKey: CryptoKey; publicKey?: CryptoKey }
  | { kind: 'bytes'; bytes: Uint8Array }

interface KeystoreCoreDriver<Context = unknown> {
  readonly capabilities: {
    readonly nativeCryptoKey: boolean
    readonly interactiveUnlock: boolean
    readonly authFactors: readonly string[]
  }
  readonly ready?: Promise<void>
  put(id: string, material: KeystoreCoreMaterial, context?: Context): Promise<void>
  use<T>(
    id: string,
    context: Context | undefined,
    callback: (material: KeystoreCoreMaterial) => T | Promise<T>
  ): Promise<T>
  remove(id: string, context?: Context): Promise<void>
  clear?(context?: Context): Promise<void>
  putMeta(key: KeystoreCoreKey): Promise<void>
  getMeta(id: string): Promise<KeystoreCoreKey | undefined>
  listMeta(): Promise<KeystoreCoreKey[]>
}

expectTypeOf<KeystoreCoreDriver<PasskeyVaultContext>>().toExtend<PasskeyVault>()
expectTypeOf<IndexedDbVault>().toExtend<PasskeyVault>()
expectTypeOf<PasskeyVaultMaterial>().toEqualTypeOf<KeystoreCoreMaterial>()

const metadataFor = (id: string): PasskeyVaultKey => ({
  id,
  type: 'secret-key',
  algorithm: 'raw',
  keyUsages: [],
  extractable: false,
  metadata: { purpose: 'use-wallet-passkey-session' }
})

async function updateRecord(update: (record: Record<string, any>) => void): Promise<void> {
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const request = indexedDB.open(DB_NAME)
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error)
  })
  const transaction = db.transaction('vault', 'readwrite')
  const store = transaction.objectStore('vault')
  const request = store.get(ID)
  await new Promise<void>((resolve, reject) => {
    request.onsuccess = () => {
      update(request.result)
      store.put(request.result)
      resolve()
    }
    request.onerror = () => reject(request.error)
  })
  await new Promise<void>((resolve, reject) => {
    transaction.oncomplete = () => resolve()
    transaction.onerror = transaction.onabort = () => reject(transaction.error)
  })
  db.close()
}

describe('IndexedDbVault', () => {
  beforeEach(() => {
    vi.stubGlobal('indexedDB', new IDBFactory())
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('seals material, separates metadata, and zeroes caller and callback bytes', async () => {
    const vault = new IndexedDbVault()
    const material = new Uint8Array([1, 2, 3, 4])
    await vault.put(ID, { kind: 'bytes', bytes: material })

    expect(material).toEqual(new Uint8Array(4))
    expect(await vault.getMeta(ID)).toBeUndefined()
    const key = metadataFor(ID)
    await vault.putMeta(key)
    expect(await vault.getMeta(ID)).toMatchObject({ id: ID })

    let callbackBytes: Uint8Array | undefined
    const value = await vault.use(ID, undefined, (storedMaterial) => {
      expect(storedMaterial.kind).toBe('bytes')
      if (storedMaterial.kind !== 'bytes') throw new Error('Expected byte material')
      callbackBytes = storedMaterial.bytes
      return [...storedMaterial.bytes]
    })

    expect(value).toEqual([1, 2, 3, 4])
    expect(callbackBytes).toEqual(new Uint8Array(4))
  })

  it('returns no metadata for an absent entry and removes stored entries', async () => {
    const vault = new IndexedDbVault()
    expect(await vault.getMeta(ID)).toBeUndefined()

    await vault.put(ID, { kind: 'bytes', bytes: new Uint8Array([1]) })
    await vault.putMeta(metadataFor(ID))
    await vault.remove(ID)

    expect(await vault.getMeta(ID)).toBeUndefined()
    await expect(vault.use(ID, undefined, () => undefined)).rejects.toMatchObject({
      code: 'key-store-failed'
    })
  })

  it('requires the largeBlob key after a confirmed write', async () => {
    const vault = new IndexedDbVault({ largeBlob: true })
    await vault.put(ID, { kind: 'bytes', bytes: new Uint8Array([5, 6, 7]) })

    const writeRequest = vault.extensions(ID)!.largeBlob!
    expect(writeRequest).toHaveProperty('write')
    const blob = new Uint8Array((writeRequest as { write: Uint8Array }).write)
    await vault.use(
      ID,
      { request: { largeBlob: writeRequest }, largeBlobWritten: true },
      (material) => {
        expect(material.kind).toBe('bytes')
        if (material.kind === 'bytes') expect(material.bytes).toEqual(new Uint8Array([5, 6, 7]))
      }
    )

    expect(vault.extensions(ID)).toEqual({ largeBlob: { read: true } })
    await expect(vault.use(ID, undefined, () => undefined)).rejects.toMatchObject({
      code: 'key-store-failed'
    })
    await expect(
      vault.use(ID, { largeBlob: blob }, (material) => {
        if (material.kind !== 'bytes') throw new Error('Expected byte material')
        return [...material.bytes]
      })
    ).resolves.toEqual([5, 6, 7])
    expect(blob).toEqual(new Uint8Array(32))
  })

  it('restores a shared pending blob key in another vault instance', async () => {
    const first = new IndexedDbVault({ largeBlob: true })
    await first.put(ID, { kind: 'bytes', bytes: new Uint8Array([5]) })
    await first.putMeta(metadataFor(ID))

    const firstRequest = first.extensions(ID)!.largeBlob as { write: Uint8Array }
    const second = new IndexedDbVault({ largeBlob: true })
    await second.getMeta(ID)
    const secondRequest = second.extensions(ID)!.largeBlob as { write: Uint8Array }
    expect(secondRequest.write).toEqual(firstRequest.write)

    await first.use(
      ID,
      { request: { largeBlob: firstRequest }, largeBlobWritten: true },
      () => undefined
    )
    await expect(
      second.use(
        ID,
        { request: { largeBlob: secondRequest }, largeBlobWritten: true },
        (material) => {
          if (material.kind !== 'bytes') throw new Error('Expected byte material')
          return [...material.bytes]
        }
      )
    ).resolves.toEqual([5])
    expect(second.extensions(ID)).toEqual({ largeBlob: { read: true } })
    expect(firstRequest.write).toEqual(new Uint8Array(32))
    expect(secondRequest.write).toEqual(new Uint8Array(32))
  })

  it('restores wrapped state and does not request extensions for unknown entries', async () => {
    const first = new IndexedDbVault({ largeBlob: true })
    await first.put(ID, { kind: 'bytes', bytes: new Uint8Array([6]) })
    await first.putMeta(metadataFor(ID))
    const request = first.extensions(ID)!.largeBlob!
    const blob = new Uint8Array((request as { write: Uint8Array }).write)
    await first.use(
      ID,
      { request: { largeBlob: request }, largeBlobWritten: true },
      () => undefined
    )

    const reloaded = new IndexedDbVault({ largeBlob: true })
    expect(reloaded.extensions(ID)).toBeUndefined()
    await reloaded.getMeta(ID)
    expect(reloaded.extensions(ID)).toEqual({ largeBlob: { read: true } })
    expect(reloaded.extensions(vaultId('unknown'))).toBeUndefined()
    await expect(
      reloaded.use(ID, { largeBlob: blob }, (material) => {
        if (material.kind !== 'bytes') throw new Error('Expected byte material')
        return [...material.bytes]
      })
    ).resolves.toEqual([6])
  })

  it('rejects short largeBlob keys and leaves the entry usable', async () => {
    const vault = new IndexedDbVault({ largeBlob: true })
    await vault.put(ID, { kind: 'bytes', bytes: new Uint8Array([7]) })
    await vault.putMeta(metadataFor(ID))
    const request = vault.extensions(ID)!.largeBlob!
    const blob = new Uint8Array((request as { write: Uint8Array }).write)
    await vault.use(
      ID,
      { request: { largeBlob: request }, largeBlobWritten: true },
      () => undefined
    )

    const shortBlob = new Uint8Array(31)
    await expect(vault.use(ID, { largeBlob: shortBlob }, () => undefined)).rejects.toMatchObject({
      code: 'key-store-failed'
    })
    expect(shortBlob).toEqual(new Uint8Array(31))
    expect(await vault.getMeta(ID)).toMatchObject({ id: ID })
    await expect(
      vault.use(ID, { largeBlob: blob }, (material) => {
        if (material.kind !== 'bytes') throw new Error('Expected byte material')
        return [...material.bytes]
      })
    ).resolves.toEqual([7])
  })

  it('rejects truncated packed data and tampered ciphertext without losing metadata', async () => {
    const vault = new IndexedDbVault({ largeBlob: true })
    await vault.put(ID, { kind: 'bytes', bytes: new Uint8Array([8]) })
    await vault.putMeta(metadataFor(ID))
    const request = vault.extensions(ID)!.largeBlob as { write: Uint8Array }
    const blob = new Uint8Array(request.write)
    await vault.use(
      ID,
      { request: { largeBlob: request }, largeBlobWritten: true },
      () => undefined
    )

    const outerKey = await crypto.subtle.importKey('raw', blob, { name: 'AES-GCM' }, false, [
      'encrypt'
    ])
    const iv = new Uint8Array(12)
    const truncated = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      outerKey,
      new Uint8Array(8)
    )
    await updateRecord((record) => {
      record.wrapped = { iv, ciphertext: truncated }
    })
    await expect(
      vault.use(ID, { largeBlob: new Uint8Array(blob) }, () => undefined)
    ).rejects.toMatchObject({
      code: 'key-store-failed'
    })
    expect(await vault.getMeta(ID)).toMatchObject({ id: ID })

    const plainVault = new IndexedDbVault({ dbName: 'tampered' })
    await plainVault.put(ID, { kind: 'bytes', bytes: new Uint8Array([9]) })
    await plainVault.putMeta(metadataFor(ID))
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const request = indexedDB.open('tampered')
      request.onsuccess = () => resolve(request.result)
      request.onerror = () => reject(request.error)
    })
    const transaction = db.transaction('vault', 'readwrite')
    const store = transaction.objectStore('vault')
    const get = store.get(ID)
    await new Promise<void>((resolve, reject) => {
      get.onsuccess = () => {
        const record = get.result
        new Uint8Array(record.sealed.ciphertext)[0] ^= 0xff
        store.put(record)
        resolve()
      }
      get.onerror = () => reject(get.error)
    })
    await new Promise<void>((resolve, reject) => {
      transaction.oncomplete = () => resolve()
      transaction.onerror = transaction.onabort = () => reject(transaction.error)
    })
    db.close()
    await expect(plainVault.use(ID, undefined, () => undefined)).rejects.toMatchObject({
      code: 'key-store-failed'
    })
    expect(await plainVault.getMeta(ID)).toMatchObject({ id: ID })
    blob.fill(0)
  })

  it('disables largeBlob after a declined write and resets that state on put', async () => {
    const vault = new IndexedDbVault({ largeBlob: true })
    await vault.put(ID, { kind: 'bytes', bytes: new Uint8Array([8]) })
    const request = vault.extensions(ID)!.largeBlob!

    await vault.use(
      ID,
      { request: { largeBlob: request }, largeBlobWritten: false },
      () => undefined
    )
    expect(vault.extensions(ID)).toBeUndefined()

    await vault.put(ID, { kind: 'bytes', bytes: new Uint8Array([9]) })
    expect(vault.extensions(ID)?.largeBlob).toHaveProperty('write')
  })

  it("asks nothing of a passkey that couldn't store a blob when it was created", async () => {
    const vault = new IndexedDbVault({ largeBlob: true })
    await vault.put(
      ID,
      { kind: 'bytes', bytes: new Uint8Array([1]) },
      { largeBlobSupported: false }
    )
    await vault.putMeta(metadataFor(ID))
    expect(vault.extensions(ID)).toBeUndefined()

    // Known after a reload too
    const reloaded = new IndexedDbVault({ largeBlob: true })
    expect(await reloaded.getMeta(ID)).toBeDefined()
    expect(reloaded.extensions(ID)).toBeUndefined()

    await vault.put(ID, { kind: 'bytes', bytes: new Uint8Array([2]) }, { largeBlobSupported: true })
    expect(vault.extensions(ID)?.largeBlob).toHaveProperty('write')
  })

  describe('with getClientCapabilities', () => {
    const stubCapabilities = (capabilities: Record<string, boolean> | Error) => {
      vi.stubGlobal('PublicKeyCredential', {
        getClientCapabilities: () =>
          capabilities instanceof Error
            ? Promise.reject(capabilities)
            : Promise.resolve(capabilities)
      })
    }

    it('asks nothing of a browser without the extension', async () => {
      stubCapabilities({ 'extension:largeBlob': false, 'extension:prf': true })
      const vault = new IndexedDbVault({ largeBlob: true })
      await vault.put(ID, { kind: 'bytes', bytes: new Uint8Array([1]) })
      expect(vault.extensions(ID)).toBeUndefined()

      const reloaded = new IndexedDbVault({ largeBlob: true })
      await reloaded.getMeta(ID)
      expect(reloaded.extensions(ID)).toBeUndefined()

      // Nothing is recorded against the entry: a browser that gains the extension asks
      stubCapabilities({ 'extension:largeBlob': true })
      const upgraded = new IndexedDbVault({ largeBlob: true })
      await upgraded.getMeta(ID)
      expect(upgraded.extensions(ID)?.largeBlob).toHaveProperty('write')
    })

    it.each([
      ['says it has the extension', { 'extension:largeBlob': true }],
      ["doesn't mention it", { 'extension:prf': true }],
      ["can't be asked", new Error('SecurityError')]
    ])('asks for a write when the browser %s', async (_name, capabilities) => {
      stubCapabilities(capabilities)
      const vault = new IndexedDbVault({ largeBlob: true })
      await vault.put(ID, { kind: 'bytes', bytes: new Uint8Array([1]) })
      expect(vault.extensions(ID)?.largeBlob).toHaveProperty('write')
    })

    it('is settled by ready', async () => {
      stubCapabilities({ 'extension:largeBlob': false })
      const vault = new IndexedDbVault({ largeBlob: true })
      await vault.ready
      expect(vault.extensions(ID)).toBeUndefined()
    })
  })
})
