import { IDBFactory } from 'fake-indexeddb'
import { IndexedDbVault, vaultId } from './vault'

const ID = vaultId('account')

describe('IndexedDbVault', () => {
  beforeEach(() => {
    vi.stubGlobal('indexedDB', new IDBFactory())
  })

  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('seals material, returns metadata, and zeroes both caller and callback bytes', async () => {
    const vault = new IndexedDbVault()
    const material = new Uint8Array([1, 2, 3, 4])
    const key = await vault.put(ID, { kind: 'bytes', bytes: material })

    expect(material).toEqual(new Uint8Array(4))
    expect(key).toMatchObject({ id: ID, type: 'bytes', algorithm: 'AES-GCM', extractable: false })
    expect(await vault.getMeta(ID)).toMatchObject({ id: ID })

    let callbackBytes: Uint8Array | undefined
    const value = await vault.use(ID, undefined, (bytes) => {
      callbackBytes = bytes
      return [...bytes]
    })

    expect(value).toEqual([1, 2, 3, 4])
    expect(callbackBytes).toEqual(new Uint8Array(4))
  })

  it('returns no metadata for an absent entry and removes stored entries', async () => {
    const vault = new IndexedDbVault()
    expect(await vault.getMeta(ID)).toBeUndefined()

    await vault.put(ID, { kind: 'bytes', bytes: new Uint8Array([1]) })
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
    await vault.use(ID, { request: { largeBlob: writeRequest }, largeBlobWritten: true }, (bytes) =>
      expect(bytes).toEqual(new Uint8Array([5, 6, 7]))
    )

    expect(vault.extensions(ID)).toEqual({ largeBlob: { read: true } })
    await expect(vault.use(ID, undefined, () => undefined)).rejects.toMatchObject({
      code: 'key-store-failed'
    })
    await expect(vault.use(ID, { largeBlob: blob }, (bytes) => [...bytes])).resolves.toEqual([
      5, 6, 7
    ])
    expect(blob).toEqual(new Uint8Array(32))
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
