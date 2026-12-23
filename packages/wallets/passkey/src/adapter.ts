/**
 * Passkey Wallet Adapter for Algorand
 *
 * Derives a Falcon-1024 (post-quantum) account from a passkey's WebAuthn PRF
 * output. There is no extension, app or seed phrase to set up; the passkey
 * provider (iCloud Keychain, Google Password Manager, 1Password, Windows
 * Hello, a security key) syncs and protects the credential.
 *
 * SECURITY MODEL: the account is app-scoped.
 * - It is bound to the relying party ID (by default the page's hostname). Any
 *   script running there can derive the key with one verified passkey prompt
 *   that looks like a sign-in: the dApp itself, an XSS bug, a compromised
 *   dependency, or whoever takes over the domain. Other sites can't derive it.
 * - The account is stranded if the domain is lost, so offer
 *   `exportRecoveryPhrase` and a way to move to a wallet. See the README.
 * - Only public data is persisted: the credential ID, public key, address
 *   salt and address, and the addresses of accounts rekeyed to it. Never the
 *   PRF output, the entropy or the private key, unless the app opts in to a
 *   `session.storage`: then the PRF output is sealed in IndexedDB under a
 *   non-extractable key (`'indexeddb'`), or under that and a key held in the
 *   passkey's largeBlob (`'large-blob'`), until the session locks.
 * - The private key lives in a dedicated worker, never on the main thread.
 *   Without `session`, or with a `session.storage`, the worker is terminated
 *   after every request.
 * - Accounts rekeyed to the passkey account (`addRekeyedAccount`) are signed
 *   for by the same key, so they share its trust boundary.
 * - With `appSecret`, the same ceremonies also give the app a 32-byte secret
 *   of its own (the PRF's second output). It's on the main thread, handed to
 *   the app's callback, held only while the session is unlocked, and never
 *   persisted. It's independent of the account's key.
 */

import algosdk from 'algosdk'
import canonicalize from 'canonicalize'
import {
  BaseWallet,
  ScopeType,
  SignDataError,
  encodeEmptySignature,
  flattenTxnGroup,
  isSignedTxn,
  isTransactionArray,
  type AdapterConstructorParams,
  type Siwa,
  type StdSignDataResponse,
  type StdSignMetadata,
  type WalletAccount,
  type WalletMetadata,
  type WalletState
} from '@txnlab/use-wallet/adapter'
import {
  appSecretInput,
  assertValidAppSecretLabel,
  assertValidContext,
  prfInput
} from './derivation'
import { PasskeyError } from './errors'
import { icon } from './icon'
import { WorkerKeyStore, type PasskeyKeyStore, type WorkerKeyStoreLockReason } from './key-store'
import {
  createVault,
  vaultId,
  type PasskeyVault,
  type PasskeyVaultContext,
  type PasskeyVaultKey
} from './vault'
import {
  canonicalAddress,
  loadRecord,
  removeRecord,
  saveRecord,
  type PasskeyRecord,
  type RekeyedAccount
} from './record'
import {
  assertUser,
  createPasskey,
  evaluatePrf,
  type AssertUserResult,
  type CreatePasskeyResult,
  type PrfResult
} from './webauthn'

const ICON = `data:image/svg+xml;base64,${btoa(icon)}`

const DEFAULT_IDLE_TIMEOUT_MS = 15 * 60 * 1000
const DEFAULT_MAX_AGE_MS = 60 * 60 * 1000
const MAX_TIMEOUT_DELAY = 2_147_483_647

/**
 * How to confirm a signing request while a session is unlocked:
 * - `silent`: sign without a prompt
 * - `presence`: a passkey prompt with `userVerification: 'preferred'`, which
 *   some providers satisfy with a tap and no biometric or system password
 * - `verify`: a passkey prompt with `userVerification: 'required'`
 *
 * These prompts evaluate no PRF, so they never change the account. When the
 * session is locked, the PRF ceremony that unlocks it is the confirmation.
 */
export type PasskeyConfirmation = 'silent' | 'presence' | 'verify'

export type PasskeySigningRequest =
  | { type: 'transactions'; transactions: algosdk.Transaction[] }
  | { type: 'data'; siwa: Siwa }
  /** `withAppSecret` while the session is unlocked */
  | { type: 'app-secret' }

export interface PasskeyAppSecretOptions {
  /**
   * Names the secret: the PRF's second input is `APP_SECRET_PREFIX + label`.
   * 1 to 128 characters of printable ASCII, no `:`. Changing it changes the
   * secret. `context` isn't part of it: adapters on one RP ID that use the
   * same label get the same secret.
   */
  label: string
}

/**
 * Why an unlocked session locked:
 * - `idle`, `max-age`: the session's timeouts
 * - `hidden`: the page was hidden, with `lockWhenHidden`
 * - `lock`: the app called `lock()`
 * - `disconnect`: the wallet disconnected
 * - `connect`: a new `connect` replaced or dropped the session
 * - `key-store`: the key store dropped the key itself, e.g. its worker failed
 */
export type PasskeyLockReason =
  WorkerKeyStoreLockReason | 'hidden' | 'lock' | 'disconnect' | 'connect'

export interface PasskeySessionOptions {
  /**
   * Where the key is kept between signatures (see the README's "Session
   * storage"):
   * - `'memory'`: in the worker, until the page reloads
   * - `'indexeddb'`: the PRF output, sealed under a non-extractable key in
   *   IndexedDB, so the session survives reloads; each signature is confirmed
   *   per `confirm`
   * - `'large-blob'`: as `'indexeddb'`, and the key that opens the entry is
   *   kept in the passkey's largeBlob, so each signature needs a passkey
   *   prompt (a `'silent'` confirmation becomes `'presence'`). Falls back to
   *   `'indexeddb'` when the browser or the passkey's provider doesn't
   *   support largeBlob; `clientSupportsLargeBlob()` tells about the browser.
   * - a function returning a `PasskeyVault`, e.g. a keystore-web driver
   *
   * Default: `'memory'`
   */
  storage?: PasskeyStorage
  /**
   * Lock the session after this long without a signature; 0 never locks it.
   * Default: 15 minutes, or 0 with a `storage` other than `'memory'`
   */
  idleTimeoutMs?: number
  /**
   * Lock the session this long after it unlocks, however active it is; 0 sets
   * no limit. Default: 1 hour, or 0 with a `storage` other than `'memory'`
   */
  maxAgeMs?: number
  /**
   * Lock the session when the page is hidden, e.g. the user switches tabs or
   * apps. A signing request in progress finishes first. Also applies to a
   * custom `keyStore`. Pass a function to follow a setting the user can
   * change; it's read each time the page is hidden. Default: `false`
   */
  lockWhenHidden?: boolean | (() => boolean)
}

/** See `PasskeySessionOptions.storage` */
export type PasskeyStorage = 'memory' | 'indexeddb' | 'large-blob' | (() => PasskeyVault)

export interface PasskeyOptions {
  /**
   * The WebAuthn relying party ID: the domain the passkey (and so the account)
   * is bound to. Default: `location.hostname`. Set a parent domain (e.g.
   * `example.com` for `app.example.com`) to share one account across its
   * subdomains.
   */
  rpId?: string
  /** The relying party name shown in passkey prompts. Default: the RP ID */
  rpName?: string
  /**
   * Separates this app's account from others on the same RP ID. Up to 128
   * characters, no `:`. Default: `''`. Changing it changes the account.
   */
  context?: string
  /** The user name new passkeys are saved under. Default: `<rpName> account` */
  userName?: string
  /**
   * Keep the key unlocked between signatures, so only the first signature
   * (or `connect`) runs a PRF ceremony with full user verification; later ones
   * are confirmed per `confirm`. The key is held in a dedicated worker until
   * the idle timeout, the maximum age, `disconnect` or a page reload, unless
   * `storage` keeps it across reloads. Default: `false`, a PRF ceremony for
   * every request.
   */
  session?: boolean | PasskeySessionOptions
  /**
   * Chooses how to confirm each signing request while a session is unlocked.
   * Called synchronously, before the prompt: WebKit drops the user gesture
   * across an await, so this must not be async. Default: `() => 'presence'`.
   */
  confirm?: (request: PasskeySigningRequest) => PasskeyConfirmation
  /**
   * Called when an unlocked session locks, so the app can show it (e.g. an
   * "Unlock" button) without polling `isUnlocked`. Not called without a
   * session, where the key is only held during a request.
   */
  onLock?: (reason: PasskeyLockReason) => void
  /**
   * Called when a locked session unlocks: on `connect`, `unlock`, or a
   * signature that ran the PRF ceremony. Not called without a session.
   */
  onUnlock?: () => void
  /**
   * Replaces the built-in worker key store, e.g. to keep a session across page
   * reloads. The adapter treats a custom key store as a session: it never
   * locks it after signing, only on `disconnect`, and `session.storage` is
   * not used, as the key store holds the key itself. May be called more than
   * once.
   */
  keyStore?: () => PasskeyKeyStore
  /**
   * Opt in to a 32-byte secret for the app, read with `withAppSecret`: the
   * passkey's second PRF output, asked for in the same ceremony that unlocks
   * the key (`connect`, `unlock`, a locked signature), so it adds no prompt.
   * It's the same on every device the passkey syncs to, independent of the
   * account's key, and one per passkey: the passkey's own account and its
   * rekeyed accounts share it, so derive per account if needed. The account
   * doesn't change. Without this option, no second output is asked for.
   *
   * It's key material, not a key of one kind: derive what the app needs from
   * it with HKDF, each key under its own `info`, e.g. an ed25519 account or
   * the 24-word phrase of an HD (xHD, ARC-52) wallet. The README's "Deriving
   * keys from the secret" has both.
   */
  appSecret?: PasskeyAppSecretOptions
}

export interface PasskeyConnectArgs {
  /** Create a new passkey (and account) instead of signing in with an existing one */
  create?: boolean
  /** The user name to save a new passkey under */
  userName?: string
}

export interface PasskeyRecoveryPhrase {
  /** Import the phrase as a Falcon-1024 account, not a regular 25-word account */
  scheme: 'falcon-1024'
  /** The 25-word phrase */
  phrase: string
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i])
}

/**
 * An account's empty signature. An account rekeyed to the passkey account
 * names it as the signer (`sgnr`), as its signed transactions do.
 */
function emptySignatureFor(record: PasskeyRecord, rekeyed = false): string {
  return encodeEmptySignature({
    pqsig: {
      sch: algosdk.FALCON_1024_SCHEME,
      slt: record.salt,
      pk: record.publicKey,
      sig: new Uint8Array()
    },
    ...(rekeyed && { sgnr: algosdk.Address.fromString(record.address) })
  })
}

/** A transaction's group ID, or `undefined` if it isn't in a group */
function groupIdOf(txn: algosdk.Transaction): string | undefined {
  const { group } = txn
  return group && group.some((byte) => byte !== 0) ? algosdk.bytesToBase64(group) : undefined
}

async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(data)))
}

export class PasskeyAdapter extends BaseWallet<PasskeyOptions> {
  private keyStore: PasskeyKeyStore | null = null
  /** Where a `session.storage` other than `'memory'` keeps the sealed PRF output */
  private vault: PasskeyVault | null = null
  private vaultUnavailable = false
  /** The vault entry holding the connected account's sealed PRF output, if any */
  private enrolledId: string | null = null
  private enrolledMeta: PasskeyVaultKey | null = null
  /** The session timeouts, kept by the adapter when the vault keeps the key */
  private idleTimer: ReturnType<typeof setTimeout> | null = null
  private maxAgeTimer: ReturnType<typeof setTimeout> | null = null
  /** Removals in flight, so a new entry isn't written before the old one is gone */
  private vaultCleanup: Promise<void> = Promise.resolve()
  /** Signing requests in progress; hiding the page doesn't lock in the middle of one */
  private activeRequests = 0
  /** Whether the session was unlocked when `onLock`/`onUnlock` last checked */
  private reportedUnlocked = false
  /** The network the wallet's rekeyed accounts were last listed for */
  private listedNetwork: string
  /**
   * The app secret from the ceremony that unlocked the session; held only while it's unlocked. A
   * `#` field, so code holding the wallet can't read it past `withAppSecret` (and `confirm`).
   */
  #secret: Uint8Array | null = null
  /** The ceremony that unlocked the session asked for the app secret and the provider gave none */
  #secretMissing = false

  constructor(params: AdapterConstructorParams<PasskeyOptions>) {
    super(params)
    assertValidContext(this.context)
    if (this.options.appSecret) assertValidAppSecretLabel(this.options.appSecret.label)
    if (this.isSession && this.sessionOptions.lockWhenHidden && typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', this.onVisibilityChange)
    }
    this.listedNetwork = this.networkKey
    this.subscribe(this.onStateChange)
  }

  static defaultMetadata: WalletMetadata = {
    name: 'Passkey',
    icon: ICON
  }

  // ---------- Options ----------------------------------------------- //

  private get rpId(): string {
    return this.options.rpId ?? location.hostname
  }

  private get rpName(): string {
    return this.options.rpName ?? this.rpId
  }

  private get context(): string {
    return this.options.context ?? ''
  }

  /** The PRF's second input, or `undefined` without `appSecret` */
  private get appSecretInput(): Uint8Array | undefined {
    const { appSecret } = this.options
    return appSecret ? appSecretInput(appSecret.label) : undefined
  }

  /** Keep a ceremony's app secret while the key it unlocked is held; zero it otherwise */
  private holdAppSecret(second: Uint8Array | undefined): void {
    this.dropAppSecret()
    if (!this.isUnlocked) {
      second?.fill(0)
      return
    }
    if (second) this.#secret = second
    // Asking again before the next unlock would only prompt for nothing
    else this.#secretMissing = !!this.options.appSecret
  }

  private dropAppSecret(): void {
    this.#secret?.fill(0)
    this.#secret = null
    this.#secretMissing = false
  }

  /** True when the key stays unlocked between requests */
  private get isSession(): boolean {
    return !!this.options.session || !!this.options.keyStore
  }

  private get sessionOptions(): PasskeySessionOptions {
    const { session } = this.options
    return typeof session === 'object' ? session : {}
  }

  private get storage(): PasskeyStorage {
    return this.sessionOptions.storage ?? 'memory'
  }

  /**
   * True when the PRF output is sealed in a vault between requests, not held
   * by the worker. A custom `keyStore` holds the key itself, so no vault then.
   */
  private get usesVault(): boolean {
    return !!this.options.session && !this.options.keyStore && this.storage !== 'memory'
  }

  /** The vault, or `undefined` without one or when it can't be created (the session then runs in memory) */
  private getVault(): PasskeyVault | undefined {
    if (!this.usesVault || this.vaultUnavailable) return undefined
    if (!this.vault) {
      const storage = this.storage as Exclude<PasskeyStorage, 'memory'>
      try {
        this.vault = createVault(storage)
      } catch (error: any) {
        this.vaultUnavailable = true
        this.logger.error('Error creating the session storage:', error.message)
      }
    }
    return this.vault ?? undefined
  }

  private clearEnrollmentTimers(): void {
    if (this.idleTimer) clearTimeout(this.idleTimer)
    if (this.maxAgeTimer) clearTimeout(this.maxAgeTimer)
    this.idleTimer = null
    this.maxAgeTimer = null
  }

  private armEnrollmentTimers(): void {
    this.clearEnrollmentTimers()
    const metadata = this.enrolledMeta?.metadata
    if (!this.enrolledId || !metadata) return

    const { idleTimeoutMs = 0, maxAgeMs = 0 } = this.sessionOptions
    const now = Date.now()
    const createdAt = typeof metadata.createdAt === 'number' ? metadata.createdAt : now
    const usedAt = typeof metadata.usedAt === 'number' ? metadata.usedAt : createdAt
    if (maxAgeMs > 0) {
      this.armExpiry('max-age', createdAt + maxAgeMs)
    }
    if (idleTimeoutMs > 0) {
      this.armExpiry('idle', usedAt + idleTimeoutMs)
    }
  }

  private armExpiry(reason: 'idle' | 'max-age', dueAt: number): void {
    const timer = setTimeout(
      () => {
        if (Date.now() >= dueAt) {
          this.expireEnrollment(reason)
        } else {
          this.armExpiry(reason, dueAt)
        }
      },
      Math.min(MAX_TIMEOUT_DELAY, Math.max(0, dueAt - Date.now()))
    )
    if (reason === 'idle') this.idleTimer = timer
    else this.maxAgeTimer = timer
  }

  private expireEnrollment(reason: 'idle' | 'max-age'): void {
    if (!this.enrolledId) return
    this.logger.info(`Session locked (${reason})`)
    this.dropKey()
    this.reportSession(reason)
  }

  /** Drop the key wherever it's held: the key store, the vault's sealed copy, and the app secret */
  private dropKey(): void {
    this.keyStore?.lock()
    this.clearEnrollmentTimers()
    const id = this.enrolledId
    this.enrolledId = null
    this.enrolledMeta = null
    if (id && this.vault) {
      const vault = this.vault
      this.vaultCleanup = this.vaultCleanup
        .then(() => vault.remove(id))
        .catch((error: any) => {
          this.logger.error('Error removing the stored session:', error.message)
        })
    }
    this.dropAppSecret()
  }

  /**
   * Seal the PRF output in the vault, so the next request opens it with an
   * approval prompt instead of a PRF ceremony. Takes `entropy` and zeroes it.
   * `context` carries what a `create` ceremony reported about the passkey.
   * A vault that fails leaves the session in memory for this request, and
   * the next one runs a PRF ceremony: slower, never less safe.
   */
  private async enrollKey(
    record: PasskeyRecord,
    entropy: Uint8Array,
    publicKey: Uint8Array,
    context?: PasskeyVaultContext
  ): Promise<void> {
    const vault = this.getVault()
    if (!vault) {
      entropy.fill(0)
      return
    }

    const id = vaultId(record.address)
    try {
      await this.vaultCleanup
      await vault.put(id, { kind: 'bytes', bytes: entropy }, context)
      const now = Date.now()
      const key: PasskeyVaultKey = {
        id,
        type: 'secret-key',
        algorithm: 'raw',
        keyUsages: [],
        extractable: false,
        publicKey: new Uint8Array(publicKey),
        version: 1,
        metadata: {
          storage: 'bytes',
          purpose: 'use-wallet-passkey-session',
          name: this.metadata.name,
          createdAt: now,
          usedAt: now
        }
      }
      await vault.putMeta(key)
      this.enrolledId = id
      this.enrolledMeta = key
      this.armEnrollmentTimers()
    } catch (error: any) {
      // `put` zeroes the entropy however it ends; make sure of it if a custom vault threw first
      entropy.fill(0)
      this.logger.error('Error storing the session:', error.message)
      this.enrolledId = null
      this.enrolledMeta = null
      try {
        await vault.remove(id)
      } catch (removeError: any) {
        this.logger.error('Error removing the stored session:', removeError.message)
      }
    }
  }

  /** Note a signature in the vault entry, for the idle timeout after a reload */
  private async recordVaultUse(): Promise<void> {
    if (!this.enrolledMeta || !this.enrolledId) return
    const vault = this.getVault()
    if (!vault) return
    const key: PasskeyVaultKey = {
      ...this.enrolledMeta,
      metadata: { ...this.enrolledMeta.metadata, usedAt: Date.now() }
    }
    try {
      await vault.putMeta(key)
      this.enrolledMeta = key
      this.armEnrollmentTimers()
    } catch (error: any) {
      this.logger.error('Error updating the stored session:', error.message)
    }
  }

  private get lockWhenHidden(): boolean {
    const { lockWhenHidden } = this.sessionOptions
    if (!this.isSession) return false
    if (typeof lockWhenHidden !== 'function') return !!lockWhenHidden
    try {
      return lockWhenHidden()
    } catch (error: any) {
      // Fail closed
      this.logger.error('Error in lockWhenHidden:', error.message)
      return true
    }
  }

  private createKeyStore(): PasskeyKeyStore {
    if (this.options.keyStore) return this.options.keyStore()

    // With a vault the worker is terminated after every request; the adapter keeps the timeouts
    const session = !!this.options.session && !this.usesVault
    const { idleTimeoutMs = DEFAULT_IDLE_TIMEOUT_MS, maxAgeMs = DEFAULT_MAX_AGE_MS } =
      this.sessionOptions
    return new WorkerKeyStore({
      idleTimeoutMs: session ? idleTimeoutMs : 0,
      maxAgeMs: session ? maxAgeMs : 0,
      onLock: (reason) => {
        this.logger.info(`Session locked (${reason})`)
        this.reportSession(reason)
      }
    })
  }

  private getKeyStore(): PasskeyKeyStore {
    this.keyStore ??= this.createKeyStore()
    return this.keyStore
  }

  /** Drop the key after a request, unless a session keeps it */
  private release(): void {
    if (this.usesVault || !this.isSession || this.isHidden()) this.keyStore?.lock()
    if (this.isHidden()) this.dropKey()
    if (!this.isUnlocked) this.dropAppSecret()
  }

  /** True when the page is hidden and the session should lock for it */
  private isHidden(): boolean {
    return (
      typeof document !== 'undefined' &&
      document.visibilityState === 'hidden' &&
      this.lockWhenHidden
    )
  }

  private onVisibilityChange = (): void => {
    // A passkey prompt can hide the page; a request in progress locks when it ends
    if (this.activeRequests === 0 && this.isHidden()) {
      this.dropKey()
      this.reportSession('hidden')
    }
  }

  /** Finish a request: drop the key unless the session keeps it, and report the session state */
  private finishRequest(): void {
    this.activeRequests--
    this.release()
    // Any other lock during the request was reported where it happened
    this.reportSession(this.isHidden() ? 'hidden' : 'key-store')
  }

  /**
   * Call `onLock` or `onUnlock` once when the session changes state, with
   * `reason` for a lock. Checks the key store itself, so a change is reported
   * however it happened.
   */
  private reportSession(reason: PasskeyLockReason): void {
    const unlocked = this.isSession && this.isUnlocked
    // The app secret goes with the key, however the key went
    if (!unlocked) this.dropAppSecret()
    if (unlocked === this.reportedUnlocked) return
    this.reportedUnlocked = unlocked
    try {
      if (unlocked) this.options.onUnlock?.()
      else this.options.onLock?.(reason)
    } catch (error: any) {
      this.logger.error(`Error in ${unlocked ? 'onUnlock' : 'onLock'}:`, error.message)
    }
  }

  // ---------- Connection -------------------------------------------- //

  /**
   * Sign in with an existing passkey, or create one with `{ create: true }`.
   * Show both choices: a missing passkey and a cancelled prompt raise the same
   * error, so the adapter can't tell which one happened.
   */
  public connect = async (args?: PasskeyConnectArgs): Promise<WalletAccount[]> => {
    const rpId = this.rpId
    const context = this.context
    const input = prfInput(context)
    const secondInput = this.appSecretInput
    this.logger.info(args?.create ? 'Creating passkey...' : 'Connecting...')

    let result: PrfResult | undefined
    let entropy: Uint8Array | undefined
    let created: CreatePasskeyResult | undefined
    try {
      // The first ceremony starts before any await (WebKit drops the user gesture)
      if (args?.create) {
        created = await createPasskey({
          rpId,
          rpName: this.rpName,
          userName: args.userName ?? this.options.userName ?? `${this.rpName} account`
        })
        // Scope to the new credential so the picker can't bind a sibling passkey
        result = await evaluatePrf({
          rpId,
          prfInput: input,
          secondInput,
          credentialId: created.credentialId
        })
      } else {
        result = await evaluatePrf({ rpId, prfInput: input, secondInput })
      }

      this.dropKey()
      const keyStore = this.getKeyStore()
      entropy = this.usesVault ? new Uint8Array(result.prf) : undefined
      const publicKey = await keyStore.unlock(result.prf)

      const { address, salt } = algosdk.addressFromPQKey(algosdk.FALCON_1024_SCHEME, publicKey)
      // Accounts rekeyed to this passkey account stay with it when it signs in again
      const previous = loadRecord()
      const record: PasskeyRecord = {
        version: 1,
        rpId,
        context,
        credentialId: result.credentialId,
        publicKey,
        salt,
        address: address.toString(),
        rekeyedAccounts: previous?.address === address.toString() ? previous.rekeyedAccounts : []
      }
      saveRecord(record)
      if (entropy) {
        // A new passkey said whether it can hold a largeBlob; one signed in with didn't
        const vaultContext =
          created?.largeBlobSupported !== undefined
            ? { largeBlobSupported: created.largeBlobSupported }
            : undefined
        await this.enrollKey(record, entropy, publicKey, vaultContext)
        entropy = undefined
      }
      this.release()
      this.holdAppSecret(result.second)
      result.second = undefined

      const walletAccount = this.ownAccount(record)
      const accounts = [
        walletAccount,
        ...this.rekeyedAddresses(record).map((rekeyed) => this.rekeyedAccount(record, rekeyed))
      ]
      // Signing in again while connected keeps the account in use, if this passkey still holds it
      const previousActive = this.store.getWalletState()?.activeAccount?.address
      const activeAccount =
        accounts.find((account) => account.address === previousActive) ?? walletAccount
      const walletState: WalletState = { accounts, activeAccount }
      this.store.addWallet(walletState)
      this.reportSession(this.isHidden() ? 'hidden' : 'connect')
      void this.verifyRekeyedAccounts(record)

      this.logger.info('Connected successfully', walletState)
      return accounts
    } catch (error: any) {
      entropy?.fill(0)
      result?.prf.fill(0)
      result?.second?.fill(0)
      this.dropKey()
      this.reportSession('connect')
      this.logger.error('Error connecting:', error.message)
      throw error
    }
  }

  public disconnect = async (): Promise<void> => {
    this.logger.info('Disconnecting...')
    this.dropKey()
    this.reportSession('disconnect')
    this.keyStore = null
    removeRecord()
    this.onDisconnect()
    this.logger.info('Disconnected')
  }

  /**
   * Restores the accounts without a ceremony; the key unlocks on the first
   * signature. The accounts are listed from the record: the passkey's own
   * account and its rekeyed accounts on the active network, so a store that
   * another tab changed is reconciled rather than disconnected. Rekeyed
   * accounts are checked against algod again in the background, without
   * holding up the resume: one algod reports another auth address for is
   * dropped, and one it can't be asked about is kept.
   */
  public resumeSession = async (): Promise<void> => {
    const walletState = this.store.getWalletState()
    if (!walletState) {
      this.logger.info('No session to resume')
      return
    }

    const record = loadRecord()
    if (!record || !this.matchesRecord(record, walletState)) {
      this.logger.info('No passkey record for this session, disconnecting...')
      await this.disconnect()
      return
    }

    this.syncAccounts(record)
    if (this.usesVault) await this.restoreEnrollment(record)
    this.logger.info('Session resumed')
    void this.verifyRekeyedAccounts(record)
  }

  /**
   * True when the record is for this adapter's RP ID and context, and the
   * store holds its account. The store's other accounts don't have to match:
   * they're listed from the record, which another tab may have changed.
   */
  private matchesRecord(record: PasskeyRecord, walletState: WalletState): boolean {
    return (
      record.rpId === this.rpId &&
      record.context === this.context &&
      walletState.accounts.some((account) => account.address === record.address)
    )
  }

  private async restoreEnrollment(record: PasskeyRecord): Promise<void> {
    const vault = this.getVault()
    if (!vault) return
    const id = vaultId(record.address)
    try {
      const key = await vault.getMeta(id)
      if (!key) return
      this.enrolledId = id
      this.enrolledMeta = key
      const metadata = key.metadata ?? {}
      const now = Date.now()
      const { idleTimeoutMs = 0, maxAgeMs = 0 } = this.sessionOptions
      const createdAt = typeof metadata.createdAt === 'number' ? metadata.createdAt : now
      const usedAt = typeof metadata.usedAt === 'number' ? metadata.usedAt : createdAt
      if (maxAgeMs > 0 && now - createdAt >= maxAgeMs) {
        this.expireEnrollment('max-age')
        return
      }
      if (idleTimeoutMs > 0 && now - usedAt >= idleTimeoutMs) {
        this.expireEnrollment('idle')
        return
      }
      this.armEnrollmentTimers()
      this.reportSession('connect')
    } catch (error: any) {
      this.logger.error('Could not restore passkey session:', error.message)
    }
  }

  private requireRecord(): PasskeyRecord {
    const walletState = this.store.getWalletState()
    const record = loadRecord()
    if (!walletState || !record || !this.matchesRecord(record, walletState)) {
      throw new PasskeyError('not-connected', 'No passkey account is connected.')
    }
    return record
  }

  /** The passkey's own account, named after the domain it belongs to */
  private ownAccount(record: PasskeyRecord): WalletAccount {
    return {
      name: `${this.metadata.name} · ${record.rpId}`,
      address: record.address,
      emptySignature: emptySignatureFor(record)
    }
  }

  /** An account rekeyed to the passkey account */
  private rekeyedAccount(record: PasskeyRecord, address: string): WalletAccount {
    return {
      name: `${this.metadata.name} · rekeyed`,
      address,
      emptySignature: emptySignatureFor(record, true)
    }
  }

  // ---------- Rekeyed accounts -------------------------------------- //

  /**
   * The passkey account's own address, the auth address of its rekeyed
   * accounts, or `null` when no passkey account is connected. It's the active
   * address unless the app made a rekeyed account active.
   */
  public get passkeyAddress(): string | null {
    const walletState = this.store.getWalletState()
    const record = loadRecord()
    return walletState && record && this.matchesRecord(record, walletState) ? record.address : null
  }

  /**
   * Adds an account that is rekeyed to the passkey account, so the adapter
   * signs for it with the passkey's key. Finding them is up to the app, e.g.
   * an indexer search for accounts whose `auth-addr` is `passkeyAddress`.
   *
   * Reads the account from algod first, and throws a `PasskeyError` with code
   * `not-rekeyed` if its auth address is anything else (dropping it if it was
   * added before), or `failed` if algod can't be read. The account is recorded
   * for the active network and kept across reloads, the active account
   * doesn't change, and adding an account again checks it again, restoring
   * an empty signature the manager cleared.
   */
  public addRekeyedAccount = async (address: string): Promise<WalletAccount> => {
    const { address: passkeyAddress } = this.requireRecord()
    const canonical = canonicalAddress(address)
    if (!canonical) {
      throw new PasskeyError('failed', `Not an Algorand address: ${address}`)
    }
    if (canonical === passkeyAddress) {
      throw new PasskeyError(
        'not-rekeyed',
        `${canonical} is the passkey account itself, not an account rekeyed to it.`
      )
    }

    // The network the algod answer is for, even if it changes meanwhile
    const network = this.networkKey
    let authAddr: string | undefined
    try {
      authAddr = await this.getAuthAddr(canonical)
    } catch (error: any) {
      this.logger.error(`Error reading account ${canonical}:`, error.message)
      throw new PasskeyError(
        'failed',
        `Could not read account ${canonical} from algod: ${error.message}`,
        { cause: error }
      )
    }

    // The wallet may have disconnected, or signed in with another passkey, meanwhile
    const record = this.requireRecord()
    if (authAddr !== record.address) {
      this.dropRekeyedAccounts(record.address, network, [canonical])
      throw new PasskeyError(
        'not-rekeyed',
        `Account ${canonical} is not rekeyed to the passkey account ${record.address}.`
      )
    }

    const isNew = !record.rekeyedAccounts.some(
      (entry) => entry.address === canonical && entry.network === network
    )
    const updated: PasskeyRecord = isNew
      ? { ...record, rekeyedAccounts: [...record.rekeyedAccounts, { address: canonical, network }] }
      : record
    if (isNew) {
      saveRecord(updated)
      this.logger.info(`Added rekeyed account ${canonical}`)
    }
    this.syncAccounts(updated)
    return (
      this.accounts.find((account) => account.address === canonical) ??
      this.rekeyedAccount(updated, canonical)
    )
  }

  /**
   * Stops listing and signing for a rekeyed account on the active network. It
   * doesn't change the account on chain: it stays rekeyed to the passkey
   * account, so the passkey's key still controls it, until it's rekeyed
   * elsewhere. If it was the active account, the passkey's own account
   * becomes active. Does nothing for an address that isn't one of its rekeyed
   * accounts.
   */
  public removeRekeyedAccount = (address: string): void => {
    const record = this.requireRecord()
    const canonical = canonicalAddress(address)
    if (canonical) this.dropRekeyedAccounts(record.address, this.networkKey, [canonical])
  }

  /** The account's auth address on the active network, or `undefined` if it isn't rekeyed */
  private async getAuthAddr(address: string): Promise<string | undefined> {
    const info = await this.getAlgodClient().accountInformation(address).exclude('all').do()
    return info.authAddr?.toString()
  }

  /**
   * Checks the record's rekeyed accounts on the active network against its
   * algod, and drops those it reports another auth address for. Accounts
   * recorded for other networks are left alone. Best effort, and never
   * throws: an account algod can't be asked about is kept.
   */
  private async verifyRekeyedAccounts(record: PasskeyRecord): Promise<void> {
    const network = this.networkKey
    const addresses = this.rekeyedAddresses(record, network)
    const rekeyedAway = await Promise.all(
      addresses.map(async (address) => {
        try {
          return (await this.getAuthAddr(address)) !== record.address
        } catch (error: any) {
          this.logger.warn(`Could not check rekeyed account ${address}: ${error.message}`)
          return false
        }
      })
    )
    const dropped = addresses.filter((_, index) => rekeyedAway[index])
    if (dropped.length === 0) return

    this.logger.warn(`Dropping accounts no longer rekeyed to the passkey: ${dropped.join(', ')}`)
    try {
      this.dropRekeyedAccounts(record.address, network, dropped)
    } catch (error: any) {
      this.logger.error('Error dropping rekeyed accounts:', error.message)
    }
  }

  /**
   * Drops rekeyed accounts recorded for `network` from the record, then lists
   * the wallet's accounts again, as long as the passkey account
   * `passkeyAddress` is still the one connected.
   */
  private dropRekeyedAccounts(passkeyAddress: string, network: string, addresses: string[]): void {
    const record = loadRecord()
    if (!record || record.address !== passkeyAddress) return
    const isDropped = (entry: RekeyedAccount) =>
      entry.network === network && addresses.includes(entry.address)

    const updated: PasskeyRecord = {
      ...record,
      rekeyedAccounts: record.rekeyedAccounts.filter((entry) => !isDropped(entry))
    }
    if (updated.rekeyedAccounts.length !== record.rekeyedAccounts.length) {
      saveRecord(updated)
    }
    const walletState = this.store.getWalletState()
    if (walletState && this.matchesRecord(updated, walletState)) this.syncAccounts(updated)
  }

  /**
   * Lists the wallet's accounts from the record: the passkey's own account
   * first, then its rekeyed accounts on the active network. Each rekeyed
   * account is rebuilt, so an empty signature the manager cleared comes back
   * (and the manager checks it again), and accounts the record lacks go. The
   * active account stays if it's still listed; otherwise the passkey's own
   * account becomes active, since it's listed first.
   */
  private syncAccounts(record: PasskeyRecord): void {
    const walletState = this.store.getWalletState()
    if (!walletState) return

    const accounts = [
      walletState.accounts.find((account) => account.address === record.address) ??
        this.ownAccount(record),
      ...this.rekeyedAddresses(record).map((address) => this.rekeyedAccount(record, address))
    ]
    const unchanged =
      accounts.length === walletState.accounts.length &&
      accounts.every((account, index) => {
        const current = walletState.accounts[index]
        return (
          current.address === account.address &&
          current.name === account.name &&
          current.emptySignature === account.emptySignature
        )
      })
    if (!unchanged) this.store.setAccounts(accounts)
  }

  /**
   * The active network, as rekeyed accounts are recorded: its genesis hash,
   * or its network ID when its config has none (e.g. LocalNet)
   */
  private get networkKey(): string {
    const { activeNetwork, networkConfig } = this.store.getState()
    return networkConfig?.[activeNetwork]?.genesisHash ?? activeNetwork
  }

  /** The addresses of the record's rekeyed accounts on a network, by default the active one */
  private rekeyedAddresses(record: PasskeyRecord, network = this.networkKey): string[] {
    return record.rekeyedAccounts
      .filter((entry) => entry.network === network)
      .map((entry) => entry.address)
  }

  /** Lists the network's rekeyed accounts when the active network changes */
  private onStateChange = (): void => {
    const network = this.networkKey
    if (network === this.listedNetwork) return
    this.listedNetwork = network
    // After the store update that switched networks has run its course
    queueMicrotask(() => {
      try {
        const walletState = this.store.getWalletState()
        const record = loadRecord()
        if (!walletState || !record || !this.matchesRecord(record, walletState)) return
        this.syncAccounts(record)
        void this.verifyRekeyedAccounts(record)
      } catch (error: any) {
        this.logger.error('Error listing rekeyed accounts for the network:', error.message)
      }
    })
  }

  // ---------- Session ----------------------------------------------- //

  /**
   * True when the key is unlocked (held by the key store, or sealed in the
   * session storage), so the next signature needs no PRF ceremony
   */
  public get isUnlocked(): boolean {
    return (this.keyStore?.unlocked ?? false) || this.enrolledId !== null
  }

  /**
   * Unlocks the session ahead of the next signature with one PRF ceremony
   * (full user verification), e.g. from an "Unlock" button after a page
   * reload, so signing needs no ceremony. Call it directly from the click
   * handler: iOS drops the tap across an await. Does nothing if the session is
   * already unlocked, or without `session`, where every request runs its own
   * ceremony.
   */
  public unlock = async (): Promise<void> => {
    const record = this.requireRecord()
    if (!this.isSession || this.isUnlocked) return

    this.logger.info('Unlocking...')
    this.activeRequests++
    try {
      await this.unlockKey(record)
      this.logger.info('Unlocked')
    } catch (error: any) {
      this.logger.error('Error unlocking:', error.message)
      throw error
    } finally {
      this.finishRequest()
    }
  }

  /**
   * Drops the key, and the session storage's sealed copy of it. The account
   * stays connected; the next signature (or `unlock`) runs a PRF ceremony.
   */
  public lock = (): void => {
    this.dropKey()
    this.reportSession('lock')
  }

  // ---------- Authorization ----------------------------------------- //

  /**
   * Unlock the key with a PRF ceremony for the connected credential, and check
   * it derives the connected account. Starts its prompt before any await.
   */
  private async unlockKey(record: PasskeyRecord): Promise<void> {
    const keyStore = this.getKeyStore()
    const { prf, second } = await evaluatePrf({
      rpId: record.rpId,
      prfInput: prfInput(record.context),
      secondInput: this.appSecretInput,
      credentialId: record.credentialId
    })
    const entropy = this.usesVault ? new Uint8Array(prf) : undefined
    let publicKey: Uint8Array
    try {
      publicKey = await keyStore.unlock(prf)
    } catch (error) {
      entropy?.fill(0)
      second?.fill(0)
      throw error
    }
    if (!bytesEqual(publicKey, record.publicKey)) {
      entropy?.fill(0)
      second?.fill(0)
      keyStore.lock()
      this.dropAppSecret()
      throw new PasskeyError(
        'key-mismatch',
        'This passkey derived a different key than the connected account. Disconnect and connect again.'
      )
    }
    if (entropy) await this.enrollKey(record, entropy, publicKey)
    this.holdAppSecret(second)
  }

  /**
   * Make sure the key is unlocked and the user approved this request. When the
   * key is locked, the PRF ceremony that unlocks it is the approval. Starts its
   * prompt before any await.
   */
  private async authorize(request: PasskeySigningRequest, record: PasskeyRecord): Promise<void> {
    const keyStore = this.getKeyStore()
    if (!keyStore.unlocked) {
      const id = vaultId(record.address)
      const vault = this.enrolledId === id ? this.getVault() : undefined
      return vault ? this.restoreKey(request, record, vault, id) : this.unlockKey(record)
    }

    const confirmation = this.options.confirm?.(request) ?? 'presence'
    if (confirmation === 'silent') return
    await assertUser({
      rpId: record.rpId,
      credentialId: record.credentialId,
      // Anything but an explicit 'presence' gets full verification
      userVerification: confirmation === 'presence' ? 'preferred' : 'required'
    })
  }

  /**
   * Unlock the key from the vault's sealed copy, confirmed per `confirm`. A
   * vault that needs the passkey's largeBlob turns `'silent'` into a presence
   * prompt: the blob only comes with a ceremony. Starts its prompt before any
   * await. A copy that can't be opened is forgotten, so the next request runs
   * a PRF ceremony and seals a new one.
   */
  private async restoreKey(
    request: PasskeySigningRequest,
    record: PasskeyRecord,
    vault: PasskeyVault,
    id: string
  ): Promise<void> {
    const keyStore = this.getKeyStore()
    const extension = vault.extensions?.(id)
    const blobKey =
      extension?.largeBlob && 'write' in extension.largeBlob ? extension.largeBlob.write : undefined
    let confirmation = this.options.confirm?.(request) ?? 'presence'
    if (extension?.largeBlob && confirmation === 'silent') confirmation = 'presence'

    let assertion: AssertUserResult | undefined
    try {
      if (confirmation !== 'silent') {
        assertion = await assertUser({
          rpId: record.rpId,
          credentialId: record.credentialId,
          userVerification: confirmation === 'presence' ? 'preferred' : 'required',
          largeBlob: extension?.largeBlob
        })
      }

      const context: PasskeyVaultContext = {
        request: extension,
        largeBlob: assertion?.largeBlob,
        largeBlobWritten: assertion?.largeBlobWritten
      }
      let publicKey: Uint8Array
      try {
        publicKey = await vault.use(id, context, (material) => {
          if (material.kind !== 'bytes') {
            throw new PasskeyError(
              'key-store-failed',
              'The stored passkey session is not byte material.'
            )
          }
          return keyStore.unlock(material.bytes)
        })
      } catch (error: any) {
        this.logger.error('Error opening the stored session:', error.message)
        this.dropKey()
        throw new PasskeyError(
          'key-store-failed',
          'The stored passkey session could not be opened. Try again to unlock with the passkey.',
          { cause: error }
        )
      }
      if (!bytesEqual(publicKey, record.publicKey)) {
        this.dropKey()
        throw new PasskeyError(
          'key-mismatch',
          'The stored session derived a different key than the connected account. Disconnect and connect again.'
        )
      }
      await this.recordVaultUse()
    } finally {
      // The vault zeroes both too, but not if the prompt failed before it ran
      blobKey?.fill(0)
      assertion?.largeBlob?.fill(0)
    }
  }

  // ---------- Signing ----------------------------------------------- //

  /**
   * Picks the unsigned transactions at the requested indexes whose sender the
   * passkey's key authorizes at that point in their group: the passkey
   * account, one of its rekeyed accounts on the active network, or an account
   * that an earlier transaction in the same group (same non-empty group ID)
   * rekeys to the passkey account. That's a migration's proof transaction,
   * signed before the rekey is on chain; it's only valid alongside a rekey the
   * account's own key signed. The group applies in order, so an earlier rekey
   * in it to any other address takes the sender out. A rekey outside the
   * transaction's group counts for nothing.
   */
  private selectTxns(
    txns: { txn: algosdk.Transaction; isSigned: boolean }[],
    indexesToSign: number[] | undefined,
    record: PasskeyRecord
  ): algosdk.Transaction[] {
    const rekeyed = this.rekeyedAddresses(record)
    // `${groupId}:${sender}` → whether the passkey authorizes the sender, after
    // an earlier transaction in that group rekeyed it
    const rekeyedInGroup = new Map<string, boolean>()

    const txnsToSign: algosdk.Transaction[] = []
    txns.forEach(({ txn, isSigned }, index) => {
      const sender = txn.sender.toString()
      const groupId = groupIdOf(txn)
      const key = groupId && `${groupId}:${sender}`
      const isAuthorized =
        (key ? rekeyedInGroup.get(key) : undefined) ??
        (sender === record.address || rekeyed.includes(sender))

      const isIndexMatch = !indexesToSign || indexesToSign.includes(index)
      if (isIndexMatch && !isSigned && isAuthorized) {
        txnsToSign.push(txn)
      }
      if (key && txn.rekeyTo) {
        rekeyedInGroup.set(key, txn.rekeyTo.toString() === record.address)
      }
    })
    return txnsToSign
  }

  private processTxns(
    txnGroup: algosdk.Transaction[],
    indexesToSign: number[] | undefined,
    record: PasskeyRecord
  ): algosdk.Transaction[] {
    return this.selectTxns(
      txnGroup.map((txn) => ({ txn, isSigned: false })),
      indexesToSign,
      record
    )
  }

  private processEncodedTxns(
    txnGroup: Uint8Array[],
    indexesToSign: number[] | undefined,
    record: PasskeyRecord
  ): algosdk.Transaction[] {
    // Signed transactions are decoded too: an earlier rekey counts when it's signed
    const txns = txnGroup.map((txnBuffer) => {
      const isSigned = isSignedTxn(algosdk.msgpackRawDecode(txnBuffer))
      const txn: algosdk.Transaction = isSigned
        ? algosdk.decodeSignedTransaction(txnBuffer).txn
        : algosdk.decodeUnsignedTransaction(txnBuffer)
      return { txn, isSigned }
    })
    return this.selectTxns(txns, indexesToSign, record)
  }

  /**
   * Signs the transactions the passkey's key authorizes: those sent from the
   * passkey account or one of its rekeyed accounts, and those sent from an
   * account that an earlier transaction in the same group rekeys to the
   * passkey account. Others are skipped. A transaction whose sender isn't the passkey
   * account carries the passkey account's address as `sgnr`.
   *
   * Each one carries a Falcon-1024 `pqsig` (about 3.2 KB) and pays an extra 2×
   * the minimum fee, whichever account sends it; get fees by simulating with
   * `emptyTransactionSigner`.
   */
  public signTransactions = async <T extends algosdk.Transaction[] | Uint8Array[]>(
    txnGroup: T | T[],
    indexesToSign?: number[]
  ): Promise<(Uint8Array | null)[]> => {
    const record = this.requireRecord()

    const txnsToSign = isTransactionArray(txnGroup)
      ? this.processTxns(flattenTxnGroup(txnGroup), indexesToSign, record)
      : this.processEncodedTxns(flattenTxnGroup(txnGroup as Uint8Array[]), indexesToSign, record)
    if (txnsToSign.length === 0) return []

    this.activeRequests++
    try {
      this.logger.debug('Signing transactions...', { txnsToSign })
      await this.authorize({ type: 'transactions', transactions: txnsToSign }, record)

      const keyStore = this.getKeyStore()
      // Sets `sgnr` on each transaction whose sender isn't the key's own address
      const { txnSigner } = algosdk.addressWithSignersFromRawFalcon1024Signer({
        falcon1024PublicKey: record.publicKey,
        falcon1024Signer: (bytes) => keyStore.sign(bytes)
      })
      const signedTxns = await txnSigner(
        txnsToSign,
        txnsToSign.map((_, index) => index)
      )
      this.logger.debug('Transactions signed successfully')
      return signedTxns
    } catch (error: any) {
      this.logger.error('Error signing transactions:', error.message)
      throw error
    } finally {
      this.finishRequest()
    }
  }

  // ---------- signData (ARC-60) ------------------------------------- //

  public canSignData = true

  /**
   * Signs an ARC-60 authentication request (SIWA) for the passkey account or
   * one of its rekeyed accounts with the passkey's Falcon key, scheme
   * `falcon-1024-det`. The signer is always the passkey's public key, and a
   * verifier checks it against the account's auth address. The signature
   * covers `SHA-256(data) || SHA-256(authenticatorData)`.
   */
  public signData = async (
    data: string,
    metadata: StdSignMetadata
  ): Promise<StdSignDataResponse> => {
    const record = this.requireRecord()

    // Validate before prompting, without awaiting
    if (metadata.encoding !== 'base64') {
      throw new SignDataError('Failed decoding', 4602)
    }
    if (metadata.scope !== ScopeType.AUTH) {
      throw new SignDataError('Invalid Scope', 4600)
    }
    // Sign exactly the bytes the dApp sent: strict UTF-8 with no BOM, so the
    // decoded JSON can't differ from them
    let bytes: Uint8Array
    let json: string
    let siwa: Siwa
    let canonical: string | undefined
    try {
      bytes = algosdk.base64ToBytes(data)
      json = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)
      siwa = JSON.parse(json)
      // Throws on strings JCS can't represent, such as an escaped lone surrogate
      canonical = canonicalize(siwa)
    } catch {
      throw new SignDataError('Bad JSON', 4609)
    }
    if (!siwa || typeof siwa !== 'object' || canonical !== json) {
      throw new SignDataError('Bad JSON', 4609)
    }
    if (siwa.domain !== location.host) {
      throw new SignDataError('Failed Domain Auth', 4610)
    }
    const accountAddress = canonicalAddress(siwa.account_address)
    const isPasskeyAccount =
      accountAddress !== undefined &&
      (accountAddress === record.address || this.rekeyedAddresses(record).includes(accountAddress))
    if (siwa.type !== 'falcon-1024-det' || !isPasskeyAccount) {
      throw new SignDataError('Invalid Signer', 4603)
    }

    this.activeRequests++
    try {
      await this.authorize({ type: 'data', siwa }, record)

      // Checks on algod that the key still authorizes the requested account
      const stdSignData = await this.createStdSignData(data, accountAddress)
      if (!bytesEqual(stdSignData.signer, record.publicKey)) {
        throw new SignDataError('Invalid Signer', 4603)
      }

      const toSign = new Uint8Array([
        ...(await sha256(bytes)),
        ...(await sha256(stdSignData.authenticatorData))
      ])
      const signature = await this.getKeyStore().sign(toSign)
      return { ...stdSignData, signature }
    } catch (error: any) {
      this.logger.error('Error signing data:', error.message)
      throw error
    } finally {
      this.finishRequest()
    }
  }

  // ---------- App secret -------------------------------------------- //

  /**
   * Runs `callback` with the app secret (see `appSecret`): the 32-byte second
   * PRF output for the connected passkey. While the session is unlocked it's
   * confirmed per `confirm` (`{ type: 'app-secret' }`), like a signature;
   * otherwise one PRF ceremony unlocks the session and gives it. Call it from
   * the click handler when it may prompt: iOS drops the tap across an await.
   * The bytes passed are a copy, zeroed once `callback` settles, so keep only
   * what's derived from them.
   *
   * Throws a `PasskeyError` with code `app-secret-unavailable` without the
   * `appSecret` option, or when the passkey's provider didn't give the second
   * output or gave the key's own for it (the account still works); `failed`
   * when the session locked while the request waited, which a retry can fix.
   */
  public withAppSecret = async <T>(
    callback: (secret: Uint8Array) => T | PromiseLike<T>
  ): Promise<T> => {
    const record = this.requireRecord()
    if (!this.options.appSecret) {
      throw new PasskeyError(
        'app-secret-unavailable',
        'The passkey wallet was configured without `appSecret`.'
      )
    }

    const unavailable = () =>
      new PasskeyError(
        'app-secret-unavailable',
        "This passkey's provider didn't return the second PRF output, so there's no app secret."
      )
    if (this.isUnlocked && this.#secretMissing) throw unavailable()

    this.activeRequests++
    let secret: Uint8Array | undefined
    try {
      // A key store that kept its key across a reload has no secret: run the ceremony for it
      if (this.isUnlocked && this.#secret) {
        await this.authorize({ type: 'app-secret' }, record)
      } else {
        await this.unlockKey(record)
      }
      if (!this.#secret) {
        if (this.isUnlocked && this.#secretMissing) throw unavailable()
        // The session locked (a timeout, `lock`, `disconnect`) while the prompt was open: not the provider's doing
        throw new PasskeyError(
          'failed',
          'The passkey session locked before the app secret could be read. Try again.'
        )
      }
      secret = new Uint8Array(this.#secret)
      // Without a session the secret goes with the key once this request finishes
      return await callback(secret)
    } catch (error: any) {
      this.logger.error('Error reading the app secret:', error.message)
      throw error
    } finally {
      secret?.fill(0)
      this.finishRequest()
    }
  }

  // ---------- Recovery ---------------------------------------------- //

  /**
   * Returns the account's 25-word recovery phrase after a fresh passkey
   * ceremony with full user verification. Show it with a warning that it must
   * be imported as a Falcon / quantum account (Lute: "Falcon25 account";
   * Pera: quantum import; `algokey pq import --scheme falcon-1024`): the same
   * words in a regular 25-word import restore a different, empty account.
   * The key also controls every account rekeyed to the passkey account.
   */
  public exportRecoveryPhrase = async (): Promise<PasskeyRecoveryPhrase> => {
    const record = this.requireRecord()

    const { prf } = await evaluatePrf({
      rpId: record.rpId,
      prfInput: prfInput(record.context),
      credentialId: record.credentialId
    })

    const check = this.createKeyStore()
    try {
      const publicKey = await check.unlock(new Uint8Array(prf))
      if (!bytesEqual(publicKey, record.publicKey)) {
        throw new PasskeyError(
          'key-mismatch',
          'This passkey derived a different key than the connected account.'
        )
      }
      return { scheme: 'falcon-1024', phrase: algosdk.mnemonicFromSeed(prf) }
    } finally {
      check.lock()
      prf.fill(0)
    }
  }
}
