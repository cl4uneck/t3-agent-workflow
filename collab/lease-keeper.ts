import { Worker } from 'node:worker_threads'
import { ClaimError, type Claim, type ClaimProof } from './claims.ts'

export type Renewal = { expiresAt: string; updatedAt?: string; leaseMs?: number; fencingToken?: number; claimId?: string }
export type BackgroundHttp = ClaimProof & {
  endpoint: string; token: string; projectId: string; installationAlias: string; runId: string
  checkDue?: Claim
}
export type KeeperOptions = {
  intervalMs?: number
  leaseMs?: number
  now?: () => number
  onLost?: (error: unknown) => void
}
type Options = KeeperOptions & {
  expiresAt?: string
  updatedAt?: string
  renew?: () => Promise<Renewal | void | false>
  backgroundHttp?: BackgroundHttp
  onRenewed?: (claim: Claim) => void
  onFailure?: (error: unknown) => never
}

export function nowMono() { return performance.timeOrigin + performance.now() }

function duration(o: Options) {
  return o.leaseMs ?? (o.updatedAt && o.expiresAt ? Date.parse(o.expiresAt) - Date.parse(o.updatedAt) : undefined)
}

function intervalFor(o: Options) {
  const ms = duration(o)
  // Legacy expiry is a scheduling hint only. Local and registry clocks may differ.
  const remaining = ms ?? (o.expiresAt ? Date.parse(o.expiresAt) - (o.now ?? Date.now)() : 45_000)
  return Math.max(ms === undefined ? 1000 : 50, Math.min(Math.floor(remaining / 3), 15_000))
}

// Three control words, alignment padding, then an atomic monotonic deadline (0 = unknown).
export function leaseViews(buffer = new SharedArrayBuffer(24)) {
  return { ctrl: new Int32Array(buffer, 0, 3), deadline: new BigInt64Array(buffer, 16, 1) }
}

/** Callback renewals share a queue with boundary checks. HTTP heartbeats run independently. */
export class LeaseKeeper {
  #controller = new AbortController()
  readonly signal = this.#controller.signal
  readonly ready: Promise<void>
  #resolveReady!: () => void
  #timer?: NodeJS.Timeout
  #pending = Promise.resolve()
  #stopped = false
  #count = 0
  #lostError: unknown
  #options: Options
  #interval: number
  #worker?: Worker
  #joined?: Promise<void>
  #views = leaseViews()
  #ctrl = this.#views.ctrl
  #leaseMs?: number

  constructor(options: Options) {
    this.ready = new Promise(resolve => { this.#resolveReady = resolve })
    this.#options = options
    this.#leaseMs = duration(options)
    if (this.#leaseMs !== undefined)
      Atomics.store(this.#views.deadline, 0, BigInt(Math.floor(nowMono() + this.#leaseMs)))
    this.#interval = options.intervalMs ?? Math.max(options.backgroundHttp?.checkDue ? 500 : 0, intervalFor(options))
    if (!Number.isInteger(this.#interval) || this.#interval < 1 || this.#interval > 2_147_483_647)
      throw new RangeError('Invalid renewal interval')
    if (!options.backgroundHttp) {
      if (!options.renew) throw new Error('Missing renewal callback')
      this.#schedule()
      this.#resolveReady()
      return
    }
    const worker = this.#worker = new Worker(new URL('./lease-worker.ts', import.meta.url), {
      workerData: { ...options.backgroundHttp, leaseMs: this.#leaseMs, intervalMs: this.#interval, controlBuf: this.#ctrl.buffer },
    })
    worker.on('message', message => {
      if (this.signal.aborted) return
      if (message.type === 'ready' || message.type === 'renewed') {
        this.#resolveReady()
        // A queued heartbeat must not undo stop()'s ref while it drains the worker.
        if (!this.#stopped) worker.unref()
      }
      if (message.type === 'lost') this.#lose(new ClaimError(message.code))
      else if (message.type === 'renewed') {
        try { options.onRenewed?.(message.claim) }
        catch (error) { this.#lose(error) }
      }
    })
    worker.on('error', () => this.#lose(new ClaimError('CLAIMS_UNAVAILABLE')))
    this.#joined = new Promise(resolve => worker.once('exit', code => {
      if (code || !this.#stopped) this.#lose(new ClaimError('CLAIMS_UNAVAILABLE'))
      resolve()
    }))
  }

  get lostError() { return this.#lostError }
  isAlive() {
    const now = nowMono()
    const deadline = Number(Atomics.load(this.#views.deadline, 0))
    if (Atomics.load(this.#ctrl, 1) || (deadline && now >= deadline))
      this.#lose(new ClaimError('CLAIM_MISMATCH'))
    return !this.#stopped && !this.signal.aborted
  }
  renewCount() { return this.#count + Atomics.load(this.#ctrl, 2) }
  assertAlive() {
    this.isAlive()
    if (this.signal.aborted) throw this.#lostError
  }

  #halt() {
    this.#resolveReady()
    clearTimeout(this.#timer)
    if (!Atomics.exchange(this.#ctrl, 0, 1)) this.#worker?.postMessage({ type: 'stop' })
  }

  #lose(error: unknown) {
    if (this.signal.aborted) return
    this.#halt()
    try { this.#options.onFailure?.(error) } catch (mapped) { error = mapped }
    this.#lostError = error
    this.#controller.abort(error)
    try { this.#options.onLost?.(error) } catch { /* Preserve the original refusal. */ }
  }

  #schedule(elapsed = 0) {
    if (!this.isAlive()) return
    this.#timer = setTimeout(() => {
      const started = performance.now()
      void this.renewNow().then(() => this.#schedule(performance.now() - started), () => {})
    }, Math.max(1, this.#interval - elapsed))
    this.#timer.unref?.()
  }

  runSerialized<T>(fn: () => Promise<T>): Promise<T> {
    const result = this.#pending.then(async () => {
      this.assertAlive()
      if (this.#stopped) throw new Error('Lease keeper stopped')
      try {
        const value = await fn()
        this.assertAlive()
        return value
      } catch (error) {
        this.#lose(error)
        throw this.#lostError
      }
    })
    this.#pending = result.then(() => {}, () => {})
    return result
  }

  renewNow() {
    return this.runSerialized(async () => {
      if (!this.#options.renew) throw new Error('Missing manual renewal callback')
      const start = nowMono()
      const renewal = await this.#options.renew()
      this.assertAlive()
      if (renewal === false) return
      // HTTP mode has a single deadline writer, even during manual checks.
      if (!this.#worker) {
        if (renewal) this.#leaseMs = duration(renewal) ?? this.#leaseMs
        if (this.#leaseMs !== undefined)
          Atomics.store(this.#views.deadline, 0, BigInt(Math.floor(start + this.#leaseMs)))
      }
      this.#count++
      if (renewal && this.#options.intervalMs === undefined && (renewal.leaseMs || renewal.updatedAt))
        this.#interval = intervalFor(renewal)
      return renewal
    })
  }

  async stop() {
    this.#stopped = true
    this.#worker?.ref()
    this.#halt()
    await this.#pending
    await this.#joined
  }
}

export function startLeaseKeeper(options: Options) { return new LeaseKeeper(options) }
