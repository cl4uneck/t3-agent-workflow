import { MODELS, PROVIDERS } from '../telemetry/catalog.ts'
import type { BudgetLedger } from './budget.ts'
import type { EventRow, Outcome, RunJournal } from './run-journal.ts'
import { scanForSecrets } from './sanitize.ts'

export type UsageSource = 'provider_api' | 'provider_billing_api' | 'deterministic'
export type CostSource = 'provider_billing_api' | 'none' | 'unknown'
export type RawProviderUsage = { provider: string; model: string; source: UsageSource; tokensIn?: unknown; tokensOut?: unknown; calls?: unknown; retries?: unknown; costUsd?: unknown; costSource?: CostSource; rawLogPath?: unknown; estimated?: unknown }
export type ValidatedUsage = { provider: (typeof PROVIDERS)[number]; model: (typeof MODELS)[number]; tokensIn: number | 'unknown'; tokensOut: number | 'unknown'; calls: number; retries: number; costUsd: number | 'unknown'; unknownCost: boolean; source: UsageSource }
export type UsageAdapterErrorCode = 'UNTRUSTED_USAGE_SOURCE' | 'INVALID_USAGE_COUNTER' | 'INVALID_USAGE' | 'SECRET_DETECTED'
export class UsageAdapterError extends Error {
  readonly code: UsageAdapterErrorCode
  constructor(code: UsageAdapterErrorCode) { super(code); this.name = 'UsageAdapterError'; this.code = code }
}
const fail = (code: UsageAdapterErrorCode): never => { throw new UsageAdapterError(code) }
const trusted = new WeakSet<object>()

// Inspect descriptors without invoking getters. Only structured, explicitly allowed fields are accepted.
function fields(value: unknown, allowed: readonly string[]): Record<string, unknown> {
  if (!value || typeof value !== 'object' || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) return fail('UNTRUSTED_USAGE_SOURCE')
  const own = Object.create(null)
  for (const key of Reflect.ownKeys(value)) {
    const d = Object.getOwnPropertyDescriptor(value, key)!
    if (typeof key !== 'string' || !allowed.includes(key) || !d.enumerable || !Object.hasOwn(d, 'value')) return fail('UNTRUSTED_USAGE_SOURCE')
    if (typeof d.value === 'string' && scanForSecrets(d.value).length) return fail('SECRET_DETECTED')
    own[key] = d.value
  }
  return own
}
function checkedString(value: unknown): string {
  if (typeof value !== 'string') return fail('UNTRUSTED_USAGE_SOURCE')
  if (scanForSecrets(value).length) return fail('SECRET_DETECTED')
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(value)) return fail('UNTRUSTED_USAGE_SOURCE')
  return value.toLowerCase()
}
export function canonicalProvider(value: string): ValidatedUsage['provider'] {
  const name = checkedString(value)
  return (PROVIDERS as readonly string[]).includes(name) ? name as ValidatedUsage['provider'] : 'other'
}
export function canonicalModel(value: string): ValidatedUsage['model'] {
  const name = checkedString(value)
  if ((MODELS as readonly string[]).includes(name)) return name as ValidatedUsage['model']
  if (/^gpt-5\.3-codex(?:-[a-z0-9.-]+)?$/.test(name)) return 'gpt-5.3-codex'
  for (const m of ['gpt-6.3-astra', 'gpt-5-mini', 'gpt-5.4', 'gpt-5.2', 'gpt-5.1', 'gpt-6', 'gpt-5'] as const)
    if (name.startsWith(m + '-')) return m
  for (const m of ['opus', 'sonnet', 'haiku'] as const)
    if (new RegExp(`^claude-${m}(?:-[a-z0-9.-]+)?$`).test(name)) return `claude-${m}`
  if (/^gemini-(?:[0-9][a-z0-9.-]*-)?flash(?:-[a-z0-9.-]+)?$/.test(name)) return 'gemini-flash'
  if (/^gemini-(?:[0-9][a-z0-9.-]*-)?(?:pro|neon)(?:-[a-z0-9.-]+)?$/.test(name)) return 'gemini-pro'
  return 'other'
}
function counter(value: unknown, fallback: number | 'unknown', allowUnknown: boolean): number | 'unknown' {
  if (value === undefined) return fallback
  if (allowUnknown && value === 'unknown') return value
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return value
  return fail('INVALID_USAGE_COUNTER')
}
export function validateUsage(input: RawProviderUsage): ValidatedUsage {
  return parseUsage(input, false)
}

function issue(input: RawProviderUsage, verifiedBilling = false): ValidatedUsage {
  const usage = parseUsage(input, verifiedBilling)
  trusted.add(usage)
  return usage
}

function parseUsage(input: RawProviderUsage, verifiedBilling: boolean): ValidatedUsage {
  const v = fields(input, ['provider', 'model', 'source', 'tokensIn', 'tokensOut', 'calls', 'retries', 'costUsd', 'costSource', 'rawLogPath', 'estimated'])
  if (Object.hasOwn(v, 'rawLogPath')) return fail('UNTRUSTED_USAGE_SOURCE')
  if (Object.values(v).some(value => value !== null && typeof value === 'object' || typeof value === 'function' || typeof value === 'symbol' || typeof value === 'bigint')) return fail('UNTRUSTED_USAGE_SOURCE')
  const provider = canonicalProvider(v.provider as string), model = canonicalModel(v.model as string)
  if (!['provider_api', 'provider_billing_api', 'deterministic'].includes(v.source as string) ||
      (v.costSource !== undefined && !['provider_billing_api', 'none', 'unknown'].includes(v.costSource as string)) ||
      (v.estimated !== undefined && typeof v.estimated !== 'boolean')) return fail('UNTRUSTED_USAGE_SOURCE')
  const tokensIn = counter(v.tokensIn, 'unknown', true), tokensOut = counter(v.tokensOut, 'unknown', true)
  const calls = counter(v.calls, 1, false) as number, retries = counter(v.retries, 0, false) as number
  if ((provider === 'none' || model === 'deterministic') &&
      [tokensIn, tokensOut, calls, retries, v.costUsd].some(n => n !== undefined && n !== 'unknown' && n !== 0))
    return fail('UNTRUSTED_USAGE_SOURCE')
  let costUsd: number | 'unknown' = 'unknown'
  if (v.source === 'deterministic') {
    if (v.provider !== 'none' || v.model !== 'deterministic' || tokensIn !== 0 || tokensOut !== 0 ||
        calls !== 0 || v.retries !== 0 || v.costUsd !== 0 || v.estimated === true) return fail('UNTRUSTED_USAGE_SOURCE')
    costUsd = 0
  } else if (verifiedBilling && v.estimated !== true && v.costSource === 'provider_billing_api') {
    if (v.costUsd !== undefined && v.costUsd !== 'unknown') {
      if (typeof v.costUsd !== 'number' || !Number.isFinite(v.costUsd) || v.costUsd < 0) return fail('INVALID_USAGE_COUNTER')
      costUsd = v.costUsd
    }
  }
  const result: ValidatedUsage = { provider, model, tokensIn, tokensOut, calls, retries, costUsd, unknownCost: costUsd === 'unknown', source: v.source as UsageSource }
  return Object.freeze(result)
}

export interface TrustedUsageAdapter<TInput> { extract(input: TInput): ValidatedUsage }
type StructuredInput = { model: string; usage?: unknown; usageMetadata?: unknown; costUsd?: unknown; costSource?: CostSource; estimated?: unknown; calls?: unknown; retries?: unknown }
type BillingProvider = 'openai' | 'anthropic' | 'google'
type BillingVerifier = (input: Readonly<StructuredInput>, provider: BillingProvider) => boolean
function adapter(provider: BillingProvider, verify?: BillingVerifier) {
  function extract(input: StructuredInput) {
    const v = fields(input, ['model', 'usage', 'usageMetadata', 'costUsd', 'costSource', 'estimated', 'calls', 'retries'])
    const google = provider === 'google'
    if (google ? Object.hasOwn(v, 'usage') : Object.hasOwn(v, 'usageMetadata')) return fail('UNTRUSTED_USAGE_SOURCE')
    const u = fields(google ? v.usageMetadata : v.usage, google ? ['promptTokenCount', 'candidatesTokenCount'] : provider === 'openai' ? ['input_tokens', 'prompt_tokens', 'output_tokens', 'completion_tokens'] : ['input_tokens', 'output_tokens'])
    if (provider === 'openai' && ((u.input_tokens !== undefined && u.prompt_tokens !== undefined) || (u.output_tokens !== undefined && u.completion_tokens !== undefined))) return fail('UNTRUSTED_USAGE_SOURCE')
    if (verify) {
      v[google ? 'usageMetadata' : 'usage'] = Object.freeze(u)
      if (verify(Object.freeze(v) as Readonly<StructuredInput>, provider) !== true) return fail('UNTRUSTED_USAGE_SOURCE')
    }
    return issue({ provider, model: v.model as string, source: verify ? 'provider_billing_api' : 'provider_api', tokensIn: google ? u.promptTokenCount : u.input_tokens !== undefined ? u.input_tokens : u.prompt_tokens, tokensOut: google ? u.candidatesTokenCount : u.output_tokens !== undefined ? u.output_tokens : u.completion_tokens, calls: v.calls, retries: v.retries, costUsd: v.costUsd, costSource: v.costSource as CostSource | undefined, estimated: v.estimated }, !!verify)
  }
  return { extract }
}
export function createBillingUsageAdapter(provider: BillingProvider, verify: BillingVerifier) {
  if (!['openai', 'anthropic', 'google'].includes(provider) || typeof verify !== 'function') return fail('UNTRUSTED_USAGE_SOURCE')
  return adapter(provider, verify)
}
export const openaiUsageAdapter = adapter('openai')
export const anthropicUsageAdapter = adapter('anthropic')
export const googleUsageAdapter = adapter('google')
export const deterministicUsageAdapter: TrustedUsageAdapter<unknown> = { extract(input) {
  if (input !== undefined) fields(input, [])
  return issue({ provider: 'none', model: 'deterministic', source: 'deterministic', tokensIn: 0, tokensOut: 0, calls: 0, retries: 0, costUsd: 0 })
} }
export class UsageAdapterRegistry {
  private readonly adapters = new Map<string, TrustedUsageAdapter<never>>()
  register<T>(id: string, value: TrustedUsageAdapter<T>): void {
    if (!/^[a-z][a-z0-9-]{0,63}$/.test(id) || this.adapters.has(id) || !value || typeof value.extract !== 'function') return fail('UNTRUSTED_USAGE_SOURCE')
    this.adapters.set(id, value as TrustedUsageAdapter<never>)
  }
  registerTrusted<T>(id: string, factory: (input: T) => RawProviderUsage): void {
    this.register<T>(id, { extract: input => issue(factory(input)) })
  }
  lookup(id: string): TrustedUsageAdapter<never> { return this.adapters.get(id) ?? fail('UNTRUSTED_USAGE_SOURCE') }
  extract<T>(id: string, input: T): ValidatedUsage {
    const result = this.lookup(id).extract(input as never)
    if (!trusted.has(result)) return fail('UNTRUSTED_USAGE_SOURCE')
    return result
  }
}
type CoordinateUsage = { source: 'unverified_coordinate'; metrics: Readonly<Record<string, number | string>>; costUsd: 'unknown' }

export function extractUntrustedUsage(input: unknown) {
  const counters = ['tokensIn', 'tokensOut', 'calls', 'retries', 'checks', 'warnings']
  const v = fields(input, ['outcome', 'durationMs', 'provider', 'model', 'costUsd', ...counters])
  if (!['ok', 'failed', 'blocked'].includes(v.outcome as string) ||
      !(PROVIDERS as readonly unknown[]).includes(v.provider) || !(MODELS as readonly unknown[]).includes(v.model) ||
      typeof v.durationMs !== 'number' || !Number.isSafeInteger(v.durationMs) || v.durationMs < 0 ||
      (v.costUsd !== undefined && v.costUsd !== 'unknown' &&
        (typeof v.costUsd !== 'number' || !Number.isFinite(v.costUsd) || v.costUsd < 0))) return fail('INVALID_USAGE')
  const { outcome, durationMs, checks, warnings, ...raw } = v
  const { provider, model } = validateUsage({
    provider: raw.provider as string, model: raw.model as string, source: 'provider_api',
    tokensIn: raw.tokensIn, tokensOut: raw.tokensOut, costUsd: raw.costUsd,
    calls: raw.calls === 'unknown' ? undefined : raw.calls, retries: raw.retries === 'unknown' ? undefined : raw.retries,
  })
  const metrics: Record<string, number | string> = { provider, model, costUsd: 'unknown' }
  for (const k of counters) if (Object.hasOwn(v, k)) metrics[k] = counter(v[k], 'unknown', true)
  const usage: CoordinateUsage = Object.freeze({ source: 'unverified_coordinate', metrics: Object.freeze(metrics), costUsd: 'unknown' })
  trusted.add(usage)
  return { outcome: outcome as Outcome, durationMs, metrics, usage }
}

export function recordTrustedUsage(journal: RunJournal, ledger: BudgetLedger | null, opts: { runId: string; stage: string; outcome?: Outcome; reservationId?: string; durationMs?: number; usage: ValidatedUsage | CoordinateUsage; idempotencyKey?: string }): EventRow {
  const u = opts.usage
  if (!u || !trusted.has(u)) return fail('UNTRUSTED_USAGE_SOURCE')
  if (opts.durationMs !== undefined && (!Number.isSafeInteger(opts.durationMs) || opts.durationMs < 0)) return fail('INVALID_USAGE_COUNTER')
  const metrics = u.source === 'unverified_coordinate' ? { ...u.metrics, usageSource: u.source } : { provider: u.provider, model: u.model, tokensIn: u.tokensIn, tokensOut: u.tokensOut, calls: u.calls, retries: u.retries, costUsd: u.costUsd }
  const { event, replay } = journal.appendWithReplay({
    runId: opts.runId, stage: opts.stage, outcome: opts.outcome ?? 'ok', durationMs: opts.durationMs,
    idempotencyKey: opts.idempotencyKey, metrics,
  }, () => {
    if (ledger && opts.reservationId !== undefined && !ledger.hasPendingReservation(opts.reservationId, opts.runId))
      return fail('INVALID_USAGE_COUNTER')
  })
  if (replay) {
    if (event.stage !== opts.stage || event.outcome !== (opts.outcome ?? 'ok') || event.durationMs !== (opts.durationMs ?? null) ||
        Object.keys(event.metrics).length !== Object.keys(metrics).length ||
        Object.entries(metrics).some(([key, value]) => event.metrics[key] !== value)) return fail('INVALID_USAGE_COUNTER')
    return event
  }
  if (ledger && opts.reservationId !== undefined && !ledger.settle(opts.reservationId, { costUsd: u.costUsd, elapsedMs: opts.durationMs }))
    return fail('INVALID_USAGE_COUNTER')
  return event
}
export type UsageTotals = { calls: number; retries: number; tokensIn: number | 'unknown'; tokensOut: number | 'unknown'; knownCostUsd: number; unknownCostEvents: number }
export function aggregateUsage(events: readonly EventRow[]): UsageTotals & { byProvider: Record<string, UsageTotals>; byModel: Record<string, UsageTotals> } {
  const fresh = (): UsageTotals => ({ calls: 0, retries: 0, tokensIn: 0, tokensOut: 0, knownCostUsd: 0, unknownCostEvents: 0 })
  const total = fresh(), byProvider: Record<string, UsageTotals> = Object.create(null), byModel: Record<string, UsageTotals> = Object.create(null)
  for (const { metrics: m } of events) {
    if (!Object.hasOwn(m, 'costUsd') && !Object.hasOwn(m, 'calls') && !Object.hasOwn(m, 'tokensIn') && !Object.hasOwn(m, 'tokensOut')) continue
    const provider = typeof m.provider === 'string' && (PROVIDERS as readonly string[]).includes(m.provider) ? m.provider : 'unknown'
    const model = typeof m.model === 'string' && (MODELS as readonly string[]).includes(m.model) ? m.model : 'unknown'
    for (const t of [total, byProvider[provider] ??= fresh(), byModel[model] ??= fresh()]) {
      for (const k of ['calls', 'retries'] as const) if (typeof m[k] === 'number' && Number.isSafeInteger(m[k]) && m[k] >= 0) t[k] += m[k]
      for (const k of ['tokensIn', 'tokensOut'] as const) {
        const v = m[k]
        if (v === 'unknown' || !(typeof v === 'number' && Number.isSafeInteger(v) && v >= 0)) t[k] = 'unknown'
        else if (t[k] !== 'unknown') t[k] += v
      }
      if (typeof m.costUsd === 'number' && Number.isFinite(m.costUsd) && m.costUsd >= 0) t.knownCostUsd += m.costUsd
      else t.unknownCostEvents++
    }
  }
  return { ...total, byProvider, byModel }
}
