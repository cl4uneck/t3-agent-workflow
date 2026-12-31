// M2.3 · Детерминированный журнал резервирования и расчёта вызовов, повторов,
// исправлений формата и затраченного времени на запуск/проект. costUsd: number | 'unknown'
// — неизвестный расход не выдумывается. Платный маршрут без жёсткого ограничения
// провайдера блокируется. Недоступная модель → ask_owner, а не смена провайдера.
import { randomUUID } from 'node:crypto'

export type CostValue = number | 'unknown'

export interface ModelProfile {
  id: string
  paid: boolean
  /** внешний жёсткий лимит на стороне провайдера (иначе платный маршрут заблокирован) */
  providerHardLimitEnforced?: boolean
  costPerCallUsd?: CostValue
  available?: boolean
}

export interface BudgetConfig {
  maxCalls: number
  maxRetries?: number
  maxCorrections?: number
  maxElapsedMs?: number
  maxCostUsd?: number
}

export type ReservationKind = 'call' | 'retry' | 'correction'

export type BudgetBlockReason = 'quota_exhausted' | 'budget_exhausted' | 'paid_route_blocked_no_provider_hard_limit'

export type ReserveResult =
  | { ok: true; reservationId: string; kind: ReservationKind; estimatedCostUsd?: CostValue; estimatedMs?: number }
  | { ok: false; action: 'block'; reason: BudgetBlockReason; detail: string }
  | { ok: false; action: 'ask_owner'; reason: 'model_unavailable' }

export interface ReserveOptions {
  estimatedCostUsd?: CostValue
  estimatedMs?: number
}

export interface SettleActual {
  costUsd?: CostValue
  elapsedMs?: number
}

export interface LedgerEntry {
  reservationId: string
  runId: string
  projectId: string
  modelId: string
  kind: ReservationKind
  costUsd: CostValue
  reservedAtMs: number
  settledAtMs: number
  elapsedMs: number | undefined
  estimatedCostUsd?: CostValue
}

export interface LedgerTotals {
  calls: number
  retries: number
  corrections: number
  elapsedMs: number
  costUsd: CostValue
  spentCostUsd: CostValue
  hasUnknownCost: boolean
}

export interface LedgerCallbacks {
  now?: () => number
  uuid?: () => string
}

export class BudgetLedger {
  private readonly config: BudgetConfig
  private readonly now: () => number
  private readonly uuid: () => string
  private readonly entries: LedgerEntry[] = []
  private readonly pending: Map<string, { runId: string; projectId: string; modelId: string; kind: ReservationKind; estimatedCostUsd?: CostValue; estimatedMs?: number; reservedAtMs: number }> = new Map()

  constructor(config: BudgetConfig, callbacks: LedgerCallbacks = {}) {
    if (!Number.isInteger(config.maxCalls) || config.maxCalls < 0) {
      throw new Error(`maxCalls must be a non-negative integer, got ${config.maxCalls}`)
    }
    this.config = config
    this.now = callbacks.now ?? (() => Date.now())
    this.uuid = callbacks.uuid ?? (() => randomUUID())
  }

  reserve(runId: string, projectId: string, model: ModelProfile, kind: ReservationKind = 'call', opts: ReserveOptions = {}): ReserveResult {
    if (model.available === false) {
      // Никогда не переключаем провайдера молча: спрашиваем владельца.
      return { ok: false, action: 'ask_owner', reason: 'model_unavailable' }
    }
    if (model.paid && model.providerHardLimitEnforced !== true) {
      // Нет внешнего жёсткого лимита → платный маршрут заблокирован.
      return {
        ok: false,
        action: 'block',
        reason: 'paid_route_blocked_no_provider_hard_limit',
        detail: `модель ${model.id} платная без providerHardLimitEnforced`,
      }
    }

    const totals = this.totals(projectId)
    const pendingValues = [...this.pending.values()].filter(p => p.projectId === projectId)
    const pendingKind = pendingValues.filter(p => p.kind === kind).length
    const totalCalls = totals.calls + totals.retries + totals.corrections + pendingValues.length
    if (totalCalls >= this.config.maxCalls) {
      return { ok: false, action: 'block', reason: 'quota_exhausted', detail: `calls ${totalCalls} >= max ${this.config.maxCalls}` }
    }
    if (kind === 'retry' && this.config.maxRetries !== undefined && totals.retries + pendingKind >= this.config.maxRetries) {
      return { ok: false, action: 'block', reason: 'quota_exhausted', detail: `retries ${totals.retries}+${pendingKind} >= max ${this.config.maxRetries}` }
    }
    if (kind === 'correction' && this.config.maxCorrections !== undefined && totals.corrections + pendingKind >= this.config.maxCorrections) {
      return { ok: false, action: 'block', reason: 'quota_exhausted', detail: `corrections ${totals.corrections}+${pendingKind} >= max ${this.config.maxCorrections}` }
    }

    const costVal = opts.estimatedCostUsd !== undefined ? opts.estimatedCostUsd : model.costPerCallUsd
    if (typeof costVal === 'number' && (!Number.isFinite(costVal) || costVal < 0)) return { ok: false, action: 'block', reason: 'budget_exhausted', detail: 'invalid estimated cost' }
    if (this.config.maxCostUsd !== undefined) {
      const settled = this.entries.filter(e => e.projectId === projectId).map(e => e.costUsd)
      if (model.paid && settled.includes('unknown')) return { ok: false, action: 'block', reason: 'budget_exhausted', detail: 'unknown actual cost requires owner review' }
      const reserved = pendingValues.map(p => p.estimatedCostUsd)
      const costs = [...settled, ...reserved]
      const committed = costs.reduce<number>((sum, c) => sum + (typeof c === 'number' ? c : 0), 0)
      if (model.paid && typeof costVal !== 'number' || typeof costVal === 'number' && committed + costVal > this.config.maxCostUsd + 1e-9) {
        return { ok: false, action: 'block', reason: 'budget_exhausted', detail: `cost ${committed}+${String(costVal)} exceeds or cannot be verified against max ${this.config.maxCostUsd}` }
      }
    }

    const estimatedMs = opts.estimatedMs ?? 0
    const pendingMs = pendingValues.reduce((sum, p) => sum + (p.estimatedMs ?? 0), 0)
    if (this.config.maxElapsedMs !== undefined && totals.elapsedMs + pendingMs + estimatedMs > this.config.maxElapsedMs) {
      return { ok: false, action: 'block', reason: 'budget_exhausted', detail: `time ${totals.elapsedMs}+${pendingMs}+${estimatedMs} > max ${this.config.maxElapsedMs}` }
    }

    const reservationId = this.uuid()
    this.pending.set(reservationId, { runId, projectId, modelId: model.id, kind, reservedAtMs: this.now(), estimatedCostUsd: costVal, estimatedMs: estimatedMs === 0 ? undefined : estimatedMs })
    const r: ReserveResult = { ok: true, reservationId, kind }
    if (costVal !== undefined) (r as { estimatedCostUsd?: CostValue }).estimatedCostUsd = costVal
    if (estimatedMs > 0) (r as { estimatedMs?: number }).estimatedMs = estimatedMs
    return r
  }

  hasPendingReservation(reservationId: string, runId?: string): boolean {
    const entry = this.pending.get(reservationId)
    return entry !== undefined && (runId === undefined || entry.runId === runId)
  }

  /** Расчёт: списывает резерв, фиксирует расход (или 'unknown') и затраченное время. */
  settle(reservationId: string, actual: SettleActual = {}): LedgerEntry | null {
    const pending = this.pending.get(reservationId)
    if (pending === undefined) return null
    this.pending.delete(reservationId)
    const costUsd: CostValue = actual.costUsd !== undefined ? actual.costUsd : 'unknown'
    const elapsedMs = actual.elapsedMs ?? pending.estimatedMs ?? 0
    const nowMs = this.now()
    const entry: LedgerEntry = {
      reservationId,
      runId: pending.runId,
      projectId: pending.projectId,
      modelId: pending.modelId,
      kind: pending.kind,
      costUsd,
      reservedAtMs: pending.reservedAtMs,
      settledAtMs: nowMs,
      elapsedMs,
      estimatedCostUsd: pending.estimatedCostUsd,
    }
    this.entries.push(entry)
    return entry
  }

  totals(projectId?: string, runId?: string): LedgerTotals {
    const filtered = this.entries.filter(e =>
      (projectId === undefined || e.projectId === projectId) && (runId === undefined || e.runId === runId),
    )
    let calls = 0
    let retries = 0
    let corrections = 0
    let elapsedMs = 0
    for (const e of filtered) {
      if (e.kind === 'call') calls++
      else if (e.kind === 'retry') retries++
      else corrections++
      elapsedMs += e.elapsedMs ?? 0
    }
    const spentCostUsd = knownCost(filtered.map(e => e.costUsd))
    return { calls, retries, corrections, elapsedMs, costUsd: spentCostUsd, spentCostUsd, hasUnknownCost: filtered.some(e => e.costUsd === 'unknown') }
  }
}

/** Любой неизвестный расход делает итог 'unknown' — выдуманные суммы запрещены. */
function knownCost(costs: readonly CostValue[]): CostValue {
  let total = 0
  for (const c of costs) {
    if (c === 'unknown') return 'unknown'
    total += c
  }
  return total
}
