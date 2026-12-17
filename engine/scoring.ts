// M2.2 · Оценка приоритета: 3 × влияние + 2 × срочность + уверенность − трудоёмкость.
// Каждая оценка — целое 0..3 с обязательной непустой ссылкой на основание (evidence).
// Пропуск измерения → needs_data (0 не подставляется). Некорректные значения →
// структурированная ошибка. Равенство: выше балл → старше createdAt → меньше sourceId.
export type DimensionName = 'impact' | 'urgency' | 'confidence' | 'effort'

export const DIMENSION_NAMES: readonly DimensionName[] = ['impact', 'urgency', 'confidence', 'effort']

export interface DimensionRating {
  /** целое 0..3 */
  value: number
  /** обязательная непустая ссылка на основание оценки */
  evidence: string
}

export interface PriorityInput {
  sourceId: string
  projectId?: string
  /** ISO-строка создания заявки — для разрешения равенств */
  createdAt: string
  impact?: DimensionRating
  urgency?: DimensionRating
  confidence?: DimensionRating
  effort?: DimensionRating
}

export interface ScoreBreakdown {
  impact: number
  urgency: number
  confidence: number
  effort: number
}

export const SCORE_FORMULA = '3*impact + 2*urgency + confidence - effort'

export type ScoreOutcome =
  | { status: 'scored'; sourceId: string; score: number; breakdown: ScoreBreakdown; formula: string }
  | { status: 'needs_data'; sourceId: string; missing: DimensionName[]; score: null }

export class PriorityValidationError extends Error {
  readonly issues: string[]
  constructor(issues: string[]) {
    super(`invalid priority input: ${issues.join('; ')}`)
    this.name = 'PriorityValidationError'
    this.issues = issues
  }
}

/** Пропуск измерения → needs_data. Присутствующие, но неверные значения → ошибка. */
export function scorePriority(input: PriorityInput): ScoreOutcome {
  const missing: DimensionName[] = []
  for (const name of DIMENSION_NAMES) {
    if (input[name] === undefined) missing.push(name)
  }
  if (missing.length > 0) {
    return { status: 'needs_data', sourceId: input.sourceId, missing, score: null }
  }
  const issues: string[] = []
  const values: ScoreBreakdown = { impact: 0, urgency: 0, confidence: 0, effort: 0 }
  for (const name of DIMENSION_NAMES) {
    const rating = input[name] as DimensionRating
    if (!Number.isInteger(rating.value)) issues.push(`${name}: value ${JSON.stringify(rating.value)} is not an integer`)
    else if (rating.value < 0 || rating.value > 3) issues.push(`${name}: value ${rating.value} out of range [0,3]`)
    values[name] = rating.value
    if (typeof rating.evidence !== 'string' || rating.evidence.trim() === '') {
      issues.push(`${name}: evidence is required and must be non-empty`)
    }
  }
  if (issues.length > 0) throw new PriorityValidationError(issues)
  const score = 3 * values.impact + 2 * values.urgency + values.confidence - values.effort
  return { status: 'scored', sourceId: input.sourceId, score, breakdown: values, formula: SCORE_FORMULA }
}

export interface ScoredCard {
  sourceId: string
  createdAt: string
  score: number
}

/**
 * Детерминированный компаратор: выше балл → старше createdAt → меньше sourceId.
 * Возвращает отрицательное число, если `a` стоит перед `b`.
 */
export function compareScores(a: ScoredCard, b: ScoredCard): number {
  const ta = Date.parse(a.createdAt)
  const tb = Date.parse(b.createdAt)
  if (!Number.isFinite(ta) || !Number.isFinite(tb)) throw new PriorityValidationError([`createdAt must parse to a finite timestamp (${!Number.isFinite(ta) ? a.sourceId : b.sourceId})`])
  if (a.score !== b.score) return b.score - a.score
  if (ta !== tb) return ta - tb
  if (a.sourceId < b.sourceId) return -1
  if (a.sourceId > b.sourceId) return 1
  return 0
}

export interface TopKRankingComparison {
  k: number
  predictedTopK: string[]
  ownerTopK: string[]
  intersection: string[]
  precision: number
  ownerRecall: number
  f1: number
  missedOwnerIds: string[]
  extraPredictedIds: string[]
}

/** Сравнение первой пятёрки с выбором владельца. */
export function compareTopKRanking(predictedIds: readonly string[], ownerTopIds: readonly string[], k = 5): TopKRankingComparison {
  const predictedTopK = predictedIds.slice(0, k)
  const ownerTopK = ownerTopIds.slice(0, k)
  const intersection = predictedTopK.filter(id => ownerTopK.includes(id))
  const precision = k === 0 ? 0 : intersection.length / k
  const ownerRecall = ownerTopK.length === 0 ? 0 : intersection.length / ownerTopK.length
  const f1 = precision + ownerRecall === 0 ? 0 : (2 * precision * ownerRecall) / (precision + ownerRecall)
  return {
    k,
    predictedTopK,
    ownerTopK,
    intersection,
    precision,
    ownerRecall,
    f1,
    missedOwnerIds: ownerTopK.filter(id => !predictedTopK.includes(id)),
    extraPredictedIds: predictedTopK.filter(id => !ownerTopK.includes(id)),
  }
}
