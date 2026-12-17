// M2.3 · Конфигурационная маршрутизация: research_note | local_fix_proposal | defer |
// block | needs_data с явными причинами. Приоритет отделён от риска и прав. Раз в неделю
// показывается список отложенных карточек (если включён обзор). Неизвестный маршрут или
// нарушение политики падает громко, а не молча теряет заявку.
export type RouteName = 'research_note' | 'local_fix_proposal' | 'defer' | 'block' | 'needs_data'

export const ROUTE_NAMES: readonly RouteName[] = ['research_note', 'local_fix_proposal', 'defer', 'block', 'needs_data']

export interface WeeklyReviewConfig {
  enabled: boolean
  /** минимальный возраст отложенной карточки в днях */
  minAgeDays?: number
}

export interface RoutingConfig {
  /** порог балла для локального исправления */
  fixScoreMin: number
  /** порог балла для исследовательской записки */
  researchScoreMin: number
  /** максимально допустимый риск 0..3 */
  maxRisk: number
  /** разрешено ли исправление без явного одобрения владельца (права записи) */
  allowFixWithoutOwner: boolean
  weeklyReview: WeeklyReviewConfig
}

export const DEFAULT_WEEKLY_REVIEW_DAYS = 7

export interface RouteInput {
  sourceId: string
  projectId?: string
  state: 'open' | 'closed' | 'canceled'
  score: number | null
  needsData: boolean
  /** риск 0..3, проверяется отдельно от приоритета */
  risk: number
  hasWritePermission: boolean
  blockedByDependencies: boolean
  deferredAt?: string
}

export interface RouteDecision {
  route: RouteName
  reasons: string[]
}

export class RoutingPolicyError extends Error {
  readonly reasons: string[]
  constructor(message: string, reasons: string[]) {
    super(message)
    this.name = 'RoutingPolicyError'
    this.reasons = reasons
  }
}

export function validateRoutingConfig(config: RoutingConfig): void {
  const issues: string[] = []
  if (!Number.isFinite(config.fixScoreMin)) issues.push('fixScoreMin must be a finite number')
  if (!Number.isFinite(config.researchScoreMin)) issues.push('researchScoreMin must be a finite number')
  if (config.researchScoreMin > config.fixScoreMin) {
    issues.push('researchScoreMin must be <= fixScoreMin, иначе research_note недостижим')
  }
  if (!Number.isFinite(config.maxRisk) || config.maxRisk < 0 || config.maxRisk > 3) {
    issues.push('maxRisk must be a number in [0,3]')
  }
  if (typeof config.allowFixWithoutOwner !== 'boolean') issues.push('allowFixWithoutOwner must be boolean')
  if (config.weeklyReview === undefined || typeof config.weeklyReview.enabled !== 'boolean') {
    issues.push('weeklyReview.enabled must be boolean')
  }
  if (issues.length > 0) throw new RoutingPolicyError(`invalid routing config: ${issues.join('; ')}`, issues)
}

export function routeIssue(input: RouteInput, config: RoutingConfig): RouteDecision {
  validateRoutingConfig(config)
  if (!Number.isFinite(input.risk)) throw new RoutingPolicyError('risk must be finite', ['risk must be finite'])
  if (!Number.isFinite(input.score) && input.score !== null) throw new RoutingPolicyError('score must be finite', ['score must be finite'])
  if (!['open', 'closed', 'canceled'].includes(input.state)) {
    throw new RoutingPolicyError(`unknown state ${JSON.stringify(input.state)}`, [`unknown_state_${String(input.state)}`])
  }

  const reasons: string[] = []
  if (input.state !== 'open') {
    return { route: 'block', reasons: [`state_${input.state}_не_берём_в_работу`] }
  }

  // Приоритет: рекомендательная базовая ветка (риск и права проверяются отдельно).
  let route: RouteName
  if (input.needsData || input.score === null) {
    return { route: 'needs_data', reasons: ['missing_dimensions: нужны данные для оценки'] }
  }
  if (input.score >= config.fixScoreMin) {
    route = 'local_fix_proposal'
    reasons.push(`score_${input.score}_ge_fix_threshold_${config.fixScoreMin}`)
  } else if (input.score >= config.researchScoreMin) {
    route = 'research_note'
    reasons.push(`score_${input.score}_ge_research_threshold_${config.researchScoreMin}`)
  } else {
    route = 'defer'
    reasons.push(`score_${input.score}_below_research_threshold_${config.researchScoreMin}`)
  }

  if (input.blockedByDependencies && (route === 'local_fix_proposal' || route === 'research_note')) {
    route = 'block'
    reasons.push('dependencies_not_ready')
  }
  if (input.risk > config.maxRisk) {
    route = 'block'
    reasons.push(`risk_${input.risk}_exceeds_max_${config.maxRisk}`)
  }
  if (route === 'local_fix_proposal' && !config.allowFixWithoutOwner && !input.hasWritePermission) {
    route = 'block'
    reasons.push('fix_requires_owner_permission')
  }

  if (!ROUTE_NAMES.includes(route)) {
    throw new RoutingPolicyError(`unknown route ${JSON.stringify(route)}`, reasons)
  }
  return { route, reasons }
}

export interface DeferredCard {
  sourceId: string
  route: RouteName
  deferredAt?: string
}

/** Еженедельный обзор отложенных карточек: только взрослые (>= minAgeDays) и по возрастанию ID. */
export function listDeferredForReview(cards: readonly DeferredCard[], config: RoutingConfig, now: string): string[] {
  validateRoutingConfig(config)
  if (!config.weeklyReview.enabled) return []
  const minAgeDays = config.weeklyReview.minAgeDays ?? DEFAULT_WEEKLY_REVIEW_DAYS
  if (!Number.isFinite(minAgeDays) || minAgeDays < 0) throw new RoutingPolicyError('minAgeDays must be finite and non-negative', ['minAgeDays must be finite and non-negative'])
  const minAgeMs = minAgeDays * 86_400_000
  const nowMs = Date.parse(now)
  const ids: string[] = []
  for (const c of cards) {
    if (c.route !== 'defer' || c.deferredAt === undefined) continue
    const at = Date.parse(c.deferredAt)
    if (Number.isFinite(at) && nowMs - at >= minAgeMs) ids.push(c.sourceId)
  }
  return ids.sort()
}
