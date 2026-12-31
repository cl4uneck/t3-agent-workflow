import { ROLES, type Role } from '../shared/team-schema.ts'
import { MODELS, PROVIDERS } from '../telemetry/catalog.ts'
import type { RunJournal } from './run-journal.ts'
import type { BaseModelChoice, EscalationMode, EscalationTrigger, ModelChoice } from './team-policy.ts'

export const ESCALATION_MODES = ['auto', 'manual'] as const
export const ESCALATION_TRIGGERS = ['model_failure', 'retry_after_findings', 'test_failure', 'high_risk'] as const
export const DEFAULT_AUTO_TRIGGERS: readonly EscalationTrigger[] = ESCALATION_TRIGGERS
export const ESCALATION_KINDS = ['primary', 'fallback', 'escalation'] as const
type Trigger = 'primary' | EscalationTrigger
type Decision = {
  ok: boolean
  selected: BaseModelChoice
  escalated: boolean
  kind: typeof ESCALATION_KINDS[number]
  mode: EscalationMode
  trigger: Trigger
  code: string
  reason: string
}

export function resolveRoleModel(input: {
  role: Role
  choice: ModelChoice
  trigger: Trigger
  manualApproval?: boolean
  budgetRemaining?: { callsRemaining?: number; costUsdRemaining?: number; estimatedCostUsd?: number }
  otherRoleModels?: readonly string[]
  otherRoleFamilies?: readonly string[]
  distinctModelFamily?: boolean
}): Decision {
  const { choice, trigger, budgetRemaining: budget } = input
  const { escalationMode: mode = 'manual' } = choice
  const primary = (ok: boolean, code: string, reason: string): Decision => ({
    ok, selected: { model: choice.model, family: choice.family }, escalated: false, kind: 'primary', mode, trigger, code, reason,
  })
  if (!ROLES.includes(input.role) || !ESCALATION_MODES.includes(mode) ||
      (trigger !== 'primary' && !ESCALATION_TRIGGERS.includes(trigger)))
    return primary(false, 'ESCALATION_TRIGGER_DISABLED', 'Invalid role, escalation mode or trigger')
  if ([budget?.callsRemaining, budget?.costUsdRemaining, budget?.estimatedCostUsd].some(n => n !== undefined && (!Number.isFinite(n) || n < 0)) ||
      (budget?.callsRemaining !== undefined && budget.callsRemaining < 1) ||
      (budget?.costUsdRemaining !== undefined && (budget.estimatedCostUsd === undefined || budget.estimatedCostUsd > budget.costUsdRemaining)))
    return primary(false, 'ESCALATION_BUDGET_EXCEEDED', 'Insufficient or unverifiable budget')
  const missingOrMatches = (ids: readonly string[] | undefined, value: string) =>
    !Array.isArray(ids) || !ids.length || Array.from(ids).some(id =>
      typeof id !== 'string' || !id.trim() || id.trim().toLowerCase() === value.trim().toLowerCase())
  const overlaps = (model: BaseModelChoice) => input.distinctModelFamily && (
    missingOrMatches(input.otherRoleFamilies, model.family) || missingOrMatches(input.otherRoleModels, model.model))
  if (overlaps(choice)) return primary(false, 'REVIEWER_NOT_INDEPENDENT', 'Missing or conflicting review context')
  if (trigger === 'primary') return primary(true, 'PRIMARY_MODEL', 'Primary model selected')
  const fallback = trigger === 'model_failure' ? choice.fallback : undefined
  const candidate = fallback ?? choice.escalation
  if (!candidate) return primary(false, 'NO_ESCALATION_MODEL', 'No alternative configured for this trigger')
  if (mode === 'manual' && input.manualApproval !== true)
    return primary(false, 'ESCALATION_MANUAL_REQUIRED', 'Manual approval required')
  if (mode === 'auto' && !(choice.escalationTriggers ?? DEFAULT_AUTO_TRIGGERS).includes(trigger))
    return primary(false, 'ESCALATION_TRIGGER_DISABLED', 'Automatic escalation disabled for this trigger')
  if (overlaps(candidate))
    return primary(false, 'REVIEWER_NOT_INDEPENDENT', 'Model family conflicts with independent review')
  const kind = fallback ? 'fallback' : 'escalation'
  return {
    ok: true, selected: { model: candidate.model, family: candidate.family }, escalated: true, kind,
    mode, trigger, code: 'ESCALATION_' + trigger.toUpperCase(), reason: `Selected ${kind} for ${trigger}`,
  }
}

export function escalationAudit(params: {
  runId: string
  role: Role
  decision: ReturnType<typeof resolveRoleModel>
  provider?: string
  idempotencyKey?: string
}) {
  const { role, decision, provider } = params
  return {
    stage: 'model-escalation', outcome: decision.ok ? 'ok' as const : 'blocked' as const, code: decision.code,
    metrics: {
      model: MODELS.find(m => m === decision.selected.model) ?? 'other',
      provider: provider ? PROVIDERS.find(p => p === provider) ?? 'other' : 'unknown',
      escalationRole: role, escalationMode: decision.mode, escalationTrigger: decision.trigger, escalationKind: decision.kind,
    },
  }
}

export function recordModelEscalation(journal: RunJournal, params: Parameters<typeof escalationAudit>[0]) {
  return journal.append({ runId: params.runId, idempotencyKey: params.idempotencyKey, ...escalationAudit(params) })
}
