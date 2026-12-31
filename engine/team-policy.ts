// engine/team-policy.ts — v1.1 pure computation of the effective project policy.
//
// Solo: the trusted local profile is the policy.
// Team: the effective policy is the INTERSECTION of permissions (paths, actions, models), the UNION
// of prohibitions and mandatory checks (blocked paths, required tests, review requirements) and the
// STRICTEST limit of each kind. A conflict never falls back to Solo: it stops with an explanation.
// No I/O, deterministic, secret-free output (only identifiers, repo-relative paths and numbers).
import { normalizeRepoPath } from './canonical.ts'
import { ROLES, flowVersionSatisfies } from '../shared/team-schema.ts'
import type { EvidenceMode, Role, TeamDeclaration } from '../shared/team-schema.ts'

export type ProjectMode = 'solo' | 'team'
export type BaseModelChoice = { model: string; family: string }
export type EscalationMode = 'auto' | 'manual'
export type EscalationTrigger = 'model_failure' | 'retry_after_findings' | 'test_failure' | 'high_risk'
export type ModelChoice = BaseModelChoice & {
  fallback?: BaseModelChoice
  escalation?: BaseModelChoice
  escalationMode?: EscalationMode
  escalationTriggers?: EscalationTrigger[]
}
export type LocalLimits = { maxCalls: number; maxDurationMs: number; maxConcurrency: number; maxCostUsd?: number; approvalTtlSec: number }
export type LocalReview = { independent: boolean; distinctModelFamily: boolean; minReviewers: number }
export type LocalProject = {
  projectId: string
  mode: ProjectMode
  targetRepo: string
  baseSha: string
  repository?: { host: string; repoId: string }
  allowedPaths: string[]
  blockedPaths: string[]
  allowedActions: string[]
  snapshotPaths: string[]
  testSuites: string[]
  executionModes: Array<'deterministic' | 'agent'>
  syntheticFixture: boolean
  tutorialSha?: string
  models: Partial<Record<Role, ModelChoice>>
  review: LocalReview
  limits: LocalLimits
  team?: { rulesHash: string; acceptedAt: string; acceptedFromSha: string; flowVersion: string }
}
export type Origin = 'local' | 'team' | 'team∩local' | 'team∪local' | 'min(team,local)' | 'max(team,local)' | 'team|local'
export type Conflict = { code: string; field: string; message: string; fix: string; team?: unknown; local?: unknown }
export type EffectivePolicy = {
  evidenceMode: EvidenceMode
  projectId: string
  mode: ProjectMode
  allowedPaths: string[]
  blockedPaths: string[]
  allowedActions: string[]
  snapshotPaths: string[]
  requiredTestSuites: string[]
  executionModes: Array<'deterministic' | 'agent'>
  models: Partial<Record<Role, ModelChoice>>
  requiredRoles: Role[]
  review: LocalReview
  limits: LocalLimits
  journal: { local: 'required'; delivery: 'none' | 'team-receiver'; retentionDays: number | null }
  rulesHash: string | null
  flowVersion: string
}
export type EffectiveResult =
  | { ok: true; effective: EffectivePolicy; provenance: Record<string, Origin>; warnings: string[] }
  | { ok: false; conflicts: Conflict[]; provenance: Record<string, Origin>; warnings: string[] }

/**
 * Values the v1 executor cannot enforce are conflicts, not silent advice: the fix workflow pins exactly
 * one trusted test suite per project and runs one independent reviewer.
 */
function unenforceable(conflicts: Conflict[], suites: string[], minReviewers: number): void {
  if (suites.length > 1) conflicts.push({ code: 'TEST_SUITES_MULTIPLE', field: 'requiredTestSuites', message: `${suites.length} required test suites (${suites.join(', ')}); the executor runs exactly one trusted suite per project`, fix: 'Combine the required tests into one suite (configure --add-suite) and require only that suite', local: suites })
  if (minReviewers > 1) conflicts.push({ code: 'REVIEWERS_UNSUPPORTED', field: 'review.minReviewers', message: `minReviewers ${minReviewers} cannot be enforced: one independent reviewer is supported`, fix: 'Set minReviewers to 1 until multi-reviewer support exists', local: minReviewers })
}

const within = (x: string, y: string) => x === y || x.startsWith(y + '/')
const norm = (p: string) => normalizeRepoPath(p.replace(/\/+$/, ''))

/** Minimal set of prefixes allowed by BOTH lists. */
export function intersectPrefixes(a: string[], b: string[]): string[] {
  const A = a.map(norm), B = b.map(norm)
  const out = new Set<string>()
  for (const x of A) for (const y of B) { if (within(x, y)) out.add(x); else if (within(y, x)) out.add(y) }
  return minimize([...out])
}
export function unionPrefixes(a: string[], b: string[]): string[] { return minimize([...a, ...b].map(norm)) }
function minimize(list: string[]): string[] {
  const uniq = [...new Set(list)].sort()
  return uniq.filter(x => !uniq.some(y => y !== x && within(x, y)))
}
const dedupe = <T>(xs: T[]) => [...new Set(xs)]

export function computeEffectivePolicy(local: LocalProject, ctx: { installedFlowVersion: string; team?: TeamDeclaration | null; definedSuites: string[]; modelCatalog?: string[] }): EffectiveResult {
  const provenance: Record<string, Origin> = {}
  const warnings: string[] = []
  const conflicts: Conflict[] = []
  const team = local.mode === 'team' ? ctx.team ?? null : null
  if (local.mode === 'team' && !team) {
    return { ok: false, provenance, warnings, conflicts: [{ code: 'TEAM_RULES_MISSING', field: 'team', message: 'Project is in Team mode but no pinned team rules were provided', fix: 'Accept the rules from the repository: node cli/main.ts projects accept-rules --project <id>' }] }
  }
  if (local.mode === 'solo' && ctx.team) warnings.push('Team declaration ignored: project is in Solo mode')

  // Local sanity: blocked paths override local allowances.
  const localAllowed = local.allowedPaths.map(norm).filter(p => !local.blockedPaths.map(norm).some(b => within(p, b)))
  if (!localAllowed.length) conflicts.push({ code: 'PATHS_EMPTY', field: 'allowedPaths', message: 'All locally allowed paths are blocked', fix: 'node cli/main.ts configure --project <id> --allowed-paths <list>', local: local.allowedPaths })
  const undefinedSuites = local.testSuites.filter(s => !ctx.definedSuites.includes(s))
  for (const s of undefinedSuites) conflicts.push({ code: 'TEST_SUITE_UNDEFINED', field: 'testSuites', message: `Test suite "${s}" has no trusted local command`, fix: 'Define it with node cli/main.ts configure --add-suite <file.json>', local: s })
  if (local.review.independent !== true) warnings.push('Independent review is disabled locally; the candidate can never become READY')
  const models = structuredClone(local.models)
  const candidates = (role: Role) => {
    const choice = models[role]
    return [choice, choice?.fallback, choice?.escalation].filter((m): m is BaseModelChoice => !!m)
  }
  const families = new Map<string, string>()
  for (const role of ROLES) {
    const rule = team?.models[role]
    for (const m of candidates(role)) {
      const field = `models.${role}${m === models[role] ? '' : m === models[role]?.fallback ? '.fallback' : '.escalation'}`
      const id = m.model.trim().toLowerCase(), family = m.family.trim().toLowerCase()
      if (families.has(id) && families.get(id) !== family)
        conflicts.push({ code: 'MODEL_FAMILY_CONFLICT', field, message: 'The same model has multiple families', fix: 'Use one family per model ID' })
      families.set(id, family)
      if (ctx.modelCatalog && !ctx.modelCatalog.includes(m.model)) conflicts.push({ code: 'MODEL_UNAVAILABLE', field, message: `Model "${m.model}" is not in the local model catalog`, fix: 'node cli/main.ts models --add <model>', local: m.model })
      if (rule && !rule.allowed.includes(m.model)) conflicts.push({ code: 'MODEL_NOT_ALLOWED', field, message: `Model "${m.model}" is not allowed by the team for role ${role}`, fix: `Choose one of: ${rule.allowed.join(', ')}`, team: rule.allowed, local: m.model })
      if (rule?.families && !rule.families.includes(m.family)) conflicts.push({ code: 'MODEL_FAMILY_NOT_ALLOWED', field, message: `Model family "${m.family}" is not allowed for role ${role}`, fix: `Use a family from: ${rule.families.join(', ')}`, team: rule.families, local: m.family })
    }
  }
  if (local.review.distinctModelFamily || team?.review.distinctModelFamily) {
    for (const reviewer of candidates('reviewer')) for (const role of ROLES) {
      if (role === 'reviewer') continue
      const other = candidates(role).find(m => m.model.trim().toLowerCase() === reviewer.model.trim().toLowerCase() ||
        m.family.trim().toLowerCase() === reviewer.family.trim().toLowerCase())
      if (other) conflicts.push({ code: 'REVIEWER_NOT_INDEPENDENT', field: 'models.reviewer', message: `Reviewer model or family overlaps with ${role}`, fix: 'Assign a reviewer from another model family', local: { reviewer: reviewer.family, [role]: other.family } })
    }
  }

  if (!team) {
    for (const k of ['allowedPaths', 'blockedPaths', 'allowedActions', 'snapshotPaths', 'requiredTestSuites', 'executionModes', 'models', 'review', 'limits', 'journal', 'evidenceMode']) provenance[k] = 'local'
    unenforceable(conflicts, dedupe(local.testSuites), local.review.minReviewers)
    if (conflicts.length) return { ok: false, conflicts, provenance, warnings }
    return {
      ok: true, provenance, warnings, effective: {
        projectId: local.projectId, mode: 'solo', evidenceMode: 'manual', allowedPaths: minimize(localAllowed), blockedPaths: unionPrefixes(local.blockedPaths, []),
        allowedActions: dedupe(local.allowedActions), snapshotPaths: dedupe(local.snapshotPaths), requiredTestSuites: dedupe(local.testSuites),
        executionModes: dedupe(local.executionModes), models, requiredRoles: [], review: { ...local.review }, limits: { ...local.limits },
        journal: { local: 'required', delivery: 'none', retentionDays: null }, rulesHash: null, flowVersion: ctx.installedFlowVersion,
      },
    }
  }

  // ---- Team ----
  if (team.projectId !== local.projectId) conflicts.push({ code: 'TEAM_PROJECT_MISMATCH', field: 'projectId', message: 'Team declaration names another project', fix: 'Bind the profile project to the repository whose declaration names it', team: team.projectId, local: local.projectId })
  if (!flowVersionSatisfies(ctx.installedFlowVersion, team.flowVersion)) conflicts.push({ code: 'FLOW_VERSION_MISMATCH', field: 'flowVersion', message: `Installed Flow ${ctx.installedFlowVersion} does not satisfy team requirement ${team.flowVersion}`, fix: 'Install the Flow version required by the team: node cli/main.ts setup --update', team: team.flowVersion, local: ctx.installedFlowVersion })
  provenance.evidenceMode = 'team'
  provenance.flowVersion = 'team'

  const blockedPaths = unionPrefixes(local.blockedPaths, team.paths.blocked)
  provenance.blockedPaths = 'team∪local'
  const allowedPaths = intersectPrefixes(local.allowedPaths, team.paths.allowed).filter(p => !blockedPaths.some(b => within(p, b)))
  provenance.allowedPaths = 'team∩local'
  if (!allowedPaths.length) conflicts.push({ code: 'PATHS_EMPTY', field: 'allowedPaths', message: 'No path is allowed by both the team rules and the local profile (after blocked paths)', fix: 'Agree on a common path with the team or widen the local allowedPaths', team: team.paths.allowed, local: local.allowedPaths })
  // Read-only snapshot scope stays local (tests and fixtures are read, not written) minus team-blocked paths.
  const snapshotPaths = minimize(local.snapshotPaths.map(norm)).filter(p => !blockedPaths.some(b => within(p, b)))
  provenance.snapshotPaths = 'team|local'

  const allowedActions = local.allowedActions.filter(a => team.actions.allowed.includes(a))
  provenance.allowedActions = 'team∩local'
  if (!allowedActions.length) conflicts.push({ code: 'ACTIONS_EMPTY', field: 'allowedActions', message: 'No action is allowed by both the team rules and the local profile', fix: 'Align allowed actions', team: team.actions.allowed, local: local.allowedActions })

  const requiredTestSuites = dedupe([...local.testSuites, ...team.tests.required])
  provenance.requiredTestSuites = 'team∪local'
  for (const s of team.tests.required) if (!ctx.definedSuites.includes(s)) conflicts.push({ code: 'TEST_SUITE_UNDEFINED', field: 'requiredTestSuites', message: `Team requires test suite "${s}" but the local profile has no trusted command for it`, fix: 'Define the suite locally: node cli/main.ts configure --add-suite <file.json>', team: s })

  provenance.models = 'team∩local'
  const usesAgents = local.executionModes.includes('agent')
  if (usesAgents) for (const role of team.roles.required) if (!models[role] && !conflicts.some(c => c.field === `models.${role}`)) conflicts.push({ code: 'ROLE_UNASSIGNED', field: `models.${role}`, message: `Team requires role ${role} but no allowed local model is assigned`, fix: `node cli/main.ts configure --project <id> --model ${role}=<model>`, team: team.models[role]?.allowed ?? 'any' })
  if (!usesAgents) warnings.push('Agent mode is not enabled locally: role models are checked but not used by deterministic runs')

  // Review: strictest. Disabling a team-required review is an error, never silently overridden.
  if (local.review.independent === false) conflicts.push({ code: 'REVIEW_DISABLED', field: 'review.independent', message: 'Team requires independent review; the local profile disables it', fix: 'Re-enable independent review: node cli/main.ts configure --project <id> --independent-review on', team: true, local: false })
  if (team.review.distinctModelFamily && local.review.distinctModelFamily === false) conflicts.push({ code: 'REVIEW_WEAKENED', field: 'review.distinctModelFamily', message: 'Team requires a reviewer from a distinct model family; the local profile relaxes it', fix: 'node cli/main.ts configure --project <id> --distinct-family on', team: true, local: false })
  const review = { independent: true, distinctModelFamily: team.review.distinctModelFamily || local.review.distinctModelFamily, minReviewers: Math.max(team.review.minReviewers, local.review.minReviewers) }
  provenance.review = 'max(team,local)'
  const min = (a: number | undefined, b: number | undefined) => a === undefined ? b : b === undefined ? a : Math.min(a, b)
  const limits: LocalLimits = {
    maxCalls: min(local.limits.maxCalls, team.limits.maxCalls)!,
    maxDurationMs: min(local.limits.maxDurationMs, team.limits.maxDurationMs)!,
    maxConcurrency: min(local.limits.maxConcurrency, team.limits.maxConcurrency)!,
    approvalTtlSec: min(local.limits.approvalTtlSec, team.limits.approvalTtlSec)!,
    ...(min(local.limits.maxCostUsd, team.limits.maxCostUsd) !== undefined ? { maxCostUsd: min(local.limits.maxCostUsd, team.limits.maxCostUsd) } : {}),
  }
  provenance.limits = 'min(team,local)'
  provenance.journal = 'team'
  provenance.executionModes = 'local'
  unenforceable(conflicts, requiredTestSuites, review.minReviewers)
  if (!snapshotPaths.length) conflicts.push({ code: 'SNAPSHOT_EMPTY', field: 'snapshotPaths', message: 'Every snapshot path is blocked by the team rules', fix: 'Adjust snapshotPaths locally', team: team.paths.blocked, local: local.snapshotPaths })
  if (conflicts.length) return { ok: false, conflicts, provenance, warnings }
  return {
    ok: true, provenance, warnings, effective: {
      projectId: local.projectId, mode: 'team', evidenceMode: team.evidenceMode ?? 'auto', allowedPaths, blockedPaths, allowedActions, snapshotPaths,
      requiredTestSuites, executionModes: dedupe(local.executionModes), models, requiredRoles: [...team.roles.required], review, limits,
      journal: { local: 'required', delivery: team.journal.delivery, retentionDays: team.journal.retentionDays }, rulesHash: local.team?.rulesHash ?? null,
      flowVersion: ctx.installedFlowVersion,
    },
  }
}
