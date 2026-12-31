import * as fs from 'node:fs';
import { randomUUID } from 'node:crypto';
import { safeStateFile, trustedStateDir } from './snapshot.ts';
import type { SandboxedAgentAdapter } from '../../isolation/agent-tool.ts';
import { assertAgentIsolationContract, isolationUnavailable } from './isolated-research.ts';
import { canonicalJson, computeProposalDigest, sha256Hex } from '../../engine/canonical.ts';
import { escalationAudit, recordModelEscalation, resolveRoleModel } from '../../engine/model-escalation.ts';
import { RunJournal } from '../../engine/run-journal.ts';
import type { BaseModelChoice, ModelChoice, EscalationTrigger } from '../../engine/team-policy.ts';
import type { Role } from '../../shared/team-schema.ts';
import { recordTrustedUsage, UsageAdapterRegistry, type ValidatedUsage } from '../../engine/usage-adapter.ts';
import { BudgetLedger } from '../../engine/budget.ts';
import type { ProposalRevision } from '../../engine/types.ts';
import { validateResearchNote } from '../../paths/research-note.ts';
import type { Claim, ResearchNote } from '../../paths/research-note.ts';
import { validateLocalFixCandidate } from '../../paths/local-fix-candidate.ts';
import type { LocalFixCandidate } from '../../paths/local-fix-candidate.ts';

export type ResearchBranch = {
  ok: boolean; claims: Claim[]; steps?: string[]; reproduced?: boolean;
  scope?: string; risk?: string; alternatives?: string[]; unknowns?: string[];
};
export type ResearchIssue = {
  title: string; sourceId: string; independentReview?: ResearchNote['independentReview'] & { sourceId?: string; baseSha?: string; researchFindingsHash?: string; reviewerId?: string; reviewerModelFamily?: string; verdict?: string };
  projectId?: string; sourceRevision?: string;
  reproModelFamily?: string; impactModelFamily?: string;
  reproAuthorId?: string; impactAuthorId?: string;
  proposal?: Omit<LocalFixCandidate, 'baseSha' | 'evidenceSummary'> & { baseSha?: string };
};

export function identity(x: unknown): string {
  return typeof x === 'string' ? x.normalize('NFC').trim().toLowerCase() : '';
}

export function modelName(model: any): string {
  const name = typeof model === 'string' ? model : model?.model;
  if (!identity(name)) throw new Error('missing trusted model');
  return name;
}

// The runtime may supply an adapter-issued receipt out of band. Model output is never a usage source.
const usageAdapters = new UsageAdapterRegistry();
usageAdapters.registerTrusted<string>('workflow-call', model => ({ provider: 'other', model, source: 'provider_api' }));
type Accounting = { localStages?: boolean; journal: RunJournal; researchRunId?: string; usageFor?: (key: string) => ValidatedUsage | undefined };

export function agentBudget(policy: any, runId: string, limits: any = {}, accounting?: Accounting) {
  const config = policy.budget ?? policy.limits ?? policy;
  const lim = limits && typeof limits === 'object' ? limits : {};
  const maxCalls = Math.min(config.maxCalls ?? 3, policy.limits?.maxCalls ?? Infinity, lim.maxCalls ?? Infinity);
  const maxConcurrency = Math.min(config.maxConcurrency ?? 4, lim.maxConcurrency ?? Infinity);
  const maxElapsedMs = Math.min(config.maxDurationMs ?? config.maxElapsedMs ?? 5400000, (lim.timeoutSec ?? Infinity) * 1000);
  if (![maxConcurrency, maxElapsedMs].every(n => Number.isSafeInteger(n) && n > 0)) throw new Error('invalid agent budget');
  const maxCostUsd = config.maxCostUsd === undefined ? lim.maxCostUsd : Math.min(config.maxCostUsd, lim.maxCostUsd ?? Infinity);
  if (maxCostUsd !== undefined && (!Number.isFinite(maxCostUsd) || maxCostUsd < 0)) throw new Error('invalid agent budget');
  const ledger = new BudgetLedger({ maxCalls, maxElapsedMs, maxCostUsd });
  const project = policy.projectId;
  const completed = new Set<string>();
  let localElapsedMs = 0;
  if (accounting) {
    const { journal, researchRunId } = accounting;
    if (!journal.verify().ok) throw new Error('UNTRUSTED_USAGE_JOURNAL');
    for (const id of new Set([researchRunId ?? runId, runId])) {
      if (journal.getRun(id)?.projectId !== project) throw new Error('USAGE_RUN_MISMATCH');
      const events = journal.events({ runId: id, limit: Number.MAX_SAFE_INTEGER });
      const finished = new Set(events.filter(e => e.stage.startsWith('usage-')).map(e => e.stage));
      for (const event of events) {
        if (event.stage.startsWith('pending-usage-') && !finished.has(event.stage.slice('pending-'.length)))
          throw new Error('UNKNOWN_USAGE');
        if (!event.stage.startsWith('usage-')) continue;
        const { model, costUsd, calls } = event.metrics;
        const local = calls === 0 && model === 'deterministic' && event.metrics.provider === 'none' && costUsd === 0;
        if ((!local && calls !== 1) || typeof model !== 'string' || (costUsd !== 'unknown' && (typeof costUsd !== 'number' || costUsd < 0)) ||
            !Number.isSafeInteger(event.durationMs) || event.durationMs! < 0)
          throw new Error('UNTRUSTED_USAGE_JOURNAL');
        if (local) {
          localElapsedMs += event.durationMs!;
          if (id === runId) completed.add(event.stage);
          continue;
        }
        const restored = ledger.reserve(runId, project, { id: model, paid: false });
        if (!restored.ok) throw new Error(restored.reason);
        ledger.settle(restored.reservationId, { costUsd, elapsedMs: event.durationMs ?? 0 });
        if (id === runId) completed.add(event.stage);
      }
    }
  }
  const exceeded = (additionalMs = 0) => localElapsedMs + ledger.totals(project).elapsedMs + additionalMs > maxElapsedMs;
  function assertDuration() {
    if (exceeded()) throw new Error('agent duration exceeded');
  }
  let active = 0;
  let reservedMs = 0;
  function profileFor(model: any) {
    const id = modelName(model);
    return policy.modelProfiles?.[id] ?? policy.providers?.find((p: any) => p.model === id) ?? model;
  }
  function remainingFor(model?: BaseModelChoice) {
    const totals = ledger.totals(project);
    const profile = model && profileFor(model);
    return {
      // Local stages are bounded by revisionLimit and the unique role/attempt keys.
      callsRemaining: accounting?.localStages ? 1 : maxCalls - totals.calls - active,
      costUsdRemaining: maxCostUsd === undefined ? undefined : maxCostUsd - (typeof totals.spentCostUsd === 'number' ? totals.spentCostUsd : 0),
      estimatedCostUsd: profile?.paid === false ? 0 : profile?.costPerCallUsd,
    };
  }
  function reserve(model: any, stage?: string) {
    if (stage && completed.has(stage)) throw new Error('USAGE_ALREADY_RECORDED');
    const id = modelName(model);
    const profile = profileFor(model);
    const remaining = maxElapsedMs - localElapsedMs - ledger.totals(project).elapsedMs - reservedMs;
    if (active >= maxConcurrency || remaining <= 0) throw new Error('agent budget exhausted');
    const estimatedMs = Math.max(1, Math.min(1800000, Math.floor(remaining / Math.max(1, Math.min(maxConcurrency, maxCalls) - active))));
    const reservation = accounting?.localStages ? { ok: true as const, reservationId: undefined } : ledger.reserve(runId, project, { id, paid: profile.paid !== false,
      available: profile.available, providerHardLimitEnforced: profile.providerHardLimitEnforced,
      costPerCallUsd: profile.costPerCallUsd }, 'call', { estimatedMs });
    if (!reservation.ok) throw new Error(reservation.reason);
    // Claim the role/attempt before dispatch. A crash with no matching settlement is ambiguous.
    if (accounting && stage) {
      const key = 'pending-' + stage;
      const started = accounting.journal.appendWithReplay({ runId, stage: key, outcome: 'started', idempotencyKey: key });
      if (started.replay) throw new Error('USAGE_ALREADY_RECORDED');
    }
    active++;
    reservedMs += estimatedMs;
    const start = Date.now();
    const elapsed = () => Math.max(0, Date.now() - start);
    let settled = false;
    return {
      timeout: estimatedMs + ' milliseconds',
      withinDuration: () => !exceeded(elapsed()),
      settle(success = true, invoked = true) {
        if (settled) throw new Error('USAGE_ALREADY_RECORDED');
        settled = true;
        active--;
        reservedMs -= estimatedMs;
        const elapsedMs = elapsed();
        const overDuration = exceeded(elapsedMs);
        if (accounting && stage && invoked) {
          const usage = accounting.usageFor?.(stage) ?? usageAdapters.extract('workflow-call',
            /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(id) && id !== 'deterministic' ? id : 'other');
          if (accounting.localStages ? usage.source !== 'deterministic' || usage.calls !== 0 : usage.calls !== 1) throw new Error('INVALID_USAGE_COUNTER');
          if (accounting.localStages) localElapsedMs += elapsedMs;
          recordTrustedUsage(accounting.journal, accounting.localStages ? null : ledger, { runId, stage, reservationId: reservation.reservationId,
            durationMs: elapsedMs, usage, outcome: success && !overDuration ? 'ok' : 'failed', idempotencyKey: stage });
          completed.add(stage);
        } else if (reservation.reservationId) ledger.settle(reservation.reservationId, { elapsedMs, costUsd: profile.paid === false ? 0 : 'unknown' });
        if (overDuration) throw new Error('agent duration exceeded');
      },
    };
  }
  return { maxConcurrency, reserve, remainingFor, assertDuration, runId };
}

export type ManualApproval = { runId: string; role: Role; model: string };
export function approvedFor(approval: ManualApproval | undefined, runId: string, role: Role, model?: string) {
  return !!model && !!runId && approval?.runId === runId && approval.role === role && approval.model === model;
}

// The workflow payload is untrusted. Only server policy and runtime context can grant approval.
export function escalationContext(policy: any, runCtx: any, stateDir: string) {
  const journal = runCtx.journal ?? policy.journal;
  return {
    manualApproval: (runCtx.manualApproval ?? policy.manualApproval) as ManualApproval | undefined,
    journal: journal instanceof RunJournal ? journal : undefined,
    stateDir, installationId: runCtx.installationId ?? policy.installationId ?? policy.flowProfile?.installationId,
  };
}

// The runner yields T3 effects in production and can be driven synchronously in tests.
// Only trusted server choices and locally collected execution signals enter this boundary.
export function* dispatchRole(input: {
  mode?: 'agent' | 'deterministic';
  sandboxAdapter?: SandboxedAgentAdapter;
  revisionAttempt?: number;
  role: Role; choice: ModelChoice; budget: ReturnType<typeof agentBudget>;
  independentOf?: readonly BaseModelChoice[]; distinctModelFamily: boolean;
  trigger?: EscalationTrigger; manualApproval?: ManualApproval; journal?: RunJournal;
  stateDir?: string; installationId?: string;
  invoke: (model: string, timeout: string, attempt: string, usageKey: string) => Iterable<any>;
  beforeSettlement?: (value: any, selected: BaseModelChoice, stage: string, trigger?: EscalationTrigger) => void;
  auditStep?: (audit: ReturnType<typeof escalationAudit>) => Iterable<any>;
}) {
  assertAgentIsolationContract(input.mode, input.sandboxAdapter);
  const { role, choice, budget } = input;
  const context = {
    role, choice, distinctModelFamily: input.distinctModelFamily,
    otherRoleFamilies: input.independentOf?.map(m => m.family),
    otherRoleModels: input.independentOf?.map(m => m.model),
  };
  const stage = (kind: string) => 'usage-' + role.replaceAll('_', '-') + '-' + (input.revisionAttempt ?? 0) + '-' + kind;
  const primary = resolveRoleModel({ ...context, trigger: 'primary' });
  if (!primary.ok) throw new Error(primary.code);
  let trigger = input.trigger;
  if (!trigger) {
    const call = budget.reserve(choice, stage('primary'));
    let raw, isolationError: unknown;
    try {
      raw = yield* input.invoke(choice.model, call.timeout, 'primary', stage('primary'));
      if (raw?.code === 'ISOLATION_UNAVAILABLE') isolationUnavailable();
      if (raw?.outcome === 'done' && call.withinDuration()) input.beforeSettlement?.(raw.value, primary.selected, stage('primary'));
    }
    catch (error) { if ((error as any)?.code === 'ISOLATION_UNAVAILABLE') isolationError = error; throw error; }
    finally {
      try { call.settle(raw?.outcome === 'done'); } catch (error) { if (!isolationError) throw error; }
    }
    if (raw?.outcome === 'done') return { raw, selected: primary.selected };
    trigger = 'model_failure';
  }

  const candidate = trigger === 'model_failure' ? choice.fallback ?? choice.escalation : choice.escalation;
  const request = { ...context, trigger, manualApproval: approvedFor(input.manualApproval, budget.runId, role, candidate?.model) };
  let decision = resolveRoleModel({ ...request, budgetRemaining: budget.remainingFor(candidate) });
  let call, reservationFailure;
  if (decision.ok) {
    try { call = budget.reserve(candidate, stage(decision.kind)); }
    catch (error) { reservationFailure = error; decision = resolveRoleModel({ ...request, budgetRemaining: { callsRemaining: 0 } }); }
  }
  let invoked = false, success = false, isolationError: unknown;
  try {
    const params = { runId: budget.runId, role, decision };
    const audit = escalationAudit(params);
    const idempotencyKey = 'escalation:' + sha256Hex(canonicalJson({ role, decision, attempt: input.revisionAttempt ?? 0 }));
    // The configured journal (explicit or opened from stateDir) must hold the run and accept the
    // audit event before any escalated model runs. Any persistence failure fails closed.
    let local: RunJournal | undefined;
    try {
      local = !input.journal && input.stateDir && input.installationId
        ? new RunJournal(input.stateDir, input.installationId) : undefined;
      const journal = input.journal ?? local;
      if (journal) {
        if (!journal.getRun(budget.runId)) throw new Error('missing run');
        recordModelEscalation(journal, { ...params, idempotencyKey });
      }
    } catch (error) {
      throw Object.assign(new Error('ESCALATION_AUDIT_UNAVAILABLE', { cause: error }), { code: 'ESCALATION_AUDIT_UNAVAILABLE' });
    } finally {
      try { local?.close(); } catch { /* The audit failure, if any, is the useful one. */ }
    }
    if (input.auditStep) yield* input.auditStep(audit);
    if (reservationFailure) throw reservationFailure;
    invoked = !!call;
    const raw = call ? yield* input.invoke(decision.selected.model, call.timeout, decision.kind, stage(decision.kind))
      : { outcome: 'blocked', reason: decision.code };
    if (raw?.code === 'ISOLATION_UNAVAILABLE') isolationUnavailable();
    success = raw?.outcome === 'done';
    if (success && decision.ok && call?.withinDuration()) input.beforeSettlement?.(raw.value, decision.selected, stage(decision.kind), trigger);
    return { raw, selected: decision.selected, audit };
  } catch (error) {
    if ((error as any)?.code === 'ISOLATION_UNAVAILABLE') isolationError = error;
    throw error;
  } finally {
    try { call?.settle(success, invoked); } catch (error) { if (!isolationError) throw error; }
  }
}

const SOURCE_REF_RE = /^(?:https:\/\/[^\s/]+(?:\/[^\s]*)?|[^\s:]+:\d+|issue#\d+|commit:[a-fA-F0-9]{7,64}|artifact:[a-zA-Z0-9._-]+)$/;
/** Every claim has a source or is an explicit hypothesis; unknowns and alternatives are present. */
export function findingsStructurallyValid(reproduction: ResearchBranch, impact: ResearchBranch): boolean {
  const claims = [...reproduction.claims, ...impact.claims];
  return claims.every((c: any) => typeof c.text === 'string' && !!c.text.trim() && (c.status === 'hypothesis' || (typeof c.sourceRef === 'string' && SOURCE_REF_RE.test(c.sourceRef))))
    && [...(reproduction.unknowns ?? []), ...(impact.unknowns ?? [])].some((x: string) => !!x.trim())
    && [...(reproduction.alternatives ?? []), ...(impact.alternatives ?? [])].some((x: string) => !!x.trim());
}

export function researchFindingsHash(input: { sourceId: string; baseSha: string; reproduction: ResearchBranch; impact: ResearchBranch }): string {
  const disputedQuestions: string[] = [];
  if (input.reproduction.reproduced !== undefined && input.impact.reproduced !== undefined && input.reproduction.reproduced !== input.impact.reproduced) disputedQuestions.push(`Reproduction disagrees: ${input.reproduction.reproduced} versus ${input.impact.reproduced}`);
  for (const key of ['scope', 'risk'] as const) if (input.reproduction[key] && input.impact[key] && input.reproduction[key]!.trim().toLowerCase() !== input.impact[key]!.trim().toLowerCase()) disputedQuestions.push(`${key} disagrees: ${input.reproduction[key]} versus ${input.impact[key]}`);
  return sha256Hex(canonicalJson({ sourceId: input.sourceId, baseSha: input.baseSha, reproduction: JSON.parse(JSON.stringify(input.reproduction)), impact: JSON.parse(JSON.stringify(input.impact)), disputedQuestions }));
}

/** A mandatory branch failure cannot be replaced by the other branch's output. */
export function aggregateResearchBranches(input: { reproduction?: ResearchBranch | null; impact?: ResearchBranch | null; issue: ResearchIssue; baseSha: string }) {
  const { reproduction: r, impact: i, issue, baseSha } = input;
  if (!r?.ok || !i?.ok) return { ok: false as const, blockedReason: 'missing_branch' as const };
  const findingsHash = researchFindingsHash({ sourceId: issue.sourceId, baseSha, reproduction: r, impact: i });
  const review = issue.independentReview;
  const authors = [issue.reproAuthorId, issue.impactAuthorId].map(identity);
  const families = [issue.reproModelFamily, issue.impactModelFamily].map(identity);
  if (!review?.reviewer?.trim() || !review.signOff?.trim() || review.sourceId !== issue.sourceId || review.baseSha !== baseSha || review.researchFindingsHash !== findingsHash || !review.reviewerId?.trim() || !review.reviewerModelFamily?.trim() || review.verdict !== 'approved' || authors.some(id => !id || id === identity(review.reviewerId)) ||
      families.some(family => !family || family === identity(review.reviewerModelFamily))) return { ok: false as const, blockedReason: 'pending_independent_review' as const };
  const disputedQuestions: string[] = [];
  if (r.reproduced !== undefined && i.reproduced !== undefined && r.reproduced !== i.reproduced) disputedQuestions.push(`Reproduction disagrees: ${r.reproduced} versus ${i.reproduced}`);
  for (const key of ['scope', 'risk'] as const) if (r[key] && i[key] && r[key]!.trim().toLowerCase() !== i[key]!.trim().toLowerCase()) disputedQuestions.push(`${key} disagrees: ${r[key]} versus ${i[key]}`);
  const note: ResearchNote = {
    title: issue.title, sourceId: issue.sourceId,
    reproduction: { steps: r.steps ?? [], findings: r.claims }, impact: i.claims,
    alternatives: [...(r.alternatives ?? []), ...(i.alternatives ?? [])],
    unknowns: [...(r.unknowns ?? []), ...(i.unknowns ?? [])], disputedQuestions,
    independentReview: issue.independentReview, route: 'read_only', targetWritePermissions: [],
  };
  const errors = validateResearchNote(note);
  if (errors.length) return { ok: false as const, blockedReason: 'invalid_research' as const, errors };
  if (!issue.proposal) return { ok: true as const, route: 'research_note' as const, note };
  const { projectId, sourceId, sourceRevision } = issue;
  const spec = issue.proposal;
  if (!projectId || typeof sourceId !== 'string' || !sourceId || sourceId.trim() !== sourceId || sourceId.normalize('NFC') !== sourceId ||
      /[\x00-\x1f\x7f]/.test(sourceId) || typeof sourceRevision !== 'string' || !/^[1-9]\d*$/.test(sourceRevision) ||
      !Number.isSafeInteger(Number(sourceRevision)) || (spec.projectId !== undefined && spec.projectId !== projectId) ||
      (spec.sourceId !== undefined && spec.sourceId !== sourceId) ||
      (spec.sourceRevision !== undefined && spec.sourceRevision !== sourceRevision) || (spec.baseSha !== undefined && spec.baseSha !== baseSha))
    return { ok: false as const, blockedReason: 'source_identity_mismatch' as const };
  const candidate: LocalFixCandidate = { ...structuredClone(spec), projectId, sourceId, sourceRevision, baseSha, evidenceSummary: { reproduction: r.claims.map(c => c.text).join('; '), impact: i.claims.map(c => c.text).join('; ') } };
  const candidateErrors = validateLocalFixCandidate(candidate);
  if (candidateErrors.length) return { ok: false as const, blockedReason: 'invalid_proposal' as const, errors: candidateErrors };
  // Bind every candidate field, evidence, and disputes into the signed digest.
  const proposal: ProposalRevision = {
    schemaVersion: 1, project: candidate.projectId, source: { sourceId: candidate.sourceId, sourceRevision: Number(sourceRevision), evidenceSummary: candidate.evidenceSummary, disputedQuestions },
    revision: candidate.sourceRevision, baseSha, goal: candidate.goal, revisionId: candidate.revisionId,
    allowedActions: [candidate.action], allowedPaths: candidate.allowedPaths, requiredTests: candidate.requiredTests,
    policy: { scope: candidate.scope, exclusions: candidate.exclusions, riskLevel: candidate.riskLevel, rollbackPlan: candidate.rollbackPlan, candidateSchemaVersion: candidate.schemaVersion },
    limits: candidate.limits, expiresAt: candidate.expiresAt,
  };
  const digest = computeProposalDigest(proposal);
  const freeze = (v: any): any => { if (v && typeof v === 'object' && !Object.isFrozen(v)) { Object.values(v).forEach(freeze); Object.freeze(v); } return v; };
  return { ok: true as const, route: 'local_fix_proposal' as const, proposal: freeze(proposal), candidate: freeze(candidate), digest, note: freeze(note) };
}


// Only the workflow host publishes these records. A single create-only link publishes the
// complete JSON document, so a concurrent writer cannot replace an approved revision.
export function publishRecord(relative: string, data: unknown) {
  const file = safeStateFile(trustedStateDir(), relative);
  const tmp = file + '.' + randomUUID();
  const body = canonicalJson(data);
  try {
    fs.writeFileSync(tmp, body, { flag: 'wx', mode: 0o600 });
    try { fs.linkSync(tmp, file); }
    catch (error: any) {
      if (error.code !== 'EEXIST' || fs.readFileSync(file, 'utf8') !== body) throw new Error('CONFLICT');
    }
  } finally { fs.rmSync(tmp, { force: true }); }
}

export function researchRecord(runId: string) {
  if (typeof runId !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(runId)) throw new Error('INVALID_RUN_ID');
  return 'auto-fix/' + runId + '/research.json';
}

export function publishResearch(runId: string, proposal: ProposalRevision, digest: string,
    reproduction: ResearchBranch, impact: ResearchBranch, review: ResearchIssue['independentReview']) {
  const { sourceId } = proposal.source as { sourceId: string };
  const hash = researchFindingsHash({ sourceId, baseSha: proposal.baseSha, reproduction, impact });
  if (computeProposalDigest(proposal) !== digest || !reproduction.ok || !impact.ok ||
      !findingsStructurallyValid(reproduction, impact) || review?.verdict !== 'approved' ||
      review.researchFindingsHash !== hash || review.sourceId !== sourceId || review.baseSha !== proposal.baseSha)
    throw new Error('UNVERIFIED_RESEARCH');
  const { reviewerId, reviewerModelFamily, verdict } = review;
  publishRecord(researchRecord(runId), { proposal, digest, reproduction, impact, researchFindingsHash: hash,
    ...(reviewerId && reviewerModelFamily ? { researchReview: { reviewerId, reviewerModelFamily, verdict } } : {}) });
  return hash;
}

export function workflowJournal(policy: any, runCtx: any, baseSha: string, mode: string) {
  const context = escalationContext(policy, runCtx, trustedStateDir());
  const journal = context.journal ?? new RunJournal(context.stateDir, context.installationId ?? 'local');
  const close = () => { if (!context.journal) journal.close(); };
  try {
    const row = journal.getRun(runCtx.id) ?? journal.createRun({ runId: runCtx.id, projectId: policy.projectId,
      projectMode: policy.projectMode ?? 'solo', execMode: mode, via: 'workflow', sourceId: null,
      baseSha, flowVersion: '1', rulesHash: null });
    if (row.projectId !== policy.projectId || row.baseSha !== baseSha) throw new Error('USAGE_RUN_MISMATCH');
    return { journal, close, usageFor: runCtx.usageFor };
  } catch (error) { close(); throw error; }
}
