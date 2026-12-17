import { canonicalJson, computeProposalDigest, sha256Hex } from '../../engine/canonical.ts';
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

export function agentBudget(policy: any, runId: string, limits: any = {}) {
  const config = policy.budget ?? policy.limits ?? policy;
  const lim = limits && typeof limits === 'object' ? limits : {};
  const maxCalls = Math.min(config.maxCalls ?? 3, lim.maxCalls ?? Infinity);
  const maxConcurrency = config.maxConcurrency ?? 2;
  const maxElapsedMs = Math.min(config.maxDurationMs ?? config.maxElapsedMs ?? 5400000, (lim.timeoutSec ?? Infinity) * 1000);
  if (![maxConcurrency, maxElapsedMs].every(n => Number.isSafeInteger(n) && n > 0)) throw new Error('invalid agent budget');
  if (config.maxCostUsd !== undefined && (!Number.isFinite(config.maxCostUsd) || config.maxCostUsd < 0))
    throw new Error('maxCostUsd must be a finite non-negative number');
  const ledger = new BudgetLedger({ maxCalls, maxElapsedMs, maxCostUsd: config.maxCostUsd });
  const project = policy.projectId;
  let active = 0;
  let reservedMs = 0;
  function reserve(model: any) {
    const id = modelName(model);
    const profile = policy.modelProfiles?.[id] ?? policy.providers?.find((p: any) => p.model === id) ?? model;
    const remaining = maxElapsedMs - ledger.totals(project).elapsedMs - reservedMs;
    if (active >= maxConcurrency || remaining <= 0) throw new Error('agent budget exhausted');
    const estimatedMs = Math.max(1, Math.min(1800000, Math.floor(remaining / Math.max(1, Math.min(maxConcurrency, maxCalls) - active))));
    const reservation = ledger.reserve(runId, project, { id, paid: profile.paid !== false,
      available: profile.available, providerHardLimitEnforced: profile.providerHardLimitEnforced,
      costPerCallUsd: profile.costPerCallUsd }, 'call', { estimatedMs });
    if (!reservation.ok) throw new Error(reservation.reason);
    active++;
    reservedMs += estimatedMs;
    const start = Date.now();
    return {
      timeout: estimatedMs + ' milliseconds',
      settle() {
        active--;
        reservedMs -= estimatedMs;
        const elapsedMs = Math.max(0, Date.now() - start);
        ledger.settle(reservation.reservationId, { elapsedMs, costUsd: profile.paid === false ? 0 : 'unknown' });
        if (ledger.totals(project).elapsedMs > maxElapsedMs) throw new Error('agent duration exceeded');
      },
    };
  }
  return { maxConcurrency, reserve };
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
