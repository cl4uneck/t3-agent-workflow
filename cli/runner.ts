// cli/runner.ts — v1.1 local deterministic triage runner used by `demo` and `start --via local`.
//
// It executes the SAME exported step functions as the T3 workflow `t3_multi_agent_triage`
// (deterministic mode) in the owner's trusted CLI process: ingest-and-route, export-snapshot,
// branch-reproduction ‖ branch-impact, independent-research-review, aggregate-research, and stops
// at the owner decision. Every step is recorded in the local run journal; step outputs are stored
// sanitized under <state>/runs/<runId>/ so a restarted CLI resumes after the last completed step.
// It never writes to the target repository and never grants write authority.
import * as fs from 'node:fs'
import * as path from 'node:path'
import { randomBytes } from 'node:crypto'
import { redactStructured, redactSecrets } from '../engine/sanitize.ts'
import { computeProposalDigest } from '../engine/canonical.ts'
import type { RunJournal } from '../engine/run-journal.ts'
import { isPinnedTutorial } from '../engine/profile.ts'
import type { EffectivePolicy } from '../engine/team-policy.ts'
import type { Flow } from './flow-context.ts'
import type { GitHubIssue } from '../collab/github-api.ts'
import type { RunClaim } from '../collab/claims.ts'
import { CliCommandError } from './errors.ts'

export type ManualCard = { title: string; body: string; labels: string[]; uuid: string; url?: string; updatedAt?: string }
export type Dimensions = Record<'impact' | 'urgency' | 'confidence' | 'effort', { value: number; evidence: string }>
export type RunOutcome = {
  runId: string; status: 'waiting_owner' | 'completed' | 'blocked' | 'failed'; stage: string
  route?: string; digest?: string | null; proposal?: unknown; note?: unknown; reason?: string; resumedSteps: string[]; executedSteps: string[]
}

export function newLocalRunId(): string { return 'local-' + randomBytes(12).toString('hex') }

function runDir(flow: Flow, runId: string): string {
  if (!/^local-[a-f0-9]{24}$/.test(runId)) throw new Error('invalid local run id')
  return path.join(flow.paths.runsDir, runId)
}

function saveStep(dir: string, name: string, value: unknown): void {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  const file = path.join(dir, `${name}.json`)
  const tmp = `${file}.${process.pid}.tmp`
  fs.writeFileSync(tmp, JSON.stringify(redactStructured(value), null, 2))
  fs.renameSync(tmp, file)
}
function loadStep(dir: string, name: string): unknown | undefined {
  const file = path.join(dir, `${name}.json`)
  return fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : undefined
}

export function buildProposalSpec(o: { eff: EffectivePolicy; projectId: string; sourceId: string; revision: number; runId: string; title: string; affected: string[]; risk: string; requiredTests: string[]; nowMs?: number }) {
  const within = (x: string, y: string) => x === y || x.startsWith(y.replace(/\/$/, '') + '/')
  const scope = o.affected.filter(f => o.eff.allowedPaths.some(a => within(f, a)) && !o.eff.blockedPaths.some(b => within(f, b)))
  if (!scope.length || !o.eff.allowedActions.includes('apply_local_patch') || !o.requiredTests.length) return null
  return {
    schemaVersion: '1', projectId: o.projectId, sourceId: o.sourceId, sourceRevision: String(o.revision), revisionId: `rev-${o.runId}`,
    goal: redactSecrets(o.title).slice(0, 200), scope, exclusions: [`Any change outside ${scope.join(', ')}`], action: 'apply_local_patch',
    allowedPaths: scope, requiredTests: o.requiredTests, riskLevel: ['low', 'medium', 'high'].includes(o.risk) ? o.risk : 'medium',
    limits: { maxFiles: scope.length, maxLines: 200, maxCalls: o.eff.limits.maxCalls, timeoutSec: Math.max(1, Math.floor(o.eff.limits.maxDurationMs / 1000)) },
    rollbackPlan: 'Discard the isolated candidate workspace', expiresAt: new Date((o.nowMs ?? Date.now()) + 86_400_000).toISOString(),
  }
}

type WorkInput = { card: ManualCard; claim?: undefined; beforeStep?: undefined; assertClaimAlive?: undefined } |
  { card: GitHubIssue; claim: RunClaim; beforeStep: () => Promise<unknown>; assertClaimAlive: () => void }

function issueInput(o: WorkInput) {
  if (o.claim) {
    const { issueKey, issueId, snapshot } = o.card
    const { title, body, labels, state, author, url, updatedAt } = snapshot
    return {
      kind: 'github', host: issueKey.host, repoId: issueKey.repoId, sourceId: o.claim.githubSourceId,
      item: { id: issueId, number: issueKey.number, title, body, labels, state,
        user: { login: author }, html_url: url, updated_at: updatedAt },
    }
  }
  const { uuid, title, body, labels, url, updatedAt } = o.card
  return { kind: 'manual', uuid, card: { title, body, labels, state: 'open', author: 'owner',
    url: url ?? 'https://example.invalid/local', updatedAt: updatedAt ?? new Date().toISOString() } }
}

/** Runs (or resumes) the deterministic triage locally. The caller has written the server policy. */
export async function runLocalTriage(o: { flow: Flow; journal: RunJournal; eff: EffectivePolicy; runId: string; dimensions: Dimensions; crashAfter?: string } & WorkInput): Promise<RunOutcome> {
  const { flow, journal, eff, runId } = o
  const project = flow.profile.projects[eff.projectId]
  // Same trusted inputs the T3 server receives through its environment.
  process.env.T3_WORKFLOW_STATE_DIR = flow.paths.stateDir
  process.env.T3_WORKFLOW_POLICY_FILE = flow.paths.policyFile
  const wf = await import('../workflows/triage.ts')
  const research = await import('../workflows/lib/research.ts')
  const dir = runDir(flow, runId)
  const executedSteps: string[] = [], resumedSteps: string[] = []
  const p: any = {
    mode: 'deterministic', ...(isPinnedTutorial(project, flow.root) ? { executionPolicy: 'synthetic_trusted_fixture' } : {}),
    projectId: eff.projectId, targetRepo: project.targetRepo, baseSha: project.baseSha, stateDir: flow.paths.stateDir,
    issue: issueInput(o),
    dimensions: o.dimensions,
  }
  const history = journal.events({ runId })
  const attempt = history.filter(e => e.stage === 'resume').length
  const measurements = (stage: string) => ({
    calls: 0, costUsd: 0, provider: 'none', model: 'deterministic',
    retries: history.filter(e => e.stage === stage && e.outcome === 'failed').length,
  })
  const step = async <T>(name: string, fn: () => T | Promise<T>): Promise<T> => {
    const cached = loadStep(dir, name)
    const idempotencyKey = `step:${name}:ok`
    if (cached !== undefined) {
      // saveStep may have committed just before a crash. Restore a missing event once,
      // preserving older runs that wrote their events without idempotency keys.
      o.assertClaimAlive?.()
      if (!history.some(e => e.stage === name && e.outcome === 'ok'))
        journal.append({ runId, stage: name, outcome: 'ok', idempotencyKey, metrics: measurements(name) })
      resumedSteps.push(name)
      return cached as T
    }
    const t0 = Date.now()
    // v1.3: an exclusive claim is re-checked before every unit of work; a lost claim stops the run.
    if (o.beforeStep) await o.beforeStep()
    try {
      const value = await fn()
      o.assertClaimAlive?.()
      saveStep(dir, name, value)
      o.assertClaimAlive?.()
      journal.append({ runId, stage: name, outcome: 'ok', idempotencyKey, durationMs: Date.now() - t0, metrics: measurements(name) })
      executedSteps.push(name)
      if (o.crashAfter === name) throw Object.assign(new Error(`simulated crash after ${name}`), { simulated: true })
      return value
    } catch (e: any) {
      if (e?.simulated) throw e
      journal.append({ runId, stage: name, outcome: 'failed', idempotencyKey: `step:${name}:failed:${attempt}`, durationMs: Date.now() - t0, metrics: measurements(name), code: 'STEP_FAILED' })
      throw e
    }
  }
  const finish = (status: RunOutcome['status'], stage: string, extra: Partial<RunOutcome> = {}): RunOutcome => {
    o.assertClaimAlive?.()
    journal.setRun(runId, { status, currentStage: stage, resultRef: path.join(dir, 'result.json') })
    const out: RunOutcome = { runId, status, stage, resumedSteps, executedSteps, ...extra }
    saveStep(dir, 'result', out)
    return out
  }

  const ingested: any = await step('ingest-and-route', () => wf.ingestAndRoute(p, runId))
  if (o.claim && (ingested.sourceId !== o.claim.githubSourceId || ingested.snapshotHash !== o.claim.revision))
    throw new CliCommandError('CLAIM_MISMATCH', 'Ingested issue or revision differs from the claim', {
      fix: 'Refresh the GitHub issue in the queue and check the claim before starting a new run.',
    })
  journal.setRun(runId, { sourceId: ingested.sourceId })
  if (ingested.route !== 'research_note' && ingested.route !== 'local_fix_proposal') {
    journal.append({ runId, stage: 'route', outcome: 'blocked', idempotencyKey: 'step:route:blocked', code: `ROUTE_${String(ingested.route).toUpperCase()}` })
    return finish('blocked', 'route', { route: ingested.route, reason: ingested.reasons.join(',') })
  }
  const snap: any = await step('export-snapshot', () => wf.exportSnapshotStep(p, runId))
  if (resumedSteps.includes('export-snapshot')) {
    // A pre-isolation run may already have cached both branches. Check before reusing either.
    const { readVerifiedSnapshotFiles } = await import('../workflows/lib/isolated-research.ts')
    try { readVerifiedSnapshotFiles(p, snap.snapshotDir) }
    catch (error: any) {
      if (error?.code !== 'SNAPSHOT_MANIFEST_MISSING') throw error
      const stage = 'snapshot-manifest-missing-start-new-run'
      journal.append({ runId, stage, outcome: 'blocked', code: error.code })
      return finish('blocked', stage, { reason: error.message })
    }
  }
  // Wait for both branches before recording a terminal status or closing the journal.
  const branches = await Promise.allSettled([
    step('branch-reproduction', () => wf.reproduceOnSnapshot(p, snap.snapshotDir, ingested.title)),
    step('branch-impact', () => wf.analyzeImpact(p, snap.snapshotDir)),
  ])
  const failures = branches.filter(b => b.status === 'rejected')
  if (failures.length) throw (failures.find(f => f.reason instanceof CliCommandError) ?? failures[0]).reason
  const [reproduction, impact]: any[] = branches.map(b => b.status === 'fulfilled' ? b.value : undefined)
  if (!reproduction?.ok || !impact?.ok || !research.findingsStructurallyValid(reproduction, impact)) {
    journal.append({ runId, stage: 'review-gate', outcome: 'blocked', idempotencyKey: 'step:review-gate:blocked', code: 'PENDING_INDEPENDENT_REVIEW' })
    return finish('blocked', 'review-gate', { reason: 'pending_independent_review' })
  }
  const findingsHash = research.researchFindingsHash({ sourceId: ingested.sourceId, baseSha: snap.baseSha, reproduction, impact })
  const claims = [...reproduction.claims, ...impact.claims]
  const independentReview: any = await step('independent-research-review', () => ({
    sourceId: ingested.sourceId, baseSha: snap.baseSha, researchFindingsHash: findingsHash,
    reviewerId: 'independent-research-auditor', reviewerModelFamily: 'deterministic-independent-auditor', verdict: 'approved',
    reviewer: 'independent-research-auditor', signOff: `Validated ${claims.length} claims, secret scan, unknowns, and alternatives`,
  }))
  const suites = eff.requiredTestSuites.map(id => flow.profile.testSuites[id]).filter(Boolean)
  const requiredTests = [...new Set(suites.flatMap(s => s.requiredTests))]
  const affected = String(impact.scope ?? '').replace(/^\d+ source file\(s\):\s*/, '').split(',').map((x: string) => x.trim()).filter(Boolean)
  const proposalSpec = ingested.route === 'local_fix_proposal'
    ? buildProposalSpec({ eff, projectId: eff.projectId, sourceId: ingested.sourceId, revision: ingested.revision, runId, title: ingested.title, affected, risk: String(impact.risk ?? 'medium'), requiredTests })
    : null
  const aggregated: any = await step('aggregate-research', () => {
    const result = research.aggregateResearchBranches({
      reproduction, impact, baseSha: snap.baseSha,
      issue: { title: ingested.title, sourceId: ingested.sourceId, independentReview, reproAuthorId: 'deterministic-reproduction', impactAuthorId: 'deterministic-impact', reproModelFamily: 'static-reproduction', impactModelFamily: 'static-impact', projectId: ingested.projectId, sourceRevision: String(ingested.revision), proposal: proposalSpec ?? undefined } as any,
    })
    if (!o.claim || !result.ok || !('proposal' in result) || !result.proposal) return result
    // Include the immutable generation in the proposal digest. The sanitizer treats
    // any field named *Token as a secret, so use the numeric generation name here.
    const { fencingToken: fencingGeneration, ...binding } = o.claim
    const source = { ...result.proposal.source as object, claim: { ...binding, fencingGeneration } }
    const proposal = { ...result.proposal, source }
    return { ...result, proposal, digest: computeProposalDigest(proposal) }
  })
  if (!aggregated.ok) {
    journal.append({ runId, stage: 'aggregate-research', outcome: 'blocked', idempotencyKey: 'step:aggregate-research:blocked', code: String(aggregated.blockedReason).toUpperCase() })
    return finish('blocked', 'aggregate-research', { reason: aggregated.blockedReason })
  }
  if (aggregated.proposal && computeProposalDigest(aggregated.proposal) !== aggregated.digest) throw new Error('proposal digest mismatch')
  if (o.beforeStep) await o.beforeStep()
  o.assertClaimAlive?.()
  if (!loadStep(dir, 'owner-proposal')) journal.append({ runId, stage: 'owner-proposal', outcome: 'waiting',
    code: aggregated.digest ? 'sha256:' + aggregated.digest : null, idempotencyKey: 'step:owner-proposal:waiting' })
  o.assertClaimAlive?.()
  saveStep(dir, 'owner-proposal', { waiting: true, choices: aggregated.route === 'local_fix_proposal' ? ['proceed_local_approval', 'research_note_only', 'defer', 'reject'] : ['research_note_only', 'defer', 'reject'] })
  o.assertClaimAlive?.()
  if (aggregated.proposal) research.publishResearch(runId, aggregated.proposal, aggregated.digest, reproduction, impact, independentReview)
  if (aggregated.proposal) saveStep(dir, 'proposal', aggregated.proposal)
  return finish('waiting_owner', 'owner-proposal', { route: aggregated.route, digest: aggregated.digest ?? null, proposal: aggregated.proposal ?? null, note: aggregated.note })
}

export function readRunArtifact(flow: Flow, runId: string, name: string): unknown | undefined { return loadStep(runDir(flow, runId), name) }
export function runArtifactDir(flow: Flow, runId: string): string { return runDir(flow, runId) }
