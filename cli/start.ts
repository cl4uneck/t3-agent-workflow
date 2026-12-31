// cli/start.ts — v1.1 `start` and `demo`.
//
// start: preflight (doctor for the project, Team rules at the pinned SHA) → policy render → run →
// stop at the owner decision. `--resume <runId>` continues after a restart; `--decide` records the
// owner's choice (a decision record, never write authority). `--via t3` starts the real T3 workflow.
// demo: isolated profile + synthetic CSV project + start + comparison with expected data. It never
// signs an approval on the user's behalf.
import * as fs from 'node:fs'
import { DatabaseSync } from 'node:sqlite'
import { canonicalJson, sha256Hex } from '../engine/canonical.ts'
import { assertSafePathNoSymlinks } from '../engine/executor.ts'
import * as os from 'node:os'
import * as path from 'node:path'
import { spawnSync } from 'node:child_process'
import type { CliContext } from './main.ts'
import { CliCommandError } from './errors.ts'
import { openFlow, effectiveFor, writeServerPolicy, serverEnvScript, findT3Executable, installedFlowVersion, t3Call } from './flow-context.ts'
import type { Flow } from './flow-context.ts'
import { runDoctor } from './doctor.ts'
import { runLocalTriage, newLocalRunId, readRunArtifact, runArtifactDir } from './runner.ts'
import type { Dimensions, ManualCard } from './runner.ts'
import { RunJournal, TERMINAL } from '../engine/run-journal.ts'
import type { RunStatus } from '../engine/run-journal.ts'
import { redactStructured } from '../engine/sanitize.ts'
import { renderResearchNote } from '../paths/research-note.ts'
import { runT3Async } from '../engine/t3-cli.ts'
import { bindRunClaim, checkRunClaim } from './claims.ts'
import { isPinnedTutorial } from '../engine/profile.ts'
import type { EffectivePolicy } from '../engine/team-policy.ts'

const TUTORIAL_UUID = 'b3d26029-a3ff-4391-a614-80bc35cc2111'
const TUTORIAL_DIMENSIONS: Dimensions = {
  impact: { value: 3, evidence: 'owner: breaks CSV imports' }, urgency: { value: 3, evidence: 'owner: silent data loss' },
  confidence: { value: 3, evidence: 'owner: fixture reproduced' }, effort: { value: 0, evidence: 'owner: small change' },
}
const CHOICES = ['proceed_local_approval', 'research_note_only', 'defer', 'reject'] as const

function parseScore(v: string): Dimensions {
  const out: Partial<Dimensions> = {}
  for (const part of v.split(',')) {
    const m = /^(impact|urgency|confidence|effort)=([0-3])$/.exec(part.trim())
    if (!m) throw new CliCommandError('USAGE', '--score expects impact=0..3,urgency=0..3,confidence=0..3,effort=0..3')
    out[m[1] as keyof Dimensions] = { value: Number(m[2]), evidence: 'owner: start --score' }
  }
  for (const k of ['impact', 'urgency', 'confidence', 'effort'] as const) if (!out[k]) throw new CliCommandError('USAGE', `--score is missing ${k}`)
  return out as Dimensions
}

function readCard(ctx: CliContext): { card: ManualCard; dims: Dimensions | null } {
  if (ctx.flag('tutorial')) {
    const issue = JSON.parse(fs.readFileSync(path.join(ctx.repoRoot, 'examples', 'csv-first-row', 'issues', 'issue-1.json'), 'utf8'))
    return { card: { title: issue.title, body: issue.body, labels: issue.labels, uuid: TUTORIAL_UUID, url: 'https://example.invalid/issues/1', updatedAt: '2026-12-15T00:00:00Z' }, dims: TUTORIAL_DIMENSIONS }
  }
  const file = ctx.value('issue')
  if (!file) throw new CliCommandError('USAGE', 'start needs --issue <card.json> or --tutorial')
  let raw: any
  try { raw = JSON.parse(fs.readFileSync(path.resolve(file), 'utf8')) } catch (e) { throw new CliCommandError('ISSUE_INVALID', `Cannot read issue card: ${e instanceof Error ? e.message : String(e)}`) }
  if (typeof raw?.title !== 'string' || !raw.title.trim()) throw new CliCommandError('ISSUE_INVALID', 'Issue card needs a title')
  const uuid = typeof raw.uuid === 'string' ? raw.uuid : ctx.value('manual-uuid')
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(String(uuid))) throw new CliCommandError('ISSUE_INVALID', 'Issue card needs a stable uuid (field "uuid" or --manual-uuid) so a repeat start maps to the same identity')
  const dims = raw.dimensions && typeof raw.dimensions === 'object' ? raw.dimensions as Dimensions : null
  return { card: { title: raw.title, body: String(raw.body ?? ''), labels: Array.isArray(raw.labels) ? raw.labels.map(String) : [], uuid, url: typeof raw.url === 'string' ? raw.url : undefined }, dims }
}

function pickProject(ctx: CliContext, flow: Flow): string {
  const id = ctx.value('project')
  if (id) return id
  const ids = Object.keys(flow.profile.projects)
  if (ids.length === 1) return ids[0]
  throw new CliCommandError('USAGE', ids.length ? `Choose --project (${ids.join(', ')})` : 'No project configured', { fix: 'node cli/main.ts setup' })
}

export function leaseHint(root: string, projectId: string, status: string, issue: unknown) {
  const quoted = root.replaceAll("'", process.platform === 'win32' ? "''" : `'"'"'`)
  const leaseKeepAliveCommand = status === 'waiting_owner' && Number.isSafeInteger(issue)
    ? `node cli/main.ts claims keep-alive --project ${projectId} --issue ${issue} --profile '${quoted}'` : null
  const hint = leaseKeepAliveCommand ? `Keep the lease active in another terminal during review and approval with ${leaseKeepAliveCommand}. ` : ''
  return { leaseKeepAliveCommand, hint }
}

function summarizeRun(flow: Flow, journal: RunJournal, runId: string) {
  const run = journal.getRun(runId)
  if (!run) throw new CliCommandError('RUN_UNKNOWN', `No run ${runId} in the local journal`, { journal: journal.file })
  const events = journal.events({ runId })
  const issue = events.find(e => e.stage === 'claim-bound')?.metrics?.githubIssueNumber
  const { leaseKeepAliveCommand, hint } = leaseHint(flow.root, run.projectId, run.status, issue)
  const proposal = run.runId.startsWith('local-') ? readRunArtifact(flow, runId, 'proposal') as any : undefined
  const result = run.runId.startsWith('local-') ? readRunArtifact(flow, runId, 'result') as any : undefined
  const decision = run.runId.startsWith('local-') ? readRunArtifact(flow, runId, 'decision') as any : undefined
  return {
    run, journal: { file: journal.file, events: events.length, eventIds: events.map(e => e.eventId), stages: events.map(e => `${e.stage}:${e.outcome}`) },
    artifacts: run.runId.startsWith('local-') ? runArtifactDir(flow, runId) : null,
    proposal: proposal ? { digest: result?.digest, revisionId: proposal.revisionId, baseSha: proposal.baseSha, allowedPaths: proposal.allowedPaths, requiredTests: proposal.requiredTests, expiresAt: proposal.expiresAt, goal: proposal.goal } : null,
    route: result?.route ?? null, decision: decision ?? null,
    leaseKeepAliveCommand,
    ownerAction: run.status === 'waiting_owner' ? `${hint}Review the proposal, then: node cli/main.ts start --decide ${runId} --choice <${CHOICES.join('|')}>` : run.status === 'awaiting_approval' ? 'Review the patch and approve it before applying.' : run.status === 'awaiting_fix_prepare' ? 'Prepare the local fix: docs/FIRST_RUN.md §5 (t3_multi_agent_fix + approve). The decision itself grants no write access.' : null,
  }
}

/** Preflight before any step runs: environment, journal, install, project binding, Team rules at the pinned SHA, policy. */
function preflight(ctx: CliContext, flow: Flow, projectId: string, requireT3: boolean) {
  const doc = runDoctor({ root: flow.root, repoRoot: ctx.repoRoot, projectFilter: projectId, requireT3 })
  const blocking = doc.checks.filter(c => c.status === 'fail' && (!c.project || c.project === projectId) && c.id !== 'policy.server')
  if (blocking.length) throw new CliCommandError('PREFLIGHT_FAILED', `Preflight failed: ${blocking.map(c => c.id).join(', ')}`, { checks: blocking, fix: blocking[0].fix, retry: `node cli/main.ts doctor --project ${projectId}` })
  return doc
}

// A per-run SQLite transaction is released by the OS even if the CLI dies.
// Keep it separate from runs.sqlite so unrelated runs can append their events.
export async function withRunLock<T>(flow: Flow, id: string, work: () => T | Promise<T>): Promise<T> {
  if (!/^local-[a-f0-9]{24}$/.test(id)) return work()
  const file = path.join(flow.paths.stateDir, 'journal', id + '.lock.db')
  assertSafePathNoSymlinks(file, flow.paths.stateDir)
  const st = fs.lstatSync(file, { throwIfNoEntry: false })
  if (st && (!st.isFile() || st.nlink !== 1)) throw new CliCommandError('RUN_LOCK_INVALID', 'Invalid run lock file')
  const db = new DatabaseSync(file)
  try {
    try { db.exec('PRAGMA busy_timeout=0; BEGIN IMMEDIATE') }
    catch (err: any) {
      if (err.errcode !== 5) throw err
      throw new CliCommandError('RUN_BUSY', 'Another process is working on this run', { fix: 'Wait for it to finish, then check status.' })
    }
    return await work()
  } finally { db.close() }
}

function repositoryHash(project: Flow['profile']['projects'][string]) {
  return sha256Hex(canonicalJson({ targetRepo: project.targetRepo, repository: project.repository ?? null }))
}

export async function startRun(ctx: CliContext, flow: Flow, opts: { crashAfter?: string } = {}): Promise<Record<string, unknown>> {
  const projectId = pickProject(ctx, flow)
  const via = ctx.value('via', { def: 'local' })
  if (via !== 'local' && via !== 't3') throw new CliCommandError('USAGE', '--via must be local or t3')
  // v1.3: with --claim-issue, work starts only with a confirmed exclusive claim that matches the GitHub assignee.
  const claimIssue = ctx.has('claim-issue') ? Number(ctx.value('claim-issue', { required: true })) : null
  if (claimIssue !== null && (!Number.isSafeInteger(claimIssue) || claimIssue < 1)) throw new CliCommandError('USAGE', '--claim-issue must be an issue number')
  if (claimIssue !== null && (via !== 'local' || ctx.has('tutorial') || ctx.has('issue') || ctx.has('manual-uuid')))
    throw new CliCommandError('USAGE', '--claim-issue uses the verified GitHub issue and requires local execution', {
      fix: 'Use start --claim-issue <number> --score impact=..,urgency=..,confidence=..,effort=.. without a manual or tutorial card.',
    })
  const doc = preflight(ctx, flow, projectId, via === 't3')
  const eff = effectiveFor(flow, projectId, ctx.repoRoot)
  if (!eff.ok) throw new CliCommandError('POLICY_CONFLICT', 'Effective policy has conflicts; the run was not started (no fallback to Solo)', { conflicts: eff.conflicts })
  const policy = writeServerPolicy(flow, ctx.repoRoot)
  if (policy.conflicts[projectId]) throw new CliCommandError('POLICY_CONFLICT', 'Policy conflict', { conflicts: policy.conflicts[projectId] })
  const { card, dims } = claimIssue === null ? readCard(ctx) : { card: undefined, dims: null }
  const dimensions = ctx.value('score') ? parseScore(ctx.value('score')) : dims
  if (!dimensions && claimIssue !== null) throw new CliCommandError('USAGE', 'A claimed issue requires owner scoring', {
    fix: 'Supply --score impact=..,urgency=..,confidence=..,effort=.. with values from 0 to 3.',
  })
  if (!dimensions) throw new CliCommandError('USAGE', 'Scoring is required: pass --score impact=..,urgency=..,confidence=..,effort=.. or "dimensions" in the card')
  const project = flow.profile.projects[projectId]
  const journal = new RunJournal(flow.paths.stateDir, flow.profile.installationId)
  try {
    if (via === 't3' && card) return await startViaT3(ctx, flow, journal, eff.effective, card, dimensions)
    const runId = newLocalRunId()
    return await withRunLock(flow, runId, async () => {
      journal.createRun({ runId, projectId, projectMode: project.mode, execMode: 'deterministic', via: 'local', sourceId: null, baseSha: project.baseSha, flowVersion: installedFlowVersion(ctx.repoRoot, flow.profile), rulesHash: eff.effective.rulesHash })
      journal.append({ runId, stage: 'preflight', outcome: 'started', idempotencyKey: 'preflight', metrics: { repositoryHash: repositoryHash(project), checks: doc.checks.length, warnings: doc.checks.filter(c => c.status === 'warn').length } })
      return await executeLocal(flow, journal, runId, eff.effective, { card, dimensions, claimIssue, crashAfter: opts.crashAfter })
    })
  } finally { journal.close() }
}

function blockClaim(journal: RunJournal, runId: string, e: CliCommandError): never {
  journal.setRun(runId, { status: 'blocked', currentStage: 'claim-check' })
  journal.append({ runId, stage: 'claim-check', outcome: 'blocked', idempotencyKey: 'claim-check:blocked',
    code: /^[A-Z][A-Z0-9_]{1,63}$/.test(e.code) ? e.code : 'CLAIM_CHECK_FAILED' })
  throw e
}

/** Re-check a local run for approval, including its original generation. Manual runs have no claim. */
export async function verifyRunClaim(flow: Flow, runDir: string, proposalDigest?: string) {
  const runId = path.basename(runDir)
  if (!/^local-[a-f0-9]{24}$/.test(runId) || path.resolve(runDir) !== runArtifactDir(flow, runId))
    throw new CliCommandError('CLAIM_MISMATCH', 'Run directory is outside this profile', { fix: 'Select the profile that owns the run.' })
  const journal = new RunJournal(flow.paths.stateDir, flow.profile.installationId)
  try {
    const bound = (await checkRunClaim(flow, journal, runDir))?.binding
    if (bound && proposalDigest !== undefined) {
      const waiting = journal.events({ runId }).find(e => e.stage === 'owner-proposal' && e.outcome === 'waiting')
      if (!journal.verify().ok || waiting?.code !== 'sha256:' + proposalDigest)
        throw new CliCommandError('CLAIM_MISMATCH', 'Proposal differs from the original claimed run', { fix: 'Use the original proposal or start a new claimed run.' })
    }
    return bound
  } finally { journal.close() }
}

type FreshInput = { card?: ManualCard; dimensions: Dimensions; claimIssue: number | null; crashAfter?: string }

async function executeLocal(flow: Flow, journal: RunJournal, runId: string, eff: EffectivePolicy, fresh?: FreshInput) {
  const dir = runArtifactDir(flow, runId)
  try {
    let guard
    if (fresh) {
      if (fresh.claimIssue !== null) guard = await bindRunClaim(flow, journal, dir, eff.projectId, fresh.claimIssue)
      else fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
      // On resume fetch the verified issue again, so redaction of local artifacts cannot change its revision.
      fs.writeFileSync(path.join(dir, 'input.json'), JSON.stringify(redactStructured({ card: fresh.card, dimensions: fresh.dimensions }), null, 2), { mode: 0o600 })
    } else {
      guard = await checkRunClaim(flow, journal, dir)
      journal.append({ runId, stage: 'resume', outcome: 'started' })
      journal.setRun(runId, { status: 'running' })
    }
    const input = fresh ?? JSON.parse(fs.readFileSync(path.join(dir, 'input.json'), 'utf8'))
    const keeper = guard?.keepAlive()
    try {
      await keeper?.ready
      keeper?.assertAlive()
      await runLocalTriage({ flow, journal, eff, runId, dimensions: input.dimensions, crashAfter: fresh?.crashAfter,
        ...(guard ? { card: guard.issue, claim: guard.binding, assertClaimAlive: () => keeper!.assertAlive(), beforeStep: async () => {
          keeper!.assertAlive()
          await guard.recheck()
        } } : { card: input.card }) })
    } finally {
      await keeper?.stop()
      // Include a refusal that arrived while draining the last renewal.
      keeper?.assertAlive()
    }
    return summarizeRun(flow, journal, runId)
  } catch (e: any) {
    // A claimed run that hits any refusal stops as blocked (it may hold or have lost the claim);
    // an ordinary run keeps the v1.1 behaviour: failed, resumable.
    const claimed = fresh ? fresh.claimIssue !== null : (fs.existsSync(path.join(dir, 'claim.json')) ||
      !!journal.getRun(runId)?.sourceId?.startsWith('github:') || journal.events({ runId }).some(ev => ev.stage === 'claim-bound'))
    if (e instanceof CliCommandError && claimed) blockClaim(journal, runId, e)
    if (e?.simulated || e?.code === 'JOURNAL_DIVERGED') throw e
    journal.append({ runId, stage: 'workflow-end', outcome: 'failed', code:'STEP_FAILED' })
    journal.setRun(runId, { status: 'failed' })
    throw new CliCommandError('RUN_FAILED', `Run ${runId} failed: ${e instanceof Error ? e.message : String(e)}`, { runId, journal: journal.file, retry: `node cli/main.ts start --resume ${runId}` })
  }
}

async function startViaT3(ctx: CliContext, flow: Flow, journal: RunJournal, eff: any, card: ManualCard, dimensions: Dimensions): Promise<Record<string, unknown>> {
  const project = flow.profile.projects[eff.projectId]
  const exe = findT3Executable(flow.profile)
  if (!exe) throw new CliCommandError('T3_MISSING', 't3 not found', { fix: 'Install T3 Code or set T3_EXECUTABLE' })
  const input = {
    mode: 'deterministic', ...(isPinnedTutorial(project, flow.root) ? { executionPolicy: 'synthetic_trusted_fixture' } : {}), projectId: eff.projectId,
    targetRepo: project.targetRepo, baseSha: project.baseSha, stateDir: flow.paths.stateDir,
    issue: { kind: 'manual', uuid: card.uuid, card: { title: card.title, body: card.body, labels: card.labels, state: 'open', author: 'owner', url: card.url ?? 'https://example.invalid/local', updatedAt: new Date().toISOString() } },
    dimensions,
  }
  const key = `flow-${eff.projectId}-${card.uuid}-${project.baseSha.slice(0, 12)}`
  let r
  try { r = await runT3Async(['workflow', 'start', 't3_multi_agent_triage', '--input', JSON.stringify(input), '--key', key, '--json'], { executable: exe, t3Home: flow.paths.t3Home, baseDir: flow.paths.t3Home, timeoutMs: 60000 }) }
  catch (e) { throw new CliCommandError('T3_START_FAILED', `T3 did not start the run: ${e instanceof Error ? e.message.slice(0, 300) : String(e)}`, { fix: 'Start the isolated T3 server with the environment from `node cli/main.ts status --server-env`', retry: 'node cli/main.ts doctor --require-t3' }) }
  const t3RunId = JSON.parse(r.stdout)?.run?.runId
  if (typeof t3RunId !== 'string' || !/^[A-Za-z0-9_-]{8,64}$/.test(t3RunId)) throw new CliCommandError('T3_START_FAILED', 'T3 returned no run id')
  if (!journal.getRun(t3RunId)) {
    journal.createRun({ runId: t3RunId, projectId: eff.projectId, projectMode: project.mode, execMode: 'deterministic', via: 't3', sourceId: null, baseSha: project.baseSha, flowVersion: installedFlowVersion(ctx.repoRoot, flow.profile), rulesHash: eff.rulesHash, t3RunId })
    journal.append({ runId: t3RunId, stage: 'preflight', outcome: 'started', idempotencyKey: 'preflight', metrics: { repositoryHash: repositoryHash(project) } })
    journal.append({ runId: t3RunId, stage: 't3-start', outcome: 'started', idempotencyKey: 't3-start', code: 'T3_RUN_STARTED' })
  }
  return { ...summarizeRun(flow, journal, t3RunId), t3: { runId: t3RunId, key, show: `t3 workflow show ${t3RunId} --base-dir <t3-home> --json` } }
}

async function checkWaitingClaim(flow: Flow, journal: RunJournal, runId: string) {
  try { await checkRunClaim(flow, journal, runArtifactDir(flow, runId)) }
  catch (e) {
    if (e instanceof CliCommandError) blockClaim(journal, runId, e)
    throw e
  }
}

async function resumeRun(ctx: CliContext, flow: Flow, runId: string): Promise<Record<string, unknown>> {
  const journal = new RunJournal(flow.paths.stateDir, flow.profile.installationId)
  try {
    const run = journal.getRun(runId)
    if (!run) throw new CliCommandError('RUN_UNKNOWN', `No run ${runId} in the local journal`)
    if (run.via !== 'local') throw new CliCommandError('RUN_REMOTE', 'Runs started via T3 are resumed by T3 itself (t3 workflow resume)')
    if (run.status === 'waiting_owner') await checkWaitingClaim(flow, journal, runId)
    if (run.currentStage?.startsWith('fix-') || journal.events({ runId }).some(e => e.stage === 'owner-proposal' && e.code === 'PROCEED_LOCAL_APPROVAL') ||
        (run.status !== 'running' && run.status !== 'failed')) return summarizeRun(flow, journal, runId)
    const project = flow.profile.projects[run.projectId]
    if (!project) throw new CliCommandError('PROJECT_UNKNOWN', `Project ${run.projectId} of run ${runId} is no longer in the profile`)
    // Cached steps belong to the commit the run started on: a re-pinned project needs a new run.
    if (project.baseSha !== run.baseSha) throw new CliCommandError('RUN_BASE_CHANGED', `Run ${runId} started on ${run.baseSha.slice(0, 12)} but the project is now pinned to ${project.baseSha.slice(0, 12)}`, { fix: `Close it (node cli/main.ts start --close ${runId}) and start a new run` })
    preflight(ctx, flow, run.projectId, false)
    const eff = effectiveFor(flow, run.projectId, ctx.repoRoot)
    if (!eff.ok) throw new CliCommandError('POLICY_CONFLICT', 'Effective policy has conflicts', { conflicts: eff.conflicts })
    if (eff.effective.rulesHash !== run.rulesHash) throw new CliCommandError('RULES_CHANGED_SINCE_START', 'Team rules changed since the run started; start a new run')
    return await executeLocal(flow, journal, runId, eff.effective)
  } finally { journal.close() }
}

export async function decide(flow: Flow, runId: string, choice: string): Promise<Record<string, unknown>> {
  if (!(CHOICES as readonly string[]).includes(choice)) throw new CliCommandError('USAGE', `--choice must be one of ${CHOICES.join(', ')}`)
  const journal = new RunJournal(flow.paths.stateDir, flow.profile.installationId)
  try {
    const run = journal.getRun(runId)
    if (!run) throw new CliCommandError('RUN_UNKNOWN', `No run ${runId}`)
    if (run.status !== 'waiting_owner') throw new CliCommandError('RUN_NOT_WAITING', `Run ${runId} is ${run.status}, not waiting for the owner`)
    const wait = readRunArtifact(flow, runId, 'owner-proposal') as { choices?: string[] } | undefined
    if (!wait?.choices?.includes(choice)) throw new CliCommandError('CHOICE_NOT_OFFERED', `Choice ${choice} is not offered for this run`, { offered: wait?.choices })
    await checkWaitingClaim(flow, journal, runId)
    fs.writeFileSync(path.join(runArtifactDir(flow, runId), 'decision.json'), JSON.stringify({ choice, decidedAt: new Date().toISOString(), grantsWriteAuthority: false }, null, 2), { flag: 'wx' })
    journal.append({ runId, stage: 'owner-proposal', outcome: 'decided', idempotencyKey: 'owner-proposal:decided', code: choice.toUpperCase() })
    journal.setRun(runId, choice === 'proceed_local_approval'
      ? { status: 'awaiting_fix_prepare', currentStage: 'fix-prepare' }
      : { status: 'completed', currentStage: 'owner-proposal' })
    return summarizeRun(flow, journal, runId)
  } finally { journal.close() }
}

const T3_TO_LOCAL: Record<string, RunStatus> = { completed: 'completed', failed: 'failed', stopped: 'canceled', cancelled: 'canceled', canceled: 'canceled', skipped: 'canceled' }
/**
 * Ends a run in the local journal so it no longer blocks updates and configuration. A T3 run is closed
 * only from T3's own terminal state; when T3 cannot be asked the owner must say so with --force.
 */
function closeRun(ctx: CliContext, flow: Flow, runId: string): Record<string, unknown> {
  const journal = new RunJournal(flow.paths.stateDir, flow.profile.installationId)
  try {
    const run = journal.getRun(runId)
    if (!run) throw new CliCommandError('RUN_UNKNOWN', `No run ${runId} in the local journal`)
    if ((TERMINAL as string[]).includes(run.status)) return summarizeRun(flow, journal, runId)
    let next: RunStatus = 'canceled', code = 'CLOSED_BY_OWNER'
    if (run.via === 't3') {
      const r = t3Call(flow.profile, ['workflow', 'show', run.t3RunId ?? runId, '--json'], 15000)
      let t3Status: string | null = null
      try { t3Status = r.ok ? String(JSON.parse(r.stdout)?.run?.status ?? '') : null } catch { t3Status = null }
      if (t3Status && T3_TO_LOCAL[t3Status]) { next = T3_TO_LOCAL[t3Status]; code = `T3_${t3Status.toUpperCase()}` }
      else if (t3Status) throw new CliCommandError('T3_RUN_ACTIVE', `T3 reports run ${runId} as ${t3Status}`, { fix: `Let it finish or cancel it in T3 (t3 workflow cancel ${run.t3RunId ?? runId} --base-dir <t3-home>), then rerun this command` })
      else if (!ctx.flag('force')) throw new CliCommandError('T3_UNREACHABLE', `T3 cannot be asked about run ${runId}`, { fix: 'Start the T3 server (status --server-env), or pass --force if you know the run has ended', retry: `node cli/main.ts start --close ${runId}` })
      else code = 'CLOSED_WITHOUT_T3'
    }
    journal.append({ runId, stage: 'close', idempotencyKey: 'close', outcome: next === 'completed' ? 'ok' : next === 'failed' ? 'failed' : 'skipped', code })
    journal.setRun(runId, { status: next })
    return summarizeRun(flow, journal, runId)
  } finally { journal.close() }
}

export async function start(ctx: CliContext): Promise<number> {
  if (ctx.has('claim-issue') && ['resume', 'decide', 'close'].some(k => ctx.has(k)))
    throw new CliCommandError('USAGE', '--claim-issue only applies to a fresh start', {
      fix: 'Use the run ID on its own to resume, decide or close an existing run.',
    })
  const flow = openFlow(ctx)
  let data: Record<string, unknown>
  const fixing = ctx.has('auto-fix') || ctx.has('patch') || ctx.has('apply')
  if (fixing && (ctx.has('close') || ctx.value('via', { def: 'local' }) !== 'local' ||
      (ctx.has('decide') && ctx.value('choice') !== 'proceed_local_approval') ||
      (ctx.has('apply') && !ctx.has('resume'))))
    throw new CliCommandError('USAGE', 'Fix options require a local approval path. Use --resume <id> for --apply.')
  const command = fixing ? await import('./fix.ts') : null
  command?.fixMode(ctx)
  const operation = ['decide', 'close', 'resume'].find(k => ctx.has(k))
  if (operation) {
    const id = ctx.value(operation)
    data = await withRunLock(flow, id, () => {
      if (operation === 'decide') return decide(flow, id, ctx.value('choice', { required: true }))
      if (operation === 'close') return closeRun(ctx, flow, id)
      return resumeRun(ctx, flow, id)
    })
  } else data = await startRun(ctx, flow, { crashAfter: process.env.T3_FLOW_TEST_CRASH_AFTER })
  if (command && data.proposal) return command.fix(ctx, (data.run as any).runId)
  return ctx.report(redactStructured(data), (d) => renderRun(d))
}

export function renderRun(d: Record<string, any>): string {
  const run = d.run
  const lines = [
    `Run ${run.runId} · project ${run.projectId} (${run.projectMode}) · ${run.status} at ${run.currentStage}`,
    `  journal: ${d.journal.file} (${d.journal.events} events: ${d.journal.stages.join(' → ')})`,
  ]
  if (d.proposal) lines.push(`  proposal ${d.proposal.revisionId}: digest ${d.proposal.digest}`, `    paths: ${d.proposal.allowedPaths.join(', ')}; tests: ${d.proposal.requiredTests.length}; expires ${d.proposal.expiresAt}`)
  if (d.artifacts) lines.push(`  artifacts: ${d.artifacts}`)
  if (d.ownerAction) lines.push(`  next (owner): ${d.ownerAction}`)
  return lines.join('\n')
}

/** demo: isolated profile in a temp directory, tutorial setup, start, comparison with expected data. */
export async function demo(ctx: CliContext): Promise<number> {
  const mode = ctx.value('mode', { def: 'solo' })
  if (mode !== 'solo' && mode !== 'team') throw new CliCommandError('USAGE', '--mode must be solo or team')
  const root = ctx.has('profile') ? path.resolve(ctx.value('profile')) : fs.mkdtempSync(path.join(os.tmpdir(), 't3-flow-demo-'))
  const cli = path.join(ctx.repoRoot, 'cli', 'main.ts')
  const run = (args: string[]) => {
    const r = spawnSync(process.execPath, [cli, ...args, '--profile', root, '--json'], { encoding: 'utf8', windowsHide: true, timeout: 300_000,
      env: { ...process.env, T3_FLOW_PROFILE: root, T3_FLOW_SKIP_AUTO_DEMO: '1' } })
    let out: any = null
    try { out = JSON.parse(r.stdout) } catch { /* reported below */ }
    return { status: r.status, out, stderr: r.stderr }
  }
  const s = run(['setup', '--method', 'tutorial', '--mode', mode, '--yes', ...(mode === 'team' ? ['--accept-team-rules'] : []),
    ...(ctx.flag('dev') ? ['--dev'] : []), ...(ctx.has('expect-manifest') ? ['--expect-manifest', ctx.value('expect-manifest')] : [])])
  if (s.status !== 0 || !s.out?.ok) throw new CliCommandError('DEMO_SETUP_FAILED', `Tutorial setup failed: ${s.out?.code ?? s.status} ${s.out?.error ?? s.stderr.slice(0, 300)}`, { profileRoot: root, setup: s.out })
  const st = run(['start', '--project', 'csv-demo', '--tutorial'])
  if (st.status !== 0 || !st.out?.ok) throw new CliCommandError('DEMO_RUN_FAILED', `Tutorial run failed: ${st.out?.code ?? st.status} ${st.out?.error ?? ''}`, { profileRoot: root, start: st.out })
  const expected = JSON.parse(fs.readFileSync(path.join(ctx.repoRoot, 'examples', 'csv-first-row', 'expected-proposal.json'), 'utf8'))
  const runId = st.out.run.runId as string
  // Find the record by run ID in the journal of THIS isolated profile.
  const flow = openFlowAt(root)
  const journal = new RunJournal(flow.paths.stateDir, flow.profile.installationId)
  let found: Record<string, unknown>
  try {
    const r = journal.getRun(runId); const evs = journal.events({ runId }); const chain = journal.verify()
    found = { file: journal.file, runFound: !!r, status: r?.status, events: evs.length, stages: evs.map(e => e.stage), chainOk: chain.ok }
  } finally { journal.close() }
  const proposal = readRunArtifact(flow, runId, 'proposal') as any
  const result = readRunArtifact(flow, runId, 'result') as any
  const repro = readRunArtifact(flow, runId, 'branch-reproduction') as any
  const impact = readRunArtifact(flow, runId, 'branch-impact') as any
  const diffs: string[] = []
  const eq = (name: string, a: unknown, b: unknown) => { if (JSON.stringify(a) !== JSON.stringify(b)) diffs.push(`${name}: expected ${JSON.stringify(b)}, got ${JSON.stringify(a)}`) }
  eq('route', result?.route, expected.route)
  eq('status', result?.status, expected.status)
  eq('allowedPaths', proposal?.allowedPaths, expected.allowedPaths)
  eq('requiredTests', [...(proposal?.requiredTests ?? [])].sort(), [...expected.requiredTests].sort())
  eq('reproduced', repro?.reproduced, expected.reproduced)
  eq('failingTests', [...(repro?.failing ?? [])].sort(), [...expected.failingTests].sort())
  eq('impactScope', impact?.scope, expected.impactScope)
  eq('riskLevel', impact?.risk, expected.riskLevel)
  eq('baseShaMatchesProject', proposal?.baseSha, flow.profile.projects['csv-demo'].baseSha)
  eq('targetUntouched', gitClean(flow.profile.projects['csv-demo'].targetRepo), true)
  const data = {
    demoProfile: root, mode, runId, journal: found, comparison: { match: diffs.length === 0, diffs, expectedFile: 'examples/csv-first-row/expected-proposal.json' },
    proposal: st.out.proposal, note: renderResearchNote(result.note).slice(0, 4000), serverEnv: serverEnvScript(flow),
    signed: false, next: [`node cli/main.ts start --decide ${runId} --choice research_note_only --profile '${root}'`, 'Local fix with your own signature: docs/FIRST_RUN.md §5'],
  }
  const code = ctx.report(redactStructured(data), (d: any) => [
    `Demo (${mode}) in isolated profile ${root}`,
    `  run ${runId}: ${st.out.run.status} at ${st.out.run.currentStage}`,
    `  journal ${d.journal.file}: run found=${d.journal.runFound}, ${d.journal.events} events, chain ok=${d.journal.chainOk}`,
    `  comparison with expected proposal: ${d.comparison.match ? 'MATCH' : 'MISMATCH\n    ' + d.comparison.diffs.join('\n    ')}`,
    `  proposal digest: ${st.out.proposal?.digest}`,
    '  Nothing was signed; the approval stays with you.',
  ].join('\n'))
  return diffs.length || !found.runFound || !found.chainOk ? 1 : code
}

function openFlowAt(root: string): Flow {
  const fakeCtx = { value: (n: string, o?: { def?: string }) => n === 'profile' ? root : (o?.def ?? '') } as unknown as CliContext
  return openFlow(fakeCtx)
}
function gitClean(repo: string): boolean {
  const r = spawnSync('git', ['-C', repo, 'status', '--porcelain'], { encoding: 'utf8', windowsHide: true })
  return r.status === 0 && r.stdout.trim() === ''
}
