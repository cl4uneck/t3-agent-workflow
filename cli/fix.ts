// Local owner boundary for the deterministic fix workflow. A pause never signs or applies.
import * as fs from 'node:fs'
import * as path from 'node:path'
import { setImmediate } from 'node:timers/promises'
import { execFileSync } from 'node:child_process'
import { computeProposalDigest, sha256Hex } from '../engine/canonical.ts'
import { buildBoundProposal, revisionPatchBinding } from '../engine/patch-binding.ts'
import { validatePatchAgainstBase } from '../engine/patch-preflight.ts'
import { isPinnedTutorial } from '../engine/profile.ts'
import { deterministicUsageAdapter } from '../engine/usage-adapter.ts'
import { RunJournal, TERMINAL } from '../engine/run-journal.ts'
import { buildScrubbedEnv } from '../engine/sanitize.ts'
import { applyCandidate, auditCandidateDiff, finalizeFix, FIX_ACTION, hasCompetingApproval, prepareFix, REVIEWER_ID,
  runCandidateSuite, verifyApprovalRef } from '../workflows/fix.ts'
import { revisionRecord, runAutoFix } from '../workflows/lib/auto-fix.ts'
import { publishRecord, researchRecord } from '../workflows/lib/research.ts'
import { blockedSnapshotPaths, projectPolicy, safeStateFile } from '../workflows/lib/snapshot.ts'
import { readPatch, verifyRevisionChain } from './approve-guard.ts'
import { checkRunClaim } from './claims.ts'
import { CliCommandError } from './errors.ts'
import { effectiveFor, openFlow, writeServerPolicy, type Flow } from './flow-context.ts'
import type { CliContext } from './main.ts'
import { runArtifactDir } from './runner.ts'
import { decide, withRunLock } from './start.ts'

export function fixMode(ctx: CliContext) {
  const modes = ['auto-fix', 'patch', 'apply'].filter(k => ctx.has(k))
  if (modes.length !== 1 || (modes[0] !== 'patch' && !ctx.flag(modes[0])))
    throw new CliCommandError('USAGE', 'Choose exactly one of --auto-fix, --patch <file> or --apply')
  if (modes[0] === 'patch') ctx.value('patch', { required: true })
  if (modes[0] === 'apply') for (const k of ['approval-id', 'nonce']) ctx.value(k, { required: true })
  return modes[0]
}

// This local author is deliberately restricted to the pinned CSV exercise.
const csvRationale = 'Strip the leading BOM and skip a row only when a header is requested.'
function csvAuthor(snapshot: string) {
  const file = 'src/csv.ts'
  const lines = fs.readFileSync(path.join(snapshot, file), 'utf8').replace(/\n$/, '').split('\n')
  const patch = ['diff --git a/' + file + ' b/' + file, '--- a/' + file, '+++ b/' + file,
    '@@ -1,' + lines.length + ' +1,' + lines.length + ' @@']
  for (const line of lines) {
    const next = line.replace('=== false ? lines.slice(1) : lines.slice(1)', '=== true ? lines.slice(1) : lines')
      .replace('input.replace', "input.replace(/^\\uFEFF/, '').replace")
    if (line === next) patch.push(' ' + line)
    else patch.push('-' + line, '+' + next)
  }
  return { diff: patch.join('\n') + '\n', touchedPaths: [file], rationale: csvRationale }
}

const quote = (value: string) => "'" + value.replaceAll("'", process.platform === 'win32' ? "''" : `'"'"'`) + "'"

function ownerReview(flow: Flow, journal: RunJournal, runId: string, revision: any, rationale: string) {
  const { proposal, digest, patch } = revision
  const { patchHash, attempt, rationaleHash, mode } = revisionPatchBinding(proposal)!
  if (sha256Hex(rationale) !== rationaleHash) throw new CliCommandError('CONFLICT', 'Rationale hash mismatch')
  verifyRevisionChain(flow, runId, proposal, journal, true)
  const proposalFile = safeStateFile(flow.paths.stateDir, revisionRecord(runId, attempt))
  const args = ' --profile ' + quote(flow.root) + ' --run-id ' + runId
  const competing = attempt === 1 && hasCompetingApproval(flow.paths.stateDir, proposal, digest)
  const warning = competing ? 'Another proposal is signed for this source revision. Review both before explicitly using --supersede-same-revision.' : undefined
  const approveCommand = 'node cli/main.ts approve' + args + ' --proposal ' + quote(proposalFile) +
    ' --digest ' + digest + (attempt > 1 || competing ? ' --supersede-same-revision' : '')
  return { phase: 'AWAITING_APPROVAL', runId, mode, attempt, proposalFile, digest, patchHash, patch, rationale,
    baseSha: proposal.baseSha, requiredTests: proposal.requiredTests, limits: proposal.limits, warning, approveCommand,
    applyCommand: 'node cli/main.ts fix' + args + ' --apply --approval-id <approvalId> --nonce <nonce>' }
}

function audit(input: any, receipt: any, runId: string) {
  const binding = revisionPatchBinding(input.proposal)!
  return auditCandidateDiff({ ...receipt, runId, digest: input.digest, allowedPaths: input.proposal.allowedPaths,
    authorId: binding.authorId, authorModelFamily: binding.authorModelFamily })
}

async function execute(ctx: CliContext, flow: Flow, journal: RunJournal, runId: string, mode: string) {
  const run = journal.getRun(runId)
  if (!run || run.via !== 'local') throw new CliCommandError('RUN_UNKNOWN', 'A local triage run is required')
  const project = flow.profile.projects[run.projectId]
  const eff = effectiveFor(flow, run.projectId, ctx.repoRoot)
  if (!eff.ok || eff.effective.rulesHash !== run.rulesHash) throw new CliCommandError('POLICY_CONFLICT', 'Check current project rules')
  const targetRepo = project.targetRepo, baseSha = run.baseSha, stateDir = flow.paths.stateDir
  const checkHead = () => {
    const head = execFileSync('git', ['--no-optional-locks', 'rev-parse', 'HEAD'], { cwd: targetRepo, encoding: 'utf8',
      windowsHide: true, env: { ...buildScrubbedEnv(process.env), GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '' } }).trim()
    if (project.baseSha !== baseSha || head !== baseSha) throw new CliCommandError('BASE_CHANGED', 'Start a new triage at the current base')
  }
  checkHead()
  if (!isPinnedTutorial(project, flow.root)) throw new CliCommandError('ISOLATION_UNAVAILABLE', 'Candidate tests require the pinned tutorial fixture')
  const read = (relative: string) => JSON.parse(fs.readFileSync(safeStateFile(stateDir, relative), 'utf8'))
  const research = read(researchRecord(runId))
  const { proposal, digest } = research
  const events = journal.events({ runId })
  if (!journal.verify().ok || computeProposalDigest(proposal) !== digest || proposal.project !== run.projectId ||
      proposal.baseSha !== baseSha || proposal.revisionId !== 'rev-' + runId ||
      !events.some(e => e.stage === 'owner-proposal' && e.outcome === 'waiting' && e.code === 'sha256:' + digest))
    throw new CliCommandError('UNVERIFIED_RESEARCH', 'Start a new verified triage')
  if (run.status === 'waiting_owner' && mode !== 'apply') await decide(flow, runId, 'proceed_local_approval')
  else if (run.status === 'canceled' || !events.some(e => e.stage === 'owner-proposal' && e.code === 'PROCEED_LOCAL_APPROVAL'))
    throw new CliCommandError('RUN_NOT_APPROVED', 'No local approval decision for this run')
  const stage = (currentStage: string) => journal.setRun(runId, { status: 'running', currentStage: 'fix-' + currentStage })
  const guard = await checkRunClaim(flow, journal, runArtifactDir(flow, runId))
  stage(mode === 'apply' ? 'apply' : 'prepare')
  const keeper = guard?.keepAlive()
  const check = async () => {
    // Drain renewals and idle HTTP sockets after synchronous Git/test subprocesses.
    if (guard) await setImmediate()
    keeper?.assertAlive()
    await guard?.recheck()
    keeper?.assertAlive()
    checkHead()
  }
  try {
    await keeper?.ready
    const rendered = writeServerPolicy(flow, ctx.repoRoot)
    if (rendered.conflicts[run.projectId]) throw new CliCommandError('POLICY_CONFLICT', 'Cannot render fix policy')
    process.env.T3_WORKFLOW_STATE_DIR = stateDir
    process.env.T3_WORKFLOW_POLICY_FILE = flow.paths.policyFile
    const input = { stateDir, targetRepo, baseSha, proposal, digest, researchRunId: runId, mode: 'deterministic',
      testSuite: { suiteId: eff.effective.requiredTestSuites[0] } }
    const policy = projectPolicy(input)
    const attempt = fs.existsSync(safeStateFile(stateDir, revisionRecord(runId, 2))) ? 2 : 1
    const relative = revisionRecord(runId, attempt)
    let revision = fs.existsSync(safeStateFile(stateDir, relative)) ? read(relative) : undefined
    const ref = mode === 'apply' ? { approvalId: ctx.value('approval-id'), nonce: ctx.value('nonce') } : undefined
    if (ref && !revision) throw new CliCommandError('APPROVAL_NOT_FOUND', 'Prepare a patch before applying')
    if (revision) {
      // A crash between atomic publication and the journal event can only be
      // recovered by showing the revision again, never by signing or applying.
      if (ref) verifyRevisionChain(flow, runId, revision.proposal, journal)
      if (!ref && revisionPatchBinding(revision.proposal)?.mode !== (mode === 'patch' ? 'manual' : 'auto'))
        throw new CliCommandError('CONFLICT', 'Run already has a different fix mode')
    }
    await check()
    if (mode === 'patch' || revision?.proposal.policy.patchBinding.mode === 'manual') {
      const rationale = 'Owner-supplied patch for ' + proposal.goal
      if (!ref) {
        const patch = readPatch(ctx.value('patch'))
        if (revision && patch !== revision.patch) throw new CliCommandError('CONFLICT', 'Start another run for a different patch')
        const limits = proposal.limits
        const result = validatePatchAgainstBase({ targetRepo, baseSha, diff: patch, rationale, allowedPaths: proposal.allowedPaths,
          forbiddenPaths: [...blockedSnapshotPaths(policy), ...(proposal.policy.deny ?? [])],
          maxFiles: limits.maxFiles, maxLines: limits.maxLines, maxPatchBytes: limits.maxBytes })
        if (!result.ok) throw new CliCommandError(result.code, result.reason)
        if (!revision) {
          const bound = buildBoundProposal(proposal, { version: 1, mode: 'manual', attempt: 1, parentDigest: digest,
            patchHash: result.patchHash, touchedPaths: result.touchedPaths, researchFindingsHash: research.researchFindingsHash,
            authorId: policy.authorPolicy.authorId, authorModelFamily: policy.authorPolicy.authorModelFamily, rationaleHash: sha256Hex(rationale) })
          revision = { proposal: bound, digest: bound.digest, patch }
          prepareFix({ ...input, ...revision }, runId)
          publishRecord(relative, revision)
        }
        await check()
        return ownerReview(flow, journal, runId, revision, rationale)
      }
      const verified = verifyApprovalRef({ stateDir, runId, digest: revision.digest, action: FIX_ACTION, nonce: ref.nonce, expectedApprovalId: ref.approvalId })
      if (!verified.ok) throw new CliCommandError(verified.code, 'Approval verification failed')
      const p = { ...input, proposal: revision.proposal, digest: revision.digest, patch: revision.patch }
      const applied = await applyCandidate(p, runId, ref.nonce)
      if (!applied.ok) throw new CliCommandError(applied.code, 'Candidate apply failed', applied)
      const receipt = applied.receipt
      await check()
      stage('tests')
      let testReport
      try { testReport = runCandidateSuite(p, receipt) }
      catch (error: any) {
        if (error.details) throw new CliCommandError(error.details.code, 'Candidate tests stopped', { details: error.details })
        throw error
      }
      stage('review')
      const review = audit(p, receipt, runId)
      await check()
      const result = finalizeFix(p, runId, receipt, testReport, review)
      if (!result.ok) throw new CliCommandError(result.code, result.reasons.join(', '))
      return { runId, phase: result.state.phase, digest: revision.digest, receipt, review, testReport, targetWrites: 0 }
    }

    // Drive 3B with local, deterministic capabilities. Yield at every asynchronous boundary
    // so the active claim can be rechecked even across the approval/rework process restart.
    let receipt: any, current: any
    const generator = runAutoFix(input, { id: runId, journal }, {
      localStages: true, usageFor: () => deterministicUsageAdapter.extract(undefined),
      assertClaim: () => keeper?.assertAlive(),
      *step(name, fn) {
        yield check()
        stage(name)
        const result = yield fn()
        if (name.startsWith('apply-candidate-')) receipt = result.receipt
        return result
      },
      *register(_name, dir) { return dir },
      *invoke(_name, role, options) {
        if (role === 'author' && options.model === 'csv-snapshot-author') {
          const value = csvAuthor(options.project)
          return { outcome: 'done', value }
        }
        if (role === 'reviewer' && options.model === REVIEWER_ID)
          return { outcome: 'done', value: audit(current, receipt, runId) }
        throw new Error('MODEL_UNAVAILABLE')
      },
      *approve(_name, next) {
        yield check()
        current = next
        if (ref && next.digest === revision.digest) return ref
        return yield { pause: true, next }
      },
    })
    try {
      let step = generator.next()
      while (!step.done) {
        if (step.value?.pause) {
          const next = step.value.next
          return ownerReview(flow, journal, runId, next, typeof next.rationale === 'string' && next.rationale.trim() ? next.rationale : csvRationale)
        }
        let value
        try { value = await step.value } catch (error) { step = generator.throw(error); continue }
        step = generator.next(value)
      }
      if (!step.value.ok) throw new CliCommandError(step.value.code, 'Auto-fix stopped', step.value)
      return step.value
    } finally { generator.return(undefined) }
  } finally { await keeper?.stop(); keeper?.assertAlive() }
}

export async function fix(ctx: CliContext, id?: string) {
  const mode = fixMode(ctx)
  const runId = id ?? ctx.value('run-id', { required: true })
  const flow = openFlow(ctx)
  runArtifactDir(flow, runId)
  const journal = new RunJournal(flow.paths.stateDir, flow.profile.installationId)
  try {
    const data = await withRunLock(flow, runId, async () => {
      const initial = journal.getRun(runId)
      if (initial && TERMINAL.includes(initial.status))
        throw new CliCommandError('RUN_NOT_APPROVED', 'This run has ended. Start a new triage.')
      try {
        const result = await execute(ctx, flow, journal, runId, mode)
        journal.setRun(runId, result.phase === 'READY'
          ? { status: 'completed', currentStage: 'fix-ready' }
          : { status: 'awaiting_approval', currentStage: 'fix-approval' })
        return result
      } catch (error) {
        const run = journal.getRun(runId)
        if (run?.via === 'local' && !TERMINAL.includes(run.status) &&
            journal.events({ runId }).some(e => e.stage === 'owner-proposal' && e.code === 'PROCEED_LOCAL_APPROVAL')) {
          const code = error instanceof CliCommandError ? error.code : 'FAILED'
          const awaiting = ['APPROVAL_NOT_FOUND', 'APPROVAL_ID_MISMATCH', 'APPROVAL_REJECTED'].includes(code) ||
            (initial?.status === 'awaiting_approval' && ['BASE_CHANGED', 'PATCH_BINDING_MISMATCH'].includes(code))
          journal.setRun(runId, { status: awaiting ? 'awaiting_approval' : error instanceof CliCommandError ? 'blocked' : 'failed',
            currentStage: 'fix-' + code })
        }
        throw error
      }
    })
    return ctx.report(data, d => d.phase === 'READY' ? 'READY ' + (d.receipt as any).candidateSha :
      [d.patch, d.rationale, 'baseSha: ' + d.baseSha, 'patchHash: ' + d.patchHash, 'digest: ' + d.digest,
        'requiredTests: ' + JSON.stringify(d.requiredTests), 'limits: ' + JSON.stringify(d.limits),
        'attempt: ' + d.attempt, ...(d.warning ? [d.warning] : []), d.approveCommand, d.applyCommand].join('\n'))
  } finally { journal.close() }
}
