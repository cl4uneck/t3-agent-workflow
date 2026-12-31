// Resolve ownership from the signing journal's state. A wrong or absent CLI profile must never
// downgrade a managed proposal to the v1 path.
import * as fs from 'node:fs'
import * as path from 'node:path'
import { loadProfile, loadStatePolicy, profilePaths, ProfileError } from '../engine/profile.ts'
import type { ProposalRevision } from '../engine/types.ts'
import { ApprovalPolicyError, checkApprovalScope, managedApprovalDigest } from '../workflows/lib/approval-policy.ts'
import { effectiveFor, profileRootFrom } from './flow-context.ts'
import type { Flow } from './flow-context.ts'
import { CliCommandError } from './errors.ts'
import type { CliContext } from './main.ts'

import { computeProposalDigest } from '../engine/canonical.ts'
import { revisionPatchBinding, verifyPatchMatchesBinding } from '../engine/patch-binding.ts'
import { RunJournal } from '../engine/run-journal.ts'
import { safeStateFile } from '../workflows/lib/snapshot.ts'
import { revisionRecord } from '../workflows/lib/auto-fix.ts'
import { researchRecord } from '../workflows/lib/research.ts'

export function readPatch(file: string) {
  const bytes = fs.readFileSync(file)
  const patch = bytes.toString('utf8')
  if (!Buffer.from(patch).equals(bytes)) throw new CliCommandError('INVALID_PATCH', 'Patch must be valid UTF-8')
  return patch
}

function owner(ctx: CliContext, state: string, policy: Record<string, any>): Flow | null {
  const marked = Object.hasOwn(policy, 'flowProfile')
  const roots = new Set([path.dirname(state), profileRootFrom(ctx)])
  const recorded = policy.flowProfile?.profileRoot
  if (typeof recorded === 'string' && path.isAbsolute(recorded)) roots.add(recorded)
  for (const root of roots) {
    try {
      const profile = loadProfile(root)
      if (!profile || path.relative(fs.realpathSync.native(profile.paths.stateDir), state) !== '') continue
      if (marked && profile.installationId !== policy.flowProfile?.installationId) continue
      return { root, profile, paths: profilePaths(root, profile) }
    } catch { /* Try the next possible owner. A marked state still requires a match. */ }
  }
  return null
}

export type ApprovalGuard = { ttlSec: number | null; managed: boolean; policyDigest?: string; flow?: Flow }

export function guardApproval(ctx: CliContext, stateDir: string, proposal: ProposalRevision, action: string, requestedTtlSec: number | null): ApprovalGuard {
  const state = fs.realpathSync.native(stateDir)
  let policy: Record<string, any>
  try { policy = loadStatePolicy(state) }
  catch (e) {
    if (e instanceof ProfileError) throw new CliCommandError(e.code, e.message, { fix: e.fix })
    throw e
  }
  const flow = owner(ctx, state, policy)
  const id = proposal.project
  const entry = policy.projects?.[id]
  const managed = entry?.managedBy === 't3-flow'
  const marked = Object.hasOwn(policy, 'flowProfile')
  const local = flow && Object.hasOwn(flow.profile.projects, id) ? flow.profile.projects[id] : undefined
  if (!local && !managed && (!marked || (flow && Object.hasOwn(policy.projects ?? {}, id)))) return { ttlSec: requestedTtlSec, managed: false }
  if (!flow || !local || !marked || !managed || entry.targetRepo !== local.targetRepo)
    throw new CliCommandError('POLICY_PROFILE_MISMATCH', `Cannot match project ${id} in the signing state to its managing Flow profile`, { fix: 'Use --profile <owning profile> and check its state directory and installation ID with doctor' })
  const eff = effectiveFor(flow, id, ctx.repoRoot)
  if (!eff.ok) throw new CliCommandError('POLICY_CONFLICT', `Project ${id} has policy conflicts; nothing is signed`, { conflicts: eff.conflicts, fix: `node cli/main.ts doctor --project ${id}` })
  try {
    const e = eff.effective
    const ttlSec = checkApprovalScope({ ...e, baseSha: local.baseSha, approvalTtlSec: e.limits.approvalTtlSec }, flow.profile.testSuites, proposal, action, requestedTtlSec)
    const policyDigest = managedApprovalDigest(policy, proposal, action, ttlSec)!
    return { ttlSec, managed: true, policyDigest, flow }
  } catch (e) {
    if (e instanceof ApprovalPolicyError) throw new CliCommandError(e.code, e.message, { problems: e.problems,
      fix: e.code === 'TTL_EXCEEDS_POLICY' ? 'Use a shorter --ttl-sec or omit it' : `Request a proposal inside the policy shown by node cli/main.ts configure --project ${id}` })
    throw new CliCommandError('POLICY_INVALID', 'Cannot validate the managed project policy', { fix: 'Check the profile and regenerate the policy with configure --apply' })
  }
}

// Each event commits to the full child, including parentDigest and the original claim generation.
export function verifyRevisionChain(flow: Flow, runId: string, proposal: ProposalRevision, journal: RunJournal, record = false) {
  const mismatch = () => new CliCommandError('CLAIM_MISMATCH', 'Revision differs from the journaled proposal chain')
  const binding = revisionPatchBinding(proposal)
  if (!binding || !/^local-[a-f0-9]{24}$/.test(runId) || binding.attempt > 2 || !journal.verify().ok) throw mismatch()
  const events = journal.events({ runId, limit: Number.MAX_SAFE_INTEGER })
  const waiting = events.find(e => e.stage === 'owner-proposal' && e.outcome === 'waiting')
  const read = (relative: string) => JSON.parse(fs.readFileSync(safeStateFile(flow.paths.stateDir, relative), 'utf8'))
  const research = read(researchRecord(runId))
  let parent = research.proposal
  if (research.digest !== computeProposalDigest(parent) || waiting?.code !== 'sha256:' + computeProposalDigest(parent) || parent.revisionId !== 'rev-' + runId ||
      !events.some(e => e.stage === 'owner-proposal' && e.outcome === 'decided' && e.code === 'PROCEED_LOCAL_APPROVAL')) throw mismatch()
  const chain = events.filter(e => e.stage === 'fix-revision')
  if (chain.length > binding.attempt) throw mismatch()
  for (let i = 1; i <= binding.attempt; i++) {
    const revision = read(revisionRecord(runId, i))
    const verified = verifyPatchMatchesBinding(revision.proposal, revision.patch)
    if (!verified.ok) throw new CliCommandError(verified.code, 'Stored patch does not match the proposal')
    const b = verified.binding
    const digest = computeProposalDigest(revision.proposal)
    if (!b || b.attempt !== i || b.mode !== binding.mode || b.parentDigest !== computeProposalDigest(parent) ||
        b.researchFindingsHash !== research.researchFindingsHash || revision.digest !== digest ||
        computeProposalDigest({ ...parent, revisionId: revision.proposal.revisionId, policy: { ...parent.policy, patchBinding: b } }) !== digest ||
        (i === binding.attempt && digest !== computeProposalDigest(proposal))) throw mismatch()
    const code = 'sha256:' + digest
    if (record && i === binding.attempt && !chain[i - 1])
      journal.append({ runId, stage: 'fix-revision', outcome: 'waiting', code, metrics: { attempt: i }, idempotencyKey: 'fix-revision:' + i })
    else if (chain[i - 1]?.code !== code || chain[i - 1]?.metrics.attempt !== i) throw mismatch()
    parent = revision.proposal
    if (i === binding.attempt) return { patch: revision.patch as string, rootDigest: research.digest as string }
  }
  throw mismatch()
}

export function guardPatch(ctx: CliContext, guard: ApprovalGuard, runId: string, proposal: ProposalRevision) {
  const binding = revisionPatchBinding(proposal)
  if (!binding) return
  let stored
  if (guard.flow && /^local-[a-f0-9]{24}$/.test(runId)) {
    const journal = new RunJournal(guard.flow.paths.stateDir, guard.flow.profile.installationId)
    try { stored = verifyRevisionChain(guard.flow, runId, proposal, journal) }
    finally { journal.close() }
  }
  const patch = ctx.has('patch') ? readPatch(ctx.value('patch', { required: true })) : stored?.patch
  if (!patch) throw new CliCommandError('PATCH_REQUIRED', 'Provide --patch <file> for a bound proposal')
  const verified = verifyPatchMatchesBinding(proposal, patch)
  if (!verified.ok) throw new CliCommandError(verified.code, 'Patch differs from signed scope')
  if (binding.attempt > 1 && !ctx.flag('supersede-same-revision'))
    throw new CliCommandError('SUPERSEDE_REQUIRED', 'Review the new diff and explicitly pass --supersede-same-revision')
  return { patch, patchHash: binding.patchHash, attempt: binding.attempt, supersedeSameRevision: ctx.flag('supersede-same-revision'),
    rootDigest: stored?.rootDigest }
}
