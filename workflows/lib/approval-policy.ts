// Pure checks shared by the owner CLI and the workflow. Only the caller can obtain trusted policy.
import { canonicalJson, normalizeRepoPath, sha256Hex } from '../../engine/canonical.ts'
import type { ProposalRevision } from '../../engine/types.ts'

type ApprovalScope = {
  baseSha: string; allowedPaths: string[]; blockedPaths: string[]; allowedActions: string[]
  requiredTestSuites: string[]; approvalTtlSec: number
}

export class ApprovalPolicyError extends Error {
  code: string
  problems: string[]
  constructor(code: string, problems: string[]) {
    super(`${code}: ${problems.slice(0, 6).join('; ')}`)
    this.code = code
    this.problems = problems
  }
}

const bare = (p: string) => normalizeRepoPath(p.replace(/\/+$/, '')).normalize('NFC')
const inside = (p: string, parent: string) => p === parent || p.startsWith(parent + '/')

export function checkApprovalScope(scope: ApprovalScope, suites: Record<string, { requiredTests: string[] }>, proposal: ProposalRevision, action: string, ttlSec: number | null): number {
  const problems: string[] = []
  if (proposal.baseSha !== scope.baseSha) problems.push('baseSha differs from the pinned commit')
  for (const path of proposal.allowedPaths) {
    const p = bare(path)
    if (!scope.allowedPaths.some(a => inside(p, bare(a)))) problems.push(`path ${p} is outside the allowed paths`)
    // The executor matches case-insensitively. Reject a grant over a parent of a blocked path too.
    const lower = p.toLowerCase()
    if (scope.blockedPaths.some(b => inside(lower, bare(b).toLowerCase()) || inside(bare(b).toLowerCase(), lower))) problems.push(`path ${p} touches a blocked path`)
  }
  for (const a of new Set([action, ...proposal.allowedActions])) if (!scope.allowedActions.includes(a)) problems.push(`action ${a} is not allowed`)
  for (const id of scope.requiredTestSuites) {
    const tests = suites[id]?.requiredTests
    if (!Array.isArray(tests) || !tests.length) problems.push(`required test suite "${id}" is missing or invalid`)
    else for (const t of tests) if (!proposal.requiredTests.includes(t)) problems.push(`required test "${t}" is missing`)
  }
  const max = scope.approvalTtlSec
  if (!Number.isSafeInteger(max) || max <= 0) problems.push('invalid approvalTtlSec')
  if (problems.length) throw new ApprovalPolicyError('POLICY_VIOLATION', problems)
  if (ttlSec !== null && ttlSec > max) throw new ApprovalPolicyError('TTL_EXCEEDS_POLICY', [`Approval lifetime ${ttlSec}s exceeds the effective approvalTtlSec ${max}`])
  return ttlSec ?? max
}

/** Bind only relevant project inputs. A re-render timestamp or an unrelated project cannot invalidate an approval. */
export function managedApprovalDigest(config: Record<string, any>, proposal: ProposalRevision, action: string, ttlSec: number | null): string | null {
  const project = config.projects?.[proposal.project]
  if (project?.managedBy !== 't3-flow') return null
  if (!config.flowProfile?.installationId) throw new ApprovalPolicyError('POLICY_VIOLATION', ['missing Flow installation identity'])
  checkApprovalScope(project, config.testSuites, proposal, action, ttlSec)
  const suites = Object.fromEntries(project.requiredTestSuites.map((id: string) => [id, config.testSuites[id]]))
  return sha256Hex(canonicalJson({ installationId: config.flowProfile.installationId, project, suites,
    authorPolicy: config.authorPolicy ?? null, requiredTests: config.requiredTests ?? [] }))
}
