import { githubSourceId, isGitHubIssueId, isGitHubLocation } from '../engine/ingestion.ts'

export type Repository = { host: string; repoId: string }
export type IssueKey = Repository & { number: number }
export type ClaimRequest = {
  actor: string; installationAlias: string; requestId: string; issueKey: IssueKey
  issueId: string; revision: string; runId: string; baseSha: string
}
export type ClaimProof = Pick<ClaimRequest, 'issueKey' | 'actor'> & { claimId: string; fencingToken: number }
export type TransferRequest = ClaimProof & { toActor: string; toInstallationAlias: string; runId: string }
export type Claim = Omit<ClaimRequest, 'requestId'> & ClaimProof & {
  projectId: string; sourceId: string; leaseExpiresAt: number; leaseMs?: number
  state: 'active' | 'released' | 'transferred' | 'expired' | 'canceled'
}

// Stable for the entire lease generation, including renewals. The registry hashes its
// source ID, while the ingestion queue uses the corresponding github:host:repo:id string.
export function runClaim(claim: Claim, runId: string) {
  const { claimId, fencingToken, projectId, actor, installationAlias, baseSha, issueKey, issueId, sourceId, revision } = claim
  return {
    claimId, fencingToken, projectId, actor, installationAlias, baseSha, issueKey, issueId, sourceId, revision,
    githubSourceId: githubSourceId(issueKey.host, issueKey.repoId, issueId), registryRunId: claim.runId, runId,
  }
}
export type RunClaim = ReturnType<typeof runClaim>
export type Operations = {
  claim: ClaimRequest; recover: ClaimRequest; current: { issueKey: IssueKey }
  renew: ClaimProof; release: ClaimProof; cancel: ClaimProof; transfer: TransferRequest
}

export class ClaimError extends Error {
  code: string
  status: number
  holder?: string
  constructor(code: string, status = 409, holder?: string) {
    super(holder ? code + ' (holder ' + holder + ')' : code)
    this.code = code
    this.status = status
    this.holder = holder
  }
}

export function check(valid: unknown): asserts valid {
  if (!valid) throw new ClaimError('INVALID_REQUEST', 400)
}

export function fields(value: unknown, keys: string[]): asserts value is Record<string, unknown> {
  check(value && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every(k => Object.hasOwn(value, k)))
}

export function identifier(value: unknown): asserts value is string {
  check(typeof value === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$/.test(value))
}

export function repository({ host, repoId }: Repository): Repository {
  identifier(repoId)
  check(typeof host === 'string' && host.length <= 253 && isGitHubLocation(host, repoId))
  // Reject alternate host spellings and non-canonical numeric repository IDs.
  const url = URL.parse('https://' + host)
  check(url && url.host === host.toLowerCase() && !url.hostname.endsWith('.') && !/^0\d/.test(repoId))
  return { host: url.host, repoId: repoId.toLowerCase() }
}

export function issueKeyOf(key: IssueKey): IssueKey {
  fields(key, ['host', 'repoId', 'number'])
  check(typeof key.number === 'number' && isGitHubIssueId(key.number))
  return { ...repository(key), number: key.number }
}

export function proofOf({ issueKey, actor, claimId, fencingToken }: Claim): ClaimProof {
  return { issueKey, actor, claimId, fencingToken }
}

export function parseRequest(op: keyof Operations, body: unknown): Operations[keyof Operations] {
  check(['current', 'claim', 'recover', 'renew', 'release', 'cancel', 'transfer'].includes(op))
  const keys = ['issueKey']
  if (op === 'claim' || op === 'recover') {
    fields(body, [...keys, 'actor', 'installationAlias', 'requestId', 'issueId', 'revision', 'runId', 'baseSha'])
    for (const key of ['actor', 'installationAlias', 'requestId', 'runId']) identifier(body[key])
    check(typeof body.issueId === 'string' && body.issueId.length <= 64 && isGitHubIssueId(body.issueId))
    check(typeof body.revision === 'string' && /^[0-9a-f]{64}$/.test(body.revision))
    check(typeof body.baseSha === 'string' && /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(body.baseSha))
  } else if (op === 'current') {
    fields(body, keys)
  } else {
    keys.push('actor', 'claimId', 'fencingToken')
    if (op === 'transfer') keys.push('toActor', 'toInstallationAlias', 'runId')
    fields(body, keys)
    for (const key of keys.slice(1)) if (key !== 'fencingToken') identifier(body[key])
    check(typeof body.fencingToken === 'number' && isGitHubIssueId(body.fencingToken))
  }
  return { ...body, issueKey: issueKeyOf(body.issueKey as IssueKey) } as Operations[keyof Operations]
}
