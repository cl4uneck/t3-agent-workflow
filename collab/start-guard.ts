import type { Claim, IssueKey } from './claims.ts'
import type { GitHubIssue } from './github-api.ts'
import { issueKeyOf } from './claims.ts'
import { startLeaseKeeper, type BackgroundHttp, type KeeperOptions, type LeaseKeeper, type Renewal } from './lease-keeper.ts'

export class StartGuardError extends Error {
  code: 'CLAIM_MISMATCH' | 'ASSIGNEE_CHANGED'
  githubAssignees: string[]
  claimHolder: string | null
  constructor(code: StartGuardError['code'], issue: GitHubIssue, claim: Claim | null) {
    super(code + ' (GitHub ' + issue.state + ' assignees ' + JSON.stringify(issue.assignees) +
      ', claim holder ' + (claim?.actor ?? 'none') + ')')
    this.code = code
    this.githubAssignees = issue.assignees
    this.claimHolder = claim?.actor ?? null
  }
}

export type StartCheck = {
  github: { getIssue(key: IssueKey): Promise<GitHubIssue> }
  claims: { receipt: Claim; current(key: IssueKey): Promise<(Claim & { renewalDue?: boolean }) | null> }
  issueKey: IssueKey; actor: string
  renew?: () => Promise<Renewal | void>
  backgroundHttp?: BackgroundHttp
  onRenewed?: (claim: Claim) => void
  onFailure?: (error: unknown) => never
}

/** Call recheck before each unit of work. A failed check stops this run, including on network errors. */
export async function checkBeforeStart({ github, claims, issueKey, actor, renew, backgroundHttp, onRenewed, onFailure }: StartCheck) {
  const key = issueKeyOf(issueKey)
  const receipt = structuredClone(claims.receipt)
  async function verify(duringWork: boolean, periodic = false) {
    try {
      const issue = await github.getIssue(key)
      // Query the registry last so slow GitHub reads cannot mask a lease expiry or transfer.
      const claim = await claims.current(key)
      const assigned = issue.assignees.length === 1 && issue.assignees[0].toLowerCase() === actor.toLowerCase()
      if (!assigned && duringWork) throw new StartGuardError('ASSIGNEE_CHANGED', issue, claim)
      if (!assigned || issue.state !== 'open' || !claim || claim.state !== 'active' || receipt.state !== 'active' ||
          claim.actor !== actor || receipt.actor !== actor || claim.projectId !== receipt.projectId ||
          claim.claimId !== receipt.claimId || claim.fencingToken !== receipt.fencingToken ||
          claim.installationAlias !== receipt.installationAlias || claim.runId !== receipt.runId ||
          claim.baseSha !== receipt.baseSha || claim.sourceId !== issue.sourceId || claim.revision !== issue.revision ||
          receipt.sourceId !== issue.sourceId || receipt.revision !== issue.revision ||
          [claim, receipt, issue].some(x => x.issueKey.number !== key.number || x.issueKey.host !== key.host ||
            x.issueKey.repoId !== key.repoId || x.issueId !== issue.issueId)) {
        throw new StartGuardError('CLAIM_MISMATCH', issue, claim)
      }
      // The registry clock is authoritative, even when a local clock is ahead.
      const renewal = duringWork && (claim.renewalDue || periodic) ? await renew?.() : undefined
      return { issue, claim, renewal }
    } catch (error) {
      if (onFailure) onFailure(error)
      throw error
    }
  }
  const { issue, claim } = await verify(false)
  const expiresAt = new Date(claim.leaseExpiresAt).toISOString()
  let keeper: LeaseKeeper | undefined
  // Retain a rejected chain even for callers that never start a keeper.
  let pending = Promise.resolve({ issue, claim, renewal: undefined as Renewal | void })
  function check(periodic: boolean) {
    pending = pending.then(() => verify(true, periodic))
    return pending
  }
  function keepAlive(options: KeeperOptions = {}) {
    if ((!renew && !backgroundHttp) || keeper) throw new Error('Claim renewal unavailable or already started')
    const timing = claim as Claim & { leaseMs?: number; updatedAt?: string }
    const leaseMs = options.leaseMs ?? timing.leaseMs
    let checking = false
    keeper = startLeaseKeeper({
      ...options, leaseMs, expiresAt, updatedAt: timing.updatedAt, onFailure,
      onRenewed(value) {
        onRenewed?.(value)
        // Keep checking GitHub during owner review. Coalesce messages queued
        // behind synchronous work instead of starting a burst of GitHub GETs.
        if (checking || !keeper?.isAlive()) return
        checking = true
        void recheck().catch(() => { /* runSerialized latches failures */ }).finally(() => { checking = false })
      },
      backgroundHttp: backgroundHttp && {
        ...backgroundHttp, checkDue: leaseMs || timing.updatedAt ? undefined : receipt,
      },
      async renew() { return (await check(true)).renewal },
    })
    return keeper
  }
  function recheck() {
    return keeper ? keeper.runSerialized(() => check(false)) : check(false)
  }
  return { issue, claim, expiresAt, keepAlive, recheck }
}
